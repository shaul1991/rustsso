import { create } from "qrcode";
import { afterEach, describe, expect, it, vi } from "vitest";
import { api, ApiError, describeError, safeLink, safeNext, summarizeUserAgent } from "@/lib/api";
import { qrSvg } from "@/lib/qr-svg";
import { createPasskey, fromBase64Url, getPasskey, toBase64Url } from "@/lib/webauthn";

afterEach(() => vi.unstubAllGlobals());

describe("safeNext", () => {
  it.each(["/account/security", "/consent?consent_id=abcdefgh1234", "/account/security?welcome=1#totp"])("keeps the same-origin path %s", (path) => {
    expect(safeNext(path)).toBe(path);
  });

  it.each([null, undefined, "", "https://evil.example.com", "//evil.example.com", "/\\evil.example.com", "\\\\evil.example.com", "/\t/evil.example.com", "/\n/evil.example.com", "/.//evil.example.com", "/a/..//evil.example.com", "javascript:alert(1)", "account/security", " /account", "http://127.0.0.1/", "data:text/html,x"])(
    "replaces the open-redirect candidate %j with the portal home",
    (value) => {
      expect(safeNext(value)).toBe("/account/security");
    },
  );

  it("limits upstream-provided links to same-origin paths and https URLs", () => {
    expect(safeLink("/auth/v1/realms/acme/federation/google/start")).toBe("/auth/v1/realms/acme/federation/google/start");
    expect(safeLink("https://sso.example.com/start")).toBe("https://sso.example.com/start");
    for (const bad of ["javascript:alert(1)", "http://sso.example.com/start", "//evil.example.com", "data:text/html,x", "", undefined, null, 42, {}]) expect(safeLink(bad)).toBeNull();
    expect(summarizeUserAgent("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0 Safari/537.36")).toBe("Chrome on macOS");
  });
});

describe("api", () => {
  it("reads a non-JSON upstream error and an empty 204 without throwing a parse error", async () => {
    vi.stubGlobal("fetch", async () => new Response("<html>502 Bad Gateway</html>", { status: 502, headers: { "Content-Type": "text/html" } }));
    const failed = await api("/account/v1/session").catch((err: unknown) => err);
    expect(failed).toMatchObject({ status: 502, code: "error", body: null });
    expect(describeError(failed)).toBe("The service is unavailable (502). Try again shortly.");

    vi.stubGlobal("fetch", async () => new Response(null, { status: 204 }));
    expect(await api("/account/v1/logout", {})).toBeNull();

    // The parsed refusal is kept: `403 mfa_required` carries the CSRF token /mfa needs.
    vi.stubGlobal("fetch", async () => Response.json({ error: "mfa_required", csrf_token: "t", available_mfa: ["totp"] }, { status: 403 }));
    expect(await api("/account/v1/session").catch((err: ApiError) => [err.code, err.body])).toEqual(["mfa_required", { error: "mfa_required", csrf_token: "t", available_mfa: ["totp"] }]);
  });

  it("explains the API's 401 codes apart: a failed sign-in is not an expired session", () => {
    expect(describeError(new ApiError(401, "authentication_failed"))).toContain("Sign-in failed");
    expect(describeError(new ApiError(401, "user_verification_required"))).toContain("PIN, fingerprint or face");
    expect(describeError(new ApiError(401, "unauthenticated"))).toBe("Your session has expired. Sign in again.");
    expect(describeError(new ApiError(409, "email_already_registered"))).toContain("already exists");
  });
});

describe("webauthn", () => {
  const bytes = (...values: number[]) => Uint8Array.from(values).buffer;
  const stubCredentials = (credentials: Partial<CredentialsContainer>) => vi.stubGlobal("navigator", { credentials });

  it("get: decodes the challenge and credential ids, preserves extensions, and serialises the assertion", async () => {
    const get = vi.fn<CredentialsContainer["get"]>(async () => ({ type: "public-key", id: "cred-1", rawId: bytes(1, 2, 3), response: { clientDataJSON: bytes(4), authenticatorData: bytes(5), signature: bytes(251, 255), userHandle: null } }) as unknown as Credential);
    stubCredentials({ get });
    const credential = await getPasskey({ challenge: toBase64Url(bytes(9, 8, 7)), rpId: "example.com", userVerification: "required", allowCredentials: [{ type: "public-key", id: "AQID" }], extensions: { uvm: true, appid: "https://example.com" } });

    const options = get.mock.calls[0]![0]!.publicKey!;
    expect([...new Uint8Array(options.challenge as ArrayBuffer)]).toEqual([9, 8, 7]);
    expect([...new Uint8Array(options.allowCredentials![0]!.id as ArrayBuffer)]).toEqual([1, 2, 3]);
    expect(options).toMatchObject({ rpId: "example.com", userVerification: "required", extensions: { uvm: true, appid: "https://example.com" } });
    expect(credential).toEqual({ id: "cred-1", rawId: "AQID", type: "public-key", response: { clientDataJSON: "BA", authenticatorData: "BQ", signature: "-_8", userHandle: null } });
    expect([...fromBase64Url("-_8")]).toEqual([251, 255]);
  });

  it("create: decodes the challenge, user id, and excluded ids, and serialises the attestation", async () => {
    const create = vi.fn<CredentialsContainer["create"]>(async () => ({ type: "public-key", id: "cred-2", rawId: bytes(7), response: { clientDataJSON: bytes(1), attestationObject: bytes(2, 3), getTransports: () => ["internal", "hybrid"] } }) as unknown as Credential);
    stubCredentials({ create });
    const credential = await createPasskey({ challenge: "CQgH", rp: { name: "rustsso", id: "example.com" }, user: { id: "AQID", name: "user@example.com", displayName: "User" }, pubKeyCredParams: [{ type: "public-key", alg: -7 }], excludeCredentials: [{ type: "public-key", id: "BA" }], extensions: { credProps: true } });

    const options = create.mock.calls[0]![0]!.publicKey!;
    expect([...new Uint8Array(options.challenge as ArrayBuffer)]).toEqual([9, 8, 7]);
    expect([...new Uint8Array(options.user.id as ArrayBuffer)]).toEqual([1, 2, 3]);
    expect([...new Uint8Array(options.excludeCredentials![0]!.id as ArrayBuffer)]).toEqual([4]);
    expect(options).toMatchObject({ rp: { id: "example.com" }, user: { name: "user@example.com" }, extensions: { credProps: true } });
    expect(credential).toEqual({ id: "cred-2", rawId: "Bw", type: "public-key", response: { clientDataJSON: "AQ", attestationObject: "AgM", transports: ["internal", "hybrid"] } });
  });

  it("treats a dismissed prompt (null credential) as NotAllowedError", async () => {
    stubCredentials({ get: async () => null, create: async () => null });
    await expect(getPasskey({ challenge: "AQ" })).rejects.toMatchObject({ name: "NotAllowedError" });
    await expect(createPasskey({ challenge: "AQ", rp: { name: "r" }, user: { id: "AQ", name: "n", displayName: "d" }, pubKeyCredParams: [] })).rejects.toMatchObject({ name: "NotAllowedError" });
  });
});

describe("qrSvg", () => {
  const URI = "otpauth://totp/rustsso:user%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=rustsso&algorithm=SHA1&digits=6&period=30";

  it("renders the exact QR matrix as one SVG path, with a quiet zone and no network call", () => {
    const network = vi.fn();
    vi.stubGlobal("fetch", network);
    vi.stubGlobal("XMLHttpRequest", network);
    vi.stubGlobal("Image", network);
    const { viewBox, path } = qrSvg(URI);
    const { size, data } = create(URI, { errorCorrectionLevel: "M" }).modules;
    expect(viewBox).toBe(`0 0 ${size + 8} ${size + 8}`);
    expect((size - 17) % 4).toBe(0);

    // Paint the path back onto a grid and compare it module by module with the encoder's matrix.
    const grid = new Uint8Array(size * size);
    for (const [, x, y, run] of path.matchAll(/M(\d+) (\d+)h(\d+)v1h-\d+z/g)) grid.fill(1, (Number(y) - 4) * size + Number(x) - 4, (Number(y) - 4) * size + Number(x) - 4 + Number(run));
    expect([...grid]).toEqual([...data].map(Number));
    // Three 7x7 finder patterns: the top row of each is a solid 7-module run.
    for (const [x, y] of [[4, 4], [size - 3, 4], [4, size - 3]]) expect(path).toContain(`M${x} ${y}h7v1h-7z`);
    expect(path).not.toMatch(/https?:|href|data:|JBSWY3DPEHPK3PXP/);
    expect(network).not.toHaveBeenCalled();
  });

  it("refuses anything that is not an otpauth:// URI", () => {
    expect(() => qrSvg("https://example.com/qr?data=secret")).toThrow("otpauth://");
  });
});
