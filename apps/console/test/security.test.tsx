// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { Security } from "@/components/security";
import { ConsoleShell, SessionContext } from "@/components/session";
import { ApiError, describeError } from "@/lib/api";
import type { MySecurityResponse, PasskeyRegisterStartResponse } from "@/lib/types";
import { fromBase64Url, serializeCreationCredential, toBase64Url, toCreationOptions } from "@/lib/webauthn";

const SUB = "018f3c1e-6f0a-7d7e-9a53-1f2e3d4c5b6a";
const SESSION = { sub: SUB, realm: "acme", permissions: ["admin:read"], auth_time: 1893456000, uv_verified_at: 1893456000, expires_at: 1893484800, csrf_token: "csrf-1" };
const CRED_A = "AAECAwQFBgcICQoLDA0ODw";
const CRED_B = "EBESExQVFhcYGRobHB0eHw";
const SECRET = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP";
const URI = `otpauth://totp/rustsso:${SUB}?secret=${SECRET}&issuer=rustsso&algorithm=SHA1&digits=6&period=30`;
const ENROLL = { otpauth_uri: URI, secret_base32: SECRET, issuer: "rustsso", account_name: SUB, digits: 6, period_seconds: 30, algorithm: "SHA1" };
const CODES = ["a1b2-c3d4-e5f6", "g7h8-j9k0-m1n2", "p3q4-r5s6-t7u8", "v9w0-x1y2-z3a4"];

const passkey = (credential_id: string, label: string | null, backup_eligible = false, backup_state = false) => ({ credential_id, label, created_at: "2026-11-01T09:00:00Z", last_used_at: label ? "2026-12-20T08:30:00Z" : null, backup_eligible, backup_state });
const security = (over: Partial<MySecurityResponse> = {}, totp: Partial<MySecurityResponse["totp"]> = {}): MySecurityResponse => ({
  subject_id: SUB,
  realm_id: "acme",
  passkeys: [passkey(CRED_A, "Work laptop", true, true), passkey(CRED_B, null)],
  recovery_codes: { remaining_count: 8, last_generated_at: "2026-11-02T10:00:00Z" },
  ...over,
  totp: { enrolled: false, pending_enrollment: false, enabled_at: null, digits: 6, period_seconds: 30, last_used_at: null, configured: true, ...totp },
});
const ENABLED = { enrolled: true, enabled_at: "2026-12-01T10:30:00Z", last_used_at: "2026-12-26T07:00:00Z" };
// As webauthn-rs 0.6 serializes `start_passkey_registration`.
const START: PasskeyRegisterStartResponse = {
  challenge_id: "018f3c20-1a2b-7c3d-8e4f-5a6b7c8d9e0f",
  options: {
    publicKey: {
      rp: { name: "rustsso", id: "console.test" },
      user: { id: "AY88Hm8KfX6aUx8uPUxbag", name: SUB, displayName: SUB },
      challenge: "Zm9vYmFyYmF6cXV4Zm9vYmFyYmF6cXV4Zm9vYmFyYmE",
      pubKeyCredParams: [{ type: "public-key", alg: -7 }, { type: "public-key", alg: -257 }],
      timeout: 300000,
      excludeCredentials: [{ type: "public-key", id: CRED_A }],
      authenticatorSelection: { residentKey: "required", requireResidentKey: true, userVerification: "required" },
      attestation: "none",
      extensions: { credProps: true, uvm: true },
    },
  },
};

type Reply = unknown | (() => Response);
const calls: { method: string; path: string; headers: Headers; body: unknown }[] = [];
const assign = vi.fn();
const writeText = vi.fn(async (text: string) => void text);
const create = vi.fn<(options: CredentialCreationOptions) => Promise<unknown>>();
const stored = vi.fn();

function mockApi(routes: Record<string, Reply>) {
  vi.stubGlobal("fetch", async (url: string, init: RequestInit = {}) => {
    expect(url.startsWith("/api/admin/")).toBe(true); // the page talks to the same-origin BFF only
    const path = url.replace("/api/admin", "");
    const method = init.method ?? "GET";
    calls.push({ method, path, headers: new Headers(init.headers), body: init.body ? JSON.parse(String(init.body)) : undefined });
    const reply = routes[`${method} ${path}`];
    if (reply === undefined) return Response.json({ error: "not_found" }, { status: 404 });
    return typeof reply === "function" ? (reply as () => Response)() : Response.json(reply);
  });
}
const fail = (status: number, error: string) => () => Response.json({ error }, { status });
const open = () => render(<SessionContext.Provider value={SESSION}><Security /></SessionContext.Provider>);
const mutations = () => calls.filter((c) => c.method !== "GET");
const reads = () => calls.filter((c) => c.method === "GET").length;
const type = (label: string | RegExp, value: string) => fireEvent.change(screen.getByLabelText(label), { target: { value } });
const click = (name: string | RegExp, within_: ReturnType<typeof within> = screen) => fireEvent.click(within_.getByRole("button", { name }));

class FakeCredential {
  id = "EBESExQVFhcYGRobHB0eHw";
  type = "public-key";
  rawId = fromBase64Url(CRED_B).buffer;
  response = {
    attestationObject: new Uint8Array([163, 99, 102]).buffer,
    clientDataJSON: new Uint8Array([123, 125]).buffer,
    getTransports: () => ["internal", "hybrid", "smart-card"],
  };
  getClientExtensionResults = () => ({ credProps: { rk: true }, prf: { results: { first: new ArrayBuffer(4) } } });
}

beforeEach(() => {
  calls.length = 0;
  for (const mock of [assign, writeText, create, stored]) mock.mockReset();
  vi.stubGlobal("location", { assign });
  vi.stubGlobal("PublicKeyCredential", FakeCredential);
  vi.stubGlobal("navigator", { credentials: { create }, clipboard: { writeText } });
  vi.spyOn(Storage.prototype, "setItem").mockImplementation(stored);
});
afterEach(() => {
  cleanup();
  expect(stored).not.toHaveBeenCalled(); // no flow may persist anything to localStorage or sessionStorage
});

it("webauthn: converts creation options to buffers and serializes the attestation as webauthn-rs reads it", () => {
  const options = toCreationOptions(START.options.publicKey);
  expect(toBase64Url((options.challenge as Uint8Array<ArrayBuffer>).buffer)).toBe(START.options.publicKey.challenge);
  expect(options.user.id).toBeInstanceOf(Uint8Array);
  expect((options.user.id as Uint8Array).byteLength).toBe(16);
  expect(options.user).toMatchObject({ name: SUB, displayName: SUB });
  expect(options.excludeCredentials).toEqual([{ type: "public-key", id: fromBase64Url(CRED_A) }]);
  expect(options).toMatchObject({ rp: { id: "console.test" }, timeout: 300000, attestation: "none", pubKeyCredParams: START.options.publicKey.pubKeyCredParams, extensions: { credProps: true, uvm: true }, authenticatorSelection: { userVerification: "required" } });
  expect(toCreationOptions({ ...START.options.publicKey, excludeCredentials: undefined, extensions: undefined })).toMatchObject({ excludeCredentials: undefined, extensions: undefined });

  const credential = new FakeCredential() as unknown as PublicKeyCredential;
  expect(serializeCreationCredential(credential)).toEqual({
    id: CRED_B,
    rawId: CRED_B,
    type: "public-key",
    response: { attestationObject: "o2Nm", clientDataJSON: "e30", transports: ["internal", "hybrid"] }, // unknown transports would fail the parse upstream
    clientExtensionResults: { credProps: { rk: true } },
  });
  const legacy = { ...credential, response: { ...credential.response, getTransports: undefined }, getClientExtensionResults: undefined } as unknown as PublicKeyCredential;
  const bare = serializeCreationCredential(legacy);
  expect(bare.response).toEqual({ attestationObject: "o2Nm", clientDataJSON: "e30" });
  expect(bare.clientExtensionResults).toEqual({});
  expect(JSON.stringify(bare)).not.toContain('"extensions"'); // webauthn-rs rejects both aliases at once
});

it("shell navigation links to the Security page", async () => {
  mockApi({ "GET /session": SESSION });
  render(<ConsoleShell>content</ConsoleShell>);
  expect((await screen.findByRole("link", { name: "Security" })).getAttribute("href")).toBe("/security");
  expect(screen.getByRole("link", { name: "Dashboard" }).getAttribute("aria-current")).toBe("page");
});

it("lists passkeys with sync badges and removes one only after confirmation, surfacing 409 last_passkey_forbidden", async () => {
  const remove = vi.fn<() => Response>(fail(409, "last_passkey_forbidden"));
  mockApi({ "GET /me/security": security(), [`DELETE /me/passkeys/${CRED_B}`]: remove });
  open();

  const synced = (await screen.findByText("Work laptop")).closest("tr")!;
  expect(synced.textContent).toContain(`${CRED_A}Synced2026-11-01 09:00 UTC2026-12-20 08:30 UTC`);
  const bound = screen.getByText("Unnamed passkey").closest("tr")!;
  expect(bound.textContent).toContain("Device-bound2026-11-01 09:00 UTCNever");
  expect(screen.queryByText(/only passkey cannot be removed/)).toBeNull();

  click("Remove", within(bound));
  const dialog = screen.getByRole("dialog");
  expect(dialog.textContent).toContain(CRED_B);
  expect(mutations()).toHaveLength(0);
  click("Remove passkey", within(dialog));
  expect((await within(dialog).findByRole("alert")).textContent).toBe("You cannot remove your only passkey. Add another passkey first.");
  expect(mutations()[0]).toMatchObject({ method: "DELETE", path: `/me/passkeys/${CRED_B}`, body: undefined });
  expect(mutations()[0]!.headers.get("x-csrf-token")).toBe("csrf-1");
  expect(mutations()[0]!.headers.has("content-type")).toBe(false);

  remove.mockImplementation(() => Response.json({ credential_id: CRED_B, deleted: true }));
  click("Remove passkey", within(dialog));
  await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
  await waitFor(() => expect(reads()).toBe(2)); // list reloaded
});

it("disables and explains removal of the last passkey", async () => {
  mockApi({ "GET /me/security": security({ passkeys: [passkey(CRED_A, "Work laptop", true, false)] }) });
  open();
  const remove = await screen.findByRole<HTMLButtonElement>("button", { name: "Remove" });
  expect(remove.disabled).toBe(true);
  expect(document.getElementById(remove.getAttribute("aria-describedby")!)!.textContent).toMatch(/only passkey cannot be removed.*Add another passkey first/);
  expect(screen.getByText("Not yet synced")).toBeTruthy();
  fireEvent.click(remove);
  expect(screen.queryByRole("dialog")).toBeNull();
  expect(mutations()).toHaveLength(0);
});

it("adds a passkey: start → navigator.credentials.create → finish → refreshed list", async () => {
  mockApi({
    "GET /me/security": security(),
    "POST /me/passkeys/register/start": START,
    "POST /me/passkeys/register/finish": { credential_id: CRED_B, label: "YubiKey", created_at: "2026-12-27T00:00:00Z" },
  });
  open();
  await screen.findByText("Work laptop");

  create.mockRejectedValueOnce(new DOMException("dismissed", "NotAllowedError"));
  click("Add passkey");
  expect((await screen.findByRole("alert")).textContent).toContain("dismissed or timed out");
  expect(mutations().map((c) => c.path)).toEqual(["/me/passkeys/register/start"]);
  expect(mutations()[0]!.body).toEqual({});

  create.mockResolvedValueOnce(new FakeCredential());
  type(/Label/, "   ");
  click("Add passkey");
  expect(await screen.findByText("Passkey added.")).toBeTruthy();
  expect(mutations().map((c) => c.body)).toEqual([{}, {}, { challenge_id: START.challenge_id, credential: expect.anything() }]); // a blank label is omitted, not sent empty
  await waitFor(() => expect(reads()).toBe(2)); // the reload of this add must not count for the next one
  calls.length = 0;

  create.mockResolvedValueOnce(new FakeCredential());
  type(/Label/, "  YubiKey ");
  click("Add passkey");
  await waitFor(() => expect(mutations()).toHaveLength(2)); // the notice of the first add may still be up
  expect(await screen.findByText("Passkey added.")).toBeTruthy();
  expect(screen.queryByRole("alert")).toBeNull();

  const [start, finish] = mutations();
  expect(start).toMatchObject({ path: "/me/passkeys/register/start", body: { label: "YubiKey" } });
  expect(finish).toMatchObject({
    path: "/me/passkeys/register/finish",
    body: { challenge_id: START.challenge_id, label: "YubiKey", credential: { id: CRED_B, rawId: CRED_B, type: "public-key", response: { attestationObject: "o2Nm", clientDataJSON: "e30", transports: ["internal", "hybrid"] }, clientExtensionResults: { credProps: { rk: true } } } },
  });
  expect([start!.headers.get("x-csrf-token"), finish!.headers.get("x-csrf-token")]).toEqual(["csrf-1", "csrf-1"]);
  const options = create.mock.calls[2]![0].publicKey!;
  expect(toBase64Url((options.challenge as Uint8Array<ArrayBuffer>).buffer)).toBe(START.options.publicKey.challenge);
  expect(options.excludeCredentials![0]!.id).toBeInstanceOf(Uint8Array);
  await waitFor(() => expect(screen.getByLabelText<HTMLInputElement>(/Label/).value).toBe(""));
  await waitFor(() => expect(reads()).toBe(1)); // the list is read again after the add
});

it("treats step_up_required as a re-authentication prompt only on a 403, in the shared and the /security wording", async () => {
  const stepUp = (status: number) => describeError(new ApiError(status, "step_up_required"));
  expect(stepUp(403)).toMatch(/needs a recent passkey verification\. Sign in again/);
  expect([stepUp(400), stepUp(503)]).toEqual(["Request failed (400).", "The service is unavailable (503). Try again shortly."]);

  const regenerate = vi.fn<() => Response>();
  mockApi({ "GET /me/security": security(), "POST /me/recovery-codes/regenerate": regenerate });
  open();
  fireEvent.click(await screen.findByRole("button", { name: "Regenerate recovery codes" }));
  const dialog = screen.getByRole("dialog");
  for (const [status, message] of [[400, /\(400\)/], [503, /\(503\)/], [403, /recent passkey verification/]] as const) {
    regenerate.mockImplementation(fail(status, "step_up_required"));
    await waitFor(() => expect(within(dialog).getByRole<HTMLButtonElement>("button", { name: "Regenerate" }).disabled).toBe(false));
    click("Regenerate", within(dialog));
    // By its own wording: the alert of the attempt before may still be there.
    const alert = (await within(dialog).findByText(message)).closest<HTMLElement>("[role=alert]")!;
    const link = within(alert).queryByRole("link", { name: "Sign in again" });
    expect([status, link?.getAttribute("href") ?? null, /sign in again/i.test(alert.textContent!)]).toEqual(status === 403 ? [403, "/login", true] : [status, null, false]);
  }
  expect(assign).not.toHaveBeenCalled();
});

it("explains 403 admin_self_recovery_forbidden as SEC-12 policy without a re-authentication prompt", async () => {
  mockApi({ "GET /me/security": security(), "POST /me/recovery-codes/regenerate": fail(403, "admin_self_recovery_forbidden") });
  open();
  fireEvent.click(await screen.findByRole("button", { name: "Regenerate recovery codes" }));
  const dialog = screen.getByRole("dialog");
  click("Regenerate", within(dialog));
  const alert = await within(dialog).findByRole("alert");
  expect(alert.textContent).toMatch(/Workforce admin realms prohibit self-service recovery codes by policy \(SEC-12\)/);
  expect(within(alert).queryByRole("link")).toBeNull();
  expect(alert.textContent).not.toMatch(/sign in again/i);
  expect(assign).not.toHaveBeenCalled();
  expect(screen.queryByRole("list", { name: "Recovery codes" })).toBeNull();
});

it.each([
  [{ configured: false }, "Not Configured", null],
  [{}, "Disabled", "Set up authenticator app"],
  [{ pending_enrollment: true }, "Pending", "Restart setup"],
  [ENABLED, "Enabled", "Disable TOTP"],
])("shows TOTP status for %j as %s", async (totp, status, action) => {
  mockApi({ "GET /me/security": security({}, totp) });
  open();
  const panel = (await screen.findByText("Authenticator app (TOTP 2FA)")).closest("section")!;
  expect(within(panel).getByText(status, { selector: "header span" })).toBeTruthy();
  expect(within(panel).queryAllByRole("button").map((b) => b.textContent)).toEqual(action === "Disable TOTP" ? ["Verify code", action] : action ? [action] : []);
  if (status === "Enabled") expect(panel.textContent).toContain("Enabled2026-12-01 10:30 UTCLast used2026-12-26 07:00 UTC");
});

it("enrolls TOTP with an inline SVG QR and a copyable key, then drops the secret on confirmation", async () => {
  const confirm = vi.fn<() => Response>(fail(400, "invalid_totp_code"));
  mockApi({ "GET /me/security": security(), "POST /me/totp/enroll/start": ENROLL, "POST /me/totp/enroll/confirm": confirm });
  const view = open();
  fireEvent.click(await screen.findByRole("button", { name: "Set up authenticator app" }));

  const qr = await screen.findByRole("img", { name: /QR code/ });
  expect(qr.tagName.toLowerCase()).toBe("svg");
  expect(qr.querySelector("path")!.getAttribute("d")).toMatch(/^(M\d+ \d+h\d+v1h-\d+z){100,}$/);
  expect(view.container.querySelectorAll("img, image, use, iframe, object, [href^='http'], [src]")).toHaveLength(0);
  expect(view.container.innerHTML).not.toContain("otpauth://");
  expect(mutations()[0]).toMatchObject({ path: "/me/totp/enroll/start", body: {} });

  expect(screen.queryByLabelText("Setup key")).toBeNull();
  const toggle = screen.getByRole("button", { name: /Can't scan/ });
  expect(toggle.getAttribute("aria-expanded")).toBe("false");
  fireEvent.click(toggle);
  expect(screen.getByLabelText("Setup key").textContent).toBe("JBSW Y3DP EHPK 3PXP JBSW Y3DP EHPK 3PXP");
  expect(screen.getByText(/Time-based, SHA1, 6 digits, 30 second period/)).toBeTruthy();
  click("Copy");
  await screen.findByRole("button", { name: "Copied" });
  expect(writeText).toHaveBeenCalledWith(SECRET);

  const input = screen.getByLabelText<HTMLInputElement>(/Enter the 6-digit code/);
  expect([input.inputMode, input.autocomplete, input.pattern, input.maxLength, input.required]).toEqual(["numeric", "one-time-code", "[0-9]{6}", 6, true]);
  const submit = screen.getByRole<HTMLButtonElement>("button", { name: "Confirm and enable" });
  fireEvent.change(input, { target: { value: "12a 45" } });
  expect([input.value, submit.disabled]).toEqual(["1245", true]);

  fireEvent.change(input, { target: { value: "000000" } });
  fireEvent.click(submit);
  expect((await screen.findByRole("alert")).textContent).toMatch(/That code is not valid/);
  expect(screen.getByRole("img", { name: /QR code/ })).toBeTruthy(); // a wrong code keeps the ceremony open
  expect(input.value).toBe("");

  confirm.mockImplementation(() => Response.json({ enabled: true, enabled_at: "2026-12-27T00:00:00Z" }));
  fireEvent.change(input, { target: { value: "123456" } });
  fireEvent.click(submit);
  expect(await screen.findByText("Authenticator app enabled.")).toBeTruthy();
  expect(mutations().at(-1)).toMatchObject({ path: "/me/totp/enroll/confirm", body: { code: "123456" } });
  expect(mutations().at(-1)!.headers.get("x-csrf-token")).toBe("csrf-1");
  expect(screen.queryByRole("img", { name: /QR code/ })).toBeNull();
  expect(view.container.querySelector("svg")).toBeNull();
  expect(document.body.innerHTML).not.toMatch(/JBSW|otpauth/);
  await waitFor(() => expect(reads()).toBe(2)); // the reload follows the notice
  expect([localStorage.length, sessionStorage.length]).toEqual([0, 0]);
});

it("drops the TOTP secret when enrollment is cancelled, and reports a server without TOTP", async () => {
  const start = vi.fn<() => Response>(() => Response.json(ENROLL));
  mockApi({ "GET /me/security": security({}, { pending_enrollment: true }), "POST /me/totp/enroll/start": start });
  open();
  fireEvent.click(await screen.findByRole("button", { name: "Restart setup" }));
  fireEvent.click(await screen.findByRole("button", { name: /Can't scan/ }));
  expect(document.body.innerHTML).toContain("JBSW");

  click("Cancel");
  expect(screen.queryByRole("img", { name: /QR code/ })).toBeNull();
  expect(document.body.innerHTML).not.toMatch(/JBSW|otpauth/);
  expect(mutations().map((c) => c.path)).toEqual(["/me/totp/enroll/start"]); // cancelling is local

  start.mockImplementation(fail(503, "totp_not_configured"));
  click("Restart setup");
  expect((await screen.findByRole("alert")).textContent).toMatch(/not configured on this server/);
  expect(screen.queryByRole("img", { name: /QR code/ })).toBeNull();
});

it.each([
  [400, "invalid_totp_code", /That code is not valid/, false],
  [401, "invalid_totp_code", /That code is not valid/, false],
  [429, "totp_locked_out", /Too many incorrect codes.*wait a few minutes/, false],
  [403, "step_up_required", /needs a recent passkey verification\. Sign in again with your passkey/, true],
  [400, "step_up_required", /^Request failed \(400\)\.$/, false], // the code alone, off a 403, is not a step-up
  [503, "step_up_required", /^The service is unavailable \(503\)\. Try again shortly\.$/, false],
  [403, "forbidden", /^You do not have permission to do this\.$/, false],
  [403, "csrf_mismatch", /Session token is stale/, false],
  [503, "totp_not_configured", /not configured on this server/, false],
])("explains a %i %s from /totp/verify without leaving the page", async (status, code, message, reauth) => {
  mockApi({ "GET /me/security": security({}, ENABLED), "POST /me/totp/verify": fail(status, code) });
  open();
  await screen.findByLabelText("Verify test code");
  type("Verify test code", "654321");
  click("Verify code");
  const alert = await screen.findByRole("alert");
  expect(alert.textContent).toMatch(message);
  expect(within(alert).queryByRole("link", { name: "Sign in again" })?.getAttribute("href")).toBe(reauth ? "/login" : undefined);
  expect(assign).not.toHaveBeenCalled(); // a rejected code is not an expired session
  expect(mutations()[0]).toMatchObject({ path: "/me/totp/verify", body: { code: "654321" } });
});

it("verifies a test code, disables TOTP only after confirmation, and sends an expired session to /login", async () => {
  const verify = vi.fn<() => Response>(() => Response.json({ verified: true, verified_at: "2026-12-27T01:02:00Z" }));
  mockApi({ "GET /me/security": security({}, ENABLED), "POST /me/totp/verify": verify, "POST /me/totp/disable": { enabled: false, disabled_at: "2026-12-27T01:03:00Z" } });
  open();
  await screen.findByLabelText("Verify test code");
  type("Verify test code", "654321");
  click("Verify code");
  expect(await screen.findByText(/Code accepted at 2026-12-27 01:02 UTC/)).toBeTruthy();

  click("Disable TOTP");
  const dialog = screen.getByRole("dialog");
  expect(dialog.textContent).toMatch(/stop being accepted immediately/);
  expect(mutations().map((c) => c.path)).toEqual(["/me/totp/verify"]);
  click("Cancel", within(dialog));
  expect(mutations()).toHaveLength(1);
  click("Disable TOTP");
  click("Disable TOTP", within(screen.getByRole("dialog")));
  expect(await screen.findByText("Authenticator app disabled.")).toBeTruthy();
  expect(mutations().at(-1)).toMatchObject({ path: "/me/totp/disable", body: {} });
  expect(screen.queryByRole("dialog")).toBeNull();

  verify.mockImplementation(fail(401, "unauthenticated"));
  type("Verify test code", "111111");
  click("Verify code");
  await waitFor(() => expect(assign).toHaveBeenCalledWith("/login"));
});

it("regenerates recovery codes behind a warning and shows them once, in memory only", async () => {
  const regenerate = vi.fn<() => Response>(fail(403, "step_up_required"));
  mockApi({ "GET /me/security": security(), "POST /me/recovery-codes/regenerate": regenerate });
  open();
  const panel = (await screen.findByText("Recovery codes")).closest("section")!;
  expect(panel.textContent).toContain("8 remaining");
  expect(panel.textContent).toContain("Last generated 2026-11-02 10:00 UTC.");

  click("Regenerate recovery codes");
  const confirm = screen.getByRole("dialog");
  expect(confirm.textContent).toContain("All previous unused codes will be invalidated immediately.");
  expect(mutations()).toHaveLength(0);
  click("Regenerate", within(confirm));
  expect(within(await within(confirm).findByRole("alert")).getByRole("link", { name: "Sign in again" })).toBeTruthy();
  expect(screen.queryByRole("list", { name: "Recovery codes" })).toBeNull();

  regenerate.mockImplementation(() => Response.json({ codes: CODES, count: CODES.length, generated_at: "2026-12-27T00:00:00Z" }));
  click("Regenerate", within(confirm));
  const codes = await screen.findByRole("list", { name: "Recovery codes" });
  expect(within(codes).getAllByRole("listitem").map((li) => li.textContent)).toEqual(CODES);
  expect(codes.className).toContain("font-mono");
  expect(mutations().at(-1)).toMatchObject({ path: "/me/recovery-codes/regenerate", body: {} });
  expect(mutations().at(-1)!.headers.get("x-csrf-token")).toBe("csrf-1");

  const dialog = screen.getByRole("dialog", { name: "Save your new recovery codes" });
  click("Copy all", within(dialog));
  await within(dialog).findByRole("button", { name: "Copied" });
  expect(writeText).toHaveBeenCalledWith(CODES.join("\n"));

  const close = within(dialog).getByRole<HTMLButtonElement>("button", { name: "Close" });
  expect(close.disabled).toBe(true);
  fireEvent.keyDown(window, { key: "Escape" });
  fireEvent.click(close);
  expect(screen.getByRole("dialog")).toBeTruthy(); // only the saved-confirmation closes it
  fireEvent.click(within(dialog).getByRole("checkbox", { name: "I have saved these codes" }));
  expect(close.disabled).toBe(false);
  fireEvent.click(close);

  expect(screen.queryByRole("dialog")).toBeNull();
  for (const code of CODES) expect(document.body.innerHTML).not.toContain(code);
  await waitFor(() => expect(reads()).toBe(2));
  expect([localStorage.length, sessionStorage.length]).toEqual([0, 0]);
});

it("shows forbidden and retryable states for the security overview", async () => {
  const load = vi.fn<() => Response>(fail(503, "unavailable"));
  mockApi({ "GET /me/security": load });
  open();
  expect(await screen.findByText("The service is unavailable (503). Try again shortly.")).toBeTruthy();
  load.mockImplementation(() => Response.json(security({ passkeys: [], recovery_codes: { remaining_count: 0, last_generated_at: null } })));
  click("Retry");
  expect(await screen.findByText("No passkeys are enrolled.")).toBeTruthy();
  expect(screen.getByText("0 remaining")).toBeTruthy();
  expect(screen.getByText(/None have been generated yet\./)).toBeTruthy();
});
