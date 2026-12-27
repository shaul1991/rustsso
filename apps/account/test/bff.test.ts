import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { handleBff, matchRoute, MAX_BODY_BYTES, MAX_UPSTREAM_BYTES, upstreamOrigin } from "@/lib/bff";

const ORIGIN = "https://account.example.com";
const ENV = { RUSTSSO_PORTAL_INTERNAL_URL: "http://127.0.0.1:8080/" };
const UUID = "0b9c1c1e-6f0a-4d7e-9a53-1f2e3d4c5b6a";
const JSON_HEADERS = { "Content-Type": "application/json", "Sec-Fetch-Site": "same-origin" };

const upstream = vi.fn<typeof fetch>();

function call(method: string, path: string, init: RequestInit = {}, env: Record<string, string | undefined> = ENV) {
  const post = method === "POST" ? { headers: JSON_HEADERS, body: "{}" } : {};
  const req = new Request(`${ORIGIN}/api/bff/${path}`, { method, ...post, ...init });
  return handleBff(req, path.split("?")[0]!.split("/"), env);
}

function sent(): { url: string; init: RequestInit; headers: Headers } {
  const [url, init] = upstream.mock.calls[0]!;
  return { url: String(url), init: init!, headers: new Headers(init!.headers) };
}

async function rejected(res: Response, status: number, error: string) {
  expect([res.status, res.headers.get("cache-control"), await res.json()]).toEqual([status, "no-store", { error }]);
}

beforeEach(() => {
  upstream.mockReset().mockImplementation(async () => Response.json({ ok: true }));
  vi.stubGlobal("fetch", upstream);
  vi.spyOn(console, "error").mockImplementation(() => {});
});
afterEach(() => vi.unstubAllGlobals());

const ROUTES: [string, string][] = [
  ["GET", "auth/v1/realms/acme/config"],
  ["POST", "auth/v1/realms/acme/signup/start"],
  ["POST", "auth/v1/realms/acme/signup/finish"],
  ["POST", "auth/v1/realms/ac_me-2/login/passkey/start"],
  ["POST", "auth/v1/realms/acme/login/passkey/finish"],
  ["POST", "auth/v1/mfa/verify"],
  ["GET", `auth/v1/realms/a${"b".repeat(62)}/config`], // the longest slug, 63 characters
  ["GET", "auth/v1/consent/c"], // a consent id is 1 to 128 characters
  ["GET", `auth/v1/consent/${"c".repeat(128)}`],
  ["DELETE", "account/v1/passkeys/AQ"], // a one-byte credential id
  ["DELETE", `account/v1/passkeys/${"a".repeat(256)}`],
  ["DELETE", `account/v1/sessions/${UUID.toUpperCase()}`], // `Uuid::parse_str` reads either case, any version
  ["DELETE", "account/v1/external-accounts/00000000-0000-0000-0000-000000000000"],
  ["GET", "auth/v1/consent/c0nsent_-id"],
  ["POST", "auth/v1/consent/c0nsent_-id"],
  ["GET", "account/v1/session"],
  ["POST", "account/v1/logout"],
  ["GET", "account/v1/security"],
  ["POST", "account/v1/passkeys/register/start"],
  ["POST", "account/v1/passkeys/register/finish"],
  ["DELETE", "account/v1/passkeys/AbCd_-0123456789"],
  ["POST", "account/v1/recovery-codes/regenerate"],
  ["POST", "account/v1/totp/enroll/start"],
  ["POST", "account/v1/totp/enroll/confirm"],
  ["POST", "account/v1/totp/disable"],
  ["DELETE", `account/v1/sessions/${UUID}`],
  ["POST", "account/v1/sessions/revoke-others"],
  ["DELETE", `account/v1/external-accounts/${UUID}`],
];

describe("allowlist", () => {
  it.each(ROUTES)("forwards %s %s 1:1 to the portal API with no-store", async (method, path) => {
    const res = await call(method, path);
    expect([res.status, res.headers.get("cache-control")]).toEqual([200, "no-store"]);
    expect(sent().url).toBe(`http://127.0.0.1:8080/${path}`);
    expect(sent().init).toMatchObject({ method, redirect: "manual", cache: "no-store" });
    expect(sent().init.body === undefined).toBe(method !== "POST");
  });

  it.each([
    ["GET", "admin/v1/session"],
    ["GET", "account/v1"],
    ["GET", "account/v1/session/extra"],
    ["GET", "auth/v1/realms/Acme/config"], // realm slug: lowercase first letter
    ["GET", `auth/v1/realms/a${"b".repeat(63)}/config`], // 64 characters: the slug is at most 63
    ["GET", "auth/v1/realms/acme/config/../../admin"],
    ["GET", "auth/v1/realms/ac%2fme/config"],
    ["GET", "auth/v1/realms/acme/users"],
    ["GET", `auth/v1/consent/${"a".repeat(129)}`],
    ["DELETE", "account/v1/passkeys/has.dot"],
    ["DELETE", `account/v1/passkeys/${"a".repeat(257)}`],
    ["DELETE", "account/v1/sessions/not-a-uuid"],
    ["DELETE", `account/v1/sessions/${UUID.replaceAll("-", "")}`],
    ["DELETE", `account/v1/external-accounts/${UUID}0`],
  ])("answers 404 to %s %s without calling upstream", async (method, path) => {
    await rejected(await call(method, path), 404, "not_found");
    expect(upstream).not.toHaveBeenCalled();
  });

  it("answers 405 with Allow to a listed path under another method, and 400 to any query parameter", async () => {
    for (const [method, path, allow] of [["POST", "account/v1/session", "GET"], ["GET", "account/v1/logout", "POST"], ["PUT", "auth/v1/consent/c0nsent_-id", "GET, POST"], ["POST", `account/v1/sessions/${UUID}`, "DELETE"]] as const) {
      const res = await call(method, path);
      expect(res.headers.get("allow")).toBe(allow);
      await rejected(res, 405, "method_not_allowed");
    }
    await rejected(await call("GET", "account/v1/security?limit=5"), 400, "unexpected_query");
    await rejected(await call("POST", "auth/v1/mfa/verify?next=https://evil.example.com"), 400, "unexpected_query");
    expect(upstream).not.toHaveBeenCalled();
    expect(matchRoute("GET", ["account", "v1", "session"])).toEqual({ kind: "ok", path: "/account/v1/session", method: "GET", cookie: true, session: false, agent: false });
  });
});

describe("upstream origin", () => {
  it.each([undefined, "", "not a url", "http://127.0.0.1:8080/api", "http://127.0.0.1:8080/?x=1", "http://127.0.0.1:8080/?", "http://127.0.0.1:8080/#f", "http://user:pw@127.0.0.1:8080", "http://user@127.0.0.1:8080", "ftp://127.0.0.1", "file:///etc/passwd", "javascript:alert(1)"])(
    "fails closed with 503 for RUSTSSO_PORTAL_INTERNAL_URL=%s",
    async (value) => {
      expect(upstreamOrigin(value)).toBeNull();
      await rejected(await call("GET", "account/v1/session", {}, { RUSTSSO_PORTAL_INTERNAL_URL: value }), 503, "portal_misconfigured");
      expect(upstream).not.toHaveBeenCalled();
    },
  );

  it("accepts a bare http or https origin", () => {
    expect(upstreamOrigin("http://127.0.0.1:8080")).toBe("http://127.0.0.1:8080");
    expect(upstreamOrigin("https://portal-api.example.com/")).toBe("https://portal-api.example.com");
  });
});

describe("cookie boundary", () => {
  it("forwards only the rustsso_user cookie and no other request header", async () => {
    await call("GET", "account/v1/session", { headers: { Cookie: "__Host-rustsso_admin=adm; rustsso_user=u1; rustsso_admin_dev=dev; theme=dark; rustsso_user_x=no", Authorization: "Bearer x", "X-Forwarded-For": "1.2.3.4" } });
    expect([...sent().headers.keys()].sort()).toEqual(["accept", "cookie"]);
    expect(sent().headers.get("cookie")).toBe("rustsso_user=u1");

    upstream.mockClear();
    await call("GET", "account/v1/session", { headers: { Cookie: "__Host-rustsso_admin=adm" } });
    expect(sent().headers.has("cookie")).toBe(false);
  });

  it.each([["GET", "auth/v1/realms/acme/config"], ["POST", "auth/v1/realms/acme/signup/start"], ["POST", "auth/v1/realms/acme/signup/finish"], ["POST", "auth/v1/realms/acme/login/passkey/start"], ["POST", "auth/v1/realms/acme/login/passkey/finish"]])(
    "sends no cookie to the public route %s %s",
    async (method, path) => {
      await call(method, path, { headers: { ...(method === "POST" && JSON_HEADERS), Cookie: "rustsso_user=u1" }, ...(method === "POST" && { body: "{}" }) });
      expect(sent().headers.has("cookie")).toBe(false);
    },
  );

  it.each([["POST", "auth/v1/mfa/verify"], ["GET", "auth/v1/consent/c1"], ["POST", "auth/v1/consent/c1"], ["POST", "account/v1/logout"], ["DELETE", `account/v1/sessions/${UUID}`]])(
    "sends the session cookie to the signed-in route %s %s",
    async (method, path) => {
      await call(method, path, { headers: { ...(method === "POST" && JSON_HEADERS), Cookie: "rustsso_user=u1; other=1" }, ...(method === "POST" && { body: "{}" }) });
      expect(sent().headers.get("cookie")).toBe("rustsso_user=u1");
    },
  );

  it("forwards a sanitised User-Agent on the session-creating routes only", async () => {
    const agent = { "User-Agent": `Mozilla/5.0 (X11)\u00e9\t ${"a".repeat(300)}` };
    for (const path of ["auth/v1/realms/acme/signup/finish", "auth/v1/realms/acme/login/passkey/finish", "auth/v1/mfa/verify"]) {
      upstream.mockClear();
      await call("POST", path, { headers: { ...JSON_HEADERS, ...agent } });
      expect(sent().headers.get("user-agent")).toBe(`Mozilla/5.0 (X11) ${"a".repeat(238)}`);
    }
    for (const [method, path] of [["GET", "account/v1/session"], ["POST", "auth/v1/realms/acme/login/passkey/start"], ["POST", "account/v1/totp/disable"], ["POST", "account/v1/logout"]] as const) {
      upstream.mockClear();
      await call(method, path, { headers: { ...(method === "POST" && JSON_HEADERS), ...agent } });
      expect(sent().headers.has("user-agent")).toBe(false);
    }
  });

  const cookies = () => {
    const headers = new Headers({ "Content-Type": "application/json", "X-Internal": "leak" });
    headers.append("Set-Cookie", "rustsso_user=s1; Path=/; HttpOnly; Secure; SameSite=Lax");
    headers.append("Set-Cookie", "__Host-rustsso_admin=evil; Path=/");
    headers.append("Set-Cookie", "tracking=1");
    return headers;
  };

  it.each(["auth/v1/realms/acme/signup/finish", "auth/v1/realms/acme/login/passkey/finish", "auth/v1/mfa/verify", "account/v1/logout"])("returns only the rustsso_user Set-Cookie from %s", async (path) => {
    upstream.mockImplementation(async () => new Response("{}", { headers: cookies() }));
    const res = await call("POST", path);
    expect(res.headers.getSetCookie()).toEqual(["rustsso_user=s1; Path=/; HttpOnly; Secure; SameSite=Lax"]);
    expect(res.headers.has("x-internal")).toBe(false);
  });

  it("drops every Set-Cookie from other routes and from failed session routes", async () => {
    upstream.mockImplementation(async () => new Response("{}", { headers: cookies() }));
    for (const [method, path] of [["GET", "account/v1/session"], ["POST", "auth/v1/realms/acme/signup/start"], ["POST", "account/v1/totp/enroll/confirm"], ["POST", "auth/v1/consent/c0nsent_-id"]] as const) {
      expect((await call(method, path)).headers.getSetCookie()).toEqual([]);
    }
    upstream.mockImplementation(async () => new Response("{}", { status: 401, headers: cookies() }));
    expect((await call("POST", "auth/v1/mfa/verify")).headers.getSetCookie()).toEqual([]);
  });
});

describe("request guards", () => {
  it("with ACCOUNT_ALLOWED_ORIGIN, rejects cross-site and wrong-origin state changes, and forwards the CSRF token and that origin", async () => {
    const env = { ...ENV, ACCOUNT_ALLOWED_ORIGIN: ORIGIN };
    await rejected(await call("POST", "account/v1/logout", { headers: { ...JSON_HEADERS, "Sec-Fetch-Site": "cross-site" } }), 403, "origin_mismatch");
    await rejected(await call("DELETE", `account/v1/sessions/${UUID}`, { headers: { "Sec-Fetch-Site": "same-site" } }), 403, "origin_mismatch");
    await rejected(await call("POST", "account/v1/logout", { headers: { ...JSON_HEADERS, Origin: "https://evil.example.com" } }, env), 403, "origin_mismatch");
    await rejected(await call("POST", "account/v1/logout", {}, env), 403, "origin_mismatch");
    await rejected(await call("POST", "account/v1/logout", { headers: { "Content-Type": "text/plain" } }), 415, "unsupported_media_type");
    await rejected(await call("POST", "account/v1/logout", { headers: { "Content-Type": "application/x-www-form-urlencoded" }, body: "a=1" }), 415, "unsupported_media_type");
    expect(upstream).not.toHaveBeenCalled();

    await call("POST", "account/v1/totp/disable", { headers: { ...JSON_HEADERS, Origin: ORIGIN, "X-CSRF-Token": " csrf-1 " }, body: '{"a":1}' }, env);
    expect([sent().headers.get("origin"), sent().headers.get("x-csrf-token"), sent().headers.get("content-type")]).toEqual([ORIGIN, "csrf-1", "application/json"]);
    expect(new TextDecoder().decode(sent().init.body as Uint8Array)).toBe('{"a":1}');
  });

  it("without ACCOUNT_ALLOWED_ORIGIN, verifies the request's own Origin against its host and always forwards one", async () => {
    await call("POST", "account/v1/logout", { headers: { ...JSON_HEADERS, Origin: ORIGIN } });
    expect(sent().headers.get("origin")).toBe(ORIGIN);
    upstream.mockClear();
    // Behind a TLS-terminating proxy the URL is http:// while the browser's Origin is https://, on one host.
    await handleBff(new Request("http://account.example.com/api/bff/account/v1/logout", { method: "POST", headers: { ...JSON_HEADERS, Origin: ORIGIN }, body: "{}" }), ["account", "v1", "logout"], ENV);
    expect(sent().headers.get("origin")).toBe(ORIGIN);
    upstream.mockClear();
    await call("DELETE", `account/v1/sessions/${UUID}`, { headers: { Origin: ORIGIN, "Sec-Fetch-Site": "same-origin" } });
    expect(sent().headers.get("origin")).toBe(ORIGIN);
    upstream.mockClear();
    await call("POST", "account/v1/logout"); // a client that sends no Origin is taken at the URL it called
    expect(sent().headers.get("origin")).toBe(ORIGIN);
    upstream.mockClear();

    for (const origin of ["https://evil.example.com", "https://account.example.com.evil.example", "null", `${ORIGIN}/`, "https://account.example.com:8443"]) {
      await rejected(await call("POST", "account/v1/logout", { headers: { ...JSON_HEADERS, Origin: origin } }), 403, "origin_mismatch");
    }
    await rejected(await call("DELETE", `account/v1/sessions/${UUID}`, { headers: { Origin: "https://evil.example.com" } }), 403, "origin_mismatch");
    expect(upstream).not.toHaveBeenCalled();
  });

  it("refuses a DELETE that carries a body with 400 invalid_request instead of dropping it", async () => {
    await rejected(await call("DELETE", `account/v1/sessions/${UUID}`, { body: '{"all":true}' }), 400, "invalid_request");
    await rejected(await call("DELETE", "account/v1/passkeys/AQ", { body: " ", headers: { "Content-Type": "application/json" } }), 400, "invalid_request");
    expect(upstream).not.toHaveBeenCalled();
    await call("DELETE", `account/v1/sessions/${UUID}`, { body: "" });
    expect(sent().init.body).toBeUndefined();
  });

  it("caps the request body at 413 and passes upstream status, body, and Retry-After through", async () => {
    expect(MAX_BODY_BYTES).toBe(65536); // `MAX_BODY_BYTES` of portal/mod.rs
    await rejected(await call("POST", "auth/v1/mfa/verify", { body: "x".repeat(MAX_BODY_BYTES + 1) }), 413, "payload_too_large");
    expect(upstream).not.toHaveBeenCalled();
    await call("POST", "auth/v1/mfa/verify", { body: "x".repeat(MAX_BODY_BYTES) });
    expect((sent().init.body as Uint8Array).byteLength).toBe(MAX_BODY_BYTES);
    upstream.mockClear();

    upstream.mockImplementation(async () => Response.json({ error: "totp_locked_out" }, { status: 429, headers: { "Retry-After": "300" } }));
    const res = await call("POST", "auth/v1/mfa/verify");
    expect(res.headers.get("retry-after")).toBe("300");
    await rejected(res, 429, "totp_locked_out");

    upstream.mockImplementation(async () => new Response(null, { status: 204 }));
    expect((await call("DELETE", `account/v1/sessions/${UUID}`)).status).toBe(204);
  });

  it("maps upstream failures to no-store errors: 504 timeout, 502 unreachable, redirect, oversized, and 500", async () => {
    upstream.mockImplementation(async () => Promise.reject(new DOMException("timed out", "TimeoutError")));
    await rejected(await call("GET", "account/v1/security"), 504, "upstream_timeout");
    upstream.mockImplementation(async () => Promise.reject(new TypeError("fetch failed")));
    await rejected(await call("GET", "account/v1/security"), 502, "upstream_unreachable");
    upstream.mockImplementation(async () => new Response(null, { status: 302, headers: { Location: "https://evil.example.com" } }));
    await rejected(await call("GET", "account/v1/security"), 502, "upstream_redirect");
    upstream.mockImplementation(async () => new Response("x".repeat(MAX_UPSTREAM_BYTES + 1)));
    await rejected(await call("GET", "account/v1/security"), 502, "upstream_too_large");
    upstream.mockImplementation(() => {
      throw new Error("boom");
    });
    await rejected(await call("GET", "account/v1/security"), 502, "upstream_unreachable");
    await rejected(await handleBff({ method: "GET", url: "::" } as Request, ["account", "v1", "session"], ENV), 500, "internal_error");
    expect(sent().init.signal).toBeInstanceOf(AbortSignal);
  });
});

describe("client address", () => {
  const CHAIN = "203.0.113.7, 2001:db8::1, 10.0.0.2";
  const OTHERS = { Forwarded: "for=203.0.113.7", "CF-Connecting-IP": "203.0.113.7", "X-Real-IP": "203.0.113.7" };
  const forwarded = async (flag: string | undefined, value: string) => {
    upstream.mockClear();
    const res = await call("GET", "account/v1/session", { headers: { ...OTHERS, "X-Forwarded-For": value } }, { ...ENV, ACCOUNT_FORWARD_CLIENT_IP: flag });
    expect(res.status).toBe(200);
    for (const name of Object.keys(OTHERS)) expect(sent().headers.has(name)).toBe(false);
    return sent().headers.get("x-forwarded-for");
  };

  it.each([undefined, "", "false", "TRUE", "1", " true"])("is not forwarded when ACCOUNT_FORWARD_CLIENT_IP is %j", async (flag) => {
    expect(await forwarded(flag, CHAIN)).toBeNull();
  });

  it.each([
    ["203.0.113.7", "203.0.113.7"],
    [CHAIN, CHAIN],
    ["2001:db8::1,::ffff:192.0.2.1", "2001:db8::1, ::ffff:192.0.2.1"],
    ["[2001:db8::1], 10.0.0.2", "2001:db8::1, 10.0.0.2"],
    [`203.0.113.7,${" ".repeat(1004)}10.0.0.2`, "203.0.113.7, 10.0.0.2"], // exactly 1,024 characters
  ])("is forwarded once opted in: %j", async (value, relayed) => {
    expect(value.length).toBeLessThanOrEqual(1024);
    expect(await forwarded("true", value)).toBe(relayed);
  });

  it.each([
    "1".repeat(1024), `203.0.113.7,${" ".repeat(1005)}10.0.0.2`, "", ",", "203.0.113.7,", ",203.0.113.7", "203.0.113.7,,10.0.0.2",
    "203.0.113.7:1234", "[2001:db8::1]:443", "[203.0.113.7]", "[2001:db8::1", "2001:db8::1]", "[[2001:db8::1]]", "[]",
    "256.0.0.1", "1.2.3", "01.2.3.4", "1::2::3", "2001:db8::12345", "fe80::1%eth0", "unknown", "203.0.113.7, unknown",
    "203.0.113.7;x=1", "203.0.113.7, <script>", "203.0.113.7\t10.0.0.2", "203.0.113.7 10.0.0.2",
  ])("is dropped as a whole when malformed or too long: %j", async (value) => {
    expect(await forwarded("true", value)).toBeNull();
  });

  it("is not made up when absent", async () => {
    upstream.mockClear();
    await call("GET", "account/v1/session", { headers: OTHERS }, { ...ENV, ACCOUNT_FORWARD_CLIENT_IP: "true" });
    expect([...sent().headers.keys()]).toEqual(["accept"]);
  });
});

it.each([["0", "0"], ["300", "300"], ["1000000", "1000000"], ["18446744073709551615", "18446744073709551615"], ["18446744073709551616", null], ["99999999999999999999", null], ["1".repeat(21), null], ["-1", null], ["+1", null], ["1.5", null], ["1e3", null], ["0x10", null], ["1 0", null], ["1, 2", null], ["soon", null], ["Wed, 21 Oct 2026 07:28:00 GMT", null]])(
  "relays Retry-After: %s of a 429 as %j",
  async (value, relayed) => {
    upstream.mockImplementation(async () => Response.json({ error: "rate_limited" }, { status: 429, headers: { "Retry-After": value } }));
    const res = await call("POST", "auth/v1/mfa/verify");
    expect([res.status, res.headers.get("retry-after"), await res.json()]).toEqual([429, relayed, { error: "rate_limited" }]);
  },
);
