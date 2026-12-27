import { exportJWK, generateKeyPair, SignJWT } from "jose";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { handleBff, matchRoute, MAX_BODY_BYTES, MAX_UPSTREAM_BYTES, ROUTES } from "@/lib/bff";

const ORIGIN = "https://console.test";
const ENV = { RUSTSSO_ADMIN_INTERNAL_URL: "http://admin.internal:8081/", CONSOLE_ALLOWED_ORIGIN: ORIGIN };
const UUID = "0b9c1c1e-6f0a-4d7e-9a53-1f2e3d4c5b6a";
const POST_HEADERS = { Origin: ORIGIN, "Content-Type": "application/json", "X-CSRF-Token": "csrf-1" };

const upstream = vi.fn<typeof fetch>();

function call(method: string, path: string, init: RequestInit = {}, env: Record<string, string | undefined> = ENV) {
  const req = new Request(`${ORIGIN}/api/admin/${path}`, { method, ...init });
  return handleBff(req, path.split("?")[0]!.split("/"), env);
}

function sent(): { url: string; init: RequestInit; headers: Headers } {
  const [url, init] = upstream.mock.calls[0]!;
  return { url: String(url), init: init!, headers: new Headers(init!.headers) };
}

beforeEach(() => {
  upstream.mockReset().mockImplementation(async () => Response.json({ ok: true }));
  vi.stubGlobal("fetch", upstream);
});
afterEach(() => vi.unstubAllGlobals());

describe("allowlist", () => {
  it("has exactly 40 routes, each once", () => {
    expect(ROUTES.length).toBe(40);
    expect(new Set(ROUTES.map((r) => `${r.method} ${r.pattern.source}`)).size).toBe(40);
  });

  it.each([
    ["GET", "session"],
    ["POST", "session/start"],
    ["POST", "session/finish"],
    ["POST", "session/logout"],
    ["GET", "status"],
    ["GET", "realms"],
    ["GET", "realms/acme/clients"],
    ["GET", "realms/ac_me-2/nhi"], // the upstream realm slug allows `_`
    ["GET", "realms/acme/nhi"],
    ["POST", `realms/acme/nhi/${UUID}/revoke`],
    ["GET", "realms/acme/resource-servers"],
    ["GET", "realms/acme/audit/triage"],
    ["GET", "realms/acme/policy-requests"],
    ["POST", `realms/acme/policy-requests/${UUID}/approve`],
  ])("forwards %s /%s to upstream /admin/v1/<same path>", async (method, path) => {
    const res = await call(method, path, method === "POST" ? { headers: POST_HEADERS, body: "{}" } : {});
    expect(res.status).toBe(200);
    expect(upstream).toHaveBeenCalledOnce();
    expect(sent().url).toBe(`http://admin.internal:8081/admin/v1/${path}`);
    expect(sent().init.method).toBe(method);
  });

  it.each([
    [[]],
    [["users"]],
    [["realms", "acme"]],
    [["realms", "acme", "keys"]],
    [["realms", "acme", "clients", "extra"]],
    [["realms", "acme", "nhi", UUID]],
    [["realms", "..", "status"]],
    [["realms", "%2e%2e", "status"]],
    [["..", "status"]],
    [["realms", "acme/nhi"]], // %2f arrives decoded inside one segment
    [["realms", "acme%2fnhi"]],
    [["realms", "acme", "nhi", "..%2f..%2fstatus"]],
    [["realms", "", "clients"]],
    [["realms", "ACME", "clients"]],
    [["realms", "-acme", "clients"]],
    [["realms", "1realm", "clients"]], // realm names start with a lowercase letter
    [["realms", "9", "nhi", UUID, "revoke"]],
    [["realms", "acme", "policy-requests", "req_42", "approve"]], // request ids are UUIDs
    [["realms", "a".repeat(64), "clients"]],
    [["realms", "acme", "nhi", "not-a-uuid", "revoke"]],
    [["realms", "acme", "nhi", UUID.toUpperCase(), "revoke"]],
    [["realms", "acme", "nhi", `${UUID}0`, "revoke"]],
    [["realms", "acme", "policy-requests", "a.b", "approve"]],
    [["status;v=1"]],
    [["status\n"]],
  ])("rejects %j as not found for every method", (segments) => {
    expect(matchRoute("GET", segments)).toEqual({ kind: "not_found" });
    expect(matchRoute("POST", segments)).toEqual({ kind: "not_found" });
  });

  it("returns 404 without contacting the upstream for unknown paths and any query string", async () => {
    expect((await call("GET", "realms/acme/keys")).status).toBe(404);
    expect((await call("GET", "realms/../status")).status).toBe(404);
    expect((await call("GET", "status?verbose=1")).status).toBe(404);
    expect((await call("GET", "realms/acme/nhi?owner=x%26admin=1")).status).toBe(404);
    expect(upstream).not.toHaveBeenCalled();
  });

  it("forwards only the query parameters the upstream route reads, once each", async () => {
    await call("GET", `realms/acme/nhi?limit=10&cursor=${UUID}`);
    await call("GET", "realms/acme/audit/triage?since=2026-12-01T00:00:00Z&action_prefix=admin.&limit=5");
    expect(upstream.mock.calls.map(([url]) => String(url).split("/admin/v1")[1])).toEqual([
      `/realms/acme/nhi?limit=10&cursor=${UUID}`,
      "/realms/acme/audit/triage?since=2026-12-01T00%3A00%3A00Z&action_prefix=admin.&limit=5",
    ]);
    upstream.mockClear();
    for (const query of ["since=x", "limit=1&limit=2", "cursor=", `cursor=${"a".repeat(129)}`, "limit=1&realm=other"]) {
      expect((await call("GET", `realms/acme/clients?${query}`)).status).toBe(404);
    }
    expect((await call("GET", "realms/acme/resource-servers?limit=1")).status).toBe(404);
    expect((await call("POST", "session/logout?limit=1", { headers: POST_HEADERS, body: "{}" })).status).toBe(404);
    expect(upstream).not.toHaveBeenCalled();
  });

  it.each([
    ["POST", "status", "GET"],
    ["PUT", "realms", "GET, POST"],
    ["DELETE", "session", "GET"],
    ["OPTIONS", "realms/acme/clients", "GET, POST"],
    ["GET", `realms/acme/nhi/${UUID}/revoke`, "POST"],
    ["GET", "session/start", "POST"],
    ["PATCH", `realms/acme/policy-requests/${UUID}/approve`, "POST"],
  ])("answers %s /%s with 405 and Allow: %s", async (method, path, allow) => {
    const res = await call(method, path, { headers: POST_HEADERS });
    expect(res.status).toBe(405);
    expect(res.headers.get("allow")).toBe(allow);
    expect(upstream).not.toHaveBeenCalled();
  });
});

describe("mutation guards", () => {
  it.each([
    ["origin", undefined, "origin_mismatch"],
    ["origin", "https://evil.test", "origin_mismatch"],
    ["origin", `${ORIGIN}.evil.test`, "origin_mismatch"],
    ["origin", `${ORIGIN}/`, "origin_mismatch"],
    ["origin", "http://console.test", "origin_mismatch"],
    ["origin", "null", "origin_mismatch"],
    ["x-csrf-token", undefined, "csrf_required"],
    ["x-csrf-token", "", "csrf_required"],
    ["x-csrf-token", "   ", "csrf_required"],
  ])("rejects a POST whose %s is %j with 403 %s", async (name, value, error) => {
    const headers = new Headers(POST_HEADERS);
    if (value === undefined) headers.delete(name);
    else headers.set(name, value);
    for (const path of ["session/logout", `realms/acme/nhi/${UUID}/revoke`, `realms/acme/policy-requests/${UUID}/approve`]) {
      const res = await call("POST", path, { headers, body: "{}" });
      expect([res.status, await res.json()]).toEqual([403, { error }]);
    }
    expect(upstream).not.toHaveBeenCalled();
  });

  it.each(["session/start", "session/finish"])("lets POST /%s through without a CSRF token", async (path) => {
    const res = await call("POST", path, { headers: { Origin: ORIGIN, "Content-Type": "application/json" }, body: "{}" });
    expect(res.status).toBe(200);
    expect(sent().headers.has("x-csrf-token")).toBe(false);
    const foreign = { Origin: "https://evil.test", "Content-Type": "application/json" };
    expect((await call("POST", path, { headers: foreign, body: "{}" })).status).toBe(403);
  });

  it("rejects non-JSON bodies with 415", async () => {
    const headers = { ...POST_HEADERS, "Content-Type": "application/x-www-form-urlencoded" };
    expect((await call("POST", "session/logout", { headers, body: "a=1" })).status).toBe(415);
    expect(upstream).not.toHaveBeenCalled();
  });

  it("rejects bodies over 256 KiB with 413, declared or streamed", async () => {
    expect(MAX_BODY_BYTES).toBe(256 * 1024);
    const declared = { ...POST_HEADERS, "Content-Length": String(MAX_BODY_BYTES + 1) };
    expect((await call("POST", "session/finish", { headers: declared, body: "{}" })).status).toBe(413);

    const body = new Blob([new Uint8Array(MAX_BODY_BYTES + 1)]).stream(); // no Content-Length
    const streamed = await call("POST", "session/finish", { headers: POST_HEADERS, body, duplex: "half" } as RequestInit);
    expect(streamed.status).toBe(413);
    expect(upstream).not.toHaveBeenCalled();

    const atLimit = await call("POST", "session/finish", { headers: POST_HEADERS, body: new Uint8Array(MAX_BODY_BYTES) });
    expect(atLimit.status).toBe(200);
  });
});

describe("fail-closed configuration", () => {
  it.each([
    { ...ENV, RUSTSSO_ADMIN_INTERNAL_URL: undefined },
    { ...ENV, RUSTSSO_ADMIN_INTERNAL_URL: "" },
    { ...ENV, RUSTSSO_ADMIN_INTERNAL_URL: "http://admin.internal:8081/admin" }, // a path would bypass /admin/v1
    { ...ENV, RUSTSSO_ADMIN_INTERNAL_URL: "http://admin.internal:8081/?x=1" },
    { ...ENV, RUSTSSO_ADMIN_INTERNAL_URL: "file:///etc/passwd" },
    { ...ENV, RUSTSSO_ADMIN_INTERNAL_URL: "not a url" },
    { ...ENV, CONSOLE_ALLOWED_ORIGIN: undefined },
    { ...ENV, CONSOLE_ALLOWED_ORIGIN: "" },
  ])("returns 503 for reads and writes when %j", async (env) => {
    expect((await call("GET", "status", {}, env)).status).toBe(503);
    expect((await call("POST", "session/start", { headers: { ...POST_HEADERS, Origin: "" }, body: "{}" }, env)).status).toBe(503);
    expect(upstream).not.toHaveBeenCalled();
  });

  it("leaves Cloudflare Access off by default and denies everything when enabled without config", async () => {
    expect((await call("GET", "status")).status).toBe(200);
    expect((await call("GET", "status", {}, { ...ENV, CLOUDFLARE_ACCESS_ENABLED: "false" })).status).toBe(200);
    upstream.mockClear();

    const res = await call("GET", "status", {}, { ...ENV, CLOUDFLARE_ACCESS_ENABLED: "true" });
    expect(res.status).toBe(403);
    expect(await res.json()).toEqual({ error: "access_denied" });
    expect(upstream).not.toHaveBeenCalled();
  });
});

describe("forwarding", () => {
  it("forwards only the session cookie, CSRF token, and JSON body, and holds no credential of its own", async () => {
    const Cookie = "sid=s3cret; __Host-rustsso_admin=tok; rustsso_admin_dev=dev; rustsso_admin=old; x__Host-rustsso_admin=y";
    const headers = { ...POST_HEADERS, Cookie, Authorization: "Bearer leaked", "X-Forwarded-For": "1.2.3.4" };
    await call("POST", `realms/acme/nhi/${UUID}/revoke`, { headers, body: '{"reason":"rotation"}' });

    const { init, headers: out } = sent();
    expect(Object.fromEntries(out)).toEqual({
      accept: "application/json",
      "content-type": "application/json",
      cookie: "__Host-rustsso_admin=tok",
      origin: ORIGIN,
      "x-csrf-token": "csrf-1",
    });
    expect(new TextDecoder().decode(init.body as Uint8Array)).toBe('{"reason":"rotation"}');
    expect(init.redirect).toBe("manual");
    expect(init.signal).toBeInstanceOf(AbortSignal);
  });

  it("relays status and body with no-store and no CORS or upstream headers", async () => {
    upstream.mockImplementation(async () =>
      new Response('{"error":"step_up_required"}', {
        status: 403,
        headers: { "Content-Type": "application/json", "Access-Control-Allow-Origin": "*", Server: "x", "Set-Cookie": "rustsso_admin=evil; Path=/" },
      }),
    );
    const res = await call("GET", "session", { headers: { Cookie: "sid=old" } });

    expect(res.status).toBe(403);
    expect(await res.json()).toEqual({ error: "step_up_required" });
    expect(Object.fromEntries(res.headers)).toEqual({ "cache-control": "no-store", "content-type": "application/json" });
  });

  it("forwards only the admin session cookie, only from 2xx /session/finish and /session/logout", async () => {
    const cookies = [
      "__Host-rustsso_admin=abc; HttpOnly; Secure; SameSite=Strict; Path=/",
      "rustsso_admin_dev=abc; HttpOnly; SameSite=Strict; Path=/",
      "rustsso_admin=; Max-Age=0; Path=/",
      "__Host-rustsso_admin_extra=1; Path=/",
      "tracker=1; Path=/",
    ];
    const respond = (status: number) => async () => {
      const headers = new Headers({ "Content-Type": "application/json" });
      for (const cookie of cookies) headers.append("Set-Cookie", cookie);
      return new Response(status === 204 ? null : "{}", { status, headers });
    };
    const setCookies = async (status: number, method: string, path: string) => {
      upstream.mockImplementation(respond(status));
      return (await call(method, path, method === "POST" ? { headers: POST_HEADERS, body: "{}" } : {})).headers.getSetCookie();
    };

    expect(await setCookies(200, "POST", "session/finish")).toEqual(cookies.slice(0, 1));
    expect(await setCookies(204, "POST", "session/logout")).toEqual(cookies.slice(0, 1));
    expect(await setCookies(401, "POST", "session/finish")).toEqual([]);
    expect(await setCookies(403, "POST", "session/logout")).toEqual([]);
    expect(await setCookies(200, "POST", "session/start")).toEqual([]);
    expect(await setCookies(200, "GET", "session")).toEqual([]);
    expect(await setCookies(200, "POST", `realms/acme/nhi/${UUID}/revoke`)).toEqual([]);
    expect(await setCookies(403, "GET", "realms/acme/clients")).toEqual([]);
  });

  it.each([
    [{ RUSTSSO_ADMIN_DEV_LOOPBACK: "true", CONSOLE_ALLOWED_ORIGIN: "http://127.0.0.1:3000" }, true],
    [{ RUSTSSO_ADMIN_DEV_LOOPBACK: "true", CONSOLE_ALLOWED_ORIGIN: "http://localhost" }, true],
    [{ RUSTSSO_ADMIN_DEV_LOOPBACK: "true" }, false], // an https origin is production
    [{ RUSTSSO_ADMIN_DEV_LOOPBACK: "true", CONSOLE_ALLOWED_ORIGIN: "http://localhost.evil.test" }, false],
    [{ RUSTSSO_ADMIN_DEV_LOOPBACK: "true", CONSOLE_ALLOWED_ORIGIN: "http://10.0.0.5:3000" }, false],
    [{ RUSTSSO_ADMIN_DEV_LOOPBACK: "true", CONSOLE_ALLOWED_ORIGIN: "https://localhost" }, false],
    [{ RUSTSSO_ADMIN_DEV_LOOPBACK: "TRUE", CONSOLE_ALLOWED_ORIGIN: "http://127.0.0.1:3000" }, false],
    [{ RUSTSSO_ADMIN_DEV_LOOPBACK: "false", CONSOLE_ALLOWED_ORIGIN: "http://127.0.0.1:3000" }, false],
    [{ CONSOLE_ALLOWED_ORIGIN: "http://127.0.0.1:3000" }, false],
  ])("sends and sets rustsso_admin_dev only with the explicit loopback opt-in: %j", async (overrides, dev) => {
    const env = { ...ENV, ...overrides };
    const set = ["rustsso_admin_dev=new; Path=/; HttpOnly; SameSite=Strict", "__Host-rustsso_admin=new; Path=/; Secure"];
    upstream.mockImplementation(async () => new Response("{}", { headers: set.map((cookie) => ["Set-Cookie", cookie] as [string, string]) }));
    const headers = { ...POST_HEADERS, Origin: env.CONSOLE_ALLOWED_ORIGIN, Cookie: "other=1; rustsso_admin_dev=old" };
    const res = await call("POST", "session/finish", { headers, body: "{}" }, env);

    expect(res.status).toBe(200);
    expect(sent().headers.get("cookie")).toBe(dev ? "rustsso_admin_dev=old" : null);
    expect(res.headers.getSetCookie()).toEqual(dev ? set : set.slice(1));
  });

  it("maps upstream timeout to 504, other failures and redirects to 502, without logging secrets", async () => {
    const log = vi.spyOn(console, "error").mockImplementation(() => {});
    const headers = { ...POST_HEADERS, Cookie: "sid=s3cret" };

    upstream.mockRejectedValueOnce(new DOMException("timed out", "TimeoutError"));
    const timeout = await call("POST", "session/logout", { headers, body: "{}" });
    expect(timeout.status).toBe(504);
    expect(timeout.headers.get("cache-control")).toBe("no-store");

    upstream.mockRejectedValueOnce(new TypeError("fetch failed"));
    expect((await call("GET", "status", { headers })).status).toBe(502);

    upstream.mockResolvedValueOnce(new Response(null, { status: 302, headers: { Location: "http://elsewhere/" } }));
    expect((await call("GET", "status")).status).toBe(502);

    const logged = log.mock.calls.flat().join(" ");
    expect(logged).toContain("timeout POST /session/logout");
    expect(logged).not.toMatch(/s3cret|csrf-1/);
  });

  it("returns 504 with no-store when the upstream stalls mid-body", async () => {
    const realTimeout = AbortSignal.timeout.bind(AbortSignal);
    const timeout = vi.spyOn(AbortSignal, "timeout").mockImplementation(() => realTimeout(10));
    vi.spyOn(console, "error").mockImplementation(() => {});
    upstream.mockImplementation(async (_url, init) => {
      const body = new ReadableStream<Uint8Array>({
        start(controller) {
          controller.enqueue(new TextEncoder().encode('{"items":['));
          init!.signal!.addEventListener("abort", () => controller.error(init!.signal!.reason));
        },
      });
      return new Response(body, { headers: { "Content-Type": "application/json", "Set-Cookie": "rustsso_admin=x" } });
    });

    const res = await call("POST", "session/finish", { headers: POST_HEADERS, body: "{}" });
    expect(res.status).toBe(504);
    expect(await res.json()).toEqual({ error: "upstream_timeout" });
    expect(res.headers.get("cache-control")).toBe("no-store");
    expect(res.headers.getSetCookie()).toEqual([]);
    expect(timeout).toHaveBeenCalledWith(15_000);
  });

  it("caps the upstream response body and answers unexpected failures with a no-store 500", async () => {
    vi.spyOn(console, "error").mockImplementation(() => {});
    upstream.mockImplementation(async () => new Response(new Uint8Array(MAX_UPSTREAM_BYTES + 1)));
    const tooLarge = await call("GET", "realms");
    expect([tooLarge.status, tooLarge.headers.get("cache-control")]).toEqual([502, "no-store"]);

    const broken = new ReadableStream<Uint8Array>({ pull: (controller) => controller.error(new Error("client reset")) });
    const failed = await call("POST", "session/finish", { headers: POST_HEADERS, body: broken, duplex: "half" } as RequestInit);
    expect([failed.status, failed.headers.get("cache-control")]).toEqual([500, "no-store"]);
    expect(await failed.json()).toEqual({ error: "internal_error" });
  });
});

describe("self-service /me routes", () => {
  const CRED = "AbC_def-0123456789";
  const ME: [string, string][] = [
    ["GET", "me/security"],
    ["POST", "me/passkeys/register/start"],
    ["POST", "me/passkeys/register/finish"],
    ["DELETE", `me/passkeys/${CRED}`],
    ["POST", "me/recovery-codes/regenerate"],
    ["POST", "me/totp/enroll/start"],
    ["POST", "me/totp/enroll/confirm"],
    ["POST", "me/totp/verify"],
    ["POST", "me/totp/disable"],
  ];
  const init = (method: string): RequestInit => (method === "GET" ? {} : { headers: POST_HEADERS, body: method === "POST" ? "{}" : undefined });

  it.each(ME)("forwards %s /%s as no-store, strips every Set-Cookie, and takes no query", async (method, path) => {
    for (const status of [200, 403]) {
      upstream.mockClear().mockImplementation(async () => {
        const headers = new Headers({ "Content-Type": "application/json" });
        for (const cookie of ["__Host-rustsso_admin=swapped; Path=/; Secure", "rustsso_admin_dev=x; Path=/", "tracker=1"]) headers.append("Set-Cookie", cookie);
        return new Response("{}", { status, headers });
      });
      const res = await call(method, path, init(method));
      expect(res.status).toBe(status);
      expect(sent().url).toBe(`http://admin.internal:8081/admin/v1/${path}`);
      expect(sent().init.method).toBe(method);
      expect(Object.fromEntries(res.headers)).toEqual({ "cache-control": "no-store", "content-type": "application/json" });
      expect(res.headers.getSetCookie()).toEqual([]);
    }
    upstream.mockClear();
    for (const query of ["limit=1", "cursor=abc", "code=123456", "credential_id=x"]) {
      const res = await call(method, `${path}?${query}`, init(method));
      expect([res.status, res.headers.get("cache-control")]).toEqual([404, "no-store"]);
    }
    expect(upstream).not.toHaveBeenCalled();
  });

  it.each(ME.filter(([method]) => method !== "GET"))("requires the exact origin and a CSRF token for %s /%s", async (method, path) => {
    const without = (name: string) => {
      const headers = new Headers(POST_HEADERS);
      headers.delete(name);
      return { ...init(method), headers };
    };
    const foreign = { ...init(method), headers: { ...POST_HEADERS, Origin: "https://evil.test" } };
    expect(await (await call(method, path, without("origin"))).json()).toEqual({ error: "origin_mismatch" });
    expect(await (await call(method, path, foreign)).json()).toEqual({ error: "origin_mismatch" });
    const noCsrf = await call(method, path, without("x-csrf-token"));
    expect([noCsrf.status, await noCsrf.json()]).toEqual([403, { error: "csrf_required" }]);
    expect(upstream).not.toHaveBeenCalled();
  });

  it("passes the CSRF token, origin and session cookie of a DELETE through, and no body", async () => {
    const headers = { ...POST_HEADERS, Cookie: "sid=1; __Host-rustsso_admin=tok", Authorization: "Bearer leaked" };
    const res = await call("DELETE", `me/passkeys/${CRED}`, { headers, body: '{"credential_id":"other"}' });
    expect(res.status).toBe(200);
    expect(Object.fromEntries(sent().headers)).toEqual({ accept: "application/json", cookie: "__Host-rustsso_admin=tok", origin: ORIGIN, "x-csrf-token": "csrf-1" });
    expect(sent().init.body).toBeUndefined();
  });

  it.each([
    [".."],
    ["%2e%2e"],
    ["abcdefg"], // 7 characters
    ["a".repeat(257)],
    ["abcd efgh"],
    ["abcdefgh\n"],
    ["abcd/efgh"],
    ["abcd%2fefgh"],
    ["abcdefgh.json"],
    ["abcdefgh="], // padded base64
    ["abcd+efgh"],
    ["abcdefgh;x=1"],
    ["abcdéfgh"],
    [""],
  ])("rejects DELETE of credential id %j with 404 before the upstream", async (id) => {
    expect(matchRoute("DELETE", ["me", "passkeys", id])).toEqual({ kind: "not_found" });
    const req = new Request(`${ORIGIN}/api/admin/me/passkeys/x`, { method: "DELETE", headers: POST_HEADERS });
    expect((await handleBff(req, ["me", "passkeys", id], ENV)).status).toBe(404);
    expect(upstream).not.toHaveBeenCalled();
  });

  it("accepts credential ids of 8 to 256 base64url characters and nothing nested under them", () => {
    for (const id of ["abcdefgh", "A-_9".repeat(64)]) expect(matchRoute("DELETE", ["me", "passkeys", id])).toMatchObject({ kind: "ok" });
    for (const segments of [["me"], ["me", "passkeys"], ["me", "totp"], ["me", "totp", "enroll"], ["me", "recovery-codes"], ["me", "passkeys", CRED, "extra"], ["me", "passkeys", "..", "security"], ["me", "totp", "enroll", "start", "x"], ["me", "sessions"]]) {
      for (const method of ["GET", "POST", "DELETE"]) expect(matchRoute(method, segments)).toEqual({ kind: "not_found" });
    }
  });

  it.each([
    ["GET", `me/passkeys/${CRED}`, "DELETE"],
    ["POST", `me/passkeys/${CRED}`, "DELETE"],
    ["POST", "me/security", "GET"],
    ["DELETE", "me/security", "GET"],
    ["GET", "me/totp/disable", "POST"],
    ["DELETE", "me/recovery-codes/regenerate", "POST"],
    ["PUT", "me/totp/enroll/confirm", "POST"],
  ])("answers %s /%s with 405 and Allow: %s", async (method, path, allow) => {
    const res = await call(method, path, { headers: POST_HEADERS });
    expect([res.status, res.headers.get("allow")]).toEqual([405, allow]);
    expect(upstream).not.toHaveBeenCalled();
  });
});

describe("invites and organizations", () => {
  const INVITE = `realms/acme/invites/${UUID}`;

  it("forwards the five routes with CSRF, and never relays a cookie", async () => {
    upstream.mockImplementation(async () => Response.json({ code: "once" }, { headers: { "Set-Cookie": "__Host-rustsso_admin=swapped; Path=/; Secure" } }));
    const routes = [["GET", "realms/acme/invites"], ["POST", "realms/acme/invites"], ["DELETE", INVITE], ["GET", "realms/acme/organizations"], ["POST", "realms/acme/organizations"]] as const;
    for (const [method, path] of routes) {
      upstream.mockClear();
      const init = method === "GET" ? {} : { headers: { ...POST_HEADERS, Cookie: "sid=1; __Host-rustsso_admin=tok" }, body: "{}" };
      const res = await call(method, path, init);
      expect([res.status, res.headers.get("cache-control"), res.headers.getSetCookie()]).toEqual([200, "no-store", []]);
      expect([sent().init.method, sent().url]).toEqual([method, `http://admin.internal:8081/admin/v1/${path}`]);
      if (method === "GET") continue;
      expect([sent().headers.get("cookie"), sent().headers.get("x-csrf-token")]).toEqual(["__Host-rustsso_admin=tok", "csrf-1"]);
      upstream.mockClear();
      const without = await call(method, path, { headers: { Origin: ORIGIN, "Content-Type": "application/json" }, body: "{}" });
      expect([without.status, await without.json()]).toEqual([403, { error: "csrf_required" }]);
      expect((await call(method, path, { headers: { ...POST_HEADERS, Origin: "https://evil.test" }, body: "{}" })).status).toBe(403);
      expect((await call(method, `${path}?limit=1`, { headers: POST_HEADERS, body: "{}" })).status).toBe(404);
      expect(upstream).not.toHaveBeenCalled();
    }
  });

  it("matches exact paths and methods only", () => {
    for (const path of ["realms/acme/invites/not-a-uuid", `${INVITE}/x`, `realms/ACME/invites`, `realms/acme/organizations/${UUID}`]) {
      for (const method of ["GET", "POST", "DELETE"]) expect(matchRoute(method, path.split("/"))).toEqual({ kind: "not_found" });
    }
    expect(matchRoute("DELETE", ["realms", "acme", "invites"])).toEqual({ kind: "method_not_allowed", allow: "GET, POST" });
    expect(matchRoute("GET", INVITE.split("/"))).toEqual({ kind: "method_not_allowed", allow: "DELETE" });
  });
});

describe("first-operator /bootstrap routes", () => {
  const PATHS = ["bootstrap/start", "bootstrap/finish"];
  const HEADERS = { Origin: ORIGIN, "Content-Type": "application/json" };
  const body = '{"token":"one-time"}';

  it.each(PATHS)("forwards POST /%s without any cookie, and answers no-store without Set-Cookie", async (path) => {
    for (const status of [200, 401]) {
      upstream.mockClear().mockImplementation(async () => {
        const headers = new Headers({ "Content-Type": "application/json" });
        for (const cookie of ["__Host-rustsso_admin=planted; Path=/; Secure", "rustsso_admin_dev=x; Path=/"]) headers.append("Set-Cookie", cookie);
        return new Response("{}", { status, headers });
      });
      const headers = { ...HEADERS, Cookie: "__Host-rustsso_admin=tok; rustsso_admin_dev=dev; sid=1", Authorization: "Bearer leaked" };
      const res = await call("POST", path, { headers, body });
      expect(res.status).toBe(status);
      expect(Object.fromEntries(res.headers)).toEqual({ "cache-control": "no-store", "content-type": "application/json" });
      expect(res.headers.getSetCookie()).toEqual([]);
      expect(sent().url).toBe(`http://admin.internal:8081/admin/v1/${path}`);
      expect(Object.fromEntries(sent().headers)).toEqual({ accept: "application/json", "content-type": "application/json", origin: ORIGIN });
      expect(new TextDecoder().decode(sent().init.body as Uint8Array)).toBe(body);
    }
  });

  it.each(PATHS)("sends no cookie of a loopback deployment to /%s either", async (path) => {
    const origin = "http://127.0.0.1:3000";
    const env = { ...ENV, RUSTSSO_ADMIN_DEV_LOOPBACK: "true", CONSOLE_ALLOWED_ORIGIN: origin };
    await call("POST", path, { headers: { ...HEADERS, Origin: origin, Cookie: "rustsso_admin_dev=dev" }, body }, env);
    expect(sent().headers.has("cookie")).toBe(false);
  });

  it.each(PATHS)("refuses other methods, queries, origins, media types and sizes for /%s before the upstream", async (path) => {
    const refused = async (method: string, target: string, init: RequestInit) => {
      const res = await call(method, target, init);
      expect(res.headers.get("cache-control")).toBe("no-store");
      return res.status;
    };
    for (const method of ["GET", "PUT", "PATCH", "DELETE", "OPTIONS"]) expect(await refused(method, path, { headers: HEADERS })).toBe(405);
    for (const query of ["token=one-time", "limit=1", "x="]) expect(await refused("POST", `${path}?${query}`, { headers: HEADERS, body })).toBe(404);
    for (const Origin of ["https://evil.test", `${ORIGIN}/`, "null", ""]) expect(await refused("POST", path, { headers: { ...HEADERS, Origin }, body })).toBe(403);
    expect(await refused("POST", path, { headers: { "Content-Type": "application/json" }, body })).toBe(403);
    expect(await refused("POST", path, { headers: { ...HEADERS, "Content-Type": "text/plain" }, body })).toBe(415);
    expect(await refused("POST", path, { headers: HEADERS, body: new Uint8Array(MAX_BODY_BYTES + 1) })).toBe(413);
    expect(upstream).not.toHaveBeenCalled();
  });

  it("allows nothing beside or under the two", () => {
    for (const segments of [["bootstrap"], ["bootstrap", "status"], ["bootstrap", "start", "x"], ["bootstrap", "..", "start"], ["bootstrap/start"]]) {
      expect(matchRoute("POST", segments)).toEqual({ kind: "not_found" });
    }
  });

  it("puts them behind Cloudflare Access exactly as the sign-in routes", async () => {
    const domain = "bff-test.cloudflareaccess.com";
    const env = { ...ENV, CLOUDFLARE_ACCESS_ENABLED: "true", CLOUDFLARE_ACCESS_TEAM_DOMAIN: domain, CLOUDFLARE_ACCESS_AUD: "aud-1" };
    const { publicKey, privateKey } = await generateKeyPair("RS256");
    const keys = { keys: [{ ...(await exportJWK(publicKey)), alg: "RS256", kid: "k1" }] };
    upstream.mockImplementation(async (url) => Response.json(String(url).startsWith(`https://${domain}/`) ? keys : { ok: true }));
    const assertion = (aud: string) =>
      new SignJWT({}).setProtectedHeader({ alg: "RS256", kid: "k1" }).setIssuer(`https://${domain}`).setAudience(aud).setExpirationTime("5m").sign(privateKey);
    const forwarded = () => upstream.mock.calls.filter(([url]) => String(url).startsWith("http://admin.internal"));

    for (const path of ["session/start", "session/finish", ...PATHS]) {
      upstream.mockClear();
      for (const headers of [HEADERS, { ...HEADERS, "Cf-Access-Jwt-Assertion": "not.a.jwt" }, { ...HEADERS, "Cf-Access-Jwt-Assertion": await assertion("other") }]) {
        const res = await call("POST", path, { headers, body }, env);
        expect([res.status, await res.json()]).toEqual([403, { error: "access_denied" }]);
      }
      expect(forwarded()).toHaveLength(0);
      const headers = { ...HEADERS, "Cf-Access-Jwt-Assertion": await assertion("aud-1") };
      expect((await call("POST", path, { headers, body }, env)).status).toBe(200);
      expect(forwarded()).toHaveLength(1);
    }
  });
});

describe("client address", () => {
  const CHAIN = "203.0.113.7, 2001:db8::1, 10.0.0.2";
  const OTHERS = { Forwarded: "for=203.0.113.7", "CF-Connecting-IP": "203.0.113.7", "X-Real-IP": "203.0.113.7" };
  const forwarded = async (flag: string | undefined, value: string) => {
    upstream.mockClear();
    const res = await call("GET", "status", { headers: { ...OTHERS, "X-Forwarded-For": value } }, { ...ENV, CONSOLE_FORWARD_CLIENT_IP: flag });
    expect(res.status).toBe(200);
    for (const name of Object.keys(OTHERS)) expect(sent().headers.has(name)).toBe(false);
    return sent().headers.get("x-forwarded-for");
  };

  it.each([undefined, "", "false", "TRUE", "1", " true"])("is not forwarded when CONSOLE_FORWARD_CLIENT_IP is %j", async (flag) => {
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
    await call("GET", "status", { headers: OTHERS }, { ...ENV, CONSOLE_FORWARD_CLIENT_IP: "true" });
    expect([...sent().headers.keys()]).toEqual(["accept"]);
  });
});

it.each([["0", "0"], ["300", "300"], ["1000000", "1000000"], ["18446744073709551615", "18446744073709551615"], ["18446744073709551616", null], ["99999999999999999999", null], ["1".repeat(21), null], ["-1", null], ["+1", null], ["1.5", null], ["1e3", null], ["0x10", null], ["1 0", null], ["1, 2", null], ["soon", null], ["Wed, 21 Oct 2026 07:28:00 GMT", null]])(
  "relays Retry-After: %s of a 429 as %j",
  async (value, relayed) => {
    upstream.mockImplementation(async () => Response.json({ error: "rate_limited" }, { status: 429, headers: { "Retry-After": value } }));
    const res = await call("POST", "session/start", { headers: POST_HEADERS, body: "{}" });
    expect([res.status, res.headers.get("retry-after"), await res.json()]).toEqual([429, relayed, { error: "rate_limited" }]);
  },
);
