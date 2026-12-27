import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { api, ApiError, describeError } from "@/lib/api";
import { handleBff, matchRoute, MAX_BODY_BYTES } from "@/lib/bff";

const ORIGIN = "https://console.test";
const ENV = { RUSTSSO_ADMIN_INTERNAL_URL: "http://admin.internal:8081", CONSOLE_ALLOWED_ORIGIN: ORIGIN };
const HEADERS = { Origin: ORIGIN, "Content-Type": "application/json", "X-CSRF-Token": "csrf-1" };
const ROUTES: [string, string][] = [
  ["GET", "setup"],
  ["POST", "setup/preview"],
  ["POST", "realms"],
  ["GET", "realms/shop/config"],
  ["PUT", "realms/shop/config"],
  ["POST", "realms/shop/clients"],
  ["GET", "realms/shop/clients/shop-web/config"],
  ["PUT", "realms/shop/clients/shop-web/config"],
  ["GET", "realms/shop/clients/shop-web/readiness"],
];
const WRITES = ROUTES.filter(([method]) => method !== "GET");
const PUTS = ROUTES.filter(([method]) => method === "PUT");

const upstream = vi.fn<typeof fetch>();
const init = (method: string, headers: Record<string, string> = HEADERS): RequestInit => (method === "GET" ? {} : { headers, body: '{"config":{}}' });
const call = (method: string, path: string, request: RequestInit = init(method), env: Record<string, string> = ENV) =>
  handleBff(new Request(`${ORIGIN}/api/admin/${path}`, { method, ...request }), path.split("?")[0]!.split("/"), env);
const answer = async (res: Response) => [res.status, res.headers.get("cache-control"), await res.json()];
const without = (name: keyof typeof HEADERS) => Object.fromEntries(Object.entries(HEADERS).filter(([key]) => key !== name));

beforeEach(() => {
  upstream.mockReset().mockImplementation(async () => Response.json({ ok: true }));
  vi.stubGlobal("fetch", upstream);
});
afterEach(() => vi.unstubAllGlobals());

describe("the nine setup routes", () => {
  it.each(ROUTES)("forwards %s /%s with the session cookie, no-store, and no Set-Cookie", async (method, path) => {
    for (const status of [200, 409]) {
      upstream.mockClear().mockImplementation(async () => Response.json({ x: 1 }, { status, headers: { "Set-Cookie": "__Host-rustsso_admin=swapped; Path=/; Secure" } }));
      const request = init(method);
      const res = await call(method, path, { ...request, headers: { ...request.headers, Cookie: "sid=1; __Host-rustsso_admin=tok", Authorization: "Bearer leaked" } });
      expect(res.status).toBe(status);
      expect(Object.fromEntries(res.headers)).toEqual({ "cache-control": "no-store", "content-type": "application/json" });
      expect(res.headers.getSetCookie()).toEqual([]);
      const [url, sent] = upstream.mock.calls[0]!;
      expect([sent!.method, url]).toEqual([method, `http://admin.internal:8081/admin/v1/${path}`]);
      expect(Object.fromEntries(new Headers(sent!.headers))).toEqual({
        accept: "application/json",
        cookie: "__Host-rustsso_admin=tok",
        ...(method !== "GET" && { "content-type": "application/json", origin: ORIGIN, "x-csrf-token": "csrf-1" }),
      });
      if (method !== "GET") expect(new TextDecoder().decode(sent!.body as Uint8Array)).toBe('{"config":{}}');
    }
  });

  it.each(ROUTES)("takes no query on %s /%s", async (method, path) => {
    for (const query of ["limit=1", "cursor=x", "force=true"]) expect(await answer(await call(method, `${path}?${query}`))).toEqual([404, "no-store", { error: "not_found" }]);
    expect(upstream).not.toHaveBeenCalled();
  });

  it.each(ROUTES)("puts %s /%s behind Cloudflare Access, closed when it is not configured", async (method, path) => {
    const configured = { ...ENV, CLOUDFLARE_ACCESS_ENABLED: "true", CLOUDFLARE_ACCESS_TEAM_DOMAIN: "team.cloudflareaccess.com", CLOUDFLARE_ACCESS_AUD: "aud" };
    for (const env of [{ ...ENV, CLOUDFLARE_ACCESS_ENABLED: "true" }, configured]) {
      expect(await answer(await call(method, path, init(method), env))).toEqual([403, "no-store", { error: "access_denied" }]);
    }
    expect(upstream).not.toHaveBeenCalled();
  });

  it.each(WRITES)("requires the exact origin and a CSRF token for %s /%s", async (method, path) => {
    for (const headers of [without("Origin"), { ...HEADERS, Origin: "https://evil.test" }, { ...HEADERS, Origin: `${ORIGIN}/` }]) {
      expect(await answer(await call(method, path, init(method, headers)))).toEqual([403, "no-store", { error: "origin_mismatch" }]);
    }
    for (const headers of [without("X-CSRF-Token"), { ...HEADERS, "X-CSRF-Token": "  " }]) {
      expect(await answer(await call(method, path, init(method, headers)))).toEqual([403, "no-store", { error: "csrf_required" }]);
    }
    expect(upstream).not.toHaveBeenCalled();
  });

  it.each(PUTS)("limits the body of %s /%s to JSON of 256 KiB, declared or streamed", async (method, path) => {
    expect((await call(method, path, init(method, { ...HEADERS, "Content-Type": "text/yaml" }))).status).toBe(415);
    expect((await call(method, path, init(method, { ...HEADERS, "Content-Length": String(MAX_BODY_BYTES + 1) }))).status).toBe(413);
    const body = new Blob([new Uint8Array(MAX_BODY_BYTES + 1)]).stream();
    expect((await call(method, path, { headers: HEADERS, body, duplex: "half" } as RequestInit)).status).toBe(413);
    expect(upstream).not.toHaveBeenCalled();
    expect((await call(method, path, { headers: HEADERS, body: new Uint8Array(MAX_BODY_BYTES) })).status).toBe(200);
  });

  it.each(WRITES)("takes application/json and no other media type on %s /%s", async (method, path) => {
    const send = async (type: string) => (await call(method, path, init(method, { ...HEADERS, "Content-Type": type }))).status;
    for (const type of ["application/json-seq", "application/json-seq; charset=utf-8", "application/json+foo", "application/json/x", "application/json, text/plain", "text/plain; application/json", ""]) {
      expect(await send(type), type).toBe(415);
    }
    expect((await call(method, path, { headers: without("Content-Type"), body: new Uint8Array(2) })).status).toBe(415);
    expect(upstream).not.toHaveBeenCalled();
    for (const type of ["application/json; charset=utf-8", "application/json;charset=utf-8", "Application/JSON ; charset=utf-8"]) expect(await send(type), type).toBe(200);
  });

  it.each([
    ["PATCH", "realms/shop/config", "GET, PUT"],
    ["DELETE", "realms/shop/config", "GET, PUT"],
    ["DELETE", "realms/shop/clients/shop-web/config", "GET, PUT"],
    ["PATCH", "realms/shop/clients/shop-web/config", "GET, PUT"],
    ["PUT", "realms/shop/clients", "GET, POST"],
    ["PUT", "setup", "GET"],
    ["GET", "setup/preview", "POST"],
    ["POST", "realms/shop/clients/shop-web/readiness", "GET"],
  ])("answers %s /%s with 405 and Allow: %s", async (method, path, allow) => {
    const res = await call(method, path, { headers: HEADERS });
    expect([res.status, res.headers.get("allow")]).toEqual([405, allow]);
    expect(upstream).not.toHaveBeenCalled();
  });

  it("takes client ids of 1 to 64 lowercase letters, digits, - and _, and nothing beside the nine", () => {
    for (const id of ["a", "9", "_x", "-x", "a".repeat(64)]) expect(matchRoute("PUT", ["realms", "shop", "clients", id, "config"])).toMatchObject({ kind: "ok", csrf: true });
    for (const id of ["", "A", "a.b", "..", "a%2fb", "a/b", "a b", "a\n", "é", "a".repeat(65)]) {
      expect(matchRoute("GET", ["realms", "shop", "clients", id, "config"])).toEqual({ kind: "not_found" });
    }
    for (const path of ["setup/x", "setup/preview/x", "realms/shop", "realms/shop/config/x", "realms/9/config", "realms/shop/clients/a", "realms/shop/clients/a/config/x", "realms/shop/clients/a/secret"]) {
      for (const method of ["GET", "POST", "PUT", "DELETE"]) expect(matchRoute(method, path.split("/"))).toEqual({ kind: "not_found" });
    }
  });
});

describe("errors of the setup routes", () => {
  const failure = async (status: number, body: unknown) => {
    upstream.mockImplementation(async () => Response.json(body, { status }));
    return (await api("/realms/shop/config", { method: "PUT", csrf: "csrf-1", body: { config: {} } }).catch((err: unknown) => err)) as ApiError;
  };

  it("sends a PUT with its JSON body and CSRF token", async () => {
    await api("/realms/shop/config", { method: "PUT", csrf: "csrf-1", body: { a: 1 } });
    const [url, sent] = upstream.mock.calls[0]!;
    expect([url, sent!.method, sent!.body]).toEqual(["/api/admin/realms/shop/config", "PUT", '{"a":1}']);
    expect(new Headers(sent!.headers).get("x-csrf-token")).toBe("csrf-1");
  });

  it("carries fields, field and violations, and drops what has another shape", async () => {
    const violation = { rule: "OPA-02", resource: "apps/shop-web", message: "bad uri" };
    expect(await failure(403, { error: "gitops_only_field", fields: ["tier", 7] })).toMatchObject({ status: 403, code: "gitops_only_field", fields: ["tier"] });
    expect(await failure(422, { error: "invalid_config", field: "session_idle_sec" })).toMatchObject({ field: "session_idle_sec" });
    expect((await failure(422, { error: "policy_violation", violations: [violation, null, { rule: 1 }] })).violations).toEqual([violation]);
    const plain = await failure(409, { error: "config_changed", fields: "tier", field: 1, violations: {} });
    expect([plain.fields, plain.field, plain.violations]).toEqual([undefined, undefined, undefined]);
    expect((await failure(500, ["x"])).code).toBe("error");
  });

  it.each([
    [400, "invalid_request", {}, /malformed/],
    [401, "unauthenticated", {}, /session has expired/],
    [403, "forbidden", {}, /do not have permission/],
    [403, "step_up_required", {}, /recent passkey verification/],
    [403, "origin_mismatch", {}, /do not have permission/],
    [403, "csrf_mismatch", {}, /Session token is stale/],
    [403, "realm_protected", {}, /protected.*GitOps only/],
    [403, "gitops_only_field", { fields: ["tier", "authz"] }, /approved GitOps change may set this: tier, authz\./],
    [404, "not_found", {}, /Not found/],
    [409, "direct_setup_disabled", {}, /turned off.*Export the YAML/],
    [409, "realm_exists", {}, /realm with this ID already exists/],
    [409, "client_id_taken", {}, /client ID is already in use/],
    [409, "audience_taken", {}, /audience is already in use/],
    [409, "config_changed", {}, /changed since it was loaded.*Reload/],
    [409, "config_drifted", {}, /no longer matches.*nothing was saved/],
    [409, "config_unreadable", {}, /not a valid document/],
    [409, "applied_state_unreadable", {}, /could not be verified/],
    [422, "invalid_config", { field: "oidc.redirect_uris" }, /does not accept this value: oidc\.redirect_uris\./],
    [422, "policy_violation", { violations: [{ rule: "OPA-02", resource: "apps/a", message: "bad uri" }] }, /policy refuses this configuration: OPA-02 apps\/a bad uri\./],
    [503, "temporarily_unavailable", {}, /busy or unavailable/],
  ])("explains %i %s", (status, code, detail, text) => {
    expect(describeError(new ApiError(status, code, detail))).toMatch(text);
  });

  it("keeps the generic 409 text for the codes it does not know", () => {
    expect(describeError(new ApiError(409, "diff_mismatch"))).toMatch(/The request changed since it was loaded/);
    expect(describeError(new ApiError(400, "constructor"))).toBe("Request failed (400).");
  });
});
