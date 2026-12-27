import { afterEach, beforeEach, expect, it, vi } from "vitest";
import * as overview from "@/app/api/admin/overview/route";
import * as summary from "@/app/api/admin/realms/[realm]/summary/route";

const ORIGIN = "https://console.test";
const upstream = vi.fn<typeof fetch>();

const getOverview = (init: RequestInit = {}, query = "") => overview.GET(new Request(`${ORIGIN}/api/admin/overview${query}`, init));
const getSummary = (realm: string, init: RequestInit = {}, query = "") =>
  summary.GET(new Request(`${ORIGIN}/api/admin/realms/${encodeURIComponent(realm)}/summary${query}`, init), { params: Promise.resolve({ realm }) });

const ROUTES = [
  ["/overview", getOverview, overview],
  ["/realms/ecosystem/summary", (init?: RequestInit, query?: string) => getSummary("ecosystem", init, query), summary],
] as const;

beforeEach(() => {
  vi.stubEnv("RUSTSSO_ADMIN_INTERNAL_URL", "http://admin.internal:8081");
  vi.stubEnv("CONSOLE_ALLOWED_ORIGIN", ORIGIN);
  vi.stubEnv("CLOUDFLARE_ACCESS_ENABLED", "false");
  upstream.mockReset().mockImplementation(async () => Response.json({ ok: true }));
  vi.stubGlobal("fetch", upstream);
});
afterEach(() => {
  vi.unstubAllEnvs();
  vi.unstubAllGlobals();
});

it.each(ROUTES)("GET %s passes the body through with no-store, sending the session cookie and nothing else", async (path, get) => {
  upstream.mockImplementation(async () =>
    Response.json({ realm_id: "ecosystem" }, { headers: { "Set-Cookie": "__Host-rustsso_admin=x; Path=/; Secure", Server: "x" } }),
  );
  const res = await get({ headers: { Cookie: "other=1; __Host-rustsso_admin=tok", Authorization: "Bearer leaked" } });

  expect(res.status).toBe(200);
  expect(await res.json()).toEqual({ realm_id: "ecosystem" });
  expect(Object.fromEntries(res.headers)).toEqual({ "cache-control": "no-store", "content-type": "application/json" });
  const [url, init] = upstream.mock.calls[0]!;
  expect(url).toBe(`http://admin.internal:8081/admin/v1${path}`);
  expect(Object.fromEntries(new Headers(init!.headers))).toEqual({ accept: "application/json", cookie: "__Host-rustsso_admin=tok" });
});

it.each(ROUTES)("GET %s relays upstream refusals as they are, with no-store", async (_path, get) => {
  for (const [status, error] of [[401, "unauthenticated"], [403, "forbidden"], [404, "not_found"], [500, "internal"]] as const) {
    upstream.mockImplementation(async () => Response.json({ error }, { status, headers: { "Set-Cookie": "__Host-rustsso_admin=x" } }));
    const res = await get();
    expect([res.status, await res.json()]).toEqual([status, { error }]);
    expect(res.headers.get("cache-control")).toBe("no-store");
    expect(res.headers.getSetCookie()).toEqual([]);
  }
});

it.each(ROUTES)("GET %s is 403 without a Cloudflare Access assertion when Access is on", async (_path, get) => {
  vi.stubEnv("CLOUDFLARE_ACCESS_ENABLED", "true");
  vi.stubEnv("CLOUDFLARE_ACCESS_TEAM_DOMAIN", "team.cloudflareaccess.com");
  vi.stubEnv("CLOUDFLARE_ACCESS_AUD", "aud");
  for (const headers of [{}, { "Cf-Access-Jwt-Assertion": "not.a.jwt" }] as Record<string, string>[]) {
    const res = await get({ headers });
    expect([res.status, await res.json()]).toEqual([403, { error: "access_denied" }]);
    expect(res.headers.get("cache-control")).toBe("no-store");
  }
  expect(upstream).not.toHaveBeenCalled();
});

it.each(ROUTES)("%s takes neither a query nor another method", async (_path, get, route) => {
  expect((await get({}, "?limit=1")).status).toBe(404);
  const ctx = { params: Promise.resolve({ realm: "ecosystem" }) };
  const res = await route.POST(new Request(ORIGIN, { method: "POST" }), ctx);
  expect([res.status, res.headers.get("allow")]).toEqual([405, "GET"]);
  expect(upstream).not.toHaveBeenCalled();
});

it.each(["", "..", ".", "a/b", "../status", "a%2fb", "%2e%2e", "a b", "a?x=1", "a#b", "a;b", "a\n", "é", "ACME", "9", "-a", "a".repeat(64)])(
  "summary answers 404 to the malformed realm %j, as the upstream does, without contacting it",
  async (realm) => {
    const res = await getSummary(realm);
    expect([res.status, await res.json()]).toEqual([404, { error: "not_found" }]);
    expect(res.headers.get("cache-control")).toBe("no-store");
    expect(upstream).not.toHaveBeenCalled();
  },
);

it.each(["ecosystem", "shop_kr-2", "a".repeat(63)])("summary forwards the realm %s", async (realm) => {
  expect((await getSummary(realm)).status).toBe(200);
  expect(upstream.mock.calls[0]![0]).toBe(`http://admin.internal:8081/admin/v1/realms/${realm}/summary`);
});
