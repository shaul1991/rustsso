import { isIP } from "node:net";
import { verifyCfAccess } from "./cf-access";

type Env = Record<string, string | undefined>;
type Method = "GET" | "POST" | "PUT" | "DELETE";
type Route = { method: Method; pattern: RegExp; csrf: boolean; query: readonly string[] };

export const MAX_BODY_BYTES = 256 * 1024;
export const MAX_UPSTREAM_BYTES = 1024 * 1024;
export const UPSTREAM_TIMEOUT_MS = 15_000;
const UPSTREAM_PREFIX = "/admin/v1";
// Only these routes may set a cookie, and only the admin session cookie.
const COOKIE_ROUTES = new Set(["/session/finish", "/session/logout"]);
// Opened by the one-time token in the body, never by a session: no cookie is sent along.
const COOKIELESS_ROUTES = new Set(["/bootstrap/start", "/bootstrap/finish"]);
// The names of `admin/mod.rs`: COOKIE_NAME, and DEV_COOKIE_NAME of an `http://` loopback origin.
const SESSION_COOKIE = "__Host-rustsso_admin";
const DEV_SESSION_COOKIE = "rustsso_admin_dev";
const LOOPBACK_ORIGIN = /^http:\/\/(127\.0\.0\.1|localhost)(:\d{1,5})?$/;

// The realm slug of `admin/read.rs`: a lowercase letter, then letters, digits, `_` or `-`.
const REALM = "[a-z][a-z0-9_-]{0,62}";
// A client id in a path: what the setup routes read, wider than what they create.
const CLIENT = "[a-z0-9_-]{1,64}";
const UUID = "[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}";
// The query parameters the upstream reads; it answers 400 to any other, so none is forwarded.
const PAGE = ["limit", "cursor"];
const WINDOW = ["since", "until", "action_prefix", "limit"];
const MAX_PARAMETER_CHARS = 128;
// A WebAuthn credential id as the upstream writes it: unpadded base64url.
const CREDENTIAL_ID = "[A-Za-z0-9_-]{8,256}";

const SEGMENT = /^[A-Za-z0-9_-]+$/;
const MAX_FORWARDED_FOR_CHARS = 1024;
// The API sends `Retry-After` as a `u64` of seconds.
const MAX_RETRY_AFTER = 18446744073709551615n;

/**
 * The received `X-Forwarded-For` if every hop in it is an IP address, or null. A port, a name,
 * a zone or an empty hop drops the whole list. `[IPv6]` loses its brackets, which the API
 * reads only with a port behind them.
 */
function addressList(value: string | null): string | null {
  if (!value || value.length > MAX_FORWARDED_FOR_CHARS) return null;
  const hops = value.split(",").map((hop) => hop.trim().replace(/^\[([^\]]*:[^\]]*)\]$/, "$1"));
  // `isIP` accepts a zone (`fe80::1%eth0`), which means nothing on another host.
  return hops.every((hop) => isIP(hop) !== 0 && !hop.includes("%")) ? hops.join(", ") : null;
}

const isRetryAfter = (value: string | null): value is string =>
  value !== null && /^\d{1,20}$/.test(value) && BigInt(value) <= MAX_RETRY_AFTER;

const route = (method: Method, path: string, csrf = method !== "GET", query: readonly string[] = []): Route => ({
  method,
  pattern: new RegExp(`^${path}$`),
  csrf,
  query,
});
const list = (path: string, query = PAGE) => route("GET", path, false, query);

/** The complete upstream surface under /admin/v1. Anything not listed here does not exist. */
export const ROUTES: readonly Route[] = [
  route("GET", "/session"),
  // The sign-in ceremony runs before a session (and its CSRF token) exists.
  route("POST", "/session/start", false),
  route("POST", "/session/finish", false),
  route("POST", "/session/logout"),
  // The first operator's passkey: before anybody has a session.
  route("POST", "/bootstrap/start", false),
  route("POST", "/bootstrap/finish", false),
  route("GET", "/status"),
  route("GET", "/overview"),
  list("/realms"),
  route("GET", `/realms/${REALM}/summary`),
  list(`/realms/${REALM}/clients`),
  list(`/realms/${REALM}/nhi`),
  route("POST", `/realms/${REALM}/nhi/${UUID}/revoke`),
  route("GET", `/realms/${REALM}/resource-servers`),
  list(`/realms/${REALM}/audit/triage`, WINDOW),
  list(`/realms/${REALM}/policy-requests`),
  route("POST", `/realms/${REALM}/policy-requests/${UUID}/approve`),
  list(`/realms/${REALM}/invites`),
  route("POST", `/realms/${REALM}/invites`),
  route("DELETE", `/realms/${REALM}/invites/${UUID}`),
  list(`/realms/${REALM}/organizations`),
  route("POST", `/realms/${REALM}/organizations`),
  // Self-service security (M2). No query parameters, and never a cookie in the answer.
  route("GET", "/me/security"),
  route("POST", "/me/passkeys/register/start"),
  route("POST", "/me/passkeys/register/finish"),
  route("DELETE", `/me/passkeys/${CREDENTIAL_ID}`),
  route("POST", "/me/recovery-codes/regenerate"),
  route("POST", "/me/totp/enroll/start"),
  route("POST", "/me/totp/enroll/confirm"),
  route("POST", "/me/totp/verify"),
  route("POST", "/me/totp/disable"),
  // Direct setup of ecosystem realms and their OIDC clients. No query parameters.
  route("GET", "/setup"),
  route("POST", "/setup/preview"),
  route("POST", "/realms"),
  route("GET", `/realms/${REALM}/config`),
  route("PUT", `/realms/${REALM}/config`),
  route("POST", `/realms/${REALM}/clients`),
  route("GET", `/realms/${REALM}/clients/${CLIENT}/config`),
  route("PUT", `/realms/${REALM}/clients/${CLIENT}/config`),
  route("GET", `/realms/${REALM}/clients/${CLIENT}/readiness`),
];

export type RouteMatch =
  | { kind: "ok"; path: string; method: Method; csrf: boolean; query: readonly string[] }
  | { kind: "not_found" }
  | { kind: "method_not_allowed"; allow: string };

/**
 * Matches decoded path segments against the allowlist. Each segment must be
 * plain `[A-Za-z0-9_-]`, so `..`, a decoded `%2f`, and stray `%` or `?` are
 * rejected before the joined path is tested against the anchored patterns.
 */
export function matchRoute(method: string, segments: readonly string[]): RouteMatch {
  if (!segments.every((s) => SEGMENT.test(s))) return { kind: "not_found" };
  const path = `/${segments.join("/")}`;
  const candidates = ROUTES.filter((r) => r.pattern.test(path));
  if (candidates.length === 0) return { kind: "not_found" };
  const hit = candidates.find((r) => r.method === method);
  if (!hit) return { kind: "method_not_allowed", allow: candidates.map((r) => r.method).join(", ") };
  return { kind: "ok", path, method: hit.method, csrf: hit.csrf, query: hit.query };
}

/** The query to forward, re-encoded; null unless every parameter is allowed, given once, and short. */
function allowedQuery(search: string, allowed: readonly string[]): string | null {
  const params = new URLSearchParams(search);
  const names = [...params.keys()];
  const valid = names.every((name) => allowed.includes(name)) && new Set(names).size === names.length;
  const fits = [...params.values()].every((value) => value !== "" && value.length <= MAX_PARAMETER_CHARS);
  if (!valid || !fits) return null;
  return names.length ? `?${params}` : "";
}

/**
 * The session cookie names this deployment uses. `rustsso_admin_dev` exists only where the
 * admin API itself runs with RUSTSSO_ADMIN_DEV_LOOPBACK=true, which demands an `http://`
 * loopback origin; anywhere else it is not a session and is neither sent nor set.
 */
export function sessionCookieNames(env: Env): readonly string[] {
  const dev = env.RUSTSSO_ADMIN_DEV_LOOPBACK === "true" && LOOPBACK_ORIGIN.test(env.CONSOLE_ALLOWED_ORIGIN ?? "");
  return dev ? [SESSION_COOKIE, DEV_SESSION_COOKIE] : [SESSION_COOKIE];
}

const cookieName = (pair: string) => pair.split("=", 1)[0]!.trim();

function reply(status: number, error: string, headers?: Record<string, string>): Response {
  return Response.json({ error }, { status, headers: { "Cache-Control": "no-store", ...headers } });
}

/** Buffers a stream, giving up (null) as soon as it exceeds `limit` bytes. */
async function readCapped(stream: ReadableStream<Uint8Array> | null, limit: number): Promise<Uint8Array<ArrayBuffer> | null> {
  if (!stream) return new Uint8Array();
  const chunks: Uint8Array[] = [];
  let size = 0;
  const reader = stream.getReader();
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.byteLength;
    if (size > limit) {
      await reader.cancel();
      return null;
    }
    chunks.push(value);
  }
  return new Uint8Array(await new Blob(chunks as BlobPart[]).arrayBuffer());
}

/** The admin API origin. Any path, query, or non-HTTP scheme is a misconfiguration. */
function upstreamOrigin(value: string | undefined): string | null {
  if (!value || !URL.canParse(value)) return null;
  const url = new URL(value);
  const bare = url.pathname === "/" && !url.search && !url.hash && !url.username && !url.password;
  return bare && /^https?:$/.test(url.protocol) ? url.origin : null;
}

/**
 * Same-origin BFF: validates the request against the allowlist and forwards it
 * to the admin API with the caller's own session cookie, if the route takes one. It holds no credential
 * of its own, emits no CORS headers, and never logs headers or bodies. Every
 * response, including an unexpected failure, is `Cache-Control: no-store`.
 */
export async function handleBff(req: Request, segments: readonly string[], env: Env = process.env): Promise<Response> {
  try {
    return await forward(req, segments, env);
  } catch (err) {
    console.error(`bff: internal error ${err instanceof Error ? err.name : "Error"}`);
    return reply(500, "internal_error");
  }
}

async function forward(req: Request, segments: readonly string[], env: Env): Promise<Response> {
  const match = matchRoute(req.method, segments);
  if (match.kind === "not_found") return reply(404, "not_found");
  if (match.kind === "method_not_allowed") return reply(405, "method_not_allowed", { Allow: match.allow });
  const query = allowedQuery(new URL(req.url).search, match.query);
  if (query === null) return reply(404, "not_found");

  const upstream = upstreamOrigin(env.RUSTSSO_ADMIN_INTERNAL_URL);
  const allowedOrigin = env.CONSOLE_ALLOWED_ORIGIN;
  if (!upstream || !allowedOrigin) return reply(503, "console_misconfigured");

  const access = await verifyCfAccess(req.headers, env);
  if (!access.ok) return reply(403, "access_denied");

  const headers = new Headers({ Accept: "application/json" });
  const cookieNames = sessionCookieNames(env);
  const cookies = (req.headers.get("cookie") ?? "").split(";").filter((pair) => cookieNames.includes(cookieName(pair)));
  if (cookies.length && !COOKIELESS_ROUTES.has(match.path)) headers.set("Cookie", cookies.map((pair) => pair.trim()).join("; "));
  // Without a proxy that writes it, a client can forge this header, so forwarding it is opt-in.
  // No other address header is ever forwarded; without this one the API counts the BFF itself.
  const forwardedFor = env.CONSOLE_FORWARD_CLIENT_IP === "true" ? addressList(req.headers.get("x-forwarded-for")) : null;
  if (forwardedFor) headers.set("X-Forwarded-For", forwardedFor);

  let body: Uint8Array<ArrayBuffer> | undefined;
  if (match.method !== "GET") {
    if (req.headers.get("origin") !== allowedOrigin) return reply(403, "origin_mismatch");
    const csrf = req.headers.get("x-csrf-token")?.trim() ?? "";
    if (match.csrf && !csrf) return reply(403, "csrf_required");
    headers.set("Origin", allowedOrigin);
    if (csrf) headers.set("X-CSRF-Token", csrf);
  }
  // A DELETE names its target in the path; whatever body came with it is not read or forwarded.
  if (match.method === "POST" || match.method === "PUT") {
    // The whole media type, without its parameters: `application/json-seq` is another one.
    if (req.headers.get("content-type")?.split(";")[0]!.trim().toLowerCase() !== "application/json") {
      return reply(415, "unsupported_media_type");
    }
    const declared = Number(req.headers.get("content-length") ?? 0);
    const read = declared > MAX_BODY_BYTES ? null : await readCapped(req.body, MAX_BODY_BYTES);
    if (!read) return reply(413, "payload_too_large");
    body = read;
    headers.set("Content-Type", "application/json");
  }

  let res: Response;
  let payload: Uint8Array<ArrayBuffer> | null;
  try {
    // One deadline covers the headers and the body, so a mid-body stall is a 504 too.
    res = await fetch(upstream + UPSTREAM_PREFIX + match.path + query, {
      method: match.method,
      headers,
      body,
      redirect: "manual",
      cache: "no-store",
      signal: AbortSignal.timeout(UPSTREAM_TIMEOUT_MS),
    });
    payload = await readCapped(res.body, MAX_UPSTREAM_BYTES);
  } catch (err) {
    const name = err instanceof Error ? err.name : "Error";
    const timedOut = name === "TimeoutError" || name === "AbortError";
    console.error(`bff: upstream ${timedOut ? "timeout" : "unreachable"} ${match.method} ${match.path}`);
    return timedOut ? reply(504, "upstream_timeout") : reply(502, "upstream_unreachable");
  }
  if (!payload) return reply(502, "upstream_too_large");
  if (res.status >= 300 && res.status < 400) return reply(502, "upstream_redirect");

  const out = new Headers({ "Cache-Control": "no-store" });
  const contentType = res.headers.get("content-type");
  if (contentType) out.set("Content-Type", contentType);
  const retryAfter = res.headers.get("retry-after");
  if (isRetryAfter(retryAfter)) out.set("Retry-After", retryAfter);
  if (res.ok && COOKIE_ROUTES.has(match.path)) {
    for (const setCookie of res.headers.getSetCookie()) {
      if (cookieNames.includes(cookieName(setCookie))) out.append("Set-Cookie", setCookie);
    }
  }
  const noBody = res.status === 204 || res.status === 304;
  return new Response(noBody ? null : payload, { status: res.status, headers: out });
}
