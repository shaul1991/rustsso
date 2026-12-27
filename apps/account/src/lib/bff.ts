import { isIP } from "node:net";

type Env = Record<string, string | undefined>;
type Method = "GET" | "POST" | "DELETE";
type Route = { method: Method; pattern: RegExp; cookie: boolean; session: boolean; agent: boolean };

/** `MAX_BODY_BYTES` of `portal/mod.rs`. */
export const MAX_BODY_BYTES = 64 * 1024;
export const MAX_UPSTREAM_BYTES = 1024 * 1024;
export const UPSTREAM_TIMEOUT_MS = 10_000;
/** The only cookie this portal reads, forwards, or sets. The admin console's cookies never cross it. */
export const SESSION_COOKIE = "rustsso_user";

// The path shapes of the portal API: a realm slug of at most 63 characters, a consent id of
// 1 to 128, a base64url credential id, and a hyphenated UUID as `Uuid::parse_str` reads it.
const REALM = "/auth/v1/realms/[a-z][a-z0-9_-]{0,62}";
const CONSENT = "/auth/v1/consent/[A-Za-z0-9_-]{1,128}";
const UUID = "[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}";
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

const route = (method: Method, path: string, session = false): Route => ({
  method,
  pattern: new RegExp(`^${path}$`),
  // The realm routes are public: the API reads no session there, so they get no cookie.
  cookie: !path.startsWith(REALM),
  session,
  // Signing out closes a session and stores nothing about the device.
  agent: session && !path.endsWith("/logout"),
});

/** The complete V1-E upstream surface. Anything not listed here does not exist. `true` marks the
 *  routes that open or close a session, the only ones whose `Set-Cookie` reaches the browser. The
 *  three of them that open one also get the browser's `User-Agent`, stored as its device summary. */
const ROUTES: readonly Route[] = [
  route("GET", `${REALM}/config`),
  route("POST", `${REALM}/signup/start`),
  route("POST", `${REALM}/signup/finish`, true),
  route("POST", `${REALM}/login/passkey/start`),
  route("POST", `${REALM}/login/passkey/finish`, true),
  route("POST", "/auth/v1/mfa/verify", true),
  route("GET", CONSENT),
  route("POST", CONSENT),
  route("GET", "/account/v1/session"),
  route("POST", "/account/v1/logout", true),
  route("GET", "/account/v1/security"),
  route("POST", "/account/v1/passkeys/register/start"),
  route("POST", "/account/v1/passkeys/register/finish"),
  route("DELETE", "/account/v1/passkeys/[A-Za-z0-9_-]{1,256}"),
  route("POST", "/account/v1/recovery-codes/regenerate"),
  route("POST", "/account/v1/totp/enroll/start"),
  route("POST", "/account/v1/totp/enroll/confirm"),
  route("POST", "/account/v1/totp/disable"),
  route("DELETE", `/account/v1/sessions/${UUID}`),
  route("POST", "/account/v1/sessions/revoke-others"),
  route("DELETE", `/account/v1/external-accounts/${UUID}`),
];

export type RouteMatch =
  | { kind: "ok"; path: string; method: Method; cookie: boolean; session: boolean; agent: boolean }
  | { kind: "not_found" }
  | { kind: "method_not_allowed"; allow: string };

/**
 * Matches decoded path segments against the allowlist. Each segment must be plain
 * `[A-Za-z0-9_-]`, so `..`, a decoded `%2f`, and stray `%` or `?` are rejected before
 * the joined path is tested against the anchored patterns.
 */
export function matchRoute(method: string, segments: readonly string[]): RouteMatch {
  if (!segments.every((s) => SEGMENT.test(s))) return { kind: "not_found" };
  const path = `/${segments.join("/")}`;
  const candidates = ROUTES.filter((r) => r.pattern.test(path));
  if (candidates.length === 0) return { kind: "not_found" };
  const hit = candidates.find((r) => r.method === method);
  if (!hit) return { kind: "method_not_allowed", allow: candidates.map((r) => r.method).join(", ") };
  return { kind: "ok", path, method: hit.method, cookie: hit.cookie, session: hit.session, agent: hit.agent };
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

/** The portal API origin. A path, query, fragment, userinfo, or non-HTTP scheme is a misconfiguration. */
export function upstreamOrigin(value: string | undefined): string | null {
  if (!value || !URL.canParse(value)) return null;
  const url = new URL(value);
  const bare = url.pathname === "/" && !url.search && !url.hash && !url.username && !url.password;
  // `?` and `#` with nothing after them parse to an empty search/hash, so they are refused by spelling.
  return bare && /^https?:$/.test(url.protocol) && !/[?#@]/.test(value) ? url.origin : null;
}

/**
 * The origin a state-changing request is made from, or null if it is not this portal's.
 * `ACCOUNT_ALLOWED_ORIGIN`, when set, must match exactly. Otherwise the browser's `Origin` must
 * name the host the request was sent to (a TLS-terminating proxy may change only the scheme);
 * a client that sends no `Origin` is taken at the URL it called.
 */
function sameOrigin(req: Request, allowed: string | undefined): string | null {
  const sent = req.headers.get("origin");
  if (allowed) return sent === allowed ? allowed : null;
  const url = new URL(req.url);
  if (sent === null) return url.origin;
  const host = req.headers.get("host") ?? url.host;
  return URL.canParse(sent) && new URL(sent).origin === sent && new URL(sent).host === host ? sent : null;
}

/**
 * Same-origin BFF: validates the request against the allowlist and forwards it to the portal
 * API with the caller's own `rustsso_user` cookie. It holds no credential of its own, emits no
 * CORS headers, and never logs headers or bodies. Every response, including an unexpected
 * failure, is `Cache-Control: no-store`.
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
  // No allowlisted route takes a query parameter.
  if (new URL(req.url).search) return reply(400, "unexpected_query");

  const upstream = upstreamOrigin(env.RUSTSSO_PORTAL_INTERNAL_URL);
  if (!upstream) return reply(503, "portal_misconfigured");

  const headers = new Headers({ Accept: "application/json" });
  const cookies = (req.headers.get("cookie") ?? "").split(";").filter((pair) => cookieName(pair) === SESSION_COOKIE);
  if (match.cookie && cookies.length) headers.set("Cookie", cookies.map((pair) => pair.trim()).join("; "));
  // Printable ASCII only, as the API keeps it.
  const agent = (req.headers.get("user-agent") ?? "").replace(/[^\x20-\x7e]/g, "").slice(0, 256);
  if (match.agent && agent) headers.set("User-Agent", agent);
  // Without a proxy that writes it, a client can forge this header, so forwarding it is opt-in.
  // No other address header is ever forwarded; without this one the API counts the BFF itself.
  const forwardedFor = env.ACCOUNT_FORWARD_CLIENT_IP === "true" ? addressList(req.headers.get("x-forwarded-for")) : null;
  if (forwardedFor) headers.set("X-Forwarded-For", forwardedFor);

  let body: Uint8Array<ArrayBuffer> | undefined;
  if (match.method !== "GET") {
    // Browsers label every request; a state change that is not same-origin is cross-site forgery.
    const site = req.headers.get("sec-fetch-site");
    const origin = sameOrigin(req, env.ACCOUNT_ALLOWED_ORIGIN);
    if ((site && site !== "same-origin") || !origin) return reply(403, "origin_mismatch");
    // The API refuses a state change that does not name the portal origin.
    headers.set("Origin", origin);
    const csrf = req.headers.get("x-csrf-token")?.trim() ?? "";
    if (/^[\x21-\x7e]{1,256}$/.test(csrf)) headers.set("X-CSRF-Token", csrf);
  }
  // No DELETE route takes a body; one that carries any is refused rather than silently dropped.
  if (match.method === "DELETE" && !(await readCapped(req.body, 0))) return reply(400, "invalid_request");
  if (match.method === "POST") {
    // A JSON content type cannot be sent cross-origin without a CORS preflight, which this BFF never answers.
    if (!/^application\/json\b/i.test(req.headers.get("content-type") ?? "")) return reply(415, "unsupported_media_type");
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
    res = await fetch(upstream + match.path, {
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
    console.error(`bff: upstream ${timedOut ? "timeout" : "unreachable"} ${match.method} ${match.path.split("/").slice(0, 3).join("/")}`);
    return timedOut ? reply(504, "upstream_timeout") : reply(502, "upstream_unreachable");
  }
  if (!payload) return reply(502, "upstream_too_large");
  if (res.status >= 300 && res.status < 400) return reply(502, "upstream_redirect");

  const out = new Headers({ "Cache-Control": "no-store" });
  const contentType = res.headers.get("content-type");
  if (contentType) out.set("Content-Type", contentType);
  const retryAfter = res.headers.get("retry-after");
  if (isRetryAfter(retryAfter)) out.set("Retry-After", retryAfter);
  if (res.ok && match.session) {
    for (const setCookie of res.headers.getSetCookie()) {
      if (cookieName(setCookie) === SESSION_COOKIE) out.append("Set-Cookie", setCookie);
    }
  }
  const noBody = res.status === 204 || res.status === 304;
  return new Response(noBody ? null : payload, { status: res.status, headers: out });
}
