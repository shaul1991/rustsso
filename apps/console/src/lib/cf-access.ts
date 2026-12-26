import { createRemoteJWKSet, jwtVerify, type JWTVerifyGetKey } from "jose";

type Env = Record<string, string | undefined>;
export type AccessResult = { ok: true } | { ok: false; reason: string };

const TEAM_DOMAIN = /^[a-z0-9-]+\.cloudflareaccess\.com$/;
const jwksByDomain = new Map<string, JWTVerifyGetKey>();

function remoteKeys(domain: string): JWTVerifyGetKey {
  let keys = jwksByDomain.get(domain);
  if (!keys) {
    keys = createRemoteJWKSet(new URL(`https://${domain}/cdn-cgi/access/certs`));
    jwksByDomain.set(domain, keys);
  }
  return keys;
}

/**
 * Optional Cloudflare Access perimeter check. Off unless CLOUDFLARE_ACCESS_ENABLED
 * is exactly "true"; any other non-"false" value, missing configuration, or a
 * missing/invalid assertion denies the request.
 */
export async function verifyCfAccess(
  headers: Headers,
  env: Env = process.env,
  keys?: JWTVerifyGetKey,
): Promise<AccessResult> {
  const flag = (env.CLOUDFLARE_ACCESS_ENABLED ?? "false").trim().toLowerCase();
  if (flag === "false" || flag === "") return { ok: true };
  if (flag !== "true") return { ok: false, reason: "invalid_flag" };

  const domain = env.CLOUDFLARE_ACCESS_TEAM_DOMAIN?.trim().toLowerCase() ?? "";
  const audience = env.CLOUDFLARE_ACCESS_AUD?.trim() ?? "";
  if (!TEAM_DOMAIN.test(domain) || !audience) return { ok: false, reason: "misconfigured" };

  const token = headers.get("cf-access-jwt-assertion");
  if (!token) return { ok: false, reason: "missing_assertion" };
  try {
    const { payload } = await jwtVerify(token, keys ?? remoteKeys(domain), {
      issuer: `https://${domain}`,
      audience,
      algorithms: ["RS256"],
      requiredClaims: ["exp"],
    });
    // Checked again here so an assertion without a well-formed, unexpired `exp` can never pass.
    const now = Math.floor(Date.now() / 1000);
    const { exp, nbf } = payload;
    const live = typeof exp === "number" && Number.isInteger(exp) && exp > now;
    const started = nbf === undefined || (Number.isInteger(nbf) && nbf <= now);
    return live && started ? { ok: true } : { ok: false, reason: "invalid_assertion" };
  } catch {
    return { ok: false, reason: "invalid_assertion" };
  }
}
