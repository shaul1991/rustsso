import { generateKeyPair, SignJWT, type JWTPayload, type JWTVerifyGetKey } from "jose";
import { beforeAll, describe, expect, it } from "vitest";
import { verifyCfAccess } from "@/lib/cf-access";

const DOMAIN = "team.cloudflareaccess.com";
const ENV = { CLOUDFLARE_ACCESS_ENABLED: "true", CLOUDFLARE_ACCESS_TEAM_DOMAIN: DOMAIN, CLOUDFLARE_ACCESS_AUD: "aud-1" };

let keys: JWTVerifyGetKey;
let sign: (claims: { iss?: string; aud?: string; exp?: number | null; nbf?: unknown }) => Promise<Headers>;
const now = () => Math.floor(Date.now() / 1000);

beforeAll(async () => {
  const { publicKey, privateKey } = await generateKeyPair("RS256");
  keys = async () => publicKey;
  sign = async ({ iss = `https://${DOMAIN}`, aud = "aud-1", exp = now() + 300, nbf }) => {
    const claims = { iss, aud, ...(exp !== null && { exp }), ...(nbf !== undefined && { nbf }) };
    const jwt = await new SignJWT(claims as JWTPayload).setProtectedHeader({ alg: "RS256" }).sign(privateKey);
    return new Headers({ "Cf-Access-Jwt-Assertion": jwt });
  };
});

describe("verifyCfAccess", () => {
  it("is off by default and ignores any assertion header", async () => {
    for (const env of [{}, { CLOUDFLARE_ACCESS_ENABLED: "false" }, { CLOUDFLARE_ACCESS_ENABLED: " FALSE " }]) {
      expect(await verifyCfAccess(new Headers(), env)).toEqual({ ok: true });
    }
  });

  it("denies when the flag is set to anything other than true or false", async () => {
    expect(await verifyCfAccess(await sign({}), { ...ENV, CLOUDFLARE_ACCESS_ENABLED: "yes" }, keys)).toEqual({
      ok: false,
      reason: "invalid_flag",
    });
  });

  it.each([
    { ...ENV, CLOUDFLARE_ACCESS_TEAM_DOMAIN: undefined },
    { ...ENV, CLOUDFLARE_ACCESS_AUD: "" },
    { ...ENV, CLOUDFLARE_ACCESS_TEAM_DOMAIN: "team.cloudflareaccess.com.evil.test" },
    { ...ENV, CLOUDFLARE_ACCESS_TEAM_DOMAIN: "evil.test/x#.cloudflareaccess.com" },
  ])("fails closed when enabled but misconfigured: %j", async (env) => {
    expect(await verifyCfAccess(await sign({}), env, keys)).toEqual({ ok: false, reason: "misconfigured" });
  });

  it("accepts a valid assertion and rejects missing or invalid ones", async () => {
    expect(await verifyCfAccess(await sign({}), ENV, keys)).toEqual({ ok: true });
    expect(await verifyCfAccess(new Headers(), ENV, keys)).toEqual({ ok: false, reason: "missing_assertion" });

    const invalid = { ok: false, reason: "invalid_assertion" };
    expect(await verifyCfAccess(await sign({ aud: "other-app" }), ENV, keys)).toEqual(invalid);
    expect(await verifyCfAccess(await sign({ iss: "https://other.cloudflareaccess.com" }), ENV, keys)).toEqual(invalid);
    expect(await verifyCfAccess(await sign({ exp: now() - 60 }), ENV, keys)).toEqual(invalid);
    expect(await verifyCfAccess(new Headers({ "Cf-Access-Jwt-Assertion": "not.a.jwt" }), ENV, keys)).toEqual(invalid);

    // Regression: an assertion with no expiry, or malformed time claims, must never be accepted.
    expect(await verifyCfAccess(await sign({ exp: null }), ENV, keys)).toEqual(invalid);
    expect(await verifyCfAccess(await sign({ exp: now() + 60.5 }), ENV, keys)).toEqual(invalid);
    expect(await verifyCfAccess(await sign({ nbf: now() + 600 }), ENV, keys)).toEqual(invalid);
    expect(await verifyCfAccess(await sign({ nbf: "0" }), ENV, keys)).toEqual(invalid);
    expect(await verifyCfAccess(await sign({ nbf: now() - 60 }), ENV, keys)).toEqual({ ok: true });

    const other = await generateKeyPair("RS256");
    expect(await verifyCfAccess(await sign({}), ENV, async () => other.publicKey)).toEqual(invalid);
  });
});
