import { expect, it } from "vitest";
import { agentPrompt, APP_TYPES, envVars, pkceSnippet, type KitSource } from "@/lib/onboarding";
import type { AppConfig } from "@/lib/types";

// The server's own output for this client, trailing newline included.
const CLIENT_YAML = `schema_version: 1
app_id: shop-web
realm: shop
tier: first_party
region_policy:
  supported_regions:
  - KR
  allowed_countries:
  - KR
  cross_region_access: deny
auth_methods:
- passkey
verification_requirements: {}
oidc:
  pkce_required: true
  pkce_method: S256
  audience: api:shop-web
  access_token_ttl_sec: 300
  refresh_token_rotation: true
  redirect_uris:
  - http://localhost:3000/auth/callback
  - https://shop.example.com/auth/callback
  backchannel_logout_uri: null
  allowed_scopes:
  - openid
  - shop:orders:read
  token_exchange:
    enabled: false
    allowed_target_audiences: []
    require_actor_claim: true
  pairwise_sector: null
  consent_required: true
authz:
  delegated_admin_enabled: false
  cache_ttl_sec: 0
  authoritative_actions: []
legacy_migration:
  allow_inbound_api_key: false
  sunset_date: null
  outbound_key_refs: []
`;
const CLIENT_CONFIG: AppConfig = {
  schema_version: 1,
  app_id: "shop-web",
  realm: "shop",
  tier: "first_party",
  region_policy: { supported_regions: ["KR"], allowed_countries: ["KR"], cross_region_access: "deny" },
  auth_methods: ["passkey"],
  verification_requirements: {},
  oidc: {
    pkce_required: true,
    pkce_method: "S256",
    audience: "api:shop-web",
    access_token_ttl_sec: 300,
    refresh_token_rotation: true,
    redirect_uris: ["http://localhost:3000/auth/callback", "https://shop.example.com/auth/callback"],
    backchannel_logout_uri: null,
    allowed_scopes: ["openid", "shop:orders:read"],
    token_exchange: { enabled: false, allowed_target_audiences: [], require_actor_claim: true },
    pairwise_sector: null,
    consent_required: true,
  },
  authz: { delegated_admin_enabled: false, cache_ttl_sec: 0, authoritative_actions: [] },
  legacy_migration: { allow_inbound_api_key: false, sunset_date: null, outbound_key_refs: [] },
};
const ISSUER = "https://auth.example.com/realms/shop";
const SOURCE: KitSource = {
  client_id: "shop-web",
  issuer: ISSUER,
  discovery_url: `${ISSUER}/.well-known/openid-configuration`,
  config: CLIENT_CONFIG,
  file: { path: "apps/shop-web.yaml", content: CLIENT_YAML },
};

it("fills the fixed prompt with the client's own values and its YAML as it is", () => {
  expect(agentPrompt(SOURCE, "web")).toBe(`Connect my application to rustsso with OpenID Connect.

Service
- App type: web
- Issuer: https://auth.example.com/realms/shop
- Discovery: https://auth.example.com/realms/shop/.well-known/openid-configuration
- Client ID: shop-web (public client, no client secret)
- Redirect URIs: http://localhost:3000/auth/callback, https://shop.example.com/auth/callback
- Scopes: openid shop:orders:read
- Flow: authorization code with PKCE S256

Declared configuration (apps/shop-web.yaml):
${CLIENT_YAML}

Rules
1. If the rustsso MCP server is connected, start with its prompt connect_new_service and use sso_validate_onboarding and sso_plan_config. If it is not, use \`rustsso schema\` for the document format, then \`rustsso check <dir>\` and \`rustsso plan <dir>\`.
2. Change configuration only as YAML in a Git branch. Never write to the database, call the admin API, or operate the Admin Console.
3. Show me the plan and wait for my answer before you call sso_propose_change. Then give me the request_id and diff_sha256 and stop. Only people approve and execute changes.
4. Never ask for, print or store passwords, tokens, private keys or cookies. Keep tokens on the server side of the app.
5. Fetch the discovery document, check that its issuer equals the one above, then implement sign-in, callback (state, nonce, iss) and sign-out in this repository.
6. Finish by telling me how to test a real sign-in. Do not say login works until I confirm it.
`);
});

it("names a way to get the schema, check and plan without the MCP server", () => {
  for (const type of APP_TYPES) {
    const [rule] = agentPrompt(SOURCE, type).match(/^1\. .*$/m)!;
    const fallback = rule.split("If it is not, ")[1]!;
    expect(fallback.match(/`rustsso \w+/g)).toEqual(["`rustsso schema", "`rustsso check", "`rustsso plan"]);
  }
});

it("takes the YAML literally, replacement patterns included", () => {
  const content = "a: $& $1 {issuer}\n";
  expect(agentPrompt({ ...SOURCE, file: { path: "apps/x.yaml", content } }, "spa")).toContain(`(apps/x.yaml):\n${content}\n`);
});

it("puts nothing but the kit fields into any of the texts, and no secret", () => {
  // A session accidentally mixed into the source must not surface.
  const source = { ...SOURCE, sub: "SESSION-SUB", csrf_token: "SESSION-CSRF", snapshot_id: "SNAPSHOT" } as KitSource;
  for (const type of APP_TYPES) {
    const text = [agentPrompt(source, type), envVars(source), pkceSnippet(source, type)].join("\n");
    expect(text).not.toMatch(/SESSION-|SNAPSHOT|client_secret|CLIENT_SECRET/);
  }
});

it("writes the three variables, and no redirect URI where the client has none", () => {
  expect(envVars(SOURCE)).toBe("OIDC_ISSUER=https://auth.example.com/realms/shop\nOIDC_CLIENT_ID=shop-web\nOIDC_REDIRECT_URI=http://localhost:3000/auth/callback");
  const api = { ...SOURCE, config: { ...SOURCE.config, oidc: { ...SOURCE.config.oidc, redirect_uris: [] } } };
  expect(envVars(api)).not.toContain("OIDC_REDIRECT_URI");
  expect(agentPrompt(api, "backend")).toContain("- Redirect URIs: none\n");
});

it("the snippet uses PKCE S256, and says where an SPA has to run it", () => {
  const web = pkceSnippet(SOURCE, "web");
  expect(web).toContain('code_challenge_method: "S256"');
  expect(web).toContain('scope: "openid shop:orders:read"');
  expect(web).not.toContain("CORS");
  expect(pkceSnippet(SOURCE, "spa")).toMatch(/same origin as the SPA: the server sends no CORS headers/);
});
