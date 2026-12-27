import type { ClientView } from "./types";

/** Not part of the configuration: it picks form defaults and notes, and the server never sees it. */
export const APP_TYPES = ["web", "spa", "backend", "ai_agent"] as const;
export type AppType = (typeof APP_TYPES)[number];

export const APP_TYPE_LABELS: Record<AppType, string> = {
  web: "Web app with a server",
  spa: "Single-page app",
  backend: "Backend API",
  ai_agent: "AI agent acting for a user",
};

export const APP_TYPE_NOTES: Record<AppType, string> = {
  web: "Exchange the code on your server and keep the tokens there.",
  spa: "The server sends no CORS headers, so browser code cannot read its token endpoint from another origin. Run the token request in a backend or proxy on the app's own origin, and keep tokens out of web storage.",
  backend: "Redirect URIs may stay empty when this is only an API audience that nobody signs in to. Machine callers need a non-human identity (NHI), not an OIDC client.",
  ai_agent: "Use a loopback redirect URI. An agent that acts on its own, without a user, is a non-human identity (NHI), not an OIDC client.",
};

/** The part of a `ClientView` the kit is made of. There is no secret in it: these clients have none. */
export type KitSource = Pick<ClientView, "client_id" | "issuer" | "discovery_url" | "config" | "file">;

export function envVars({ issuer, client_id, config }: KitSource): string {
  const [redirect] = config.oidc.redirect_uris;
  return [`OIDC_ISSUER=${issuer}`, `OIDC_CLIENT_ID=${client_id}`, ...(redirect ? [`OIDC_REDIRECT_URI=${redirect}`] : [])].join("\n");
}

/** Authorization code with PKCE S256, on Web APIs that Node, Deno, Bun and edge runtimes have. */
export function pkceSnippet({ config }: KitSource, appType: AppType): string {
  const where = appType === "spa" ? "in a backend or proxy on the same origin as the SPA: the server sends no CORS headers" : "on your server";
  return `// Runs ${where}.
const issuer = process.env.OIDC_ISSUER!;
const client_id = process.env.OIDC_CLIENT_ID!;
const redirect_uri = process.env.OIDC_REDIRECT_URI!;
const base64url = (bytes: Uint8Array) =>
  btoa(String.fromCharCode(...bytes)).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
const random = () => base64url(crypto.getRandomValues(new Uint8Array(32)));

export async function discover() {
  const metadata = await (await fetch(\`\${issuer}/.well-known/openid-configuration\`)).json();
  if (metadata.issuer !== issuer) throw new Error("issuer mismatch");
  return metadata;
}

// Keep { verifier, state, nonce } in the user's server-side session, then redirect to \`url\`.
export async function startSignIn() {
  const verifier = random(), state = random(), nonce = random();
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier));
  const url = new URL((await discover()).authorization_endpoint);
  url.search = new URLSearchParams({
    response_type: "code", client_id, redirect_uri, state, nonce,
    scope: ${JSON.stringify(config.oidc.allowed_scopes.join(" "))},
    code_challenge: base64url(new Uint8Array(digest)), code_challenge_method: "S256",
  }).toString();
  return { url, verifier, state, nonce };
}

// On the callback. Afterwards verify the ID token: signature (jwks_uri), iss, aud, exp and nonce.
export async function finishSignIn(query: URLSearchParams, saved: { verifier: string; state: string }) {
  const code = query.get("code");
  if (!code || query.get("state") !== saved.state || query.get("iss") !== issuer) throw new Error("sign-in failed");
  const response = await fetch((await discover()).token_endpoint, {
    method: "POST",
    body: new URLSearchParams({ grant_type: "authorization_code", code, redirect_uri, client_id, code_verifier: saved.verifier }),
  });
  if (!response.ok) throw new Error("sign-in failed");
  return response.json();
}`;
}

/** The one prompt for every coding agent. Its text is fixed; only the client's own values go in. */
export function agentPrompt({ client_id, issuer, discovery_url, config, file }: KitSource, appType: AppType): string {
  return `Connect my application to rustsso with OpenID Connect.

Service
- App type: ${appType}
- Issuer: ${issuer}
- Discovery: ${discovery_url}
- Client ID: ${client_id} (public client, no client secret)
- Redirect URIs: ${config.oidc.redirect_uris.join(", ") || "none"}
- Scopes: ${config.oidc.allowed_scopes.join(" ")}
- Flow: authorization code with PKCE S256

Declared configuration (${file.path}):
${file.content}

Rules
1. If the rustsso MCP server is connected, start with its prompt connect_new_service and use sso_validate_onboarding and sso_plan_config. If it is not, use \`rustsso schema\` for the document format, then \`rustsso check <dir>\` and \`rustsso plan <dir>\`.
2. Change configuration only as YAML in a Git branch. Never write to the database, call the admin API, or operate the Admin Console.
3. Show me the plan and wait for my answer before you call sso_propose_change. Then give me the request_id and diff_sha256 and stop. Only people approve and execute changes.
4. Never ask for, print or store passwords, tokens, private keys or cookies. Keep tokens on the server side of the app.
5. Fetch the discovery document, check that its issuer equals the one above, then implement sign-in, callback (state, nonce, iss) and sign-out in this repository.
6. Finish by telling me how to test a real sign-in. Do not say login works until I confirm it.
`;
}
