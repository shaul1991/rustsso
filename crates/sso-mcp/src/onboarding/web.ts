// Server side only. The tokens never reach browser JavaScript.
import { createRemoteJWKSet, jwtVerify } from "jose";

const issuer = process.env.OIDC_ISSUER!;
const clientId = process.env.OIDC_CLIENT_ID!;
const redirectUri = process.env.OIDC_REDIRECT_URI!;
const jwks = createRemoteJWKSet(new URL(`${issuer}/.well-known/jwks.json`));
const b64url = (bytes: Uint8Array) => Buffer.from(bytes).toString("base64url");
const random = () => b64url(crypto.getRandomValues(new Uint8Array(32)));

export type Transaction = { verifier: string; state: string; nonce: string };

// Redirect to `url`. Keep `transaction` in an HttpOnly, Secure, SameSite=Lax cookie.
export async function startSignIn(): Promise<{ url: string; transaction: Transaction }> {
  const transaction = { verifier: random(), state: random(), nonce: random() };
  const bytes = new TextEncoder().encode(transaction.verifier);
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  const query = new URLSearchParams({
    response_type: "code",
    client_id: clientId,
    redirect_uri: redirectUri,
    scope: __SCOPE__,
    code_challenge: b64url(new Uint8Array(digest)),
    code_challenge_method: "S256",
    state: transaction.state,
    nonce: transaction.nonce,
  });
  return { url: `${issuer}/oauth2/authorize?${query}`, transaction };
}

// Call this from the callback route, and delete the transaction cookie whatever happens.
export async function finishSignIn(query: URLSearchParams, transaction: Transaction) {
  const code = query.get("code");
  if (!code || query.get("state") !== transaction.state || query.get("iss") !== issuer) {
    throw new Error("sign-in failed");
  }
  const response = await fetch(`${issuer}/oauth2/token`, {
    method: "POST",
    redirect: "error",
    signal: AbortSignal.timeout(10_000),
    body: new URLSearchParams({
      grant_type: "authorization_code",
      code,
      redirect_uri: redirectUri,
      code_verifier: transaction.verifier,
      client_id: clientId,
    }),
  });
  if (!response.ok) throw new Error("sign-in failed");
  const tokens = await response.json();
  const { payload } = await jwtVerify(tokens.id_token, jwks, {
    issuer,
    audience: clientId,
    algorithms: ["EdDSA", "ES256"],
  });
  if (payload.nonce !== transaction.nonce) throw new Error("sign-in failed");
  // Create your own session for `sub`. Keep the tokens in server-side storage.
  return { sub: payload.sub, tokens };
}
