// Browser code. The authorization server sends no CORS headers, so this never calls its token
// endpoint: a backend on the same origin as the app redeems the code (see the end).
const b64url = (bytes: Uint8Array) =>
  btoa(String.fromCharCode(...bytes)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const random = () => b64url(crypto.getRandomValues(new Uint8Array(32)));

// OIDC_ISSUER, OIDC_CLIENT_ID and OIDC_REDIRECT_URI. They are public values.
export type Config = { issuer: string; clientId: string; redirectUri: string };

export async function signIn(config: Config) {
  const transaction = { verifier: random(), state: random(), nonce: random() };
  const bytes = new TextEncoder().encode(transaction.verifier);
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  // One-time values of this sign-in only. Never put a token in web storage.
  sessionStorage.setItem("oidc_transaction", JSON.stringify(transaction));
  const query = new URLSearchParams({
    response_type: "code",
    client_id: config.clientId,
    redirect_uri: config.redirectUri,
    scope: __SCOPE__,
    code_challenge: b64url(new Uint8Array(digest)),
    code_challenge_method: "S256",
    state: transaction.state,
    nonce: transaction.nonce,
  });
  location.assign(`${config.issuer}/oauth2/authorize?${query}`);
}

// Call this on the page behind OIDC_REDIRECT_URI.
export async function finishSignIn(config: Config) {
  const query = new URLSearchParams(location.search);
  const transaction = JSON.parse(sessionStorage.getItem("oidc_transaction") ?? "null");
  sessionStorage.removeItem("oidc_transaction");
  history.replaceState(null, "", location.pathname);
  const code = query.get("code");
  const answersUs = transaction && query.get("state") === transaction.state;
  if (!code || !answersUs || query.get("iss") !== config.issuer) {
    throw new Error("sign-in failed");
  }
  const response = await fetch("/auth/session", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ code, verifier: transaction.verifier, nonce: transaction.nonce }),
  });
  if (!response.ok) throw new Error("sign-in failed");
}

// POST /auth/session, on your backend:
// 1. POST grant_type=authorization_code, code, code_verifier, redirect_uri and client_id as a
//    form to `${issuer}/oauth2/token`.
// 2. Verify the ID token: signature (EdDSA or ES256), iss, aud = client_id, exp and nonce.
// 3. Keep the tokens there and answer with an HttpOnly, Secure, SameSite session cookie.
