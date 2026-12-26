// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import ConsentPage from "@/app/consent/page";
import LoginPage from "@/app/login/page";
import MfaPage from "@/app/mfa/page";
import SignupPage from "@/app/signup/page";
import { AccountPortal } from "@/components/security";
import { setCsrfToken } from "@/lib/api";

// Fixtures are the exact bodies `crates/sso-cli/src/portal/{auth,session,account}.rs` answer.
const SUB = "018f3c1e-6f0a-7d7e-9a53-1f2e3d4c5b6a";
const UUID = "0b9c1c1e-6f0a-4d7e-9a53-1f2e3d4c5b6a";
const OTHER = "1c9c1c1e-6f0a-4d7e-9a53-1f2e3d4c5b6a";
const SECRET = "JBSWY3DPEHPK3PXP";
const CODES = ["aaaa-1111", "bbbb-2222", "cccc-3333"];
const CONFIG = { realm_slug: "acme", display_name: "Acme Corp", signup_mode: "open", passkey_enabled: true, totp_configured: true, external_idps: [{ slug: "google", display_name: "Google", protocol: "oidc", start_url: null }] };
const CHALLENGE = { challenge_id: UUID, subject_id: SUB, options: { publicKey: { challenge: "CQgH", rpId: "example.com", extensions: { uvm: true }, rp: { name: "rustsso" }, user: { id: "AQID", name: "u", displayName: "U" }, pubKeyCredParams: [] } } };
const SIGNED_IN = { subject_id: SUB, realm_id: "acme", email: "user@example.com", csrf_token: "csrf-login", mfa_required: false, available_mfa: [] };
const SESSION = { subject_id: SUB, realm_id: "acme", realm_slug: "acme", email: "user@example.com", display_name: "User", mfa_verified: false, created_at: "2026-12-01T00:00:00Z", expires_at: "2026-12-01T12:00:00Z", csrf_token: "csrf-1" };
const passkey = (credential_id: string, label: string, backup_state?: boolean) => ({ credential_id, label, created_at: "2026-11-01T09:30:00Z", last_used_at: null, ...(backup_state !== undefined && { backup_eligible: true, backup_state }) });
const totp = (over: object = {}) => ({ enrolled: false, pending_enrollment: false, enabled_at: null, digits: 6, period_seconds: 30, last_used_at: null, configured: true, ...over });
const session = (session_id: string, current: boolean, user_agent_summary: string | null) => ({ session_id, current, user_agent_summary, created_at: "2026-12-01T00:00:00Z", last_seen_at: "2026-12-01T00:05:00Z", expires_at: "2026-12-01T12:00:00Z" });
const SECURITY = {
  subject_id: SUB,
  realm_id: "acme",
  email: "user@example.com",
  display_name: "User",
  passkeys: [passkey("AQ", "Work laptop", true), passkey("cred_0000002", "")],
  totp: totp(),
  recovery_codes: { remaining_count: 2, last_generated_at: null },
  external_accounts: [{ id: UUID, provider: "google", linked_at: "2026-11-02T00:00:00Z" }],
  sessions: [session(UUID, true, "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Chrome/140.0 Safari/537.36"), session(OTHER, false, "Mozilla/5.0 (iPhone; CPU iPhone OS 19_0) Version/19.0 Safari/604.1")],
};
const MFA_PENDING = () => Response.json({ error: "mfa_required", csrf_token: "csrf-pending", available_mfa: ["totp", "recovery_code"] }, { status: 403 });

type Reply = unknown | (() => Response);
const calls: { method: string; url: string; path: string; headers: Headers; body: unknown }[] = [];
const assign = vi.fn();
const credentials = { get: vi.fn(), create: vi.fn() };
const storage = vi.spyOn(Storage.prototype, "setItem");
const bytes = Uint8Array.of(1, 2, 3).buffer;

/** Routes BFF calls by "METHOD /path"; anything unlisted answers 404. */
function mockApi(routes: Record<string, Reply>) {
  vi.stubGlobal("fetch", async (url: string, init: RequestInit = {}) => {
    const path = url.replace("/api/bff", "");
    const method = init.method ?? "GET";
    calls.push({ method, url, path, headers: new Headers(init.headers), body: init.body ? JSON.parse(String(init.body)) : undefined });
    const reply = routes[`${method} ${path}`];
    if (reply === undefined) return Response.json({ error: "not_found" }, { status: 404 });
    return typeof reply === "function" ? (reply as () => Response)() : Response.json(reply);
  });
}
const fail = (status: number, error = "error") => () => Response.json({ error }, { status });
const at = (pathname: string, search = "") => vi.stubGlobal("location", { assign, pathname, search });
const sentTo = (method: string, path: string) => calls.filter((c) => c.method === method && c.path === path);
const click = (name: string | RegExp, scope: Pick<typeof screen, "getByRole"> = screen) => fireEvent.click(scope.getByRole("button", { name }));
const type = (label: string | RegExp, value: string) => fireEvent.change(screen.getByLabelText(label, { selector: "input" }), { target: { value } });
const disabled = (name: string | RegExp) => (screen.getByRole("button", { name }) as HTMLButtonElement).disabled;

beforeEach(() => {
  calls.length = 0;
  setCsrfToken(null);
  for (const mock of [assign, credentials.get, credentials.create, storage]) mock.mockReset();
  credentials.get.mockResolvedValue({ type: "public-key", id: "cred-1", rawId: bytes, response: { clientDataJSON: bytes, authenticatorData: bytes, signature: bytes, userHandle: bytes } });
  credentials.create.mockResolvedValue({ type: "public-key", id: "cred-2", rawId: bytes, response: { clientDataJSON: bytes, attestationObject: bytes } });
  Object.defineProperty(navigator, "credentials", { configurable: true, value: credentials });
});
afterEach(() => {
  cleanup();
  // No flow may persist anything, every request goes to the same-origin BFF, and no path or
  // body is ever built from a field the API did not send.
  expect(storage).not.toHaveBeenCalled();
  expect([localStorage.length, sessionStorage.length]).toEqual([0, 0]);
  expect(calls.filter((c) => !c.url.startsWith("/api/bff/"))).toEqual([]);
  expect(calls.filter((c) => /undefined|null/.test(c.url) || /undefined/.test(JSON.stringify(c.body ?? "")))).toEqual([]);
  expect(assign.mock.calls.flat().filter((url) => /undefined|null/.test(String(url)))).toEqual([]);
});

it("/login signs in with a passkey, hands a required second factor to /mfa, and never follows an external next", async () => {
  at("/login", "?realm=acme&next=https://evil.example.com/phish");
  mockApi({ "GET /auth/v1/realms/acme/config": CONFIG, "POST /auth/v1/realms/acme/login/passkey/start": CHALLENGE, "POST /auth/v1/realms/acme/login/passkey/finish": { ...SIGNED_IN, mfa_required: true, available_mfa: ["totp", "recovery_code"] } });
  render(<LoginPage />);
  expect(await screen.findByText(/to Acme Corp/)).toBeTruthy();
  // `start_url` is null until the broker has a route: such an IdP is not offered.
  expect(screen.queryByText(/Continue with/)).toBeNull();
  expect(screen.getByRole("link", { name: "Create an account" }).getAttribute("href")).toBe("/signup?realm=acme");

  type(/Email/, " user@example.com ");
  click("Sign in with a passkey");
  await waitFor(() => expect(assign).toHaveBeenCalledWith("/mfa?next=%2Faccount%2Fsecurity"));
  expect(sentTo("POST", "/auth/v1/realms/acme/login/passkey/start")[0]!.body).toEqual({ email: "user@example.com" });
  expect(credentials.get.mock.calls[0]![0].publicKey).toMatchObject({ rpId: "example.com", extensions: { uvm: true } });
  expect(sentTo("POST", "/auth/v1/realms/acme/login/passkey/finish")[0]!.body).toEqual({ challenge_id: UUID, credential: expect.objectContaining({ id: "cred-1", rawId: "AQID" }) });
});

it("/login offers only IdPs with a safe start_url and uses the URL's realm even if the config omits realm_slug", async () => {
  at("/login", "?realm=acme");
  const idp = (slug: string, protocol: "oidc" | "saml", start_url: string | null) => ({ slug, display_name: slug[0]!.toUpperCase() + slug.slice(1), protocol, start_url });
  const external_idps = [idp("okta", "oidc", "https://sso.example.com/start"), idp("adfs", "saml", "/auth/v1/realms/acme/federation/adfs/start"), idp("evil", "oidc", "javascript:alert(1)"), idp("plain", "oidc", "http://sso.example.com/start"), idp("google", "oidc", null)];
  mockApi({ "GET /auth/v1/realms/acme/config": { display_name: "", signup_mode: "open", external_idps }, "POST /auth/v1/realms/acme/login/passkey/start": CHALLENGE, "POST /auth/v1/realms/acme/login/passkey/finish": SIGNED_IN });
  render(<LoginPage />);
  expect((await screen.findByRole("link", { name: "Continue with Okta" })).getAttribute("href")).toBe("https://sso.example.com/start");
  expect(screen.getByRole("link", { name: "Continue with Adfs" }).getAttribute("href")).toBe("/auth/v1/realms/acme/federation/adfs/start");
  expect(screen.getAllByText(/Continue with/)).toHaveLength(2);
  expect(screen.getByText(/to acme/)).toBeTruthy();
  click("Sign in with a passkey");
  await waitFor(() => expect(assign).toHaveBeenCalledWith("/account/security"));
  expect(calls.map((c) => c.path)).toEqual(["/auth/v1/realms/acme/config", "/auth/v1/realms/acme/login/passkey/start", "/auth/v1/realms/acme/login/passkey/finish"]);
});

it("/login tells a failed passkey sign-in (401 authentication_failed, user_verification_required) from an expired session", async () => {
  at("/login", "?realm=acme&next=%2Fconsent%3Fconsent_id%3Dabcdefgh1234");
  const finish = vi.fn<() => Response>(() => Response.json(SIGNED_IN)).mockImplementationOnce(fail(401, "authentication_failed")).mockImplementationOnce(fail(401, "user_verification_required"));
  mockApi({ "GET /auth/v1/realms/acme/config": { ...CONFIG, signup_mode: "closed" }, "POST /auth/v1/realms/acme/login/passkey/start": CHALLENGE, "POST /auth/v1/realms/acme/login/passkey/finish": finish });
  credentials.get.mockRejectedValueOnce(new DOMException("dismissed", "NotAllowedError"));
  render(<LoginPage />);
  click(await screen.findByText("Sign in with a passkey").then(() => "Sign in with a passkey"));
  expect((await screen.findByRole("alert")).textContent).toBe("The passkey prompt was dismissed or timed out. Try again.");
  expect(screen.queryByRole("link", { name: "Create an account" })).toBeNull();
  expect(sentTo("POST", "/auth/v1/realms/acme/login/passkey/start")[0]!.body).toEqual({});

  click("Sign in with a passkey");
  expect(await screen.findByText("Sign-in failed. This passkey is not registered for this organization.")).toBeTruthy();
  click("Sign in with a passkey");
  expect(await screen.findByText(/must verify you with a PIN, fingerprint or face/)).toBeTruthy();
  expect(assign).not.toHaveBeenCalled();
  click("Sign in with a passkey");
  await waitFor(() => expect(assign).toHaveBeenCalledWith("/consent?consent_id=abcdefgh1234"));

  cleanup();
  calls.length = 0;
  at("/login", `?realm=a${"b".repeat(63)}`); // 64 characters: one more than the API's slug
  render(<LoginPage />);
  expect(await screen.findByLabelText("Organization")).toBeTruthy();
  expect(calls).toEqual([]);
});

it("/signup sends the passkey name as `label` to finish only, and explains 409 email_already_registered at start and finish", async () => {
  at("/signup", "?realm=acme");
  const start = vi.fn<() => Response>(() => Response.json(CHALLENGE)).mockImplementationOnce(fail(409, "email_already_registered"));
  const finish = vi.fn<() => Response>(() => Response.json({ ...SIGNED_IN, display_name: "New User" })).mockImplementationOnce(fail(409, "email_already_registered"));
  mockApi({ "GET /auth/v1/realms/acme/config": { ...CONFIG, signup_mode: "invite_only" }, "POST /auth/v1/realms/acme/signup/start": start, "POST /auth/v1/realms/acme/signup/finish": finish });
  render(<SignupPage />);
  expect(((await screen.findByLabelText("Invite code")) as HTMLInputElement).required).toBe(true);
  type("Invite code", "INV-1");
  type("Email", "new@example.com");
  type(/Passkey name/, "   ");
  click("Create account with a passkey");
  expect((await screen.findByRole("alert")).textContent).toBe("An account with this email already exists. Sign in instead.");
  expect(credentials.create).not.toHaveBeenCalled();

  click("Create account with a passkey");
  await waitFor(() => expect(finish).toHaveBeenCalledTimes(1));
  expect((await screen.findByRole("alert")).textContent).toBe("An account with this email already exists. Sign in instead.");
  expect(assign).not.toHaveBeenCalled();
  // A blank passkey name is left out, not sent as "".
  expect(Object.keys(sentTo("POST", "/auth/v1/realms/acme/signup/finish")[0]!.body as object)).toEqual(["challenge_id", "credential"]);

  type(/Passkey name/, " Work laptop ");
  click("Create account with a passkey");
  await waitFor(() => expect(assign).toHaveBeenCalledWith("/account/security?welcome=1"));
  // `SignupStart` is `deny_unknown_fields`: exactly email, display_name and invite_code.
  expect(sentTo("POST", "/auth/v1/realms/acme/signup/start")[2]!.body).toEqual({ email: "new@example.com", invite_code: "INV-1" });
  expect(sentTo("POST", "/auth/v1/realms/acme/signup/finish")[1]!.body).toEqual({ challenge_id: UUID, credential: expect.objectContaining({ id: "cred-2", response: expect.objectContaining({ attestationObject: "AQID" }) }), label: "Work laptop" });
});

it("/signup shows a clear notice and no form when the realm is closed, and no invite field when it is open", async () => {
  at("/signup", "?realm=acme");
  mockApi({ "GET /auth/v1/realms/acme/config": { ...CONFIG, signup_mode: "closed" } });
  render(<SignupPage />);
  expect(await screen.findByText(/Acme Corp is not accepting new accounts/)).toBeTruthy();
  expect(screen.queryByLabelText("Email")).toBeNull();
  expect(screen.getByRole("link", { name: "Sign in" }).getAttribute("href")).toBe("/login?realm=acme");

  cleanup();
  mockApi({ "GET /auth/v1/realms/acme/config": CONFIG });
  render(<SignupPage />);
  expect(await screen.findByLabelText("Email")).toBeTruthy();
  expect(screen.queryByLabelText("Invite code")).toBeNull();
});

it("/mfa recovers the CSRF token from the 403 mfa_required session answer, then verifies a TOTP or recovery code", async () => {
  at("/mfa", "?next=//evil.example.com/phish");
  const verify = vi.fn<() => Response>(() => Response.json({ authenticated: true, csrf_token: "csrf-2", remaining_recovery_codes: 7 })).mockImplementationOnce(fail(401, "invalid_totp_code")).mockImplementationOnce(fail(429, "totp_locked_out"));
  mockApi({ "GET /account/v1/session": MFA_PENDING, "POST /auth/v1/mfa/verify": verify });
  render(<MfaPage />);
  const input = (await screen.findByLabelText(/6-digit code/)) as HTMLInputElement;
  expect([input.inputMode, input.autocomplete, input.maxLength]).toEqual(["numeric", "one-time-code", 6]);
  expect(disabled("Verify")).toBe(true);

  type(/6-digit code/, "12a34 56");
  expect(input.value).toBe("123456");
  click("Verify");
  expect((await screen.findByRole("alert")).textContent).toBe("That code is not correct. Check your authenticator app and try again.");
  expect(input.value).toBe("");
  expect(assign).not.toHaveBeenCalled();

  type(/6-digit code/, "654321");
  click("Verify");
  expect(await screen.findByText(/Too many incorrect codes/)).toBeTruthy();
  type(/6-digit code/, "111111");
  expect(disabled("Verify")).toBe(true);

  fireEvent.click(screen.getByRole("tab", { name: "Recovery code" }));
  expect(screen.getByRole("tab", { name: "Recovery code" }).getAttribute("aria-selected")).toBe("true");
  expect(screen.queryByRole("alert")).toBeNull();
  type("Recovery code", " aaaa-1111 ");
  click("Verify");
  await waitFor(() => expect(assign).toHaveBeenCalledWith("/account/security"));
  const sent = sentTo("POST", "/auth/v1/mfa/verify");
  expect(sent.map((c) => c.body)).toEqual([{ method: "totp", code: "123456" }, { method: "totp", code: "654321" }, { method: "recovery_code", code: "aaaa-1111" }]);
  expect(sent.map((c) => c.headers.get("x-csrf-token"))).toEqual(["csrf-pending", "csrf-pending", "csrf-pending"]);
});

it("/mfa offers only the available factors, skips itself for a signed-in session, and sends a signed-out visitor to /login", async () => {
  at("/mfa", "?next=%2Fconsent%3Fconsent_id%3Dabcdefgh1234");
  mockApi({ "GET /account/v1/session": () => Response.json({ error: "mfa_required", csrf_token: "csrf-pending", available_mfa: ["recovery_code"] }, { status: 403 }), "POST /auth/v1/mfa/verify": fail(401, "invalid_recovery_code") });
  render(<MfaPage />);
  expect(await screen.findByLabelText("Recovery code", { selector: "input" })).toBeTruthy();
  expect(screen.getAllByRole("tab").map((tab) => tab.textContent)).toEqual(["Recovery code"]);
  type("Recovery code", "zzzz-9999");
  click("Verify");
  expect((await screen.findByRole("alert")).textContent).toBe("That recovery code is not valid or has already been used.");
  expect(assign).not.toHaveBeenCalled();

  cleanup();
  mockApi({ "GET /account/v1/session": SESSION });
  render(<MfaPage />);
  await waitFor(() => expect(assign).toHaveBeenCalledWith("/consent?consent_id=abcdefgh1234"));
  expect(screen.queryByRole("tab")).toBeNull();

  cleanup();
  assign.mockReset();
  mockApi({ "GET /account/v1/session": fail(401, "unauthenticated") });
  render(<MfaPage />);
  await waitFor(() => expect(assign).toHaveBeenCalledWith("/login?next=%2Fmfa%3Fnext%3D%252Fconsent%253Fconsent_id%253Dabcdefgh1234"));
});

it("/consent lists requested_scopes (string[]), posts with the CSRF token of its own answer, and follows redirect_uri", async () => {
  at("/consent", "?consent_id=c1");
  const consent = { client_id: "billing", client_name: "Billing App", requested_scopes: ["openid", "invoices:read"], consent_id: "c1", csrf_token: "csrf-consent" };
  const decided = (decision: string, redirect_uri: string) => ({ decision, granted_scopes: decision === "approve" ? consent.requested_scopes : [], redirect_uri });
  mockApi({ "GET /auth/v1/consent/c1": consent, "POST /auth/v1/consent/c1": decided("approve", "https://billing.example.com/cb?code=c1&state=s1") });
  render(<ConsentPage />);
  expect(await screen.findByRole("heading", { name: "Authorize Billing App" })).toBeTruthy();
  expect(screen.getByText("Confirm your identity").parentElement!.textContent).toContain("openid");
  expect(screen.getByText("invoices:read")).toBeTruthy();
  click("Approve");
  await waitFor(() => expect(assign).toHaveBeenCalledWith("https://billing.example.com/cb?code=c1&state=s1"));
  const post = sentTo("POST", "/auth/v1/consent/c1")[0]!;
  expect([post.body, post.headers.get("x-csrf-token")]).toEqual([{ decision: "approve" }, "csrf-consent"]);
  expect(calls.map((c) => `${c.method} ${c.path}`)).toEqual(["GET /auth/v1/consent/c1", "POST /auth/v1/consent/c1"]);

  // A malformed scope list is not rendered, and a redirect that is not http(s) is not followed.
  cleanup();
  calls.length = 0;
  mockApi({ "GET /auth/v1/consent/c1": { ...consent, requested_scopes: "openid" }, "POST /auth/v1/consent/c1": decided("deny", "javascript:alert(1)") });
  render(<ConsentPage />);
  click(await screen.findByText("Deny").then(() => "Deny"));
  expect(await screen.findByText(/return to Billing App/)).toBeTruthy();
  expect(sentTo("POST", "/auth/v1/consent/c1")[0]!.headers.get("x-csrf-token")).toBe("csrf-consent");
  expect(sentTo("POST", "/auth/v1/consent/c1")[0]!.body).toEqual({ decision: "deny" });
  expect(assign).toHaveBeenCalledTimes(1);
});

it("/consent explains 409 consent_not_pending, routes 401 to /login and 403 mfa_required to /mfa, and validates the id", async () => {
  at("/consent", "?consent_id=c1");
  const consent = { client_id: "billing", client_name: "Billing App", requested_scopes: ["openid"], consent_id: "c1", csrf_token: "t" };
  mockApi({ "GET /auth/v1/consent/c1": consent, "POST /auth/v1/consent/c1": fail(409, "consent_not_pending") });
  render(<ConsentPage />);
  click(await screen.findByText("Approve").then(() => "Approve"));
  expect((await screen.findByRole("alert")).textContent).toContain("already answered");

  cleanup();
  mockApi({ "GET /auth/v1/consent/c1": fail(401, "unauthenticated") });
  render(<ConsentPage />);
  await waitFor(() => expect(assign).toHaveBeenLastCalledWith("/login?next=%2Fconsent%3Fconsent_id%3Dc1"));

  cleanup();
  mockApi({ "GET /auth/v1/consent/c1": fail(403, "mfa_required") }); // only GET /account/v1/session adds the token
  render(<ConsentPage />);
  await waitFor(() => expect(assign).toHaveBeenLastCalledWith("/mfa?next=%2Fconsent%3Fconsent_id%3Dc1"));

  for (const bad of ["../../admin", "a".repeat(129), ""]) {
    cleanup();
    calls.length = 0;
    at("/consent", `?consent_id=${bad}`);
    render(<ConsentPage />);
    expect(screen.getByRole("alert").textContent).toContain("invalid or incomplete");
    expect(calls).toEqual([]);
  }
});

const ACCOUNT = { "GET /account/v1/session": SESSION, "GET /account/v1/security": SECURITY };
const card = (name: string) => within(screen.getByRole("region", { name }));

it("/account/security shows the header and five sections from the API's DTO, and guards the last passkey", async () => {
  at("/account/security", "?welcome=1");
  mockApi({ ...ACCOUNT, "DELETE /account/v1/passkeys/cred_0000002": fail(409, "last_passkey_forbidden"), "POST /account/v1/passkeys/register/start": CHALLENGE, "POST /account/v1/passkeys/register/finish": { credential_id: "AQID", label: "Phone" }, "POST /account/v1/logout": () => new Response(null, { status: 204 }) });
  render(<AccountPortal />);
  expect(await screen.findByText("user@example.com", { selector: "span" })).toBeTruthy();
  expect(await screen.findByText(/Your account is ready/)).toBeTruthy();
  // The header comes from the session; the cards load after it.
  expect(await screen.findByRole("region", { name: "Passkeys" })).toBeTruthy();
  for (const name of ["Passkeys", "Two-factor authentication", "Recovery codes", "Connected accounts", "Active sessions"]) expect(screen.getByRole("region", { name })).toBeTruthy();
  expect(card("Passkeys").getByText("Work laptop").textContent).toContain("Synced");
  expect(card("Passkeys").getByText(/Added 2026-11-01 09:30 UTC · Last used Never/, { selector: "li:first-child p" })).toBeTruthy();
  expect(card("Two-factor authentication").getByText("Not set up")).toBeTruthy();
  expect(card("Recovery codes").getByText("2 remaining")).toBeTruthy();
  expect(card("Connected accounts").getByText("google").parentElement!.textContent).toBe("googleLinked 2026-11-02 00:00 UTC");
  expect(card("Active sessions").getByText(/Chrome on macOS/).textContent).toContain("Current");
  expect(card("Active sessions").getAllByRole("button", { name: /^Revoke session/ })).toHaveLength(1);

  click("Remove passkey Passkey"); // an unlabelled passkey still has a name on screen
  click("Remove", within(screen.getByRole("dialog")));
  expect((await screen.findByRole("alert")).textContent).toBe("You cannot remove your only passkey. Add another passkey first.");
  expect(sentTo("DELETE", "/account/v1/passkeys/cred_0000002")[0]!.headers.get("x-csrf-token")).toBe("csrf-1");
  click("Cancel");

  click("Add passkey");
  type(/Passkey name/, " Phone ");
  click("Continue");
  await waitFor(() => expect(sentTo("POST", "/account/v1/passkeys/register/finish")).toHaveLength(1));
  expect(sentTo("POST", "/account/v1/passkeys/register/start")[0]!.body).toEqual({});
  expect(sentTo("POST", "/account/v1/passkeys/register/finish")[0]!.body).toEqual({ challenge_id: UUID, credential: expect.objectContaining({ id: "cred-2" }), label: "Phone" });
  await waitFor(() => expect(sentTo("GET", "/account/v1/security")).toHaveLength(2));

  click("Add passkey");
  click("Continue"); // a blank name is left out, not sent as ""
  await waitFor(() => expect(sentTo("POST", "/account/v1/passkeys/register/finish")).toHaveLength(2));
  expect(Object.keys(sentTo("POST", "/account/v1/passkeys/register/finish")[1]!.body as object)).toEqual(["challenge_id", "credential"]);

  click("Sign out");
  await waitFor(() => expect(assign).toHaveBeenCalledWith("/login?realm=acme"));
});

it("/account/security copes with a profile-less subject and a single passkey", async () => {
  at("/account/security");
  mockApi({ "GET /account/v1/session": { ...SESSION, email: null, display_name: null }, "GET /account/v1/security": { ...SECURITY, email: null, display_name: null, passkeys: [passkey("AQ", "Work laptop")], sessions: [session(UUID, true, null)] } });
  render(<AccountPortal />);
  expect(await screen.findByText("Signed in")).toBeTruthy();
  // The header comes from the session; the cards load after it.
  expect(((await screen.findByRole("button", { name: "Remove passkey Work laptop" })) as HTMLButtonElement).disabled).toBe(true);
  expect(screen.getByText(/Your only passkey cannot be removed/)).toBeTruthy();
  expect(screen.queryByText("Synced")).toBeNull();
  expect(card("Active sessions").getByText(/Unknown device/)).toBeTruthy();
  expect(disabled("Sign out all other devices")).toBe(true);
});

it("TOTP enrollment renders an inline SVG QR from secret_base32 and clears the secret on confirm and on close", async () => {
  at("/account/security");
  const enrollment = { secret_base32: SECRET, otpauth_uri: `otpauth://totp/Acme%20Corp:user%40example.com?secret=${SECRET}&issuer=Acme%20Corp`, digits: 6, period_seconds: 30 };
  const confirm = vi.fn<() => Response>(() => Response.json({ enrolled: true })).mockImplementationOnce(fail(401, "invalid_totp_code"));
  mockApi({ ...ACCOUNT, "POST /account/v1/totp/enroll/start": enrollment, "POST /account/v1/totp/enroll/confirm": confirm });
  const view = render(<AccountPortal />);
  click(await screen.findByText("Set up").then(() => "Set up"));

  const qr = await screen.findByRole("img", { name: "QR code for your authenticator app" });
  expect(qr.tagName).toBe("svg");
  expect(qr.querySelector("path")!.getAttribute("d")).toMatch(/^M4 4h7v1h-7z/);
  expect(view.container.ownerDocument.querySelector("img, image, canvas, iframe")).toBeNull();
  expect(document.body.innerHTML).not.toContain(SECRET);
  click(/Show setup key/);
  expect(screen.getByText(SECRET)).toBeTruthy();

  // 401 invalid_totp_code is a wrong code, not a lost session: no redirect.
  type("Verification code", "000000");
  click("Verify and enable");
  expect((await screen.findByRole("alert")).textContent).toContain("That code is not correct");
  expect(assign).not.toHaveBeenCalled();
  type("Verification code", "123456");
  click("Verify and enable");
  await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
  expect(document.body.innerHTML).not.toContain(SECRET);
  expect(sentTo("POST", "/account/v1/totp/enroll/confirm")[1]!.body).toEqual({ code: "123456" });

  click("Set up");
  click(/Show setup key/, within(await screen.findByRole("dialog")));
  expect(screen.getByText(SECRET)).toBeTruthy();
  click("Cancel");
  expect(document.body.innerHTML).not.toContain(SECRET);
  click("Set up");
  expect((await screen.findByRole("button", { name: /Show setup key/ })).getAttribute("aria-expanded")).toBe("false");
});

it("TOTP status follows enrolled, pending_enrollment and configured, and explains 403 step_up_required", async () => {
  at("/account/security");
  const withTotp = (over: object) => ({ ...ACCOUNT, "GET /account/v1/security": { ...SECURITY, totp: totp(over) } });
  mockApi({ ...withTotp({ enrolled: true, enabled_at: "2026-12-10T08:00:00Z", last_used_at: "2026-12-20T09:15:00Z" }), "POST /account/v1/totp/disable": vi.fn<() => Response>(() => Response.json({ enrolled: false })).mockImplementationOnce(fail(403, "step_up_required")) });
  render(<AccountPortal />);
  expect(await screen.findByText("Enabled")).toBeTruthy();
  expect(screen.getByText("Enabled 2026-12-10 08:00 UTC · Last used 2026-12-20 09:15 UTC")).toBeTruthy();
  click("Disable two-factor authentication");
  click("Disable", within(screen.getByRole("dialog")));
  expect((await screen.findByRole("alert")).textContent).toContain("sign in again with your passkey");
  click("Disable", within(screen.getByRole("dialog")));
  await waitFor(() => expect(sentTo("POST", "/account/v1/totp/disable")).toHaveLength(2));

  cleanup();
  mockApi(withTotp({ pending_enrollment: true }));
  render(<AccountPortal />);
  expect(await screen.findByText("Setup not finished")).toBeTruthy();
  expect(disabled("Set up")).toBe(false);

  cleanup();
  calls.length = 0;
  mockApi(withTotp({ configured: false }));
  render(<AccountPortal />);
  expect(await screen.findByText(/not available for this organization yet/)).toBeTruthy();
  expect(disabled("Set up")).toBe(true);
  click("Set up");
  expect(sentTo("POST", "/account/v1/totp/enroll/start")).toEqual([]);
});

it("recovery codes are shown once, need the saved confirmation, and leave no trace after closing", async () => {
  at("/account/security");
  const writeText = vi.fn<Clipboard["writeText"]>(async () => {});
  Object.defineProperty(navigator, "clipboard", { configurable: true, value: { writeText } });
  mockApi({ ...ACCOUNT, "POST /account/v1/recovery-codes/regenerate": { count: CODES.length, codes: CODES, generated_at: "2026-12-27T00:00:00Z" } });
  render(<AccountPortal />);
  click(await screen.findByText("Regenerate").then(() => "Regenerate recovery codes"));
  click("Regenerate", within(screen.getByRole("dialog")));

  const list = await screen.findByRole("list", { name: "Recovery codes" });
  expect(within(list).getAllByRole("listitem").map((li) => li.textContent)).toEqual(CODES);
  expect(disabled("Done")).toBe(true);
  fireEvent.keyDown(window, { key: "Escape" });
  expect(screen.getByText(CODES[0]!)).toBeTruthy();
  click("Copy all");
  expect(writeText).toHaveBeenCalledWith(CODES.join("\n"));
  expect(await screen.findByRole("button", { name: "Copied" })).toBeTruthy();

  fireEvent.click(screen.getByLabelText("I have saved these codes"));
  expect(disabled("Done")).toBe(false);
  click("Done");
  expect(screen.queryByRole("dialog")).toBeNull();
  for (const code of CODES) expect(document.body.innerHTML).not.toContain(code);
  await waitFor(() => expect(sentTo("GET", "/account/v1/security")).toHaveLength(2));
});

it("sessions and external accounts can be revoked and unlinked; 401 goes to /login and 403 mfa_required to /mfa", async () => {
  at("/account/security");
  mockApi({ ...ACCOUNT, [`DELETE /account/v1/sessions/${OTHER}`]: () => new Response(null, { status: 204 }), "POST /account/v1/sessions/revoke-others": { revoked_count: 1 }, [`DELETE /account/v1/external-accounts/${UUID}`]: fail(409, "last_auth_method_forbidden") });
  render(<AccountPortal />);
  click(await screen.findByText("Revoke").then(() => "Revoke session Safari on iOS"));
  click("Revoke", within(screen.getByRole("dialog")));
  await waitFor(() => expect(sentTo("DELETE", `/account/v1/sessions/${OTHER}`)).toHaveLength(1));
  expect(sentTo("DELETE", `/account/v1/sessions/${OTHER}`)[0]!.body).toBeUndefined();
  await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());

  click("Sign out all other devices");
  click("Sign out all other devices", within(screen.getByRole("dialog")));
  await waitFor(() => expect(sentTo("POST", "/account/v1/sessions/revoke-others")).toHaveLength(1));
  await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());

  click("Unlink google");
  click("Unlink", within(screen.getByRole("dialog")));
  expect((await screen.findByRole("alert")).textContent).toBe("This is your only way to sign in. Add a passkey before unlinking it.");

  cleanup();
  at("/account/security", "?welcome=1");
  mockApi({ "GET /account/v1/session": fail(401, "unauthenticated") });
  render(<AccountPortal />);
  await waitFor(() => expect(assign).toHaveBeenCalledWith("/login?next=%2Faccount%2Fsecurity%3Fwelcome%3D1"));
  expect(screen.queryByRole("region")).toBeNull();

  cleanup();
  mockApi({ "GET /account/v1/session": MFA_PENDING });
  render(<AccountPortal />);
  await waitFor(() => expect(assign).toHaveBeenLastCalledWith("/mfa?next=%2Faccount%2Fsecurity%3Fwelcome%3D1"));
});
