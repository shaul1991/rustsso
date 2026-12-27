// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { SessionContext } from "@/components/session";
import { changedFields, ClientSetup, RealmSetup } from "@/components/setup";
import type { AppConfig, ClientView, RealmConfig, RealmView, SetupStatus } from "@/lib/types";

const SESSION = { sub: "018f3c1e-6f0a-7d7e-9a53-1f2e3d4c5b6a", realm: "admin", permissions: ["admin:*"], auth_time: 1893456000, uv_verified_at: 1893456000, expires_at: 1893484800, csrf_token: "csrf-secret-1" };
const SHA = "c6cf42ce381dea5a33853a7ec3b16ca4e302906ae6fc473e798d659590c480b6";
const ISSUER = "https://auth.example.com/realms/shop";
const DISCOVERY = `${ISSUER}/.well-known/openid-configuration`;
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
const CLIENT: ClientView = {
  realm_id: "shop", client_id: "shop-web", source: "applied", assumed_fields: [], config: CLIENT_CONFIG, config_sha256: SHA,
  file: { path: "apps/shop-web.yaml", content: CLIENT_YAML }, served: true, issuer: ISSUER, discovery_url: DISCOVERY,
  token_endpoint_auth_method: "none", updated_at: "2026-12-01T00:00:00Z",
};
const REALM_CONFIG: RealmConfig = { schema_version: 1, realm_id: "shop", kind: "ecosystem", mfa_policy: "required_passkey", session_idle_sec: 1800, prevent_email_merge: true, allow_self_recovery: false, impersonation_max_sec: 600, sms_daily_cap: 0 };
// Not what a serializer here would write: only the server's text may be shown.
const REALM_YAML = "schema_version:   1   # exactly as sent\nrealm_id: 'shop'\n";
const REALM: RealmView = { realm_id: "shop", source: "applied", assumed_fields: [], config: REALM_CONFIG, config_sha256: SHA, file: { path: "realms/shop.yaml", content: REALM_YAML }, served: true, issuer: ISSUER, discovery_url: DISCOVERY };
const SETUP: SetupStatus = {
  direct_setup_enabled: true, can_manage_realms: true, can_manage_clients: true, public_base_url: "https://auth.example.com", portal_enabled: true, dpop_supported: false,
  realms: [{ realm_id: "shop", served: true, client_count: 1 }], realms_truncated: false,
};
const READINESS = { realm_served: true, client_registered: true, redirect_uri_count: 2, portal_enabled: true, last_code_issued_at: "2026-12-27T10:00:00Z", last_token_issued_at: null, window_hours: 24, login_verified: false };
const ok = (path: string, content: string) => ({ valid: true, files: [{ path, content }], violations: [] });

type Reply = unknown | (() => Response);
const calls: { method: string; path: string; csrf: string | null; body: { config?: unknown; client?: AppConfig; realm?: RealmConfig } }[] = [];
const writeText = vi.fn(async (text: string) => void text);
const fail = (status: number, error: string, detail = {}) => () => Response.json({ error, ...detail }, { status });

function mockApi(routes: Record<string, Reply>) {
  vi.stubGlobal("fetch", async (url: string, init: RequestInit = {}) => {
    const key = `${init.method} ${url.replace("/api/admin", "")}`;
    calls.push({ method: init.method!, path: url.replace("/api/admin", ""), csrf: new Headers(init.headers).get("x-csrf-token"), body: init.body ? JSON.parse(String(init.body)) : {} });
    const reply = routes[key];
    if (reply === undefined) return fail(404, "not_found")();
    return typeof reply === "function" ? (reply as () => Response)() : Response.json(reply);
  });
}
const show = (ui: React.ReactNode) => render(<SessionContext.Provider value={SESSION}>{ui}</SessionContext.Provider>);
const type = (label: string | RegExp, value: string) => fireEvent.change(screen.getByLabelText(label), { target: { value } });
const click = (name: string | RegExp) => fireEvent.click(screen.getByRole("button", { name }));
const preview = async () => {
  fireEvent.submit(screen.getByRole("button", { name: "Preview YAML" }).closest("form")!);
  return screen.findByRole("region", { name: "Preview" });
};
const yaml = (scope: HTMLElement = document.body) => [...scope.querySelectorAll('section[aria-label="YAML"] pre')].map((pre) => pre.textContent);
const sent = (method: string) => calls.filter((c) => c.method === method && c.path !== "/setup/preview");
const field = (label: string | RegExp) => screen.getByLabelText<HTMLInputElement>(label);

beforeEach(() => {
  calls.length = 0;
  writeText.mockClear();
  vi.stubGlobal("location", { assign: vi.fn() });
  vi.stubGlobal("navigator", { clipboard: { writeText } });
});
afterEach(cleanup);

it("creates a client: preview, confirmation, save, Git warning, and the integration kit", async () => {
  mockApi({
    "GET /setup": SETUP,
    "POST /setup/preview": ok("apps/shop-web.yaml", CLIENT_YAML),
    "POST /realms/shop/clients": { ...CLIENT, result: "created", snapshot_id: "s" },
    "GET /realms/shop/clients/shop-web/readiness": READINESS,
  });
  show(<ClientSetup realm="shop" />);
  await screen.findByLabelText(/^Client ID/);
  type(/^Client ID/, "shop-web");
  type(/^Redirect URIs/, "http://localhost:3000/auth/callback\nhttps://shop.example.com/auth/callback\n");
  type(/^Allowed scopes/, "openid  shop:orders:read openid");
  const region = await preview();
  expect(yaml(region)).toEqual([CLIENT_YAML]);
  expect(calls.at(-1)).toMatchObject({ path: "/setup/preview", csrf: SESSION.csrf_token, body: { client: CLIENT_CONFIG } });
  expect(calls.at(-1)!.body).toEqual({ client: CLIENT_CONFIG });

  click("Create client…");
  const dialog = screen.getByRole("dialog");
  expect(dialog.textContent).toContain("Create client shop-web?");
  expect(sent("POST")).toHaveLength(0);
  fireEvent.click(within(dialog).getByRole("button", { name: "Create client" }));

  expect((await screen.findByText(/Commit this YAML to Git/)).textContent).toMatch(/^Saved\. .*apps\/shop-web\.yaml.*the next plan will try to delete this resource\.$/);
  expect(document.activeElement?.textContent).toMatch(/^Saved\./);
  expect(screen.queryByRole("dialog")).toBeNull();
  expect(sent("POST")).toEqual([{ method: "POST", path: "/realms/shop/clients", csrf: SESSION.csrf_token, body: { config: CLIENT_CONFIG } }]);

  // The kit, each part with its own copy button.
  for (const [button, text] of [
    ["Copy Issuer", ISSUER],
    ["Copy Discovery URL", DISCOVERY],
    ["Copy Client ID", "shop-web"],
    ["Copy Environment variables", `OIDC_ISSUER=${ISSUER}\nOIDC_CLIENT_ID=shop-web\nOIDC_REDIRECT_URI=http://localhost:3000/auth/callback`],
    ["Copy YAML", CLIENT_YAML],
  ] as const) {
    writeText.mockClear();
    click(button);
    await waitFor(() => expect(writeText).toHaveBeenCalledWith(text));
  }
  writeText.mockClear();
  click("Copy AI prompt");
  await waitFor(() => expect(writeText).toHaveBeenCalledOnce());
  const prompt = writeText.mock.calls[0]![0];
  expect(prompt).toContain(CLIENT_YAML);
  expect(prompt).not.toContain(SESSION.sub);
  expect(prompt).not.toContain(SESSION.csrf_token);
  expect(document.body.textContent).toContain("This client uses no secret. PKCE S256 protects the code.");
  expect(document.body.textContent).toContain("DPoP: not supported by this server");
  expect(screen.queryByLabelText(/secret/i)).toBeNull();
  expect(await screen.findByText("Not confirmed yet")).toBeTruthy();
});

it("shows the SPA constraint and never sends the app type", async () => {
  mockApi({ "GET /setup": SETUP, "POST /setup/preview": ok("apps/a.yaml", "x: 1\n") });
  show(<ClientSetup realm="shop" />);
  await screen.findByLabelText(/^App type/);
  expect(document.body.textContent).not.toContain("CORS");
  type(/^App type/, "spa");
  expect(document.body.textContent).toMatch(/sends no CORS headers.*app's own origin/);
  await preview();
  expect(JSON.stringify(calls.at(-1)!.body)).not.toMatch(/spa|app_type/);
});

it("edits a client: keeps the whole document, locks what is GitOps only, and sends the fingerprint it read", async () => {
  const oidc = { ...CLIENT_CONFIG.oidc, token_exchange: { enabled: true, allowed_target_audiences: ["api:other"], require_actor_claim: true }, pairwise_sector: "sector.example", consent_required: false };
  const config: AppConfig = { ...CLIENT_CONFIG, tier: "third_party_untrusted", auth_methods: ["b2b_oidc:acme", "passkey"], verification_requirements: { KR: { min_age: 14, require_claims_on_actions: { pay: ["kr_ci"] } } }, authz: { delegated_admin_enabled: true, cache_ttl_sec: 5, authoritative_actions: ["x"] }, oidc };
  const saved = { ...CLIENT, config, config_sha256: "f".repeat(64), result: "updated", snapshot_id: "s" };
  mockApi({
    "GET /setup": SETUP,
    "GET /realms/shop/clients/shop-web/config": { ...CLIENT, config },
    "GET /realms/shop/clients/shop-web/readiness": READINESS,
    "POST /setup/preview": ok("apps/shop-web.yaml", CLIENT_YAML),
    "PUT /realms/shop/clients/shop-web/config": saved,
  });
  show(<ClientSetup realm="shop" client="shop-web" />);
  await screen.findByRole("button", { name: "Preview YAML" });
  for (const label of [/^Client ID/, /^Audience/, "tier", "oidc.token_exchange", "oidc.pairwise_sector", "oidc.consent_required", "authz", "legacy_migration", "verification_requirements"]) {
    expect(field(label).disabled, String(label)).toBe(true);
  }
  expect(field(/^Audience/).closest("label")!.textContent).toContain("Only an approved GitOps change may set this.");
  expect(field("tier").value).toBe("third_party_untrusted");
  expect(field("b2b_oidc:acme").checked).toBe(true);
  expect(screen.queryByLabelText("password")).toBeNull(); // cannot be added here

  await preview();
  expect(screen.getByRole<HTMLButtonElement>("button", { name: "Save client…" }).disabled).toBe(true); // the same as stored
  type(/^Access token lifetime/, "600");
  expect(screen.queryByRole("region", { name: "Preview" })).toBeNull(); // a stale preview cannot be saved
  await preview();
  click("Save client…");
  expect(screen.getByRole("dialog").textContent).toContain("These fields change: oidc.access_token_ttl_sec.");
  click("Save client");
  await screen.findByText(/Commit this YAML to Git/);
  expect(sent("PUT")[0]!.body).toEqual({ config: { ...config, oidc: { ...oidc, access_token_ttl_sec: 600 } }, expected_config_sha256: SHA });
});

it("keeps the commas of a redirect URI and of a scope when only the token lifetime is edited", async () => {
  const oidc = { ...CLIENT_CONFIG.oidc, redirect_uris: ["https://shop.example.com/cb?ids=1,2", "https://shop.example.com/a,b"], allowed_scopes: ["openid", "orders:read,write"] };
  const config: AppConfig = { ...CLIENT_CONFIG, oidc };
  mockApi({
    "GET /setup": SETUP,
    "GET /realms/shop/clients/shop-web/config": { ...CLIENT, config },
    "GET /realms/shop/clients/shop-web/readiness": READINESS,
    "POST /setup/preview": ok("apps/shop-web.yaml", CLIENT_YAML),
    "PUT /realms/shop/clients/shop-web/config": { ...CLIENT, config, result: "updated", snapshot_id: "s" },
  });
  show(<ClientSetup realm="shop" client="shop-web" />);
  await screen.findByRole("button", { name: "Preview YAML" });
  type(/^Access token lifetime/, "600");
  await preview();
  const wanted = { ...config, oidc: { ...oidc, access_token_ttl_sec: 600 } };
  expect(calls.at(-1)!.body).toEqual({ client: wanted });
  click("Save client…");
  expect(screen.getByRole("dialog").textContent).toContain("These fields change: oidc.access_token_ttl_sec.");
  click("Save client");
  await screen.findByText(/Commit this YAML to Git/);
  expect(sent("PUT")[0]!.body).toEqual({ config: wanted, expected_config_sha256: SHA });
});

it("edits a realm: MFA, recovery and impersonation can be tightened only", async () => {
  mockApi({
    "GET /setup": SETUP,
    "GET /realms/shop/config": REALM,
    "GET /realms/shop/summary": { realm_id: "shop", kind: "ecosystem", counts: {}, clients: [{ client_id: "shop-web", tier: "first_party", allowed_scopes: ["openid"], redirect_uri_count: 2 }], nhis: [] },
    "POST /setup/preview": ok("realms/shop.yaml", "changed: true\n"),
    "PUT /realms/shop/config": { ...REALM, result: "updated", snapshot_id: "s", config_sha256: "e".repeat(64) },
  });
  show(<RealmSetup realm="shop" />);
  await screen.findByRole("button", { name: "Preview YAML" });
  expect(yaml()).toEqual([REALM_YAML]);
  expect(screen.getByRole("link", { name: "Export YAML" }).getAttribute("href")).toBe(`data:application/yaml;charset=utf-8,${encodeURIComponent(REALM_YAML)}`);
  expect((await screen.findByRole("link", { name: "shop-web" })).getAttribute("href")).toBe("/setup/realms/shop/clients/shop-web");
  for (const label of [/^Realm ID/, /^Kind/, /^MFA policy/, /^Self-service recovery/, /^Never merge/]) expect(field(label).disabled, String(label)).toBe(true);
  expect(field(/^MFA policy/).closest("label")!.textContent).toContain("Only an approved GitOps change may set this.");
  expect(field(/^Longest impersonation/).max).toBe("600");

  type(/^Longest impersonation/, "300");
  expect(yaml(await preview())).toEqual(["changed: true\n"]);
  click("Save realm…");
  click("Save realm");
  await screen.findByText(/Commit this YAML to Git/);
  expect(sent("PUT")).toMatchObject([{ path: "/realms/shop/config", body: { config: { ...REALM_CONFIG, impersonation_max_sec: 300 }, expected_config_sha256: SHA } }]);
});

it("creates a realm that is not served yet, and says how to activate it", async () => {
  mockApi({ "GET /setup": SETUP, "POST /setup/preview": ok("realms/new-one.yaml", "a: 1\n"), "POST /realms": { ...REALM, realm_id: "new-one", served: false, result: "created", snapshot_id: "s" } });
  show(<RealmSetup />);
  await screen.findByLabelText(/^Realm ID/);
  type(/^Realm ID/, "new-one");
  await preview();
  click("Create realm…");
  click("Create realm");
  const notice = (await screen.findByText("Not served yet")).closest("[role=status]")!;
  expect(notice.textContent).toMatch(/realm new-one yet, so its discovery URL does not work.*realms\/new-one\.yaml.*signing\.pk8.*mac\.key.*Restart the server/);
  expect(sent("POST")[0]!.body).toEqual({ config: { ...REALM_CONFIG, realm_id: "new-one", mfa_policy: "optional_step_up", impersonation_max_sec: 900 } });
  expect(calls.some((c) => c.path.endsWith("/summary"))).toBe(false); // the server knows no summary of it
});

it("does not present the discovery URL of an unserved client as working, and names assumed fields", async () => {
  mockApi({
    "GET /setup": SETUP,
    "GET /realms/shop/clients/shop-web/config": { ...CLIENT, served: false, source: "unmanaged", assumed_fields: ["oidc.consent_required", "authz"] },
    "GET /realms/shop/clients/shop-web/readiness": { ...READINESS, realm_served: false },
  });
  show(<ClientSetup realm="shop" client="shop-web" />);
  expect(await screen.findByText("Not served yet")).toBeTruthy();
  expect(screen.getByText("Discovery URL (once the realm is served)")).toBeTruthy();
  expect(screen.queryByText("Discovery URL")).toBeNull();
  expect(screen.getByText(/not a copy of an applied document/).textContent).toContain("assumed, not read. Check them before you commit it: oidc.consent_required, authz.");
});

it("with direct setup off, offers the YAML and the AI prompt instead of saving", async () => {
  mockApi({ "GET /setup": { ...SETUP, direct_setup_enabled: false, public_base_url: "https://auth.example.com/" }, "POST /setup/preview": ok("apps/shop-web.yaml", CLIENT_YAML) });
  show(<ClientSetup realm="shop" />);
  expect((await screen.findByText(/Direct setup is turned off/)).textContent).toContain("RUSTSSO_ADMIN_DIRECT_SETUP_ENABLED");
  type(/^Client ID/, "shop-web");
  const region = await preview();
  expect(yaml(region)).toEqual([CLIENT_YAML]);
  expect(within(region).queryByRole("button", { name: /Create|Save/ })).toBeNull();
  expect(within(region).getByRole("link", { name: "Export YAML" }).getAttribute("download")).toBe("shop-web.yaml");
  fireEvent.click(within(region).getByRole("button", { name: "Copy AI prompt" }));
  await waitFor(() => expect(writeText).toHaveBeenCalledOnce());
  expect(writeText.mock.calls[0]![0]).toContain(`- Discovery: ${DISCOVERY}\n- Client ID: shop-web (public client`);
});

it("lists policy violations as text and offers nothing to save", async () => {
  const violation = { rule: "OPA-02", resource: "apps/shop-web", message: 'redirect_uri "<img src=x>" is bad' };
  mockApi({ "GET /setup": SETUP, "POST /setup/preview": { valid: false, files: [], violations: [violation] } });
  show(<ClientSetup realm="shop" />);
  await screen.findByLabelText(/^Client ID/);
  fireEvent.submit(screen.getByRole("button", { name: "Preview YAML" }).closest("form")!);
  expect((await screen.findByText(/OPA-02/)).textContent).toBe('OPA-02 apps/shop-web: redirect_uri "<img src=x>" is bad');
  expect(document.querySelector("img")).toBeNull();
  expect(screen.queryByRole("button", { name: "Create client…" })).toBeNull();
});

it("says why a preview was refused, whatever the status, and takes the one before it away", async () => {
  mockApi({ "GET /setup": SETUP, "POST /setup/preview": ok("apps/a.yaml", "a: 1\n") });
  show(<ClientSetup realm="shop" />);
  await screen.findByLabelText(/^Client ID/);
  for (const [status, code, detail, text] of [
    [422, "invalid_config", { field: "app_id" }, "The server does not accept this value: app_id."],
    [422, "policy_violation", { violations: [{ rule: "OPA-02", resource: "apps/a", message: "no" }] }, "The policy refuses this configuration: OPA-02 apps/a no."],
    [403, "gitops_only_field", { fields: ["tier", "authz"] }, "Only an approved GitOps change may set this: tier, authz."],
    [403, "realm_protected", {}, "This realm is protected."],
    [409, "audience_taken", {}, "This audience is already in use."],
    [409, "config_unreadable", {}, "not a valid document"],
  ] as const) {
    mockApi({ "POST /setup/preview": ok("apps/a.yaml", "a: 1\n") });
    await preview();
    mockApi({ "POST /setup/preview": fail(status, code, detail) });
    fireEvent.submit(screen.getByRole("button", { name: "Preview YAML" }).closest("form")!);
    expect((await screen.findByRole("alert")).textContent, code).toContain(text);
    expect(screen.queryByRole("region", { name: "Preview" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Create client…" })).toBeNull();
  }
});

it("does not take the ID that is the page to create one", async () => {
  mockApi({ "GET /setup": SETUP });
  for (const [ui, label] of [
    [<RealmSetup key="r" />, /^Realm ID/],
    [<ClientSetup key="c" realm="shop" />, /^Client ID/],
  ] as const) {
    show(ui);
    await screen.findByLabelText(label);
    expect(field(label).closest("label")!.textContent).toContain("“new” is reserved");
    for (const [id, valid] of [["new", false], ["new-one", true], ["renew", true]] as const) {
      type(label, id);
      expect(field(label).validity.valid, id).toBe(valid);
    }
    cleanup();
  }
});

it("asks for the EU and US requirements only when the region is given", async () => {
  mockApi({ "GET /setup": SETUP, "POST /setup/preview": ok("apps/a.yaml", "a: 1\n") });
  show(<ClientSetup realm="shop" />);
  await screen.findByLabelText(/^Client ID/);
  expect(screen.queryByLabelText("EU minimum age")).toBeNull();
  type(/^Supported regions/, "KR, EU, US");
  type("EU minimum age", "16");
  type("EU GDPR terms version", "2026-01");
  type("US Terms version", "v2");
  await preview();
  expect(calls.at(-1)!.body.client!.verification_requirements).toEqual({ EU: { min_age: 16, gdpr_terms_version: "2026-01" }, US: { min_age: null, terms_version: "v2" } });
});

it("links to sign-in when the save needs a recent passkey, and keeps nothing in web storage", async () => {
  const stored = vi.spyOn(Storage.prototype, "setItem");
  mockApi({ "GET /setup": SETUP, "POST /setup/preview": ok("apps/a.yaml", "a: 1\n"), "POST /realms/shop/clients": fail(403, "step_up_required") });
  show(<ClientSetup realm="shop" />);
  await screen.findByLabelText(/^Client ID/);
  await preview();
  click("Create client…");
  expect(screen.queryByRole("link", { name: "Sign in again" })).toBeNull();
  click("Create client");
  const link = await screen.findByRole("link", { name: "Sign in again" });
  expect(link.getAttribute("href")).toBe("/login");
  expect(link.closest("p")!.textContent).toContain("you will have to enter it again");
  expect(stored).not.toHaveBeenCalled();
});

it("explains a refused save in the dialog and stays there", async () => {
  mockApi({ "GET /setup": SETUP, "POST /setup/preview": ok("apps/a.yaml", "a: 1\n"), "POST /realms/shop/clients": fail(409, "client_id_taken") });
  show(<ClientSetup realm="shop" />);
  await screen.findByLabelText(/^Client ID/);
  await preview();
  click("Create client…");
  click("Create client");
  expect((await within(screen.getByRole("dialog")).findByRole("alert")).textContent).toContain("already in use");
});

it("draws no form for a workforce_admin realm", async () => {
  mockApi({ "GET /setup": SETUP, "GET /realms/admin/config": fail(403, "realm_protected"), "GET /realms/admin/clients/x/config": fail(403, "realm_protected") });
  for (const [ui, text] of [
    [<RealmSetup key="r" realm="admin" />, /This realm is protected/],
    [<ClientSetup key="c" realm="admin" client="x" />, /This realm is protected/],
    [<ClientSetup key="n" realm="admin" />, /not an ecosystem realm/],
  ] as const) {
    show(ui);
    expect(await screen.findByText(text)).toBeTruthy();
    expect(screen.queryAllByRole("button")).toEqual([]);
    expect(screen.queryByRole("link", { name: /Create/ })).toBeNull();
    cleanup();
  }
});

it("without the permission, or on a server without /setup, explains instead of showing a form", async () => {
  mockApi({ "GET /setup": { ...SETUP, can_manage_realms: false, can_manage_clients: false } });
  show(<RealmSetup />);
  expect(await screen.findByText("admin:realms:manage")).toBeTruthy();
  cleanup();
  show(<ClientSetup realm="shop" />);
  expect(await screen.findByText("admin:clients:manage")).toBeTruthy();
  cleanup();
  mockApi({});
  for (const ui of [<RealmSetup key="n" />, <RealmSetup key="r" realm="shop" />, <ClientSetup key="c" realm="shop" client="a" />]) {
    show(ui);
    expect(await screen.findByText(/does not have direct setup yet/)).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Preview YAML" })).toBeNull();
    cleanup();
  }
});

it("names changed fields by path, and does not count the order of a set", () => {
  const oidc = { ...CLIENT_CONFIG.oidc, allowed_scopes: ["shop:orders:read", "openid"], redirect_uris: [] };
  expect(changedFields(CLIENT_CONFIG, { ...CLIENT_CONFIG, auth_methods: ["google", "passkey"], oidc })).toEqual(["auth_methods", "oidc.redirect_uris"]);
});
