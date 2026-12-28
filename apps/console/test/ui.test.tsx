// @vitest-environment jsdom
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import type { ReactNode } from "react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import LoginPage from "@/app/login/page";
import { Invites, Organizations } from "@/components/access";
import { Approvals } from "@/components/approvals";
import { AuditTriage } from "@/components/audit";
import { Dashboard } from "@/components/dashboard";
import { NhiPanel } from "@/components/realm";
import { ConsoleShell, SessionContext } from "@/components/session";
import { ApiError, describeError } from "@/lib/api";
import type { SessionStart } from "@/lib/types";
import { fromBase64Url, toBase64Url } from "@/lib/webauthn";

const UUID = "0b9c1c1e-6f0a-4d7e-9a53-1f2e3d4c5b6a";
const SUB = "018f3c1e-6f0a-7d7e-9a53-1f2e3d4c5b6a";
const SESSION = { sub: SUB, realm: "acme", permissions: ["admin:approve"], auth_time: 1893456000, uv_verified_at: 1893456000, expires_at: 1893484800, csrf_token: "csrf-1" };
const page = (items: unknown[], next_cursor: string | null = null) => ({ items, limit: 50, next_cursor });
const realm = (realm_id: string, kind: string) => ({ realm_id, kind, mfa_policy: "passkey_required", session_idle_sec: 900, allow_self_recovery: false, impersonation_max_sec: 600, created_at: "2026-11-01T00:00:00Z" });
const STATUS = { status: "degraded", database_ready: false, uptime_sec: 7260, version: "1.4.0", revision: "53b7a1c", realm: "acme", active_realm_count: 1, nhi_registry: { enabled: true, count: 3 }, resource_servers: { enabled: false, count: 0 } };
const SHA = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";

type Reply = unknown | (() => Response);
const calls: { method: string; path: string; headers: Headers; body: unknown }[] = [];
const assign = vi.fn();

/** Routes BFF calls by "METHOD /path"; anything unlisted answers 404. */
function mockApi(routes: Record<string, Reply>) {
  vi.stubGlobal("fetch", async (url: string, init: RequestInit = {}) => {
    const path = url.replace("/api/admin", "");
    const method = init.method ?? "GET";
    calls.push({ method, path, headers: new Headers(init.headers), body: init.body ? JSON.parse(String(init.body)) : undefined });
    const reply = routes[`${method} ${path}`];
    if (reply === undefined) return Response.json({ error: "not_found" }, { status: 404 });
    return typeof reply === "function" ? (reply as () => Response)() : Response.json(reply);
  });
}

const fail = (status: number, error = "error") => () => Response.json({ error }, { status });
const inSession = (ui: ReactNode) => render(<SessionContext.Provider value={SESSION}>{ui}</SessionContext.Provider>);
const posts = () => calls.filter((c) => c.method === "POST");

beforeEach(() => {
  calls.length = 0;
  assign.mockReset();
  vi.stubGlobal("location", { assign });
});
afterEach(cleanup);

it("dashboard shows health, realms, resource-server summary, and the pending approvals banner", async () => {
  mockApi({
    "GET /status": STATUS,
    "GET /realms": page([realm("acme", "workforce_admin"), realm("lab", "ecosystem")]),
    "GET /realms/acme/resource-servers": { enabled: true, count: 2, items: [{ resource_id: "api://billing", allowed_audiences: ["api://billing"] }, { resource_id: "api://ledger", allowed_audiences: ["api://ledger"] }], secret_digest: "DO-NOT-RENDER" },
    "GET /realms/acme/policy-requests": page([{ id: "a", status: "pending" }, { id: "b", status: "pending" }, { id: "c", status: "executed" }]),
    "GET /realms/lab/resource-servers": fail(403),
    "GET /realms/lab/policy-requests": page([]),
  });
  render(<Dashboard />);

  expect(await screen.findByText("Health: degraded")).toBeTruthy();
  expect(screen.getByText("Database not ready")).toBeTruthy();
  expect(screen.getByText("v1.4.0 (53b7a1c)")).toBeTruthy();
  expect(screen.getByText("Uptime").parentElement!.textContent).toBe("Uptime2h 1m");
  expect(screen.getByText("NHI key registry").parentElement!.textContent).toContain("3 loaded");
  expect(screen.getByText("Resource servers", { selector: "dt" }).parentElement!.textContent).toContain("disabled");
  const banner = (await screen.findByText(/awaiting approval/)).closest("div")!;
  expect(banner.textContent).toContain("2 policy requests are awaiting approval in acme");
  expect(within(banner).getByRole("link", { name: "acme" }).getAttribute("href")).toBe("/realms/acme/approvals");

  const acme = screen.getByText("workforce_admin").closest("tr")!;
  expect(acme.textContent).toContain("passkey_requiredidle 15 min");
  expect(acme.textContent).toContain("2 registered");
  expect(acme.textContent).toContain("api://billing, api://ledger");
  expect(acme.textContent).toContain("2 pending");
  expect(screen.getByText("ecosystem").closest("tr")!.textContent).toContain("Forbidden—None");
  expect(document.body.textContent).not.toContain("DO-NOT-RENDER");
});

it("dashboard renders empty, forbidden, and retryable error states", async () => {
  const realms = vi.fn<() => Response>(fail(500)).mockImplementationOnce(fail(500));
  mockApi({ "GET /status": fail(403), "GET /realms": realms });
  render(<Dashboard />);

  expect(await screen.findByText(/Forbidden\. Your admin role/)).toBeTruthy();
  expect(await screen.findByText("The service is unavailable (500). Try again shortly.")).toBeTruthy();
  expect(screen.queryByText(/awaiting approval/)).toBeNull();

  realms.mockImplementation(() => Response.json(page([])));
  fireEvent.click(screen.getByRole("button", { name: "Retry" }));
  expect(await screen.findByText("No realms are configured.")).toBeTruthy();
});

it("dashboard shows auxiliary fetch failures per realm and redirects to /login when one returns 401", async () => {
  const realms = page([realm("acme", "workforce_admin")]);
  mockApi({ "GET /status": fail(503), "GET /realms": realms, "GET /realms/acme/resource-servers": fail(503), "GET /realms/acme/policy-requests": fail(403) });
  const view = render(<Dashboard />);
  const row = (await screen.findByText("workforce_admin")).closest("tr")!;
  expect(row.textContent).toContain("Unavailable (503)");
  expect(row.textContent).toContain("Forbidden");
  expect((await screen.findByText(/Pending approvals could not be loaded for acme/)).closest("[role=alert]")).toBeTruthy();
  expect(screen.getByText("The service is unavailable (503). Try again shortly.")).toBeTruthy();
  expect(assign).not.toHaveBeenCalled();

  view.unmount();
  vi.stubGlobal("fetch", async (url: string) => (url.endsWith("/realms") ? Response.json(realms) : Promise.reject(new TypeError("offline"))));
  render(<Dashboard />);
  expect((await screen.findByText("workforce_admin")).closest("tr")!.textContent).toContain("Network error");

  cleanup();
  mockApi({ "GET /status": fail(503), "GET /realms": realms, "GET /realms/acme/resource-servers": fail(401), "GET /realms/acme/policy-requests": page([]) });
  render(<Dashboard />);
  await waitFor(() => expect(assign).toHaveBeenCalledWith("/login"));
  expect(screen.queryByText("workforce_admin")).toBeNull();
});

it("shell shows the session badge, signs out with the CSRF token, and redirects to /login on 401", async () => {
  mockApi({ "GET /session": SESSION, "POST /session/logout": {} });
  render(<ConsoleShell>content</ConsoleShell>);
  expect((await screen.findByText(SUB)).title).toBe("Session expires 2030-01-01 08:00 UTC");
  expect(screen.getByText("admin:approve")).toBeTruthy();
  expect(within(screen.getByRole("banner")).getByRole("button", { name: "Setup guide" })).toBeTruthy();

  fireEvent.click(screen.getByRole("button", { name: "Sign out" }));
  await waitFor(() => expect(assign).toHaveBeenCalledWith("/login"));
  expect(posts()[0]).toMatchObject({ path: "/session/logout" });
  expect(posts()[0]!.headers.get("x-csrf-token")).toBe("csrf-1");

  cleanup();
  assign.mockReset();
  mockApi({ "GET /session": fail(401, "unauthenticated") });
  render(<ConsoleShell>secret content</ConsoleShell>);
  await waitFor(() => expect(assign).toHaveBeenCalledWith("/login"));
  expect(screen.queryByText("secret content")).toBeNull();
  expect(screen.getByRole("status").textContent).toBe("Loading…");
});

it("network failures surface as an error, not a blank page", async () => {
  vi.stubGlobal("fetch", async () => Promise.reject(new TypeError("fetch failed")));
  inSession(<AuditTriage realm="acme" />);
  expect(await screen.findByText("Network error. The console could not be reached.")).toBeTruthy();
});

const nhi = (nhi_id: string, name: string, status: string, last_used_at: string | null) => ({ nhi_id, name, kind: "m2m_client", status, owner_subject_id: SUB, allowed_scopes: ["deploy:write"], allowed_audiences: ["api://deploy"], expires_at: "2027-06-01T00:00:00Z", last_used_at, revoked_at: null, created_at: "2026-11-01T00:00:00Z" });
const NHI = { ...page([nhi(UUID, "ci-deployer", "active", "2026-12-01T10:30:00Z"), nhi("11111111-2222-4333-8444-555555555555", "old-bot", "revoked", null)]), source: "database" };
const REVOKED = { nhi_id: UUID, realm_id: "acme", status: "revoked", revoked_at: "2026-12-27T00:00:00Z", already_revoked: false };

it("NHI revoke requires explicit confirmation and sends the CSRF token to the exact principal", async () => {
  mockApi({ "GET /realms/acme/nhi": NHI, [`POST /realms/acme/nhi/${UUID}/revoke`]: REVOKED });
  inSession(<NhiPanel realm="acme" />);

  expect(await screen.findByText("ci-deployer")).toBeTruthy();
  expect(screen.getByText("2026-12-01 10:30 UTC")).toBeTruthy();
  expect(screen.getAllByRole("button", { name: "Revoke" })).toHaveLength(1); // revoked principals have no action

  fireEvent.click(screen.getByRole("button", { name: "Revoke" }));
  const dialog = screen.getByRole("dialog");
  expect(dialog.textContent).toContain("ci-deployer");
  expect(dialog.textContent).toContain(UUID);
  expect(posts()).toHaveLength(0);

  fireEvent.click(within(dialog).getByRole("button", { name: "Cancel" }));
  expect(screen.queryByRole("dialog")).toBeNull();
  expect(posts()).toHaveLength(0);

  fireEvent.click(screen.getByRole("button", { name: "Revoke" }));
  fireEvent.click(screen.getByRole("button", { name: "Revoke now" }));
  await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
  expect(posts()).toHaveLength(1);
  expect(posts()[0]!.path).toBe(`/realms/acme/nhi/${UUID}/revoke`);
  expect(posts()[0]!.headers.get("x-csrf-token")).toBe("csrf-1");
  await waitFor(() => expect(calls.filter((c) => c.path === "/realms/acme/nhi")).toHaveLength(2)); // list reloaded
});

it.each([
  ["step_up_required", /needs a recent passkey verification/],
  ["csrf_mismatch", /Session token is stale/],
  ["forbidden", /do not have permission/],
])("NHI revoke keeps the dialog open and explains a 403 %s", async (code, message) => {
  mockApi({ "GET /realms/acme/nhi": NHI, [`POST /realms/acme/nhi/${UUID}/revoke`]: fail(403, code) });
  inSession(<NhiPanel realm="acme" />);
  fireEvent.click(await screen.findByRole("button", { name: "Revoke" }));
  fireEvent.click(screen.getByRole("button", { name: "Revoke now" }));
  expect((await within(screen.getByRole("dialog")).findByRole("alert")).textContent).toMatch(message);
});

it("audit triage lists anomalies, counts, and pseudonymized events with the truncation indicator", async () => {
  const triage = {
    realm_id: "acme",
    since: "2026-12-01T00:00:00Z",
    until: "2026-12-02T00:00:00Z",
    budget: { max_window_days: 7, max_scan_rows: 1000, max_response_bytes: 65536, statement_timeout_ms: 3000 },
    scanned_rows: 1000,
    truncated: false,
    anomalies_truncated: true,
    counts: [{ action: "token.refresh", outcome: "deny", count: 412 }],
    anomalies: [{ signal: "deny_burst", on: "sub_7f3a", count: 412 }],
    events: [{ event_id: 9, created_at: "2026-12-01T23:59:00Z", action: "admin.session.start", outcome: "allow", auth_method: "passkey", subject_pseudonym: "sub_01bc", actor_pseudonym: null }],
  };
  mockApi({ "GET /realms/acme/audit/triage": triage });
  const view = inSession(<AuditTriage realm="acme" />);

  expect((await screen.findByText("deny_burst")).closest("tr")!.textContent).toBe("deny_burstsub_7f3a412");
  expect(screen.getByText("token.refresh").closest("tr")!.textContent).toBe("counttoken.refresh deny412");
  expect(screen.getByText("admin.session.start").closest("tr")!.textContent).toBe("2026-12-01 23:59 UTCadmin.session.startallowpasskeysub_01bc—");
  expect(screen.getByText(/1000 of at most\s+1000 events scanned/)).toBeTruthy();
  expect(screen.getByText(/Results are truncated/)).toBeTruthy();

  view.unmount();
  mockApi({ "GET /realms/acme/audit/triage": { ...triage, anomalies_truncated: false, scanned_rows: 0, counts: [], anomalies: [], events: [] } });
  inSession(<AuditTriage realm="acme" />);
  expect(await screen.findByText("No audit events in the current window.")).toBeTruthy();
  expect(screen.queryByText(/Results are truncated/)).toBeNull();
});

it("policy approval binds expected_diff_sha256 to the digest on screen and says who applies it", async () => {
  const request = { id: UUID, status: "pending", diff_sha256: SHA, requester_subject_id: "22222222-2222-4222-8222-222222222222", approval_count: 1, required_approvals: 2, created_at: "2026-12-01T00:00:00Z", expires_at: "2026-12-03T00:00:00Z" };
  const others = [{ ...request, id: "own", requester_subject_id: SUB }, { ...request, id: "done", status: "executed", required_approvals: null }];
  mockApi({
    "GET /realms/acme/policy-requests": page([request, ...others], "done"),
    "GET /realms/acme/policy-requests?cursor=done": page([]),
    [`POST /realms/acme/policy-requests/${UUID}/approve`]: fail(409, "diff_mismatch"),
  });
  inSession(<Approvals realm="acme" />);

  const notice = screen.getByText(/toward quorum only/).textContent!;
  expect(notice).toMatch(/never applies them\. An approved change is applied through the admin API, on a server with RUSTSSO_ADMIN_POLICY_APPLY_ENABLED=true\./);
  expect(notice).toMatch(/Where that is off, .* as SQL: .* no apply command\. Break-glass is a separate offline CLI procedure that reactivates an account and invalidates its sessions\./);
  const row = (await screen.findByText(UUID)).closest("tr")!;
  expect(screen.getAllByRole("button", { name: "Approve" })).toHaveLength(1); // not one's own, not a settled one
  expect(screen.getByText("own").closest("tr")!.textContent).toContain("Your request");
  expect(screen.getByText("done").closest("tr")!.textContent).toContain("executed");
  expect(screen.getByText("done").closest("tr")!.textContent).toContain("1 of ?");
  expect(row.textContent).toContain(SHA);
  expect(row.textContent).toContain("1 of 2");

  fireEvent.click(within(row).getByRole("button", { name: "Approve" }));
  const dialog = screen.getByRole("dialog");
  expect(dialog.textContent).toContain(SHA);
  expect(posts()).toHaveLength(0);

  fireEvent.click(within(dialog).getByRole("button", { name: "Approve" }));
  expect((await within(dialog).findByRole("alert")).textContent).toMatch(/changed since it was loaded/);
  expect(posts()).toHaveLength(1);
  expect(posts()[0]).toMatchObject({ path: `/realms/acme/policy-requests/${UUID}/approve`, body: { expected_diff_sha256: SHA } });
  expect(posts()[0]!.headers.get("x-csrf-token")).toBe("csrf-1");

  fireEvent.click(within(dialog).getByRole("button", { name: "Cancel" }));
  fireEvent.click(screen.getByRole("button", { name: "Next page" }));
  expect(await screen.findByText("No policy requests exist in this realm.")).toBeTruthy();
  expect(calls.at(-1)!.path).toBe("/realms/acme/policy-requests?cursor=done");
  fireEvent.click(screen.getByRole("button", { name: "First page" }));
  expect(await screen.findByText(UUID)).toBeTruthy();
});

it("login reports an unsupported browser and disables sign-in", () => {
  render(<LoginPage />);
  expect(screen.getByRole("alert").textContent).toContain("does not support passkeys");
  expect(screen.getByRole<HTMLButtonElement>("button", { name: "Sign in with passkey" }).disabled).toBe(true);
});

it("login runs start → navigator.credentials.get → finish and reports a dismissed prompt", async () => {
  // As webauthn-rs 0.6 serializes a discoverable sign-in: no credentials named, UV required, `uvm` asked for.
  const CHALLENGE_ID = "018f3c20-1a2b-7c3d-8e4f-5a6b7c8d9e0f";
  const CHALLENGE = "Zm9vYmFyYmF6cXV4Zm9vYmFyYmF6cXV4Zm9vYmFyYmE";
  const start: SessionStart = {
    challenge_id: CHALLENGE_ID,
    options: { publicKey: { challenge: CHALLENGE, timeout: 300000, rpId: "console.test", allowCredentials: [], userVerification: "required", extensions: { uvm: true } } },
  };
  const userHandle = Uint8Array.from(SUB.replace(/-/g, "").match(/../g)!, (byte) => parseInt(byte, 16)); // the 16 bytes of the subject id
  class FakeCredential {
    id = "cred-1";
    type = "public-key";
    rawId = fromBase64Url("AQID").buffer;
    response = { clientDataJSON: new Uint8Array([1]).buffer, authenticatorData: new Uint8Array([2]).buffer, signature: new Uint8Array([251, 255]).buffer, userHandle: userHandle.buffer };
  }
  vi.stubGlobal("PublicKeyCredential", FakeCredential);
  const get = vi.fn<(options: CredentialRequestOptions) => Promise<unknown>>().mockRejectedValueOnce(new DOMException("dismissed", "NotAllowedError"));
  vi.stubGlobal("navigator", { credentials: { get } });
  mockApi({
    "POST /session/start": start,
    "POST /session/finish": SESSION,
  });
  render(<LoginPage />);

  fireEvent.click(screen.getByRole("button", { name: "Sign in with passkey" }));
  expect((await screen.findByRole("alert")).textContent).toContain("dismissed or timed out");
  expect(assign).not.toHaveBeenCalled();

  get.mockResolvedValueOnce(new FakeCredential());
  fireEvent.click(screen.getByRole("button", { name: "Sign in with passkey" }));
  await waitFor(() => expect(assign).toHaveBeenCalledWith("/"));

  const options = get.mock.calls[1]![0].publicKey!;
  expect(options.userVerification).toBe("required");
  expect(toBase64Url(options.challenge as ArrayBuffer)).toBe(CHALLENGE);
  expect(options).toMatchObject({ rpId: "console.test", timeout: 300000, allowCredentials: [], extensions: { uvm: true } });
  const finish = posts().at(-1)!;
  expect(finish.path).toBe("/session/finish");
  expect(finish.headers.has("x-csrf-token")).toBe(false);
  expect(finish.body).toEqual({
    challenge_id: CHALLENGE_ID,
    credential: { id: "cred-1", rawId: "AQID", type: "public-key", response: { clientDataJSON: "AQ", authenticatorData: "Ag", signature: "-_8", userHandle: "AY88Hm8KfX6aUx8uPUxbag" } },
  });
});

it("creates an invite, shows its code once and stores it nowhere, and revokes after confirmation", async () => {
  const invite = { id: UUID, allowed_email: "new@example.com", max_uses: 1, use_count: 0, expires_at: "2099-01-01T00:00:00Z", revoked_at: null, created_at: "2026-12-01T00:00:00Z" };
  const stored = vi.spyOn(Storage.prototype, "setItem");
  const writeText = vi.fn(async () => {});
  vi.stubGlobal("navigator", { clipboard: { writeText } });
  mockApi({
    "GET /realms/eco/invites": page([invite, { ...invite, id: "spent", use_count: 1 }, { ...invite, id: "gone", revoked_at: "2026-12-02T00:00:00Z" }]),
    "POST /realms/eco/invites": { ...invite, code: "one-time-code" },
    [`DELETE /realms/eco/invites/${UUID}`]: invite,
  });
  inSession(<Invites realm="eco" />);
  expect((await screen.findByText("spent")).closest("tr")!.textContent).toContain("used");
  expect(screen.getByText("gone").closest("tr")!.textContent).toContain("revoked");

  fireEvent.change(screen.getByLabelText("Email (optional)"), { target: { value: "new@example.com" } });
  fireEvent.submit(screen.getByRole("button", { name: "Create invite" }).closest("form")!);
  const dialog = await screen.findByRole("dialog");
  expect(within(dialog).getByText("one-time-code")).toBeTruthy();
  expect(posts()[0]!.body).toEqual({ allowed_email: "new@example.com", max_uses: 1, ttl_secs: 604_800 });
  expect(posts()[0]!.headers.get("x-csrf-token")).toBe("csrf-1");
  fireEvent.click(within(dialog).getByRole("button", { name: "Copy code" }));
  await waitFor(() => expect(writeText).toHaveBeenCalledWith("one-time-code"));
  fireEvent.click(within(dialog).getByRole("button", { name: "Done" }));
  expect(document.body.innerHTML).not.toContain("one-time-code");
  expect(stored).not.toHaveBeenCalled();

  fireEvent.click(screen.getByRole("button", { name: "Revoke" }));
  expect(calls.some((c) => c.method === "DELETE")).toBe(false);
  fireEvent.click(screen.getByRole("button", { name: "Revoke now" }));
  await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
  expect(calls.find((c) => c.method === "DELETE")!.headers.get("x-csrf-token")).toBe("csrf-1");
});

it("takes no invites for the operators' own realm, and leads to those of an ecosystem realm", () => {
  mockApi({});
  inSession(<Invites realm="acme" />);
  expect(screen.getByRole("status").textContent).toContain("takes no invites");
  expect(screen.queryByRole("button", { name: "Create invite" })).toBeNull();
  expect(calls).toEqual([]);
  const id = screen.getByLabelText("Ecosystem realm ID");
  const links = () => within(id.closest("section")!).queryAllByRole("link").map((link) => link.getAttribute("href"));
  for (const typed of ["", "../acme", "Eco", "eco/x"]) {
    fireEvent.change(id, { target: { value: typed } });
    expect(links()).toEqual([]);
  }
  fireEvent.change(id, { target: { value: " eco " } });
  expect(links()).toEqual(["/realms/eco/invites", "/realms/eco/organizations"]);
});

it("shows the sections the server refuses for another realm in the operator's own only", () => {
  mockApi({});
  const sections = () => within(screen.getByRole("navigation", { name: "Realm sections" })).getAllByRole("link").map((link) => link.textContent);
  const { unmount } = inSession(<Organizations realm="acme" />);
  expect(sections()).toEqual(["Overview", "Audit triage", "Approvals", "Invites", "Organizations"]);
  unmount();
  inSession(<Organizations realm="eco" />);
  expect(sections()).toEqual(["Invites", "Organizations"]);
});

it("takes the slugs and names of organizations that the database takes", () => {
  const sql = readFileSync(join(process.cwd(), "../../migrations/0007_v12_v13_enterprise.sql"), "utf8");
  const table = /CREATE TABLE organizations \(([^;]*)\);/.exec(sql)![1]!;
  const slug = new RegExp(/slug ~ '([^']+)'/.exec(table)![1]!);
  const longest = Number(/char_length\(display_name\) <= (\d+)/.exec(table)![1]);
  mockApi({});
  inSession(<Organizations realm="acme" />);
  const takes = (label: string, value: string) => {
    const input = screen.getByLabelText<HTMLInputElement>(label);
    fireEvent.change(input, { target: { value } });
    return input.checkValidity();
  };
  const slugs = ["a", "0", "9-lives", "a--", "a".repeat(63), "", "-a", "a_b", "A", "a b", "é", "a".repeat(64)];
  for (const value of slugs) expect(takes("Slug", value), value).toBe(slug.test(value));
  // Characters, not UTF-16 units: one of these takes two. No control characters, as in the admin API.
  const names = [
    ["A\u2028B", true], ["A\u2029B", true], ["A\tB", false], ["A\u007fB", false], ["A\u0085B", false], ["\tNorth\t", true],
    // Trimmed as `str::trim()` does it: U+0085 is White_Space, U+FEFF is not, so it counts.
    ["\u0085North\u0085", true], ["\u0085", false], [`\u0085${"n".repeat(longest)}\u0085`, true], [`\uFEFF${"n".repeat(longest - 1)}`, true], [`\uFEFF${"n".repeat(longest)}`, false],
    ["N", true], [" North Ltd ", true], ["북", true], ["😀".repeat(longest), true], ["", false], ["   ", false], ["n".repeat(longest + 1), false], ["😀".repeat(longest + 1), false],
  ] as const;
  for (const [value, valid] of names) expect(takes("Name", value), JSON.stringify(value)).toBe(valid);
});

it("lists and creates organizations, and explains a taken slug", async () => {
  const organization = { id: UUID, slug: "north", display_name: "North Ltd", status: "active", created_at: "2026-12-01T00:00:00Z" };
  mockApi({ "GET /realms/acme/organizations": page([organization]), "POST /realms/acme/organizations": fail(409, "slug_taken") });
  inSession(<Organizations realm="acme" />);
  expect((await screen.findByText("North Ltd")).closest("tr")!.textContent).toContain("active");
  fireEvent.change(screen.getByLabelText("Slug"), { target: { value: "north" } });
  fireEvent.change(screen.getByLabelText("Name"), { target: { value: " North " } });
  fireEvent.submit(screen.getByRole("button", { name: "Create organization" }).closest("form")!);
  expect(await screen.findByText("An organization with this slug already exists.")).toBeTruthy();
  expect(posts()[0]!.body).toEqual({ slug: "north", display_name: "North" });
});

it("sends organization names trimmed as the admin API trims them, and none that is then too long", async () => {
  mockApi({ "GET /realms/acme/organizations": page([]), "POST /realms/acme/organizations": fail(409, "slug_taken") });
  inSession(<Organizations realm="acme" />);
  const submit = async (name: string) => {
    fireEvent.change(screen.getByLabelText("Slug"), { target: { value: "north" } });
    fireEvent.change(screen.getByLabelText("Name"), { target: { value: name } });
    fireEvent.click(await screen.findByRole("button", { name: "Create organization" })); // a click validates, `fireEvent.submit` does not
  };
  await submit(`\uFEFF${"n".repeat(200)}`);
  expect(posts()).toHaveLength(0);
  for (const [typed, sent] of [["\u0085North\u0085", "North"], ["\u3000\u2028North\u00a0", "North"], ["\uFEFFNorth", "\uFEFFNorth"]] as const) {
    calls.length = 0;
    await submit(typed);
    await waitFor(() => expect(posts().map((c) => c.body)).toEqual([{ slug: "north", display_name: sent }]));
  }
});

it("login links to the first-operator setup", () => {
  render(<LoginPage />);
  expect(screen.getByRole("link", { name: "Enroll first operator Passkey" }).getAttribute("href")).toBe("/bootstrap");
});

it("explains a rate limit, unless the error has a message of its own", async () => {
  mockApi({ "GET /realms/acme/organizations": fail(429, "rate_limited") });
  inSession(<Organizations realm="acme" />);
  expect(await screen.findByText("Too many attempts. Wait a moment and try again.")).toBeTruthy();
  expect(describeError(new ApiError(429, "temporarily_unavailable"))).toMatch(/database is busy/);
});
