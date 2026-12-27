// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { Dashboard } from "@/components/dashboard";
import type { NhiKind, Overview, RealmSummary } from "@/lib/types";

const NONE = { subjects: 0, clients: 0, active_nhis: 0, open_invites: 0, organizations: 0 };
const CHECKLIST = {
  operator_passkey_enrolled: true,
  recovery_or_totp_ready: false,
  application_realm_configured: true,
  oidc_client_registered: false,
  active_invite_exists: false,
  nhi_principal_active: false,
};
const ALL_DONE = Object.fromEntries(Object.keys(CHECKLIST).map((key) => [key, true])) as Overview["checklist"];
const OVERVIEW: Overview = {
  operator_realm: "admin",
  admin_rp_id: "sso.example.test",
  checklist: CHECKLIST,
  realms: [
    { realm_id: "admin", kind: "workforce_admin", ...NONE, subjects: 1 },
    { realm_id: "ecosystem", kind: "ecosystem", subjects: 12, clients: 1, active_nhis: 1, open_invites: 3, organizations: 4 },
  ],
};
const nhi = (nhi_id: string, kind: NhiKind, expires_at: string, revoked: boolean) => ({ nhi_id, kind, owner_subject: "o", audiences: ["api:example"], scopes: ["read"], expires_at, revoked });
const ECOSYSTEM: RealmSummary = {
  realm_id: "ecosystem",
  kind: "ecosystem",
  counts: { subjects: 12, clients: 1, active_nhis: 1, open_invites: 3, organizations: 4 },
  clients: [{ client_id: "web-app", tier: "first_party", allowed_scopes: ["openid", "orders:read"], redirect_uri_count: 2 }],
  nhis: [nhi("live", "ai_agent", "2999-01-01T00:00:00Z", false), nhi("gone", "m2m_client", "2999-01-01T00:00:00Z", true), nhi("old", "workload_oidc", "2020-01-01T00:00:00Z", false)],
};
const ADMIN: RealmSummary = { realm_id: "admin", kind: "workforce_admin", counts: { ...NONE, subjects: 1 }, clients: [], nhis: [] };

const calls: string[] = [];
const assign = vi.fn();
const fail = (status: number) => () => Response.json({ error: "error" }, { status });

/** Answers `GET` paths of the BFF; an unlisted one is a 404, as on a server that does not have it. */
function show(routes: Record<string, unknown>) {
  vi.stubGlobal("fetch", async (url: string) => {
    const path = url.replace("/api/admin", "");
    calls.push(path);
    const reply = path in routes ? routes[path] : path === "/realms" ? { items: [], limit: 50, next_cursor: null } : undefined;
    if (reply === undefined) return fail(404)();
    return typeof reply === "function" ? reply() : Response.json(reply);
  });
  return render(<Dashboard />);
}
const step = async (label: string) => (await screen.findByText(label)).closest("li")!;
const href = (scope: HTMLElement, name: string) => within(scope).getByRole("link", { name }).getAttribute("href");

beforeEach(() => {
  calls.length = 0;
  assign.mockReset();
  vi.stubGlobal("location", { assign });
});
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

it("checklist counts what is done and says how to do the rest", async () => {
  show({ "/overview": OVERVIEW, "/realms/ecosystem/summary": ECOSYSTEM });
  expect(await screen.findByText("2 / 6 complete")).toBeTruthy();
  expect(within(screen.getByRole("list", { name: "Setup items" })).getAllByRole("listitem")).toHaveLength(6);

  const passkey = await step("Operator passkey enrolled");
  expect(passkey.textContent).toMatch(/^Done.*sso\.example\.test/);
  expect(href(passkey, "Passkeys")).toBe("/security");
  const recovery = await step("Operator backup factor ready");
  expect(recovery.textContent).toMatch(/^To do.*RUSTSSO_TOTP_ENCRYPTION_KEY.*second passkey/);
  expect(recovery.textContent).not.toMatch(/recovery code/i); // the operator realm answers 403 to them
  expect(href(recovery, "TOTP and passkeys")).toBe("/security");
  expect((await step("Application realm configured")).textContent).toBe("DoneApplication realm configuredecosystem");
  const client = await step("OIDC client registered");
  expect(client.textContent).toMatch(/^To do.*apps\/\*\.yaml.*rustsso plan <config-dir>/);
  expect(href(client, "Create client")).toBe("/setup/realms/ecosystem/clients/new");
  expect(document.body.textContent).not.toContain("console cannot create one");
  expect(screen.getByRole("button", { name: "Guide / 재설명" })).toBeTruthy(); // does nothing here, without the console shell
  fireEvent.click(screen.getByRole("button", { name: "Guide / 재설명" }));
  expect(screen.queryByRole("complementary")).toBeNull();
  expect(href(await step("Signup invite created"), "Invites")).toBe("/realms/ecosystem/invites");
  expect((await step("Non-human identity active")).textContent).toMatch(
    /^To do.*nhi_principals as step 4 of docs\/quickstart\.md shows.*nhi-keys\.json.*Applying nhi\/\*\.yaml does not create the row/,
  );
});

it("a ready backup factor is not called TOTP, since an old recovery code is enough", async () => {
  // All the server says of an operator with a recovery code and no TOTP.
  const checklist = { ...CHECKLIST, recovery_or_totp_ready: true };
  show({ "/overview": { ...OVERVIEW, checklist }, "/realms/ecosystem/summary": ECOSYSTEM });
  expect((await step("Operator backup factor ready")).textContent).toBe(
    "DoneOperator backup factor readyYour account has an active TOTP or an unused recovery code.TOTP and passkeys",
  );
  expect(screen.queryByText(/TOTP enrolled/)).toBeNull();
});

it("checklist folds away once all six are done", async () => {
  show({ "/overview": { ...OVERVIEW, checklist: ALL_DONE }, "/realms/ecosystem/summary": ECOSYSTEM });
  expect(await screen.findByText("6 / 6 complete")).toBeTruthy();
  const details = screen.getByText(/Setup is complete/).closest("details")!;
  expect(details.open).toBe(false);
  expect(within(details).getAllByText("Done")).toHaveLength(6);
  expect(within(details).queryByText("To do")).toBeNull();
  expect(details.textContent).not.toMatch(/Declare one|No invite is open/);
});

it("without an application realm, explains how to add one and offers no invite link", async () => {
  const checklist = { ...CHECKLIST, application_realm_configured: false };
  show({ "/overview": { ...OVERVIEW, checklist, realms: OVERVIEW.realms.slice(0, 1) }, "/realms/admin/summary": ADMIN });
  const application = await step("Application realm configured");
  expect(application.textContent).toMatch(/^To do.*realms\/<realm>\.yaml.*kind: ecosystem/);
  expect(href(application, "Create realm")).toBe("/setup/realms/new");
  expect(within(await step("OIDC client registered")).queryByRole("link")).toBeNull(); // no realm to create it in
  const invite = await step("Signup invite created");
  expect(invite.textContent).toContain("Needs an application realm first.");
  expect(within(invite).queryByRole("link")).toBeNull();
});

it("lists every realm and shows the clients and NHIs of the application realm first", async () => {
  show({ "/overview": OVERVIEW, "/realms/ecosystem/summary": ECOSYSTEM });
  const row = (await screen.findByRole("button", { name: "ecosystem", pressed: true })).closest("tr")!;
  expect([...row.cells].map((cell) => cell.textContent)).toEqual(["ecosystem", "ecosystem", "12", "1", "1", "3", "4"]);
  expect(screen.getByRole("button", { name: "admin", pressed: false })).toBeTruthy();

  const cells = (label: string) => [...screen.getByText(label).closest("tr")!.cells].map((cell) => cell.textContent);
  await screen.findByText("web-app");
  expect(cells("web-app")).toEqual(["web-app", "first_party", "openid orders:read", "2"]);
  expect(cells("live")).toEqual(["live", "ai_agent", "api:example", "read", "2999-01-01 00:00 UTC", "Active"]);
  expect([cells("gone")[1], cells("gone").at(-1)]).toEqual(["m2m_client", "Revoked"]);
  expect([cells("old")[1], cells("old").at(-1)]).toEqual(["workload_oidc", "Expired"]);
  expect(screen.queryByText(/listed here/)).toBeNull();
  const panel = screen.getByText("web-app").closest<HTMLElement>("section:has(h2)")!;
  expect(href(panel, "Organizations")).toBe("/realms/ecosystem/organizations");
  expect(href(panel, "Set up realm")).toBe("/setup/realms/ecosystem");
  expect(href(panel, "Create client")).toBe("/setup/realms/ecosystem/clients/new");
  expect(href(panel, "web-app")).toBe("/setup/realms/ecosystem/clients/web-app");
  expect(within(panel).queryByRole("link", { name: "Open realm" })).toBeNull();
  expect(screen.queryByLabelText("Ecosystem realm ID")).toBeNull(); // the list names them all
});

it("switching realms drops the old rows at once and explains empty tables", async () => {
  let answer!: (res: Response) => void;
  const pending = new Promise<Response>((resolve) => (answer = resolve));
  show({ "/overview": OVERVIEW, "/realms/ecosystem/summary": ECOSYSTEM, "/realms/admin/summary": () => pending });
  await screen.findByText("web-app");
  fireEvent.click(screen.getByRole("button", { name: "admin" }));
  expect(screen.getByRole("button", { name: "admin", pressed: true })).toBeTruthy();
  expect(screen.queryByText("web-app")).toBeNull();

  answer(Response.json(ADMIN));
  const clients = await screen.findByRole("region", { name: "OIDC clients" });
  expect(clients.textContent).toContain("No OIDC clients in this realm. Declare one in apps/*.yaml");
  expect(screen.getByRole("region", { name: "Non-human identities" }).textContent).toContain("No non-human identities in this realm.");
  const open = screen.getByRole("link", { name: "Open realm" });
  expect(open.getAttribute("href")).toBe("/realms/admin");
  expect(within(open.closest("section")!).getAllByRole("link")).toHaveLength(1); // nothing to create or edit in a workforce_admin realm
  expect(calls.filter((path) => path.endsWith("/summary"))).toEqual(["/realms/ecosystem/summary", "/realms/admin/summary"]);
});

it("says so when a realm has more clients than were listed", async () => {
  show({ "/overview": OVERVIEW, "/realms/ecosystem/summary": { ...ECOSYSTEM, counts: { ...ECOSYSTEM.counts, clients: 80 } } });
  expect(await screen.findByText("1 listed here, 80 in the realm.")).toBeTruthy();
});

it("says so when active NHIs are missing from a list that revoked and expired ones fill", async () => {
  show({ "/overview": OVERVIEW, "/realms/ecosystem/summary": { ...ECOSYSTEM, counts: { ...ECOSYSTEM.counts, active_nhis: 3 } } });
  expect(await screen.findByText("1 active listed here, 3 active in the realm.")).toBeTruthy();
});

it("says that a list stopped at its cap, even with no active NHI to miss", async () => {
  const expired = (count: number) => Array.from({ length: count }, (_, i) => nhi(`old-${i}`, "ai_agent", "2020-01-01T00:00:00Z", i % 2 === 0));
  const clients = Array.from({ length: 100 }, (_, i) => ({ ...ECOSYSTEM.clients[0]!, client_id: `web-${i}` }));
  const counts = { ...ECOSYSTEM.counts, clients: 105, active_nhis: 0 };
  show({ "/overview": OVERVIEW, "/realms/ecosystem/summary": { ...ECOSYSTEM, counts, clients, nhis: expired(100) } });
  const region = (name: string) => screen.findByRole("region", { name });
  expect((await region("Non-human identities")).textContent).toContain(
    "0 active listed here, 0 active in the realm. The list stops at 100 rows, so others, revoked and expired ones included, may be missing.",
  );
  expect((await region("OIDC clients")).textContent).toContain("100 listed here, 105 in the realm. The list stops at 100 rows.");

  cleanup();
  show({ "/overview": OVERVIEW, "/realms/ecosystem/summary": { ...ECOSYSTEM, counts: { ...counts, clients: 1 }, nhis: expired(99) } });
  expect((await region("Non-human identities")).textContent).toContain("old-98");
  expect(screen.queryByText(/listed here|stops at/)).toBeNull();
});

it("says so when no realm is configured", async () => {
  show({ "/overview": { ...OVERVIEW, realms: [] }, "/realms": fail(403) });
  expect(await screen.findByText("No realms are configured.")).toBeTruthy();
  expect(calls.some((path) => path.endsWith("/summary"))).toBe(false);
});

it("falls back on an older server without the overview, keeping the rest of the dashboard", async () => {
  show({});
  const notice = await screen.findByText(/does not have the setup overview yet/);
  expect(notice.getAttribute("role")).toBe("status");
  expect(screen.queryByText("Setup checklist")).toBeNull();
  expect(screen.queryByText("All realms")).toBeNull();
  expect(screen.getByText("Service")).toBeTruthy();
  expect(screen.getByLabelText("Ecosystem realm ID")).toBeTruthy();
});

it("shows a failed overview with a retry, and a failed summary without losing the realm list", async () => {
  const overview = vi.fn<() => Response>(fail(503));
  const summary = vi.fn<() => Response>(fail(500));
  show({ "/overview": overview, "/status": fail(403), "/realms/ecosystem/summary": summary });
  expect((await screen.findByText(/unavailable \(503\)/)).closest("[role=alert]")).toBeTruthy();
  expect(screen.getByLabelText("Ecosystem realm ID")).toBeTruthy();

  overview.mockImplementation(() => Response.json(OVERVIEW));
  fireEvent.click(screen.getByRole("button", { name: "Retry" }));
  expect(await screen.findByText(/unavailable \(500\)/)).toBeTruthy();
  expect(screen.getByRole("button", { name: "admin" })).toBeTruthy();

  summary.mockImplementation(() => Response.json(ECOSYSTEM));
  fireEvent.click(screen.getByRole("button", { name: "Retry" }));
  expect(await screen.findByText("web-app")).toBeTruthy();
});

it("sends the operator to sign-in when the overview answers 401", async () => {
  show({ "/overview": fail(401) });
  await waitFor(() => expect(assign).toHaveBeenCalledWith("/login"));
});
