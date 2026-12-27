// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { Dashboard } from "@/components/dashboard";
import { ConsoleShell } from "@/components/session";
import { ClientSetup } from "@/components/setup";
import { guideKey, parseGuide, type GuideRecord } from "@/lib/guide";

const nav = vi.hoisted(() => ({ pathname: "/" }));
vi.mock("next/navigation", () => ({ usePathname: () => nav.pathname }));

const SUB = "018f3c1e-6f0a-7d7e-9a53-1f2e3d4c5b6a";
const OTHER = "22222222-2222-4222-8222-222222222222";
const session = (sub: string) => ({ sub, realm: "admin", permissions: ["admin:*"], auth_time: 1893456000, uv_verified_at: 1893456000, expires_at: 1893484800, csrf_token: "csrf-secret-1" });
const NONE = { subjects: 0, clients: 0, active_nhis: 0, open_invites: 0, organizations: 0 };
const overview = (clients: number) => ({
  operator_realm: "admin",
  admin_rp_id: "sso.example.test",
  checklist: { operator_passkey_enrolled: true, recovery_or_totp_ready: true, application_realm_configured: true, oidc_client_registered: clients > 0, active_invite_exists: false, nhi_principal_active: false },
  realms: [{ realm_id: "admin", kind: "workforce_admin", ...NONE, clients: 1 }, { realm_id: "shop", kind: "ecosystem", ...NONE, clients }],
});
const SETUP = {
  direct_setup_enabled: true, can_manage_realms: true, can_manage_clients: true, public_base_url: "https://auth.example.com", portal_enabled: true, dpop_supported: true,
  realms: [{ realm_id: "fresh", served: false, client_count: 0 }, { realm_id: "shop", served: true, client_count: 1 }], realms_truncated: false,
};
const SUMMARY = { realm_id: "shop", kind: "ecosystem", counts: { ...NONE, clients: 1 }, clients: [{ client_id: "shop-web", tier: "first_party", allowed_scopes: ["openid"], redirect_uri_count: 1 }], nhis: [] };
const YAML = "app_id:   shop-web   # as the server wrote it\n";
const ISSUER = "https://auth.example.com/realms/shop";
const CONFIG = { app_id: "shop-web", realm: "shop", oidc: { audience: "api:shop-web", redirect_uris: ["https://shop.example.com/cb"], allowed_scopes: ["openid"] } };
const CLIENT = { realm_id: "shop", client_id: "shop-web", source: "applied", assumed_fields: [], config: CONFIG, config_sha256: "a".repeat(64), file: { path: "apps/shop-web.yaml", content: YAML }, served: true, issuer: ISSUER, discovery_url: `${ISSUER}/.well-known/openid-configuration`, token_endpoint_auth_method: "none", updated_at: "2026-12-01T00:00:00Z" };
const READINESS = { realm_served: true, client_registered: true, redirect_uri_count: 1, portal_enabled: true, last_code_issued_at: null, last_token_issued_at: null, window_hours: 24, login_verified: false };
const ROUTES = {
  "/overview": overview(0),
  "/realms": { items: [], limit: 50, next_cursor: null },
  "/setup": SETUP,
  "/realms/shop/summary": SUMMARY,
  "/realms/shop/clients/shop-web/config": CLIENT,
  "/realms/shop/clients/shop-web/readiness": READINESS,
};

const calls: string[] = [];
/** Opens a page of the console as `sub`, as a full page load does. */
function visit(sub = SUB, routes: Record<string, unknown> = ROUTES, page: React.ReactNode = <Dashboard />) {
  cleanup();
  vi.stubGlobal("fetch", async (url: string, init: RequestInit = {}) => {
    const path = url.replace("/api/admin", "");
    calls.push(`${init.method} ${path}`);
    const reply = path === "/session" ? session(sub) : routes[path];
    return reply === undefined ? Response.json({ error: "not_found" }, { status: 404 }) : Response.json(reply);
  });
  return render(<ConsoleShell>{page}</ConsoleShell>);
}
const guide = () => screen.queryByRole("complementary", { name: "Setup guide" });
const opened = () => screen.findByRole("complementary", { name: "Setup guide" });
const ready = () => screen.findByText(/complete$/);
const click = (name: string | RegExp, scope: HTMLElement = document.body) => fireEvent.click(within(scope).getByRole("button", { name }));
const current = () => within(guide()!).getAllByRole("button").filter((b) => b.getAttribute("aria-current") === "step").map((b) => b.textContent);
const record = (sub = SUB) => parseGuide(window.localStorage.getItem(guideKey(sub)));
const save = (patch: Partial<GuideRecord>) =>
  window.localStorage.setItem(guideKey(SUB), JSON.stringify({ v: 1, status: "dismissed", step: 1, path: null, app_type: null, realm_id: null, client_id: null, ...patch }));

beforeEach(() => {
  calls.length = 0;
  nav.pathname = "/";
  window.localStorage.clear();
  vi.stubGlobal("location", { assign: vi.fn() });
});
afterEach(cleanup);

it("opens by itself once per operator, on the dashboard only, without taking the focus", async () => {
  nav.pathname = "/security";
  visit();
  await screen.findByRole("button", { name: "Sign out" });
  expect(guide()).toBeNull();
  expect(window.localStorage.length).toBe(0);

  nav.pathname = "/";
  visit();
  const panel = await opened();
  expect(panel.tagName).toBe("ASIDE");
  expect(screen.queryByRole("dialog")).toBeNull();
  expect(document.activeElement).toBe(document.body);
  expect(current()).toEqual(["1. Choose a path"]);
  expect(record()).toMatchObject({ status: "open", step: 1 });

  click("Close guide", panel);
  expect(guide()).toBeNull();
  expect(record()!.status).toBe("dismissed");
  visit();
  await ready();
  expect(guide()).toBeNull(); // closed is closed

  visit(OTHER);
  await opened(); // another operator in the same browser has their own guide
  expect(record(OTHER)!.status).toBe("open");
  expect(record()!.status).toBe("dismissed");
});

it("closes on Escape and returns the focus to the button that opened it", async () => {
  save({});
  visit();
  await ready();
  for (const [scope, id] of [[screen.getAllByRole("banner")[0]!, "guide-header"], [screen.getByRole("main"), "guide-overview"]] as const) {
    const button = within(scope).getByRole("button", { name: "Setup guide" });
    expect(button.id).toBe(id);
    fireEvent.click(button);
    expect(document.activeElement!.textContent).toBe("Step 1 of 5: Choose a path");
    fireEvent.keyDown(document.activeElement!, { key: "Escape" });
    expect(guide()).toBeNull();
    expect(document.activeElement).toBe(button);
  }
  click("Continue setup");
  click("Close guide");
  expect(document.activeElement!.id).toBe("guide-continue");
});

it("leaves Escape to an open dialog", async () => {
  visit();
  await opened();
  const dialog = document.body.appendChild(Object.assign(document.createElement("div"), { role: "dialog" }));
  dialog.setAttribute("role", "dialog");
  fireEvent.keyDown(document.body, { key: "Escape" });
  expect(guide()).toBeTruthy();
  dialog.remove();
});

it("continues where it was closed while there is no client, and replays from step 1", async () => {
  save({ step: 3, path: "console", realm_id: "shop" });
  visit();
  fireEvent.click(await screen.findByRole("button", { name: "Continue setup" }));
  expect(current()).toEqual(["3. OIDC client"]);
  click("Close guide");
  click("Setup guide", screen.getAllByRole("banner")[0]!);
  expect(current()[0]).toContain("1. Choose a path");
  expect(record()).toMatchObject({ step: 1, path: "console", realm_id: "shop" }); // choices stay
  click(/^4\. /);
  click("Setup guide", screen.getByRole("main")); // also while it is open
  expect(current()[0]).toContain("1. Choose a path");
});

it("offers to continue only while something is missing", async () => {
  save({});
  visit(SUB, { ...ROUTES, "/overview": overview(1) });
  await ready();
  expect(screen.queryByRole("button", { name: "Continue setup" })).toBeNull();
  expect(screen.getAllByRole("button", { name: "Setup guide" })).toHaveLength(2);

  save({ status: "completed", step: 5 });
  visit();
  await ready();
  expect(screen.queryByRole("button", { name: "Continue setup" })).toBeNull();

  save({});
  const none = overview(0);
  visit(SUB, { ...ROUTES, "/overview": { ...none, realms: none.realms.slice(0, 1) } }); // the operators' own client does not count
  expect(await screen.findByRole("button", { name: "Continue setup" })).toBeTruthy();
});

it("jumps to any of the five steps", async () => {
  visit();
  const panel = await opened();
  const list = within(panel).getByRole("list", { name: "Guide steps" });
  expect(within(list).getAllByRole("button")).toHaveLength(5);
  for (const step of [5, 2, 4, 3, 1]) {
    click(new RegExp(`^${step}\\. `), list);
    expect(current()).toHaveLength(1);
    expect(current()[0]).toMatch(new RegExp(`^${step}\\.`));
    expect(document.activeElement!.textContent).toContain(`Step ${step} of 5`);
    expect(record()!.step).toBe(step);
  }
});

it("resets its progress in this browser only", async () => {
  window.localStorage.setItem("unrelated", "kept");
  save({ status: "open", step: 4, path: "ai", app_type: "spa", realm_id: "shop", client_id: "shop-web" });
  window.localStorage.setItem(guideKey(OTHER), "kept");
  visit();
  await opened();
  click("Reset progress");
  expect(window.localStorage.getItem(guideKey(SUB))).toBeNull();
  expect([window.localStorage.getItem("unrelated"), window.localStorage.getItem(guideKey(OTHER))]).toEqual(["kept", "kept"]);
  expect(current()).toEqual(["1. Choose a path"]);
  expect(screen.getByRole<HTMLInputElement>("radio", { name: /^AI agent/ }).checked).toBe(false);
  expect(calls.every((call) => call.startsWith("GET "))).toBe(true); // nothing on the server changes
});

it("walks from the realm to a confirmed sign-in, and stores the allowed keys only", async () => {
  visit();
  const panel = await opened();
  fireEvent.click(within(panel).getByRole("radio", { name: /^AI agent/ }));
  expect(panel.textContent).toContain("serves no MCP endpoint");
  click("Next", panel);
  const realms = await within(panel).findAllByRole("radio");
  expect(realms.map((radio) => radio.closest("label")!.textContent)).toEqual(["shopServed", "freshNot served yet"]); // the served one first
  fireEvent.click(realms[1]!);
  expect(panel.textContent).toContain("signing.pk8");
  fireEvent.click(realms[0]!);
  click("Next", panel);
  expect(within(panel).getByRole("link", { name: "Create a client in shop" }).getAttribute("href")).toBe("/setup/realms/shop/clients/new");
  fireEvent.change(within(panel).getByLabelText("What are you connecting?"), { target: { value: "spa" } });
  expect(panel.textContent).toContain("sends no CORS headers");
  expect(panel.textContent).toContain("DPoP is supported by this server");
  fireEvent.change(await within(panel).findByLabelText("Use a client that exists"), { target: { value: "shop-web" } });
  click("Next", panel);
  const kit = await within(panel).findByRole("region", { name: "YAML" });
  expect(kit.querySelector("pre")!.textContent).toBe(YAML);
  expect(within(panel).getByRole("region", { name: "AI prompt" }).textContent).toContain("- App type: spa");
  expect(panel.textContent).not.toMatch(new RegExp(`${SUB}|csrf-secret-1`));
  click("Next", panel);
  expect(await within(panel).findByText("Not confirmed yet")).toBeTruthy();
  expect(panel.textContent).toContain(`curl -fsS '${CLIENT.discovery_url}'`);
  expect(within(panel).getByRole("link", { name: "Create an invite" }).getAttribute("href")).toBe("/realms/shop/invites");
  expect(record()!.status).toBe("open");

  const raw = window.localStorage.getItem(guideKey(SUB))!;
  expect(JSON.parse(raw)).toEqual({ v: 1, status: "open", step: 5, path: "ai", app_type: "spa", realm_id: "shop", client_id: "shop-web" });
  expect(window.localStorage.length).toBe(1);

  visit(SUB, { ...ROUTES, "/realms/shop/clients/shop-web/readiness": { ...READINESS, login_verified: true, last_token_issued_at: "2026-12-27T10:00:00Z" } });
  expect(await screen.findByText("Sign-in confirmed")).toBeTruthy(); // it was open at step 5, and still is after a reload
  await waitFor(() => expect(record()!.status).toBe("completed"));
  click("Finish");
  expect(record()).toMatchObject({ status: "completed", step: 5 });
});

it("follows a client previewed while direct setup is off, without storing it", async () => {
  save({ status: "open", step: 4, path: "console", realm_id: "shop" });
  nav.pathname = "/setup/realms/shop/clients/new";
  const preview = { valid: true, files: [{ path: "apps/shop-web.yaml", content: YAML }], violations: [] };
  visit(SUB, { ...ROUTES, "/setup": { ...SETUP, direct_setup_enabled: false }, "/setup/preview": preview }, <ClientSetup realm="shop" />);
  fireEvent.change(await screen.findByLabelText(/^Client ID/), { target: { value: "shop-web" } });
  fireEvent.submit(screen.getByRole("button", { name: "Preview YAML" }).closest("form")!);
  expect(await within(guide()!).findByText(/From a preview\. This client is not registered/)).toBeTruthy();
  expect(within(guide()!).getByRole("button", { name: /^3\. / }).textContent).toContain("Done");
  expect(record()).toMatchObject({ client_id: null });
});

const VERIFIED = { ...ROUTES, "/realms/shop/clients/shop-web/readiness": { ...READINESS, login_verified: true } };
const step = (n: number) => within(guide()!).getByRole("button", { name: new RegExp(`^${n}\\. `) }).textContent;

it("shows the client previewed last, not the one chosen before it, while direct setup is off", async () => {
  save({ status: "completed", step: 4, path: "console", realm_id: "shop", client_id: "shop-web" });
  nav.pathname = "/setup/realms/shop/clients/new";
  const yaml = "app_id: other-web\n";
  const preview = { valid: true, files: [{ path: "apps/other-web.yaml", content: yaml }], violations: [] };
  visit(SUB, { ...VERIFIED, "/setup": { ...SETUP, direct_setup_enabled: false }, "/setup/preview": preview }, <ClientSetup realm="shop" />);
  fireEvent.click(await screen.findByRole("button", { name: "Setup guide" }));
  click(/^4\. /, guide()!);
  const kit = () => within(guide()!).queryByRole("region", { name: "YAML" })?.querySelector("pre")!.textContent;
  await waitFor(() => expect(kit()).toBe(YAML));
  fireEvent.change(screen.getByLabelText(/^Client ID/), { target: { value: "other-web" } });
  fireEvent.submit(screen.getByRole("button", { name: "Preview YAML" }).closest("form")!);
  await waitFor(() => expect(kit()).toBe(yaml));
  expect(within(guide()!).getByRole("region", { name: "Environment variables" }).textContent).toContain("OIDC_CLIENT_ID=other-web");
  expect(guide()!.textContent).not.toContain("shop-web");
  expect(guide()!.textContent).toContain("From a preview.");
  expect(record()).toMatchObject({ status: "open", realm_id: "shop", client_id: null });
  click(/^5\. /, guide()!);
  expect(guide()!.textContent).toContain("No registered client is chosen");
  expect(step(5)).not.toContain("Done");

  // An edit takes the preview away, and the client before it does not come back.
  fireEvent.change(screen.getByLabelText(/^Client ID/), { target: { value: "other-webs" } });
  click(/^4\. /, guide()!);
  expect(kit()).toBeUndefined();
});

it("shows the previewed values of the chosen client itself, and keeps it chosen", async () => {
  save({ status: "open", step: 4, path: "console", realm_id: "shop", client_id: "shop-web" });
  nav.pathname = "/setup/realms/shop/clients/new";
  const preview = { valid: true, files: [{ path: "apps/shop-web.yaml", content: "edited: true\n" }], violations: [] };
  visit(SUB, { ...ROUTES, "/setup": { ...SETUP, direct_setup_enabled: false }, "/setup/preview": preview }, <ClientSetup realm="shop" />);
  fireEvent.change(await screen.findByLabelText(/^Client ID/), { target: { value: "shop-web" } });
  fireEvent.submit(screen.getByRole("button", { name: "Preview YAML" }).closest("form")!);
  await waitFor(() => expect(within(guide()!).getByRole("region", { name: "YAML" }).querySelector("pre")!.textContent).toBe("edited: true\n"));
  expect(record()).toMatchObject({ client_id: "shop-web" });
});

it("takes the confirmed sign-in back when another realm is chosen", async () => {
  save({ status: "open", step: 5, path: "console", realm_id: "shop", client_id: "shop-web" });
  visit(SUB, VERIFIED);
  await screen.findByText("Sign-in confirmed");
  await waitFor(() => expect(record()!.status).toBe("completed"));
  expect(step(5)).toContain("Done");
  click(/^2\. /, guide()!);
  expect(step(5)).toContain("Done"); // still the same client
  fireEvent.click(await within(guide()!).findByRole("radio", { name: /^fresh/ }));
  expect(step(5)).not.toContain("Done");
  expect(record()).toMatchObject({ status: "open", realm_id: "fresh", client_id: null });
  click(/^5\. /, guide()!);
  expect(within(guide()!).getByText("Not confirmed yet")).toBeTruthy();
  expect(step(5)).not.toContain("Done");
});

it("takes the confirmed sign-in back when another client is chosen, until that one has its own", async () => {
  save({ status: "completed", step: 3, path: "console", realm_id: "shop", client_id: "shop-web" });
  const clients = [...SUMMARY.clients, { ...SUMMARY.clients[0]!, client_id: "other-web" }];
  visit(SUB, {
    ...VERIFIED,
    "/realms/shop/summary": { ...SUMMARY, clients },
    "/realms/shop/clients/other-web/config": { ...CLIENT, client_id: "other-web" },
    "/realms/shop/clients/other-web/readiness": READINESS,
  });
  await ready();
  click("Setup guide", screen.getByRole("main"));
  click(/^5\. /, guide()!);
  await waitFor(() => expect(step(5)).toContain("Done"));
  click(/^3\. /, guide()!);
  fireEvent.change(await within(guide()!).findByLabelText("Use a client that exists"), { target: { value: "other-web" } });
  expect(step(5)).not.toContain("Done");
  click(/^5\. /, guide()!);
  expect(within(guide()!).queryByText("Sign-in confirmed")).toBeNull();
  expect(await within(guide()!).findByText("Not confirmed yet")).toBeTruthy();
  expect(step(5)).not.toContain("Done");
  expect(record()).toMatchObject({ status: "open", client_id: "other-web" });
});

it("does not mark a sign-in from the stored progress alone", async () => {
  // A "completed" that the server does not confirm any more. The panel is open because the operator opened it.
  save({ status: "completed", step: 5, path: "console", realm_id: "shop", client_id: "shop-web" });
  visit();
  await ready();
  click("Setup guide", screen.getByRole("main"));
  click(/^5\. /, guide()!);
  expect(await within(guide()!).findByText("Not confirmed yet")).toBeTruthy();
  expect(step(5)).not.toContain("Done");
});

it("explains the steps on a server without /setup, and offers nothing to create", async () => {
  visit(SUB, { "/overview": overview(0), "/realms": ROUTES["/realms"] });
  const panel = await opened();
  expect(await within(panel).findByText(/does not have direct setup yet/)).toBeTruthy();
  for (const step of [2, 3, 4, 5]) {
    click(new RegExp(`^${step}\\. `), panel);
    expect(within(panel).queryByRole("link", { name: /Create a/ })).toBeNull();
  }
  click(/^3\. /, panel);
  expect(panel.textContent).toContain("apps/*.yaml");
});

describe("storage", () => {
  const valid = { v: 1, status: "open", step: 2, path: "ai", app_type: "web", realm_id: "shop", client_id: "shop-web" };

  it.each([
    "", "{", "null", "[]", '"open"', "7",
    JSON.stringify({ ...valid, v: 2 }),
    JSON.stringify({ ...valid, status: "closed" }),
    JSON.stringify({ ...valid, step: 0 }),
    JSON.stringify({ ...valid, step: 6 }),
    JSON.stringify({ ...valid, step: "2" }),
    JSON.stringify({ ...valid, path: "x" }),
    JSON.stringify({ ...valid, app_type: "desktop" }),
    JSON.stringify({ ...valid, realm_id: "../admin" }),
    JSON.stringify({ ...valid, client_id: "A B" }),
    JSON.stringify({ ...valid, csrf_token: "x" }),
    JSON.stringify({ ...valid, client_id: undefined }),
  ])("takes %j for no record", async (raw) => {
    expect(parseGuide(raw)).toBeNull();
    window.localStorage.setItem(guideKey(SUB), raw);
    visit();
    await opened();
    expect(current()).toEqual(["1. Choose a path"]);
    expect(record()).toMatchObject({ v: 1, status: "open", step: 1 });
  });

  it("reads back a valid record", () => expect(parseGuide(JSON.stringify(valid))).toEqual(valid));

  it("works from memory when web storage is blocked", async () => {
    for (const method of ["getItem", "setItem", "removeItem"] as const) {
      vi.spyOn(Storage.prototype, method).mockImplementation(() => {
        throw new DOMException("blocked", "SecurityError");
      });
    }
    visit("blocked-operator");
    const panel = await opened();
    click(/^3\. /, panel);
    click("Close guide", panel);
    visit("blocked-operator");
    fireEvent.click(await screen.findByRole("button", { name: "Continue setup" })); // closed stays closed
    expect(current()).toEqual(["3. OIDC client"]);
    click("Reset progress");
    expect(current()).toEqual(["1. Choose a path"]);
  });
});
