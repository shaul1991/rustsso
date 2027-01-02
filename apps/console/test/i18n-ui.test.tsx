// @vitest-environment jsdom
import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import type { ReactNode } from "react";
import { hydrateRoot } from "react-dom/client";
import { renderToString } from "react-dom/server";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import BootstrapPage from "@/app/bootstrap/page";
import LoginPage from "@/app/login/page";
import { Organizations } from "@/components/access";
import { Approvals } from "@/components/approvals";
import { Dashboard } from "@/components/dashboard";
import { I18nProvider, LocaleSwitcher, useI18n } from "@/components/i18n";
import { Security } from "@/components/security";
import { ConsoleShell, SessionContext } from "@/components/session";
import { ClientSetup, RealmSetup } from "@/components/setup";
import { LOCALE_COOKIE, LOCALE_STORAGE_KEY, persistLocale, readStoredLocale, type Locale } from "@/lib/i18n";
import { en } from "@/lib/i18n/messages/en";
import { ko } from "@/lib/i18n/messages/ko";

vi.mock("next/navigation", () => ({ usePathname: () => "/" }));

const SESSION = { sub: "018f3c1e-6f0a-7d7e-9a53-1f2e3d4c5b6a", realm: "admin", permissions: ["admin:*"], auth_time: 1893456000, uv_verified_at: 1893456000, expires_at: 1893484800, csrf_token: "csrf-1" };
const NONE = { subjects: 0, clients: 0, active_nhis: 0, open_invites: 0, organizations: 0 };
const ISSUER = "https://auth.example.com/realms/shop";
const YAML = "app_id:   shop-web   # as the server wrote it\n";
const OIDC = { audience: "api:shop-web", redirect_uris: ["https://shop.example.com/cb"], allowed_scopes: ["openid"] };
const ROUTES: Record<string, unknown> = {
  "/session": SESSION,
  "/status": { status: "ok", database_ready: true, uptime_sec: 7260, version: "1.6.1", revision: null, realm: "admin", active_realm_count: 2, nhi_registry: { enabled: true, count: 3 }, resource_servers: { enabled: false, count: 0 } },
  "/realms": { items: [], limit: 50, next_cursor: null },
  "/overview": {
    operator_realm: "admin",
    admin_rp_id: "sso.example.test",
    checklist: { operator_passkey_enrolled: true, recovery_or_totp_ready: false, application_realm_configured: true, oidc_client_registered: false, active_invite_exists: false, nhi_principal_active: false },
    realms: [{ realm_id: "shop", kind: "ecosystem", ...NONE, clients: 101 }],
  },
  "/realms/shop/summary": {
    realm_id: "shop", kind: "ecosystem", counts: { ...NONE, clients: 101 }, nhis: [],
    clients: Array.from({ length: 100 }, (_, i) => ({ client_id: i ? `c${i}` : "shop-web", tier: "first_party", allowed_scopes: ["openid"], redirect_uri_count: 1 })),
  },
  "/setup": {
    direct_setup_enabled: true, can_manage_realms: true, can_manage_clients: true, public_base_url: "https://auth.example.com", portal_enabled: true, dpop_supported: true,
    realms: [{ realm_id: "fresh", served: false, client_count: 0 }, { realm_id: "shop", served: true, client_count: 1 }], realms_truncated: false,
  },
  "/setup/preview": { valid: true, violations: [], files: [{ path: "realms/new-shop.yaml", content: "realm_id: new-shop\n" }] },
  "/realms/shop/clients/shop-web/config": {
    realm_id: "shop", client_id: "shop-web", source: "applied", assumed_fields: [], config: { app_id: "shop-web", realm: "shop", oidc: OIDC }, config_sha256: "a".repeat(64),
    file: { path: "apps/shop-web.yaml", content: YAML }, served: true, issuer: ISSUER, discovery_url: `${ISSUER}/.well-known/openid-configuration`, token_endpoint_auth_method: "none", updated_at: "2026-12-01T00:00:00Z",
  },
  "/realms/shop/clients/shop-web/readiness": { realm_served: true, client_registered: true, redirect_uri_count: 1, portal_enabled: true, last_code_issued_at: null, last_token_issued_at: null, window_hours: 24, login_verified: false },
  "/realms/admin/policy-requests": { items: [], limit: 50, next_cursor: null },
  "/me/security": { passkeys: [], totp: { configured: true, enrolled: false, pending_enrollment: false, enabled_at: null, last_used_at: null, digits: 6, period_seconds: 30 }, recovery_codes: { remaining_count: 0, last_generated_at: null } },
};

const forget = () => {
  document.cookie = `${LOCALE_COOKIE}=; Path=/; Max-Age=0`;
  window.localStorage.clear();
};
beforeEach(() => {
  forget();
  vi.stubGlobal("PublicKeyCredential", class {});
  vi.stubGlobal("fetch", async (url: string) => {
    const reply = ROUTES[url.replace("/api/admin", "")];
    return reply === undefined ? Response.json({ error: "not_found" }, { status: 404 }) : Response.json(reply);
  });
});
afterEach(cleanup);

const show = (ui: ReactNode, initialLocale: Locale = "en") => render(<I18nProvider initialLocale={initialLocale}>{ui}</I18nProvider>);
const signedIn = (ui: ReactNode) => show(<SessionContext.Provider value={SESSION}><LocaleSwitcher />{ui}</SessionContext.Provider>);
const switchTo = (locale: Locale) => fireEvent.change(screen.getByRole("combobox", { name: /^(Language|언어)$/ }), { target: { value: locale } });
const text = () => document.body.textContent!;
/** Each text node on its own, without the code to copy: that is English in every language. */
function pieces() {
  const found: string[] = [];
  const nodes = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
  while (nodes.nextNode()) if (!nodes.currentNode.parentElement!.closest("pre")) found.push(nodes.currentNode.textContent!);
  return found.join("\n");
}

/** English texts long enough to be sentences or labels of their own, and different in Korean. */
const ENGLISH = (Object.keys(en) as (keyof typeof en)[]).filter((key) => en[key].length > 12 && ko[key] !== en[key]).map((key) => en[key].split(/\{\w+\}/).sort((a, b) => b.length - a.length)[0]!.trim()).filter((part) => part.length > 12);

/** Switches to Korean and back. Nothing English of the catalog stays behind, and the way back restores every word. */
function roundTrip(korean: string[]) {
  const before = text();
  switchTo("ko");
  const [after, shown] = [text(), pieces()];
  expect(document.documentElement.lang).toBe("ko");
  for (const part of korean) expect(after).toContain(part);
  expect(ENGLISH.filter((part) => shown.includes(part))).toEqual([]);
  expect(shown).not.toMatch(/\{\w+\}/);
  switchTo("en");
  expect(document.documentElement.lang).toBe("en");
  expect(text()).toBe(before);
}

describe("switches there and back", () => {
  it("on the login page, an error on screen included", async () => {
    show(<LoginPage />);
    fireEvent.click(screen.getByRole("button", { name: "Sign in with passkey" }));
    await screen.findByText(/^Not found/);
    roundTrip(["Passkey로 로그인", "처음 설정하시나요?", "첫 운영자 Passkey 등록", "찾을 수 없습니다."]);
  });

  it("on the bootstrap page, keeping the token that was typed", () => {
    show(<BootstrapPage />);
    const token = screen.getByLabelText<HTMLInputElement>("Bootstrap token");
    fireEvent.change(token, { target: { value: "one-time" } });
    roundTrip(["부트스트랩 토큰", "Passkey 이름(선택)", "rustsso bootstrap-admin 명령을 실행하면 10분 뒤 만료되는"]);
    expect(token.value).toBe("one-time");
    expect(screen.getByLabelText("Bootstrap token")).toBe(token);
  });

  it("on the overview", async () => {
    show(<ConsoleShell><Dashboard /></ConsoleShell>);
    await screen.findByText("2 / 6 complete");
    await screen.findByText(/100 listed here, 101 in the realm\. The list stops at 100 rows\./);
    await screen.findByText("Database ready");
    fireEvent.click(await screen.findByRole("button", { name: "Close guide" }));
    roundTrip([
      "설정 체크리스트", "6개 중 2개 완료", "운영자 백업 인증 수단 준비", "RUSTSSO_TOTP_ENCRYPTION_KEY", "모든 Realm", "설정 가이드", "로그아웃",
      "Realm 전체 101개 중 100개를 표시합니다. 목록은 최대 100행까지만 표시합니다.", "nhi_principals", "가동 시간2시간 1분", "상태: 정상",
    ]);
  });

  it("in each of the five steps of the guide", async () => {
    show(<ConsoleShell><p /></ConsoleShell>);
    const guide = within(await screen.findByRole("complementary", { name: "Setup guide" }));
    const next = () => fireEvent.click(guide.getByRole("button", { name: "Next" }));
    await guide.findByText("Done"); // `/setup` has answered
    roundTrip(["첫 애플리케이션 연결하기", "5단계 중 1단계: 방법 선택", "콘솔에서 직접", "rustsso schema, check, plan"]);
    next();
    fireEvent.click(await guide.findByRole("radio", { name: /^shop/ }));
    roundTrip(["5단계 중 2단계: Realm", "아직 제공되지 않음", "제공 중"]);
    next();
    fireEvent.change(await guide.findByLabelText("Use a client that exists"), { target: { value: "shop-web" } });
    roundTrip(["5단계 중 3단계: OIDC 클라이언트", "PKCE S256은 항상 켜져 있습니다.", "이 서버는 DPoP를 지원합니다."]);
    next();
    const prompt = (await guide.findByRole("region", { name: "AI prompt" })).querySelector("pre")!;
    const copied = prompt.textContent!;
    expect(copied).toContain("connect_new_service");
    roundTrip(["5단계 중 4단계: 연동 정보", "Issuer 복사", "Discovery URL 복사", "Client ID 복사", "환경 변수 복사", "시크릿을 쓰지 않습니다", copied]);
    next();
    await guide.findByText("Not confirmed yet");
    roundTrip(["5단계 중 5단계: 로그인 확인", "아직 확인되지 않음", "최근 24시간의 감사 로그", "초대 만들기", "진행 상황 초기화"]);
  });

  it("on the direct setup forms, keeping what was typed and previewed", async () => {
    signedIn(<RealmSetup />);
    fireEvent.change(await screen.findByLabelText(/^Realm ID/), { target: { value: "new-shop" } });
    fireEvent.click(screen.getByRole("button", { name: "Preview YAML" }));
    fireEvent.click(await screen.findByRole("button", { name: "Create realm…" }));
    roundTrip(["ecosystem Realm 만들기", "정책이 이 구성을 허용합니다.", "Realm new-shop 만들기", "두 번째 승인자 없이", "YAML 내보내기", "realms/new-shop.yaml 파일을 Git에 커밋하세요."]);
    expect(screen.getByLabelText<HTMLInputElement>(/^Realm ID/).value).toBe("new-shop");

    cleanup();
    signedIn(<ClientSetup realm="shop" />);
    await screen.findByLabelText(/^Client ID/);
    roundTrip(["Realm shop에 OIDC 클라이언트 만들기", "쉼표 없이 한 줄에 하나씩", "승인된 GitOps 변경이 필요한 필드", "서버가 있는 웹 앱"]);
  });

  it("on the security page", async () => {
    signedIn(<Security />);
    await screen.findByText("No passkeys are enrolled.");
    roundTrip(["등록된 Passkey가 없습니다.", "인증 앱(TOTP 2FA)", "인증 앱의 6자리 코드를", "운영자는 복구 코드를 쓸 수 없습니다."]);
  });

  it("on the approvals page, which says who applies a change", async () => {
    signedIn(<Approvals realm="admin" />);
    await screen.findByText("No policy requests exist in this realm.");
    roundTrip(["적용하지는 않습니다. 승인된 변경은 RUSTSSO_ADMIN_POLICY_APPLY_ENABLED=true 설정을 켠 서버의 admin API로 적용합니다.", "SQL로 데이터베이스에 반영합니다.", "적용 명령은 없습니다.", "계정을 다시 활성화하고 세션을 무효화하는 별도의 오프라인 CLI 절차"]);
  });
});

it.each([
  ["Passkey label (optional)", <BootstrapPage key="b" />, "x".repeat(65), "Use at most 64 characters", "64자 이하로 입력하세요."],
  ["Name", <SessionContext.Provider key="o" value={SESSION}><LocaleSwitcher /><Organizations realm="shop" /></SessionContext.Provider>, "a\tb", "Use 1 to 200 characters", "1~200자로 입력하세요."],
])("re-translates the validation message on the field %s", (label, page, bad, english, korean) => {
  show(page);
  const field = screen.getByLabelText<HTMLInputElement>(label);
  fireEvent.change(field, { target: { value: bad } });
  expect(field.validationMessage).toContain(english);
  switchTo("ko");
  expect(field.isConnected).toBe(true);
  expect(field.validationMessage).toContain(korean);
  switchTo("en");
  expect(field.validationMessage).toContain(english);
  fireEvent.change(field, { target: { value: "fine" } });
  expect(field.validationMessage).toBe("");
  switchTo("ko");
  expect(field.checkValidity()).toBe(true);
});

it("remembers the choice in the cookie and in web storage", () => {
  const { unmount } = show(<LoginPage />, "en");
  expect(document.cookie).toBe(""); // a guess is not a choice
  expect(window.localStorage.length).toBe(0);
  const options = within(screen.getByRole("combobox", { name: "Language" })).getAllByRole("option");
  expect(options.map((option) => option.textContent)).toEqual(["English", "한국어"]);
  switchTo("ko");
  expect(document.cookie).toBe(`${LOCALE_COOKIE}=ko`);
  expect(window.localStorage.getItem(LOCALE_STORAGE_KEY)).toBe("ko");
  expect(screen.getByRole("combobox", { name: "언어" })).toBeTruthy();
  unmount();
  document.cookie = `${LOCALE_COOKIE}=; Path=/; Max-Age=0`;
  show(<LoginPage />, "en"); // the server no longer knows; the browser does, and tells it again
  expect(screen.getByRole("button", { name: "Passkey로 로그인" })).toBeTruthy();
  expect(document.cookie).toBe(`${LOCALE_COOKIE}=ko`);
});

it("ignores stored values that are not a language", () => {
  document.cookie = `${LOCALE_COOKIE}=<script>alert(1)</script>; Path=/`;
  window.localStorage.setItem(LOCALE_STORAGE_KEY, "ko-KR");
  expect(readStoredLocale()).toBeNull();
  show(<LoginPage />);
  expect(screen.getByRole("button", { name: "Sign in with passkey" })).toBeTruthy();
  expect(document.documentElement.lang).toBe("en");
  forget();
  persistLocale("fr" as Locale);
  expect(document.cookie + window.localStorage.length).toBe("0");
});

it("writes a strict cookie, Secure over https only", () => {
  const write = vi.spyOn(document, "cookie", "set");
  persistLocale("ko");
  vi.stubGlobal("location", { protocol: "https:" });
  persistLocale("en");
  expect(write.mock.calls.flat()).toEqual([
    "rustsso_console_locale=ko; Path=/; Max-Age=31536000; SameSite=Lax",
    "rustsso_console_locale=en; Path=/; Max-Age=31536000; SameSite=Lax; Secure",
  ]);
});

it("switches even where cookies and web storage are blocked", () => {
  const blocked = () => {
    throw new DOMException("blocked", "SecurityError");
  };
  vi.spyOn(document, "cookie", "get").mockImplementation(blocked);
  vi.spyOn(document, "cookie", "set").mockImplementation(blocked);
  vi.spyOn(Storage.prototype, "getItem").mockImplementation(blocked);
  vi.spyOn(Storage.prototype, "setItem").mockImplementation(blocked);
  show(<LoginPage />);
  switchTo("ko");
  expect(screen.getByRole("button", { name: "Passkey로 로그인" })).toBeTruthy();
});

it("hydrates what the server sent without a mismatch", async () => {
  const errors = vi.spyOn(console, "error").mockImplementation(() => {});
  const page = <I18nProvider initialLocale="ko"><LoginPage /></I18nProvider>;
  const container = document.body.appendChild(document.createElement("div"));
  container.innerHTML = renderToString(page);
  expect(container.textContent).toContain("Passkey로 로그인");
  const recovered = vi.fn();
  const root = await act(async () => hydrateRoot(container, page, { onRecoverableError: recovered }));
  await waitFor(() => expect(container.textContent).toContain("Passkey로 로그인"));
  expect(recovered).not.toHaveBeenCalled();
  expect(errors).not.toHaveBeenCalled();
  act(() => root.unmount());
  container.remove();
});

it("is English outside the provider", () => {
  const Probe = () => useI18n().t("nav.dashboard");
  render(<Probe />);
  expect(text()).toBe("Dashboard");
});
