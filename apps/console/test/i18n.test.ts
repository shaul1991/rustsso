import { renderToStaticMarkup } from "react-dom/server";
import { afterEach, describe, expect, it, vi } from "vitest";
import RootLayout from "@/app/layout";
import { ApiError, describeError } from "@/lib/api";
import { handleBff } from "@/lib/bff";
import { createTranslator, DEFAULT_LOCALE, formatMessage, isSupportedLocale, LOCALE_METADATA, parseAcceptLanguage, REGISTRY, statusText, SUPPORTED_LOCALES } from "@/lib/i18n";
import { en } from "@/lib/i18n/messages/en";
import { ko } from "@/lib/i18n/messages/ko";

const request = vi.hoisted(() => ({ cookie: undefined as string | undefined, language: null as string | null }));
vi.mock("next/headers", () => ({
  cookies: async () => ({ get: (name: string) => (name === "rustsso_console_locale" && request.cookie !== undefined ? { name, value: request.cookie } : undefined) }),
  headers: async () => new Headers(request.language === null ? {} : { "accept-language": request.language }),
}));
afterEach(() => vi.unstubAllGlobals());

const tokens = (text: string) => [...text.matchAll(/\{(\w+)\}/g)].map((match) => match[1]).sort();
const keys = Object.keys(en) as (keyof typeof en)[];

describe("catalogs", () => {
  it("have the same keys, with a text for each", () => {
    expect(Object.keys(REGISTRY)).toEqual(SUPPORTED_LOCALES);
    for (const { messages } of Object.values(REGISTRY)) expect(Object.keys(messages).sort()).toEqual(Object.keys(en).sort());
    for (const { messages: catalog } of Object.values(REGISTRY)) for (const [key, text] of Object.entries(catalog)) expect(typeof text === "string" && text.trim() !== "", key).toBe(true);
  });

  it("have the same placeholders in each text, and no stray brace", () => {
    for (const key of keys) {
      for (const { messages } of Object.values(REGISTRY)) {
        expect(tokens(messages[key]), key).toEqual(tokens(en[key]));
        expect(messages[key].replace(/\{\w+\}/g, ""), key).not.toMatch(/[{}]/);
      }
    }
  });

  it("are Korean where they are not a name or an identifier", () => {
    const same = keys.filter((key) => !/[가-힣]/.test(ko[key]));
    expect(same.every((key) => ko[key].length <= 20), same.join()).toBe(true);
  });

  it("keep the protocol names, variables and paths of the English text", () => {
    const names = ["OIDC", "PKCE S256", "WebAuthn", "TOTP", "NHI", "DPoP", "YAML", "GitOps", "CORS", "SEC-12", "break-glass", "sso-mcp", "MCP", "SMS", "https://", "127.0.0.1", "[::1]", "“new”"];
    for (const key of keys) for (const name of names) if ((en[key] as string).includes(name)) expect(ko[key], key).toContain(name);
  });

  it("have metadata for each language", () => {
    expect(SUPPORTED_LOCALES.map((code) => LOCALE_METADATA[code].nativeLabel)).toEqual(["English", "한국어"]);
    for (const code of SUPPORTED_LOCALES) expect(LOCALE_METADATA[code]).toMatchObject({ code, htmlLang: code, dir: "ltr" });
    expect(DEFAULT_LOCALE).toBe("en");
  });
});

it.each([
  ["ko-KR,ko;q=0.9,en-US;q=0.8", "ko"],
  ["ko", "ko"],
  ["KO-kr", "ko"],
  ["en-US,en;q=0.9,ko;q=0.8", "en"],
  ["en;q=0.5, ko;q=0.8", "ko"],
  ["en;q=0.8,ko;q=0.8", "en"], // the first of equals
  ["fr-FR,fr;q=0.9,ko;q=0.4", "ko"],
  ["ko;q=0,en;q=0.1", "en"],
  ["ko;q=0", "en"],
  ["fr", "en"],
  ["korean", "en"],
  ["*", "en"],
  ["", "en"],
  [null, "en"],
  [undefined, "en"],
  [";;;,,,q=1;=", "en"],
  ["ko;q=2,en;q=0.1", "en"],
  ["ko;q=NaN", "en"],
  ["ko;q=0x1", "en"],
  ["ko;q=1;q=1", "en"],
  ["__proto__,constructor", "en"],
  [`${"x".repeat(256)},ko`, "en"], // past the cap
  [`ko,${"a;q=0.1,".repeat(200_000)}`, "ko"],
])("Accept-Language %.40s is %s", (header, locale) => {
  expect(parseAcceptLanguage(header)).toBe(locale);
});

it("drops the range an overlong Accept-Language is cut in, and keeps the ones before it", () => {
  /** `last` starts so that the cap falls right after `kept` of it. */
  const cut = (last: string, kept: string) => `${"x".repeat(256 - kept.length - 1)},${last},de`;
  for (const [last, kept] of [["ko-KR;q=0.1", "ko-KR;q=0"], ["ko;q=0", "ko"], ["ko;q=0.001", "ko;q=0.0"], ["kok", "ko"], ["ko-KR", "ko-K"]] as const) {
    const header = cut(last, kept);
    expect(header.slice(0, 256).endsWith(`,${kept}`)).toBe(true);
    expect(parseAcceptLanguage(header), last).toBe("en");
  }
  // Cut there, `ko;q=0.9` would be `ko` and beat English.
  expect(parseAcceptLanguage(`en;q=0.95,${"x".repeat(243)},ko;q=0.9`)).toBe("en");
  expect(parseAcceptLanguage(cut("ko", "ko"))).toBe("ko"); // complete: the comma is the next character
  expect(parseAcceptLanguage(`${"x".repeat(253)},ko`)).toBe("ko"); // exactly 256 long, nothing is cut
  expect(parseAcceptLanguage("ko".padEnd(300, "-a"))).toBe("en"); // one range and it is cut
});

it("takes the listed languages only", () => {
  for (const value of ["EN", "ko-KR", "fr", "", "__proto__", "toString", "<script>alert(1)</script>", null, undefined, 0, ["ko"]]) expect(isSupportedLocale(value)).toBe(false);
  expect(SUPPORTED_LOCALES.every(isSupportedLocale)).toBe(true);
});

it("fills in placeholders once, as plain text", () => {
  expect(formatMessage("{a} and {b}, {a}", { a: 1, b: "<b>$&</b>" })).toBe("1 and <b>$&</b>, 1");
  expect(formatMessage("{a}", { a: "{b}", b: "no" })).toBe("{b}");
  expect(formatMessage("{a} {toString} {__proto__}", {})).toBe("{a} {toString} {__proto__}");
  expect(createTranslator("ko")("dashboard.unavailable", { status: 503 })).toBe("사용 불가(503)");
});

it("shows a status it does not know as it was sent", () => {
  const t = createTranslator("ko");
  expect(statusText(t, "active")).toBe("활성");
  expect(statusText(t, "suspended")).toBe("suspended");
});

it("explains errors in English, or in the language it is given", () => {
  const t = createTranslator("ko");
  const limited = new ApiError(429, "error");
  expect(describeError(limited)).toBe("Too many attempts. Wait a moment and try again.");
  expect(describeError(limited, t)).toBe("시도 횟수가 너무 많습니다. 잠시 후 다시 시도하세요.");
  expect(describeError(new ApiError(0, "network_error"), t)).toBe("네트워크 오류로 콘솔에 연결하지 못했습니다.");
  expect(describeError(new ApiError(409, "realm_exists"), t)).toBe("같은 ID의 Realm이 다른 구성으로 이미 있습니다.");
  expect(describeError(new ApiError(422, "gitops_only_field", { fields: ["tier", "authz"] }), t)).toBe("승인된 GitOps 변경으로만 바꿀 수 있습니다: tier, authz.");
  expect(describeError(new Error("secret"), t)).toBe("예기치 않은 오류가 발생했습니다.");
  const codes: [number, string][] = [[401, "x"], [403, "step_up_required"], [403, "x"], [404, "not_found"], [409, "x"], [400, "csrf_x"], [400, "invalid_request"], [503, "x"], [418, "x"], [422, "policy_violation"], [422, "invalid_config"]];
  for (const [status, code] of codes) expect(describeError(new ApiError(status, code), t), code).toMatch(/[가-힣]/);
});

describe("the document", () => {
  const html = async (cookie: string | undefined, language: string | null) => {
    Object.assign(request, { cookie, language });
    return renderToStaticMarkup(await RootLayout({ children: null }));
  };

  it.each([
    [undefined, "ko-KR,ko;q=0.9", "ko"],
    [undefined, null, "en"],
    ["en", "ko-KR", "en"],
    ["ko", "en-US", "ko"],
    ["<script>alert(1)</script>", null, "en"],
    ["ko-KR", "fr", "en"],
    ["", "ko", "ko"],
  ])("with cookie %s and Accept-Language %s is in %s", async (cookie, language, locale) => {
    expect(await html(cookie, language)).toBe(`<html lang="${locale}" dir="ltr"><head></head><body></body></html>`);
  });
});

it("the BFF never sends the language cookie to the admin API", async () => {
  const upstream = vi.fn<typeof fetch>(async () => Response.json({}));
  vi.stubGlobal("fetch", upstream);
  const env = { RUSTSSO_ADMIN_INTERNAL_URL: "http://admin.internal:8081", CONSOLE_ALLOWED_ORIGIN: "https://console.test" };
  const get = (cookie: string) => handleBff(new Request("https://console.test/api/admin/session", { headers: { Cookie: cookie } }), ["session"], env);
  await get("rustsso_console_locale=ko; __Host-rustsso_admin=s1; other=1");
  await get("rustsso_console_locale=ko");
  const sent = upstream.mock.calls.map(([, init]) => new Headers(init!.headers));
  expect(sent.map((headers) => headers.get("cookie"))).toEqual(["__Host-rustsso_admin=s1", null]);
  expect(JSON.stringify(sent.map((headers) => [...headers]))).not.toContain("locale");
});
