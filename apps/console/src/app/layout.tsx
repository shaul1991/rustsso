import type { Metadata } from "next";
import { cookies, headers } from "next/headers";
import type { ReactNode } from "react";
import { I18nProvider } from "@/components/i18n";
import { isSupportedLocale, LOCALE_COOKIE, LOCALE_METADATA, parseAcceptLanguage } from "@/lib/i18n";
import "./globals.css";

export const metadata: Metadata = {
  title: "rustsso console",
  robots: { index: false, follow: false },
};

// Rendered per request so the nonce from src/proxy.ts reaches every inline script.
export const dynamic = "force-dynamic";

export default async function RootLayout({ children }: { children: ReactNode }) {
  const saved = (await cookies()).get(LOCALE_COOKIE)?.value;
  const locale = isSupportedLocale(saved) ? saved : parseAcceptLanguage((await headers()).get("accept-language"));
  const { htmlLang, dir } = LOCALE_METADATA[locale];
  return (
    <html lang={htmlLang} dir={dir}>
      <body>
        <I18nProvider initialLocale={locale}>{children}</I18nProvider>
      </body>
    </html>
  );
}
