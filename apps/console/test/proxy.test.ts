import { NextRequest } from "next/server";
import { afterEach, expect, it, vi } from "vitest";
import { config, proxy } from "@/proxy";

afterEach(() => vi.unstubAllEnvs());

it.each(["/login", "/bootstrap"])("runs for %s and denies it without a Cloudflare Access assertion once that is enabled", async (path) => {
  expect(new RegExp(`^${config.matcher[0]}$`).test(path)).toBe(true);
  const visit = () => proxy(new NextRequest(`https://console.test${path}`));

  const open = await visit();
  expect(open.status).toBe(200);
  expect(open.headers.get("content-security-policy")).toContain("frame-ancestors 'none'");

  vi.stubEnv("CLOUDFLARE_ACCESS_ENABLED", "true");
  vi.stubEnv("CLOUDFLARE_ACCESS_TEAM_DOMAIN", "team.cloudflareaccess.com");
  vi.stubEnv("CLOUDFLARE_ACCESS_AUD", "aud-1");
  const denied = await visit();
  expect([denied.status, denied.headers.get("cache-control"), await denied.text()]).toEqual([403, "no-store", "Forbidden"]);
});
