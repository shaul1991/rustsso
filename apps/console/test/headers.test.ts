import { NextRequest } from "next/server";
import { expect, it } from "vitest";
import { proxy } from "@/proxy";
import config from "../next.config";

it("gives every path exactly the static security headers", async () => {
  const rules = await config.headers!();
  expect(rules.map((rule) => rule.source)).toEqual(["/:path*"]);
  const { headers } = rules[0]!;
  expect(new Set(headers.map((header) => header.key)).size).toBe(headers.length);
  expect(Object.fromEntries(headers.map((header) => [header.key, header.value]))).toEqual({
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Permissions-Policy":
      "camera=(), display-capture=(), geolocation=(), hid=(), microphone=(), midi=(), payment=(), serial=(), usb=(), publickey-credentials-create=(self), publickey-credentials-get=(self)",
    "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
  });
});

it("gives each document its own script nonce and never allows inline scripts", async () => {
  const visit = async () => {
    const csp = (await proxy(new NextRequest("https://console.example.com/login"))).headers.get("content-security-policy") ?? "";
    const script = csp.split("; ").find((directive) => directive.startsWith("script-src ")) ?? "";
    expect(script).toContain("'strict-dynamic'");
    expect(script).not.toContain("'unsafe-inline'");
    return /'nonce-([A-Za-z0-9+/]{22}==)'/.exec(script)?.[1];
  };
  const [first, second] = [await visit(), await visit()];
  expect(first).toBeDefined();
  expect(second).toBeDefined();
  expect(first).not.toBe(second);
});
