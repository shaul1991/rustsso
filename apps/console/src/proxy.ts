import { NextResponse, type NextRequest } from "next/server";
import { verifyCfAccess } from "@/lib/cf-access";

/** Document routes: optional Cloudflare Access perimeter, then a per-request nonce CSP. */
export async function proxy(request: NextRequest): Promise<NextResponse> {
  const access = await verifyCfAccess(request.headers);
  if (!access.ok) return new NextResponse("Forbidden", { status: 403, headers: { "Cache-Control": "no-store" } });

  const nonce = Buffer.from(crypto.getRandomValues(new Uint8Array(16))).toString("base64");
  // React needs eval in development only, for reconstructing server error stacks.
  const devEval = process.env.NODE_ENV === "development" ? " 'unsafe-eval'" : "";
  const csp = [
    "default-src 'self'",
    `script-src 'self' 'nonce-${nonce}' 'strict-dynamic'${devEval}`,
    `style-src 'self' 'nonce-${nonce}'`,
    "img-src 'self' data:",
    "connect-src 'self'",
    "object-src 'none'",
    "base-uri 'none'",
    "form-action 'self'",
    "frame-ancestors 'none'",
  ].join("; ");

  const headers = new Headers(request.headers);
  headers.set("x-nonce", nonce);
  headers.set("Content-Security-Policy", csp);
  const response = NextResponse.next({ request: { headers } });
  response.headers.set("Content-Security-Policy", csp);
  return response;
}

// The BFF enforces its own checks; static assets need neither a nonce nor a session.
export const config = { matcher: ["/((?!api/|_next/static|_next/image|favicon.ico).*)"] };
