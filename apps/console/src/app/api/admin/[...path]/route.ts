import { handleBff } from "@/lib/bff";

export const dynamic = "force-dynamic";

type Context = { params: Promise<{ path: string[] }> };

async function handler(req: Request, ctx: Context): Promise<Response> {
  return handleBff(req, (await ctx.params).path);
}

// Every verb is routed through the allowlist so unlisted methods get an explicit 404/405.
export { handler as GET, handler as POST, handler as PUT, handler as PATCH, handler as DELETE, handler as HEAD, handler as OPTIONS };
