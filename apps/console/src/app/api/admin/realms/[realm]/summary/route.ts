import { handleRealmSummary } from "@/lib/bff";

export const dynamic = "force-dynamic";

type Context = { params: Promise<{ realm: string }> };

async function handler(req: Request, ctx: Context): Promise<Response> {
  return handleRealmSummary(req, (await ctx.params).realm);
}

export { handler as GET, handler as POST, handler as PUT, handler as PATCH, handler as DELETE, handler as HEAD, handler as OPTIONS };
