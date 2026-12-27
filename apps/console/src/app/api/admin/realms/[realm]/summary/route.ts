import { handleBff } from "@/lib/bff";

export const dynamic = "force-dynamic";

type Context = { params: Promise<{ realm: string }> };

async function handler(req: Request, ctx: Context): Promise<Response> {
  return handleBff(req, ["realms", (await ctx.params).realm, "summary"]);
}

export { handler as GET, handler as POST, handler as PUT, handler as PATCH, handler as DELETE, handler as HEAD, handler as OPTIONS };
