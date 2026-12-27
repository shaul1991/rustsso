import { handleBff } from "@/lib/bff";

export const dynamic = "force-dynamic";

const handler = (req: Request): Promise<Response> => handleBff(req, ["overview"]);

export { handler as GET, handler as POST, handler as PUT, handler as PATCH, handler as DELETE, handler as HEAD, handler as OPTIONS };
