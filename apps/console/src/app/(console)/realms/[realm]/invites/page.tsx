import { Invites } from "@/components/access";

export default async function Page({ params }: { params: Promise<{ realm: string }> }) {
  return <Invites realm={(await params).realm} />;
}
