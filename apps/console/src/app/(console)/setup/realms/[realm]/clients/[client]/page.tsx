import { ClientSetup } from "@/components/setup";

export default async function Page({ params }: { params: Promise<{ realm: string; client: string }> }) {
  const { realm, client } = await params;
  return <ClientSetup realm={realm} client={client} />;
}
