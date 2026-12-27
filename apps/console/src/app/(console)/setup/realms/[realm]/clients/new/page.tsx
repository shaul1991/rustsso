import { ClientSetup } from "@/components/setup";

export default async function Page({ params }: { params: Promise<{ realm: string }> }) {
  return <ClientSetup realm={(await params).realm} />;
}
