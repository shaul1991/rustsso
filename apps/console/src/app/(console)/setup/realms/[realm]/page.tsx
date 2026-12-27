import { RealmSetup } from "@/components/setup";

export default async function Page({ params }: { params: Promise<{ realm: string }> }) {
  return <RealmSetup realm={(await params).realm} />;
}
