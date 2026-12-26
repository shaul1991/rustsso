import { RealmOverview } from "@/components/realm";

export default async function Page({ params }: { params: Promise<{ realm: string }> }) {
  return <RealmOverview realm={(await params).realm} />;
}
