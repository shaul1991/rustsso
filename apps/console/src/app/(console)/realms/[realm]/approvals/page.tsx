import { Approvals } from "@/components/approvals";

export default async function Page({ params }: { params: Promise<{ realm: string }> }) {
  return <Approvals realm={(await params).realm} />;
}
