import { AuditTriage } from "@/components/audit";

export default async function Page({ params }: { params: Promise<{ realm: string }> }) {
  return <AuditTriage realm={(await params).realm} />;
}
