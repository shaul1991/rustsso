import { Organizations } from "@/components/access";

export default async function Page({ params }: { params: Promise<{ realm: string }> }) {
  return <Organizations realm={(await params).realm} />;
}
