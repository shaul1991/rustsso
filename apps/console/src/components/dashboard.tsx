"use client";

import Link from "next/link";
import { api, ApiError } from "@/lib/api";
import type { Overview, Page, PolicyRequest, Realm, ResourceServers, ServiceStatus } from "@/lib/types";
import { useApi, useLoader } from "@/lib/use-api";
import { OverviewGuide } from "./guide";
import { RealmInspector, SetupChecklist, SetupProgress } from "./overview";
import { OtherRealm } from "./realm";
import { Badge, Notice, Panel, ResourceView, Table, type Tone } from "./ui";

export interface RealmRow {
  realm: Realm;
  resourceServers: ResourceServers | ApiError;
  pending: number | ApiError;
}

/** An auxiliary fetch may fail without failing the page, except a 401, which must reach the loader. */
async function auxiliary<T>(call: Promise<T>): Promise<T | ApiError> {
  try {
    return await call;
  } catch (err) {
    if (err instanceof ApiError && err.status !== 401) return err;
    throw err;
  }
}

/** Realms plus per-realm summaries. A failed summary is kept as its error so the row can show it. */
export async function loadRealmRows(): Promise<RealmRow[]> {
  const realms = await api<Page<Realm>>("/realms");
  return Promise.all(
    realms.items.map(async (realm) => {
      const base = `/realms/${realm.realm_id}`;
      const [resourceServers, requests] = await Promise.all([
        auxiliary(api<ResourceServers>(`${base}/resource-servers`)),
        auxiliary(api<Page<PolicyRequest>>(`${base}/policy-requests`)),
      ]);
      // Of the newest page only: a realm with more open requests than one page still shows as pending.
      const pending = requests instanceof ApiError ? requests : requests.items.filter((r) => r.status === "pending").length;
      return { realm, resourceServers, pending };
    }),
  );
}

function AuxError({ error }: { error: ApiError }) {
  const label = error.status === 403 ? "Forbidden" : error.status === 0 ? "Network error" : `Unavailable (${error.status})`;
  return <Badge tone="bad">{label}</Badge>;
}

const STATUS_TONE: Record<ServiceStatus["status"], Tone> = { ok: "ok", degraded: "warn" };
const registry = (r: { enabled: boolean; count: number }) => (r.enabled ? `${r.count} loaded` : "disabled");

function ServicePanel() {
  const status = useApi<ServiceStatus>("/status");
  return (
    <Panel title="Service">
      <ResourceView resource={status}>
        {(data) => (
          <div className="space-y-3 px-4 py-3">
            <div className="flex flex-wrap items-center gap-2">
              <Badge tone={STATUS_TONE[data.status]}>Health: {data.status}</Badge>
              <Badge tone={data.database_ready ? "ok" : "bad"}>Database {data.database_ready ? "ready" : "not ready"}</Badge>
              <span className="muted font-mono text-xs">
                v{data.version}
                {data.revision && ` (${data.revision})`}
              </span>
            </div>
            <dl className="grid gap-x-6 gap-y-1 sm:grid-cols-2">
              {[
                ["Operator realm", data.realm],
                ["Active realms", data.active_realm_count],
                ["Uptime", `${Math.floor(data.uptime_sec / 3600)}h ${Math.floor((data.uptime_sec % 3600) / 60)}m`],
                ["NHI key registry", registry(data.nhi_registry)],
                ["Resource servers", registry(data.resource_servers)],
              ].map(([label, value]) => (
                <div key={label} className="flex items-center justify-between gap-3">
                  <dt className="muted">{label}</dt>
                  <dd className="tabular-nums">{value}</dd>
                </div>
              ))}
            </dl>
          </div>
        )}
      </ResourceView>
    </Panel>
  );
}

export function Dashboard() {
  const overview = useApi<Overview>("/overview");
  const unsupported = overview.state === "error" && overview.error.status === 404;
  const rows = useLoader(loadRealmRows);
  const data = rows.state === "ok" ? rows.data : [];
  const count = (row: RealmRow) => (typeof row.pending === "number" ? row.pending : 0);
  const pending = data.filter((row) => count(row) > 0);
  const total = pending.reduce((sum, row) => sum + count(row), 0);
  const unknown = data.filter((row) => row.pending instanceof ApiError).map((row) => row.realm.realm_id);

  return (
    <>
      {total > 0 && (
        <Notice tone="warn">
          {total} policy {total === 1 ? "request is" : "requests are"} awaiting approval in{" "}
          {pending.map((row, i) => (
            <span key={row.realm.realm_id}>
              {i > 0 && ", "}
              <Link className="link" href={`/realms/${row.realm.realm_id}/approvals`}>
                {row.realm.realm_id}
              </Link>
            </span>
          ))}
          .
        </Notice>
      )}
      {unknown.length > 0 && (
        <Notice tone="bad">Pending approvals could not be loaded for {unknown.join(", ")}. Open the realm to check.</Notice>
      )}
      {unsupported ? (
        <>
          <Notice tone="neutral">
            This admin API does not have the setup overview yet. Update the server to see the checklist and all realms here. Everything else works as before.
          </Notice>
          <OverviewGuide overview={null} />
        </>
      ) : (
        <Panel
          title="Setup checklist"
          action={
            <span className="flex items-center gap-3">
              {overview.state === "ok" && <SetupProgress checklist={overview.data.checklist} />}
              <OverviewGuide overview={overview.state === "ok" ? overview.data : null} />
            </span>
          }
        >
          <ResourceView resource={overview}>{(data) => <SetupChecklist overview={data} />}</ResourceView>
        </Panel>
      )}
      {overview.state === "ok" && <RealmInspector overview={overview.data} />}
      <ServicePanel />
      <Panel title="Operator realm">
        <ResourceView resource={rows} empty={{ when: (data) => data.length === 0, message: "No realms are configured." }}>
          {(data) => (
            <Table head={["Realm", "MFA policy", "Resource servers", "Allowed audiences", "Pending approvals", ""]}>
              {data.map(({ realm, resourceServers, pending }) => (
                <tr key={realm.realm_id}>
                  <td>
                    <Link className="link" href={`/realms/${realm.realm_id}`}>
                      {realm.realm_id}
                    </Link>
                    <div className="muted text-xs">{realm.kind}</div>
                  </td>
                  <td>
                    {realm.mfa_policy}
                    <div className="muted text-xs">idle {Math.round(realm.session_idle_sec / 60)} min</div>
                  </td>
                  <td>
                    {resourceServers instanceof ApiError ? (
                      <AuxError error={resourceServers} />
                    ) : (
                      <span className="flex items-center gap-2">
                        <Badge tone={resourceServers.enabled ? "ok" : "neutral"}>
                          {resourceServers.enabled ? "Enabled" : "Disabled"}
                        </Badge>
                        {resourceServers.count} registered
                      </span>
                    )}
                  </td>
                  <td className="font-mono text-xs">
                    {(!(resourceServers instanceof ApiError) && resourceServers.items.flatMap((rs) => rs.allowed_audiences).join(", ")) || "—"}
                  </td>
                  <td>
                    {pending instanceof ApiError ? <AuxError error={pending} /> : pending > 0 ? <Badge tone="warn">{pending} pending</Badge> : "None"}
                  </td>
                  <td className="space-x-3 text-right whitespace-nowrap">
                    <Link className="link" href={`/realms/${realm.realm_id}/audit`}>
                      Audit
                    </Link>
                    <Link className="link" href={`/realms/${realm.realm_id}/approvals`}>
                      Approvals
                    </Link>
                  </td>
                </tr>
              ))}
            </Table>
          )}
        </ResourceView>
      </Panel>
      {overview.state === "error" && (
        <Panel title="Ecosystem realms">
          <div className="space-y-3 px-4 py-3">
            <p className="muted">The list above has your own realm only. Enter the ID of an ecosystem realm to manage its invites and organizations.</p>
            <OtherRealm />
          </div>
        </Panel>
      )}
    </>
  );
}
