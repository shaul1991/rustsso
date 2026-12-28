"use client";

import Link from "next/link";
import { api, ApiError } from "@/lib/api";
import { statusText } from "@/lib/i18n";
import type { Overview, Page, PolicyRequest, Realm, ResourceServers, ServiceStatus } from "@/lib/types";
import { useApi, useLoader } from "@/lib/use-api";
import { OverviewGuide } from "./guide";
import { useI18n } from "./i18n";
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
  const { t } = useI18n();
  const label = error.status === 403 ? t("dashboard.forbidden") : error.status === 0 ? t("dashboard.network_error") : t("dashboard.unavailable", { status: error.status });
  return <Badge tone="bad">{label}</Badge>;
}

const STATUS_TONE: Record<ServiceStatus["status"], Tone> = { ok: "ok", degraded: "warn" };

function ServicePanel() {
  const { t } = useI18n();
  const status = useApi<ServiceStatus>("/status");
  const registry = (r: { enabled: boolean; count: number }) => (r.enabled ? t("dashboard.registry_loaded", { count: r.count }) : t("dashboard.registry_disabled"));
  return (
    <Panel title={t("dashboard.service")}>
      <ResourceView resource={status}>
        {(data) => (
          <div className="space-y-3 px-4 py-3">
            <div className="flex flex-wrap items-center gap-2">
              <Badge tone={STATUS_TONE[data.status]}>{t("dashboard.health", { status: statusText(t, data.status) })}</Badge>
              <Badge tone={data.database_ready ? "ok" : "bad"}>{data.database_ready ? t("dashboard.database_ready") : t("dashboard.database_not_ready")}</Badge>
              <span className="muted font-mono text-xs">
                v{data.version}
                {data.revision && ` (${data.revision})`}
              </span>
            </div>
            <dl className="grid gap-x-6 gap-y-1 sm:grid-cols-2">
              {[
                [t("dashboard.operator_realm"), data.realm],
                [t("dashboard.active_realms"), data.active_realm_count],
                [t("dashboard.uptime"), t("dashboard.uptime_value", { hours: Math.floor(data.uptime_sec / 3600), minutes: Math.floor((data.uptime_sec % 3600) / 60) })],
                [t("dashboard.nhi_registry"), registry(data.nhi_registry)],
                [t("dashboard.resource_servers"), registry(data.resource_servers)],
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
  const { t, rich } = useI18n();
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
          {rich(total === 1 ? "dashboard.pending_one" : "dashboard.pending_other", {
            count: total,
            realms: pending.map((row, i) => (
              <span key={row.realm.realm_id}>
                {i > 0 && ", "}
                <Link className="link" href={`/realms/${row.realm.realm_id}/approvals`}>
                  {row.realm.realm_id}
                </Link>
              </span>
            )),
          })}
        </Notice>
      )}
      {unknown.length > 0 && <Notice tone="bad">{t("dashboard.pending_unknown", { realms: unknown.join(", ") })}</Notice>}
      {unsupported ? (
        <>
          <Notice tone="neutral">{t("dashboard.overview_unsupported")}</Notice>
          <OverviewGuide overview={null} />
        </>
      ) : (
        <Panel
          title={t("overview.checklist")}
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
      <Panel title={t("dashboard.operator_realm")}>
        <ResourceView resource={rows} empty={{ when: (data) => data.length === 0, message: t("dashboard.no_realms") }}>
          {(data) => (
            <Table head={[t("dashboard.realm"), t("dashboard.mfa_policy"), t("dashboard.resource_servers"), t("dashboard.allowed_audiences"), t("dashboard.pending_approvals"), ""]}>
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
                    <div className="muted text-xs">{t("dashboard.idle", { minutes: Math.round(realm.session_idle_sec / 60) })}</div>
                  </td>
                  <td>
                    {resourceServers instanceof ApiError ? (
                      <AuxError error={resourceServers} />
                    ) : (
                      <span className="flex items-center gap-2">
                        <Badge tone={resourceServers.enabled ? "ok" : "neutral"}>
                          {resourceServers.enabled ? t("common.enabled") : t("common.disabled")}
                        </Badge>
                        {t("dashboard.registered_count", { count: resourceServers.count })}
                      </span>
                    )}
                  </td>
                  <td className="font-mono text-xs">
                    {(!(resourceServers instanceof ApiError) && resourceServers.items.flatMap((rs) => rs.allowed_audiences).join(", ")) || "—"}
                  </td>
                  <td>
                    {pending instanceof ApiError ? <AuxError error={pending} /> : pending > 0 ? <Badge tone="warn">{t("dashboard.pending_count", { count: pending })}</Badge> : t("common.none")}
                  </td>
                  <td className="space-x-3 text-right whitespace-nowrap">
                    <Link className="link" href={`/realms/${realm.realm_id}/audit`}>
                      {t("dashboard.audit")}
                    </Link>
                    <Link className="link" href={`/realms/${realm.realm_id}/approvals`}>
                      {t("dashboard.approvals")}
                    </Link>
                  </td>
                </tr>
              ))}
            </Table>
          )}
        </ResourceView>
      </Panel>
      {overview.state === "error" && (
        <Panel title={t("dashboard.ecosystem_realms")}>
          <div className="space-y-3 px-4 py-3">
            <p className="muted">{t("dashboard.ecosystem_help")}</p>
            <OtherRealm />
          </div>
        </Panel>
      )}
    </>
  );
}
