"use client";

import { formatTime } from "@/lib/api";
import type { AuditTriage as Triage } from "@/lib/types";
import { useApi } from "@/lib/use-api";
import { useI18n } from "./i18n";
import { RealmHeader } from "./realm";
import { Badge, Mono, Notice, Panel, ResourceView, Table } from "./ui";

export function AuditTriage({ realm }: { realm: string }) {
  const { t } = useI18n();
  const triage = useApi<Triage>(`/realms/${realm}/audit/triage`);
  return (
    <>
      <RealmHeader realm={realm} current="audit" />
      <Panel title={t("realm.audit")}>
        <ResourceView
          resource={triage}
          empty={{ when: (d) => d.scanned_rows === 0, message: t("audit.empty") }}
        >
          {(data) => (
            <>
              <div className="space-y-2 px-4 py-3">
                <p className="muted text-xs">
                  {t("audit.window", { since: formatTime(data.since), until: formatTime(data.until), scanned: data.scanned_rows, max: data.budget.max_scan_rows })}
                </p>
                {(data.truncated || data.anomalies_truncated) && <Notice tone="warn">{t("audit.truncated")}</Notice>}
              </div>
              <Table head={[t("audit.signal"), t("audit.on"), t("audit.events")]}>
                {data.anomalies.map((anomaly) => (
                  <tr key={`${anomaly.signal}:${anomaly.on}`}>
                    <td>
                      <Badge tone="bad">{anomaly.signal}</Badge>
                    </td>
                    <td>
                      <Mono>{anomaly.on}</Mono>
                    </td>
                    <td className="tabular-nums">{anomaly.count}</td>
                  </tr>
                ))}
                {data.counts.map((count) => (
                  <tr key={`${count.action}:${count.outcome}`}>
                    <td className="muted">{t("audit.count")}</td>
                    <td>
                      <Mono>{count.action}</Mono> <Badge tone={count.outcome === "allow" ? "ok" : "warn"}>{count.outcome}</Badge>
                    </td>
                    <td className="tabular-nums">{count.count}</td>
                  </tr>
                ))}
              </Table>
              <Table head={[t("audit.time"), t("audit.action"), t("audit.outcome"), t("audit.auth_method"), t("audit.subject"), t("audit.actor")]}>
                {data.events.map((event) => (
                  <tr key={event.event_id}>
                    <td className="whitespace-nowrap">{formatTime(event.created_at)}</td>
                    <td>
                      <Mono>{event.action}</Mono>
                    </td>
                    <td>{event.outcome}</td>
                    <td>{event.auth_method}</td>
                    <td>
                      <Mono>{event.subject_pseudonym ?? "—"}</Mono>
                    </td>
                    <td>
                      <Mono>{event.actor_pseudonym ?? "—"}</Mono>
                    </td>
                  </tr>
                ))}
              </Table>
            </>
          )}
        </ResourceView>
      </Panel>
    </>
  );
}
