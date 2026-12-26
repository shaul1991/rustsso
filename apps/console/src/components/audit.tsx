"use client";

import { formatTime } from "@/lib/api";
import type { AuditTriage as Triage } from "@/lib/types";
import { useApi } from "@/lib/use-api";
import { RealmHeader } from "./realm";
import { Badge, Mono, Notice, Panel, ResourceView, Table } from "./ui";

export function AuditTriage({ realm }: { realm: string }) {
  const triage = useApi<Triage>(`/realms/${realm}/audit/triage`);
  return (
    <>
      <RealmHeader realm={realm} current="Audit triage" />
      <Panel title="Audit triage">
        <ResourceView
          resource={triage}
          empty={{ when: (d) => d.scanned_rows === 0, message: "No audit events in the current window." }}
        >
          {(data) => (
            <>
              <div className="space-y-2 px-4 py-3">
                <p className="muted text-xs">
                  Window {formatTime(data.since)} → {formatTime(data.until)}, {data.scanned_rows} of at most{" "}
                  {data.budget.max_scan_rows} events scanned. Subjects are pseudonymized; raw identifiers are available
                  only through the offline audit export.
                </p>
                {(data.truncated || data.anomalies_truncated) && (
                  <Notice tone="warn">
                    Results are truncated to the triage budget. Counts below are a lower bound; narrow the window to see
                    the rest.
                  </Notice>
                )}
              </div>
              <Table head={["Anomaly signal", "On", "Events"]}>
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
                    <td className="muted">count</td>
                    <td>
                      <Mono>{count.action}</Mono> <Badge tone={count.outcome === "allow" ? "ok" : "warn"}>{count.outcome}</Badge>
                    </td>
                    <td className="tabular-nums">{count.count}</td>
                  </tr>
                ))}
              </Table>
              <Table head={["Time", "Action", "Outcome", "Auth method", "Subject", "Actor"]}>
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
