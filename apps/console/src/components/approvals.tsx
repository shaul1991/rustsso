"use client";

import { useState } from "react";
import { api, formatTime } from "@/lib/api";
import { statusText } from "@/lib/i18n";
import type { PolicyApproval, PolicyRequest } from "@/lib/types";
import { useAction, usePage } from "@/lib/use-api";
import { useI18n } from "./i18n";
import { RealmHeader } from "./realm";
import { useSession } from "./session";
import { Badge, ConfirmDialog, Mono, Notice, Pager, Panel, ResourceView, Table, type Tone } from "./ui";

const STATUS_TONE: Record<PolicyRequest["status"], Tone> = { pending: "warn", approved: "ok", executed: "ok", rejected: "bad", expired: "neutral" };

export function Approvals({ realm }: { realm: string }) {
  const { t, rich } = useI18n();
  const session = useSession();
  const requests = usePage<PolicyRequest>(`/realms/${realm}/policy-requests`);
  const [target, setTarget] = useState<PolicyRequest | null>(null);
  const approve = useAction(() => {
    setTarget(null);
    requests.reload();
  });
  const close = () => {
    setTarget(null);
    approve.clearError();
  };

  return (
    <>
      <RealmHeader realm={realm} current="approvals" />
      <Notice tone="neutral">{rich("approvals.notice", { setting: <Mono>RUSTSSO_ADMIN_POLICY_APPLY_ENABLED=true</Mono> })}</Notice>
      <Panel title={t("approvals.requests")}>
        <ResourceView
          resource={requests}
          empty={{ when: (d) => d.items.length === 0, message: t("approvals.empty") }}
        >
          {(data) => (
            <Table head={[t("approvals.request"), t("overview.status"), t("approvals.requester"), t("approvals.diff"), t("realm.approvals"), t("overview.expires"), ""]}>
              {data.items.map((request) => (
                <tr key={request.id}>
                  <td>
                    <Mono>{request.id}</Mono>
                    <div className="muted text-xs">{formatTime(request.created_at)}</div>
                  </td>
                  <td>
                    <Badge tone={STATUS_TONE[request.status]}>{statusText(t, request.status)}</Badge>
                  </td>
                  <td>{request.requester_subject_id ? <Mono>{request.requester_subject_id}</Mono> : "—"}</td>
                  <td className="max-w-64">
                    <Mono>{request.diff_sha256}</Mono>
                  </td>
                  <td className="whitespace-nowrap">
                    {t("common.count_of", { count: request.approval_count, total: request.required_approvals ?? "?" })}
                  </td>
                  <td className="whitespace-nowrap">{formatTime(request.expires_at)}</td>
                  <td className="text-right">
                    {request.status === "pending" &&
                      (request.requester_subject_id === session.sub ? (
                        <span className="muted text-xs">{t("approvals.yours")}</span>
                      ) : (
                        <button type="button" className="btn btn-primary" onClick={() => setTarget(request)}>
                          {t("approvals.approve")}
                        </button>
                      ))}
                  </td>
                </tr>
              ))}
            </Table>
          )}
        </ResourceView>
        <Pager pager={requests.pager} />
      </Panel>
      {target && (
        <ConfirmDialog
          title={t("approvals.confirm_title")}
          confirmLabel={t("approvals.approve")}
          busy={approve.busy}
          error={approve.error}
          onCancel={close}
          onConfirm={() =>
            approve.run(() =>
              // Bind the approval to the digest shown here, so a diff swapped after load is rejected upstream.
              api<PolicyApproval>(`/realms/${realm}/policy-requests/${target.id}/approve`, {
                csrf: session.csrf_token,
                body: { expected_diff_sha256: target.diff_sha256 },
              }),
            )
          }
        >
          <p>{rich("approvals.confirm_body", { requester: <strong>{target.requester_subject_id ?? t("approvals.unnamed")}</strong> })}</p>
          <Mono>{target.diff_sha256}</Mono>
        </ConfirmDialog>
      )}
    </>
  );
}
