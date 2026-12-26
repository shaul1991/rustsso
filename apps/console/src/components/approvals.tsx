"use client";

import { useState } from "react";
import { api, formatTime } from "@/lib/api";
import type { PolicyApproval, PolicyRequest } from "@/lib/types";
import { useAction, usePage } from "@/lib/use-api";
import { RealmHeader } from "./realm";
import { useSession } from "./session";
import { Badge, ConfirmDialog, Mono, Notice, Pager, Panel, ResourceView, Table, type Tone } from "./ui";

const STATUS_TONE: Record<PolicyRequest["status"], Tone> = { pending: "warn", approved: "ok", executed: "ok", rejected: "bad", expired: "neutral" };

export function Approvals({ realm }: { realm: string }) {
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
      <RealmHeader realm={realm} current="Approvals" />
      <Notice tone="neutral">
        Approving records your decision toward quorum only. Applying an approved policy and break-glass access
        remain offline CLI operations and cannot be triggered from this console.
      </Notice>
      <Panel title="Policy requests">
        <ResourceView
          resource={requests}
          empty={{ when: (d) => d.items.length === 0, message: "No policy requests exist in this realm." }}
        >
          {(data) => (
            <Table head={["Request", "Status", "Requester", "Diff SHA-256", "Approvals", "Expires", ""]}>
              {data.items.map((request) => (
                <tr key={request.id}>
                  <td>
                    <Mono>{request.id}</Mono>
                    <div className="muted text-xs">{formatTime(request.created_at)}</div>
                  </td>
                  <td>
                    <Badge tone={STATUS_TONE[request.status]}>{request.status}</Badge>
                  </td>
                  <td>{request.requester_subject_id ? <Mono>{request.requester_subject_id}</Mono> : "—"}</td>
                  <td className="max-w-64">
                    <Mono>{request.diff_sha256}</Mono>
                  </td>
                  <td className="whitespace-nowrap">
                    {request.approval_count} of {request.required_approvals ?? "?"}
                  </td>
                  <td className="whitespace-nowrap">{formatTime(request.expires_at)}</td>
                  <td className="text-right">
                    {request.status === "pending" &&
                      (request.requester_subject_id === session.sub ? (
                        <span className="muted text-xs">Your request</span>
                      ) : (
                        <button type="button" className="btn btn-primary" onClick={() => setTarget(request)}>
                          Approve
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
          title="Approve this policy change?"
          confirmLabel="Approve"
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
          <p>
            Compare this digest with the one printed by the offline plan before approving. Requested by{" "}
            <strong>{target.requester_subject_id ?? "an unnamed requester"}</strong>.
          </p>
          <Mono>{target.diff_sha256}</Mono>
        </ConfirmDialog>
      )}
    </>
  );
}
