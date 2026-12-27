"use client";

import Link from "next/link";
import { useState } from "react";
import { api, formatTime } from "@/lib/api";
import type { Client, Nhi, NhiRevoked, ResourceServers } from "@/lib/types";
import { useAction, useApi, usePage } from "@/lib/use-api";
import { useSession } from "./session";
import { Badge, ConfirmDialog, Mono, Pager, Panel, ResourceView, Table, type Tone } from "./ui";

/** `own`: only of the operator's realm. The server refuses it for every other one. */
const SECTIONS = [
  { href: "", label: "Overview", own: true },
  { href: "/audit", label: "Audit triage", own: true },
  { href: "/approvals", label: "Approvals", own: true },
  { href: "/invites", label: "Invites", own: false },
  { href: "/organizations", label: "Organizations", own: false },
] as const;

export function RealmHeader({ realm, current }: { realm: string; current: (typeof SECTIONS)[number]["label"] }) {
  const own = useSession().realm === realm;
  return (
    <div className="space-y-3">
      <div>
        <Link className="link text-xs" href="/">
          ← Dashboard
        </Link>
        <h1 className="mt-1 text-xl font-semibold tracking-tight">
          <span className="muted font-normal">Realm</span> {realm}
        </h1>
      </div>
      <nav aria-label="Realm sections" className="flex gap-4 border-b border-slate-200 dark:border-slate-800">
        {SECTIONS.filter((section) => own || !section.own).map((section) => (
          <Link
            key={section.label}
            href={`/realms/${realm}${section.href}`}
            aria-current={section.label === current ? "page" : undefined}
            className="muted -mb-px border-b-2 border-transparent pb-2 font-medium aria-[current]:border-slate-900 aria-[current]:text-slate-900 dark:aria-[current]:border-slate-100 dark:aria-[current]:text-slate-100"
          >
            {section.label}
          </Link>
        ))}
      </nav>
    </div>
  );
}

/** Opens the invites or organizations of a realm that is not the operator's: no list names those. */
export function OtherRealm() {
  const [realm, setRealm] = useState("");
  const id = realm.trim();
  const known = /^[a-z][a-z0-9_-]{0,62}$/.test(id);
  return (
    <div className="flex flex-wrap items-end gap-3">
      <label>
        <span className="muted block text-xs">Ecosystem realm ID</span>
        <input className="input" value={realm} onChange={(event) => setRealm(event.target.value)} spellCheck={false} autoComplete="off" />
      </label>
      {known && (
        <>
          <Link className="link" href={`/realms/${id}/invites`}>
            Invites
          </Link>
          <Link className="link" href={`/realms/${id}/organizations`}>
            Organizations
          </Link>
        </>
      )}
    </div>
  );
}

function ClientsPanel({ realm }: { realm: string }) {
  const clients = usePage<Client>(`/realms/${realm}/clients`);
  return (
    <Panel title="Clients">
      <ResourceView resource={clients} empty={{ when: (d) => d.items.length === 0, message: "No clients are registered." }}>
        {(data) => (
          <Table head={["Client", "Tier", "Auth methods", "Scopes", "Access TTL", "Redirect URIs", "Updated"]}>
            {data.items.map((client) => (
              <tr key={client.client_id}>
                <td>
                  <Mono>{client.client_id}</Mono>
                  <div className="muted text-xs">aud {client.audience}</div>
                </td>
                <td>
                  {client.tier}
                  {client.pairwise && <Badge>pairwise</Badge>}
                </td>
                <td>{client.auth_methods.join(", ") || "—"}</td>
                <td className="font-mono text-xs">{client.allowed_scopes.join(" ") || "—"}</td>
                <td className="whitespace-nowrap">{client.access_ttl_sec}s</td>
                <td>
                  {client.redirect_uris.map((uri) => (
                    <div key={uri}>
                      <Mono>{uri}</Mono>
                    </div>
                  ))}
                  {client.backchannel_logout_uri && <div className="muted text-xs">SLO {client.backchannel_logout_uri}</div>}
                </td>
                <td className="whitespace-nowrap">{formatTime(client.updated_at)}</td>
              </tr>
            ))}
          </Table>
        )}
      </ResourceView>
      <Pager pager={clients.pager} />
    </Panel>
  );
}

const NHI_TONE: Record<Nhi["status"], Tone> = { active: "ok", expired: "neutral", revoked: "bad" };

export function NhiPanel({ realm }: { realm: string }) {
  const session = useSession();
  const principals = usePage<Nhi>(`/realms/${realm}/nhi`);
  const [target, setTarget] = useState<Nhi | null>(null);
  const revoke = useAction(() => {
    setTarget(null);
    principals.reload();
  });
  const close = () => {
    setTarget(null);
    revoke.clearError();
  };

  return (
    <Panel title="Non-human identities">
      <ResourceView resource={principals} empty={{ when: (d) => d.items.length === 0, message: "No NHI principals exist." }}>
        {(data) => (
          <Table head={["Principal", "Status", "Owner subject", "Scopes", "Last used", "Expires", ""]}>
            {data.items.map((nhi) => (
              <tr key={nhi.nhi_id}>
                <td>
                  {nhi.name} <span className="muted text-xs">{nhi.kind}</span>
                  <div className="whitespace-nowrap">
                    <Mono>{nhi.nhi_id}</Mono>
                  </div>
                </td>
                <td>
                  <Badge tone={NHI_TONE[nhi.status]}>{nhi.status}</Badge>
                </td>
                <td>
                  <Mono>{nhi.owner_subject_id}</Mono>
                </td>
                <td className="font-mono text-xs">
                  {nhi.allowed_scopes.join(" ") || "—"}
                  <div className="muted">aud {nhi.allowed_audiences.join(", ") || "—"}</div>
                </td>
                <td className="whitespace-nowrap">{formatTime(nhi.last_used_at)}</td>
                <td className="whitespace-nowrap">{formatTime(nhi.expires_at)}</td>
                <td className="text-right">
                  {nhi.status !== "revoked" && (
                    <button type="button" className="btn btn-danger" onClick={() => setTarget(nhi)}>
                      Revoke
                    </button>
                  )}
                </td>
              </tr>
            ))}
          </Table>
        )}
      </ResourceView>
      <Pager pager={principals.pager} />
      {target && (
        <ConfirmDialog
          title="Revoke this identity immediately?"
          confirmLabel="Revoke now"
          danger
          busy={revoke.busy}
          error={revoke.error}
          onCancel={close}
          onConfirm={() =>
            revoke.run(() => api<NhiRevoked>(`/realms/${realm}/nhi/${target.nhi_id}/revoke`, { csrf: session.csrf_token }))
          }
        >
          <p>
            <strong>{target.name}</strong> in realm <strong>{realm}</strong> will stop authenticating at once and
            its tokens will be rejected. This cannot be undone from the console.
          </p>
          <Mono>{target.nhi_id}</Mono>
        </ConfirmDialog>
      )}
    </Panel>
  );
}

function ResourceServersPanel({ realm }: { realm: string }) {
  const registry = useApi<ResourceServers>(`/realms/${realm}/resource-servers`);
  return (
    <Panel title="Resource servers">
      <ResourceView resource={registry}>
        {(data) => (
          <dl className="grid gap-4 px-4 py-3 sm:grid-cols-[auto_auto_1fr]">
            {[
              ["Registry", <Badge key="state" tone={data.enabled ? "ok" : "neutral"}>{data.enabled ? "Enabled" : "Disabled"}</Badge>],
              ["Registered", data.count],
              ["Allowed audiences", <span key="aud" className="font-mono text-xs">{data.items.flatMap((rs) => rs.allowed_audiences).join(", ") || "—"}</span>],
            ].map(([label, value]) => (
              <div key={String(label)}>
                <dt className="muted text-xs">{label}</dt>
                <dd className="mt-1 tabular-nums">{value}</dd>
              </div>
            ))}
          </dl>
        )}
      </ResourceView>
    </Panel>
  );
}

const TABS = ["Clients", "NHI", "Resource servers"] as const;

export function RealmOverview({ realm }: { realm: string }) {
  const [tab, setTab] = useState<(typeof TABS)[number]>("Clients");
  return (
    <>
      <RealmHeader realm={realm} current="Overview" />
      <div role="tablist" aria-label="Realm resources" className="flex gap-2">
        {TABS.map((name) => (
          <button
            key={name}
            type="button"
            role="tab"
            aria-selected={tab === name}
            className={`btn ${tab === name ? "btn-primary" : ""}`}
            onClick={() => setTab(name)}
          >
            {name}
          </button>
        ))}
      </div>
      {tab === "Clients" && <ClientsPanel realm={realm} />}
      {tab === "NHI" && <NhiPanel realm={realm} />}
      {tab === "Resource servers" && <ResourceServersPanel realm={realm} />}
    </>
  );
}
