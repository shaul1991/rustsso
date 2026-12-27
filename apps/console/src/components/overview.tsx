"use client";

import Link from "next/link";
import { useState, type ReactNode } from "react";
import { formatTime } from "@/lib/api";
import type { Overview, RealmSummary } from "@/lib/types";
import { useApi } from "@/lib/use-api";
import { Badge, Mono, Panel, ResourceView, Table, type Tone } from "./ui";

/** `MAX_LISTED` of `admin/overview.rs`: most rows a summary lists of each kind. */
const MAX_LISTED = 100;

const CLIENT_HINT = (
  <>
    Declare one in <Mono>apps/*.yaml</Mono> and review the change with <Mono>rustsso plan &lt;config-dir&gt;</Mono> before applying it.
  </>
);
const NHI_HINT = (
  <>
    Insert its row, with an owner, audiences and an expiry, into the database table <Mono>nhi_principals</Mono> as step 4 of <Mono>docs/quickstart.md</Mono>{" "}
    shows, then register its public key in <Mono>nhi-keys.json</Mono> and restart the server. Applying <Mono>nhi/*.yaml</Mono> does not create the row, and
    neither can the console.
  </>
);

interface Step {
  done: boolean;
  label: string;
  detail?: ReactNode;
  action?: { href: string; label: string };
}

function steps({ admin_rp_id, checklist, realms }: Overview): Step[] {
  const applications = realms.filter((realm) => realm.kind === "ecosystem").map((realm) => realm.realm_id);
  const invitable = applications[0];
  return [
    {
      done: checklist.operator_passkey_enrolled,
      label: "Operator passkey enrolled",
      detail: (
        <>
          Passkeys here are bound to <Mono>{admin_rp_id}</Mono>.
        </>
      ),
      action: { href: "/security", label: "Passkeys" },
    },
    {
      done: checklist.recovery_or_totp_ready,
      // True for an active TOTP or an unused recovery code; the server does not say which. The operator realm is
      // `workforce_admin`, which issues no new codes (SEC-12), so the way to complete this is TOTP.
      label: "Operator backup factor ready",
      detail: checklist.recovery_or_totp_ready ? (
        "Your account has an active TOTP or an unused recovery code."
      ) : (
        <>
          Enroll an authenticator app. The server needs <Mono>RUSTSSO_TOTP_ENCRYPTION_KEY</Mono> for it. Add a second passkey as well: it does not complete
          this item, but only a passkey can sign in here.
        </>
      ),
      action: { href: "/security", label: "TOTP and passkeys" },
    },
    {
      done: checklist.application_realm_configured,
      label: "Application realm configured",
      detail: checklist.application_realm_configured ? (
        applications.join(", ")
      ) : (
        <>
          Add <Mono>realms/&lt;realm&gt;.yaml</Mono> with <Mono>kind: ecosystem</Mono>, apply it, and restart the server.
        </>
      ),
      action: checklist.application_realm_configured ? undefined : { href: "/setup/realms/new", label: "Create realm" },
    },
    {
      done: checklist.oidc_client_registered,
      label: "OIDC client registered",
      detail: !checklist.oidc_client_registered && CLIENT_HINT,
      action: !checklist.oidc_client_registered && invitable ? { href: `/setup/realms/${invitable}/clients/new`, label: "Create client" } : undefined,
    },
    {
      done: checklist.active_invite_exists,
      label: "Signup invite created",
      detail: !checklist.active_invite_exists && (invitable ? "No invite is open." : "Needs an application realm first."),
      action: invitable ? { href: `/realms/${invitable}/invites`, label: "Invites" } : undefined,
    },
    {
      done: checklist.nhi_principal_active,
      label: "Non-human identity active",
      detail: !checklist.nhi_principal_active && NHI_HINT,
    },
  ];
}

export function SetupProgress({ checklist }: { checklist: Overview["checklist"] }) {
  const items = Object.values(checklist);
  return (
    <span className="text-xs font-medium tabular-nums">
      {items.filter(Boolean).length} / {items.length} complete
    </span>
  );
}

/** The six setup items. Once all are done they fold away, so the realms come first. */
export function SetupChecklist({ overview }: { overview: Overview }) {
  const items = steps(overview);
  const list = (
    <ul aria-label="Setup items" className="divide-y divide-slate-100 dark:divide-slate-800">
      {items.map(({ done, label, detail, action }) => (
        <li key={label} className="flex items-start gap-3 px-4 py-2.5">
          <span className="w-14 shrink-0">
            <Badge tone={done ? "ok" : "warn"}>{done ? "Done" : "To do"}</Badge>
          </span>
          <div className="min-w-0 flex-1">
            <p className="font-medium">{label}</p>
            {detail && <p className="muted text-xs">{detail}</p>}
          </div>
          {action && (
            <Link className="link shrink-0" href={action.href}>
              {action.label}
            </Link>
          )}
        </li>
      ))}
    </ul>
  );
  if (!items.every((item) => item.done)) return list;
  return (
    <details>
      <summary className="muted cursor-pointer px-4 py-2.5">Setup is complete. Show the items</summary>
      {list}
    </details>
  );
}

export function RealmInspector({ overview }: { overview: Overview }) {
  const { realms, operator_realm } = overview;
  const [picked, setPicked] = useState<string | null>(null);
  const selected = realms.find((realm) => realm.realm_id === picked) ?? realms.find((realm) => realm.kind === "ecosystem") ?? realms[0];

  return (
    <>
      <Panel
        title="All realms"
        action={
          <Link className="link" href="/setup/realms/new">
            Create realm
          </Link>
        }
      >
        {!selected ? (
          <p className="muted px-4 py-6">No realms are configured.</p>
        ) : (
          <Table head={["Realm", "Kind", "Subjects", "OIDC clients", "Active NHIs", "Open invites", "Organizations"]}>
            {realms.map((realm) => {
              const current = realm === selected;
              return (
                <tr key={realm.realm_id} className={current ? "bg-slate-100 dark:bg-slate-800" : ""}>
                  <td>
                    <button
                      type="button"
                      aria-pressed={current}
                      className={`cursor-pointer text-left ${current ? "font-semibold" : "link"}`}
                      onClick={() => setPicked(realm.realm_id)}
                    >
                      {realm.realm_id}
                    </button>
                  </td>
                  <td>{realm.kind}</td>
                  {[realm.subjects, realm.clients, realm.active_nhis, realm.open_invites, realm.organizations].map((count, i) => (
                    <td key={i} className="tabular-nums">
                      {count}
                    </td>
                  ))}
                </tr>
              );
            })}
          </Table>
        )}
      </Panel>
      {/* Keyed, so the rows of one realm are never shown under the name of another while loading. */}
      {selected && <RealmDetail key={selected.realm_id} realm={selected.realm_id} own={selected.realm_id === operator_realm} setup={selected.kind === "ecosystem"} />}
    </>
  );
}

/** `setup`: the console may set up this realm and its clients. Never a realm of operators. */
function RealmDetail({ realm, own, setup }: { realm: string; own: boolean; setup: boolean }) {
  const summary = useApi<RealmSummary>(`/realms/${realm}/summary`);
  // The server answers the full realm pages for the operator's own realm only.
  const links = own ? [["", "Open realm"]] : [["/invites", "Invites"], ["/organizations", "Organizations"]];
  return (
    <Panel
      title={
        <>
          Realm <span className="normal-case">{realm}</span>
        </>
      }
      action={
        <span className="flex gap-4">
          {setup && (
            <>
              <Link className="link" href={`/setup/realms/${realm}`}>
                Set up realm
              </Link>
              <Link className="link" href={`/setup/realms/${realm}/clients/new`}>
                Create client
              </Link>
            </>
          )}
          {links.map(([path, label]) => (
            <Link key={label} className="link" href={`/realms/${realm}${path}`}>
              {label}
            </Link>
          ))}
        </span>
      }
    >
      <ResourceView resource={summary}>
        {({ counts, clients, nhis }) => (
          <>
            <Section title="OIDC clients" rows={clients.length} listed={clients.length} total={counts.clients} empty={<>No OIDC clients in this realm. {CLIENT_HINT}</>}>
              <Table head={["Client ID", "Tier", "Allowed scopes", "Redirect URIs"]}>
                {clients.map((client) => (
                  <tr key={client.client_id}>
                    <td>
                      {setup ? (
                        <Link className="link" href={`/setup/realms/${realm}/clients/${client.client_id}`}>
                          {client.client_id}
                        </Link>
                      ) : (
                        <Mono>{client.client_id}</Mono>
                      )}
                    </td>
                    <td>{client.tier}</td>
                    <td>
                      <Mono>{client.allowed_scopes.join(" ") || "—"}</Mono>
                    </td>
                    <td className="tabular-nums">{client.redirect_uri_count}</td>
                  </tr>
                ))}
              </Table>
            </Section>
            <Section
              title="Non-human identities"
              rows={nhis.length}
              // The server counts active ones only, but lists revoked and expired ones as well.
              listed={nhis.filter((nhi) => nhiStatus(nhi).label === "Active").length}
              total={counts.active_nhis}
              unit="active "
              empty={<>No non-human identities in this realm. {NHI_HINT}</>}
            >
              <Table head={["NHI ID", "Kind", "Audiences", "Scopes", "Expires", "Status"]}>
                {nhis.map((nhi) => ({ ...nhi, status: nhiStatus(nhi) })).map((nhi) => (
                  <tr key={nhi.nhi_id}>
                    <td>
                      <Mono>{nhi.nhi_id}</Mono>
                    </td>
                    <td>{nhi.kind}</td>
                    <td>
                      <Mono>{nhi.audiences.join(", ") || "—"}</Mono>
                    </td>
                    <td>
                      <Mono>{nhi.scopes.join(" ") || "—"}</Mono>
                    </td>
                    <td className="whitespace-nowrap">{formatTime(nhi.expires_at)}</td>
                    <td>
                      <Badge tone={nhi.status.tone}>{nhi.status.label}</Badge>
                    </td>
                  </tr>
                ))}
              </Table>
            </Section>
          </>
        )}
      </ResourceView>
    </Panel>
  );
}

/** An identity past its expiry no longer authenticates, so it is not called active. */
function nhiStatus(nhi: RealmSummary["nhis"][number]): { label: string; tone: Tone } {
  if (nhi.revoked) return { label: "Revoked", tone: "bad" };
  if (new Date(nhi.expires_at).getTime() <= Date.now()) return { label: "Expired", tone: "neutral" };
  return { label: "Active", tone: "ok" };
}

/** A titled table, or `empty`. Says so when the server counted more than the `listed` ones among the `rows`, or stopped at its cap. */
function Section(props: { title: string; rows: number; listed: number; total: number; unit?: string; empty: ReactNode; children: ReactNode }) {
  const { title, rows, listed, total, unit = "", empty, children } = props;
  const partial = listed < total;
  const capped = rows >= MAX_LISTED;
  return (
    <section aria-label={title} className="border-b border-slate-200 last:border-b-0 dark:border-slate-800">
      <h3 className="px-4 pt-3 pb-1 font-medium">{title}</h3>
      {rows > 0 ? children : !partial && <p className="muted px-4 pb-3">{empty}</p>}
      {(partial || capped) && (
        <p className="muted px-4 py-2 text-xs">
          {listed} {unit}listed here, {total} {unit}in the realm.
          {capped && ` The list stops at ${MAX_LISTED} rows${unit && ", so others, revoked and expired ones included, may be missing"}.`}
        </p>
      )}
    </section>
  );
}
