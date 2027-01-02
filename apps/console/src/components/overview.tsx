"use client";

import Link from "next/link";
import { useState, type ReactNode } from "react";
import { formatTime } from "@/lib/api";
import type { MessageKey, Translator } from "@/lib/i18n";
import type { Overview, RealmSummary } from "@/lib/types";
import { useApi } from "@/lib/use-api";
import { useI18n, type RichTranslator } from "./i18n";
import { Badge, Mono, Panel, ResourceView, Table, type Tone } from "./ui";

/** `MAX_LISTED` of `admin/overview.rs`: most rows a summary lists of each kind. */
const MAX_LISTED = 100;

const clientHint = (rich: RichTranslator) => rich("overview.client_hint", { file: <Mono>apps/*.yaml</Mono>, command: <Mono>rustsso plan &lt;config-dir&gt;</Mono> });
const nhiHint = (rich: RichTranslator) =>
  rich("overview.nhi_hint", {
    table: <Mono>nhi_principals</Mono>,
    doc: <Mono>docs/quickstart.md</Mono>,
    keys: <Mono>nhi-keys.json</Mono>,
    yaml: <Mono>nhi/*.yaml</Mono>,
  });

interface Step {
  done: boolean;
  label: string;
  detail?: ReactNode;
  action?: { href: string; label: string };
}

function steps({ admin_rp_id, checklist, realms }: Overview, t: Translator, rich: RichTranslator): Step[] {
  const applications = realms.filter((realm) => realm.kind === "ecosystem").map((realm) => realm.realm_id);
  const invitable = applications[0];
  return [
    {
      done: checklist.operator_passkey_enrolled,
      label: t("overview.passkey"),
      detail: rich("overview.passkey_detail", { rp_id: <Mono>{admin_rp_id}</Mono> }),
      action: { href: "/security", label: t("overview.passkeys_link") },
    },
    {
      done: checklist.recovery_or_totp_ready,
      // True for an active TOTP or an unused recovery code; the server does not say which. The operator realm is
      // `workforce_admin`, which issues no new codes (SEC-12), so the way to complete this is TOTP.
      label: t("overview.backup"),
      detail: checklist.recovery_or_totp_ready
        ? t("overview.backup_ready")
        : rich("overview.backup_missing", { variable: <Mono>RUSTSSO_TOTP_ENCRYPTION_KEY</Mono> }),
      action: { href: "/security", label: t("overview.backup_link") },
    },
    {
      done: checklist.application_realm_configured,
      label: t("overview.realm"),
      detail: checklist.application_realm_configured
        ? applications.join(", ")
        : rich("overview.realm_missing", { file: <Mono>realms/&lt;realm&gt;.yaml</Mono>, kind: <Mono>kind: ecosystem</Mono> }),
      action: checklist.application_realm_configured ? undefined : { href: "/setup/realms/new", label: t("overview.create_realm") },
    },
    {
      done: checklist.oidc_client_registered,
      label: t("overview.client"),
      detail: !checklist.oidc_client_registered && clientHint(rich),
      action: !checklist.oidc_client_registered && invitable ? { href: `/setup/realms/${invitable}/clients/new`, label: t("overview.create_client") } : undefined,
    },
    {
      done: checklist.active_invite_exists,
      label: t("overview.invite"),
      detail: !checklist.active_invite_exists && t(invitable ? "overview.invite_none" : "overview.invite_needs_realm"),
      action: invitable ? { href: `/realms/${invitable}/invites`, label: t("overview.invites_link") } : undefined,
    },
    {
      done: checklist.nhi_principal_active,
      label: t("overview.nhi"),
      detail: !checklist.nhi_principal_active && nhiHint(rich),
    },
  ];
}

export function SetupProgress({ checklist }: { checklist: Overview["checklist"] }) {
  const { t } = useI18n();
  const items = Object.values(checklist);
  return (
    <span className="text-xs font-medium tabular-nums">
      {t("overview.progress", { done: items.filter(Boolean).length, total: items.length })}
    </span>
  );
}

/** The six setup items. Once all are done they fold away, so the realms come first. */
export function SetupChecklist({ overview }: { overview: Overview }) {
  const { t, rich } = useI18n();
  const items = steps(overview, t, rich);
  const list = (
    <ul aria-label={t("overview.items")} className="divide-y divide-slate-100 dark:divide-slate-800">
      {items.map(({ done, label, detail, action }) => (
        <li key={label} className="flex items-start gap-3 px-4 py-2.5">
          <span className="w-14 shrink-0">
            <Badge tone={done ? "ok" : "warn"}>{done ? t("common.done") : t("overview.to_do")}</Badge>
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
      <summary className="muted cursor-pointer px-4 py-2.5">{t("overview.complete")}</summary>
      {list}
    </details>
  );
}

export function RealmInspector({ overview }: { overview: Overview }) {
  const { t } = useI18n();
  const { realms, operator_realm } = overview;
  const [picked, setPicked] = useState<string | null>(null);
  const selected = realms.find((realm) => realm.realm_id === picked) ?? realms.find((realm) => realm.kind === "ecosystem") ?? realms[0];

  return (
    <>
      <Panel
        title={t("overview.all_realms")}
        action={
          <Link className="link" href="/setup/realms/new">
            {t("overview.create_realm")}
          </Link>
        }
      >
        {!selected ? (
          <p className="muted px-4 py-6">{t("dashboard.no_realms")}</p>
        ) : (
          <Table head={[t("dashboard.realm"), t("overview.kind"), t("overview.subjects"), t("overview.clients"), t("overview.active_nhis"), t("overview.open_invites"), t("overview.organizations")]}>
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
  const { t, rich } = useI18n();
  const summary = useApi<RealmSummary>(`/realms/${realm}/summary`);
  // The server answers the full realm pages for the operator's own realm only.
  const links = own ? [["", t("overview.open_realm")]] : [["/invites", t("overview.invites_link")], ["/organizations", t("overview.organizations_link")]];
  return (
    <Panel
      title={rich("overview.realm_title", { realm: <span className="normal-case">{realm}</span> })}
      action={
        <span className="flex gap-4">
          {setup && (
            <>
              <Link className="link" href={`/setup/realms/${realm}`}>
                {t("overview.set_up_realm")}
              </Link>
              <Link className="link" href={`/setup/realms/${realm}/clients/new`}>
                {t("overview.create_client")}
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
            <Section title={t("overview.clients")} rows={clients.length} listed={clients.length} total={counts.clients} empty={<>{t("overview.no_clients")} {clientHint(rich)}</>}>
              <Table head={[t("overview.client_id"), t("overview.tier"), t("overview.allowed_scopes"), t("overview.redirect_uris")]}>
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
              title={t("overview.nhis")}
              rows={nhis.length}
              // The server counts active ones only, but lists revoked and expired ones as well.
              listed={nhis.filter((nhi) => nhiStatus(nhi).label === "overview.nhi_active").length}
              total={counts.active_nhis}
              activeOnly
              empty={<>{t("overview.no_nhis")} {nhiHint(rich)}</>}
            >
              <Table head={[t("overview.nhi_id"), t("overview.kind"), t("overview.audiences"), t("overview.scopes"), t("overview.expires"), t("overview.status")]}>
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
                      <Badge tone={nhi.status.tone}>{t(nhi.status.label)}</Badge>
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
function nhiStatus(nhi: RealmSummary["nhis"][number]): { label: MessageKey; tone: Tone } {
  if (nhi.revoked) return { label: "overview.nhi_revoked", tone: "bad" };
  if (new Date(nhi.expires_at).getTime() <= Date.now()) return { label: "overview.nhi_expired", tone: "neutral" };
  return { label: "overview.nhi_active", tone: "ok" };
}

/** A titled table, or `empty`. Says so when the server counted more than the `listed` ones among the `rows`, or stopped at its cap. */
function Section(props: { title: string; rows: number; listed: number; total: number; activeOnly?: boolean; empty: ReactNode; children: ReactNode }) {
  const { t } = useI18n();
  const { title, rows, listed, total, activeOnly, empty, children } = props;
  const partial = listed < total;
  const capped = rows >= MAX_LISTED;
  return (
    <section aria-label={title} className="border-b border-slate-200 last:border-b-0 dark:border-slate-800">
      <h3 className="px-4 pt-3 pb-1 font-medium">{title}</h3>
      {rows > 0 ? children : !partial && <p className="muted px-4 pb-3">{empty}</p>}
      {(partial || capped) && (
        <p className="muted px-4 py-2 text-xs">
          {t(activeOnly ? "overview.listed_active" : "overview.listed", { listed, total })}
          {capped && ` ${t(activeOnly ? "overview.capped_active" : "overview.capped", { max: MAX_LISTED })}`}
        </p>
      )}
    </section>
  );
}
