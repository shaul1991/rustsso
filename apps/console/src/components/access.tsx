"use client";

import { useState, type FormEvent, type ReactNode } from "react";
import { api, formatTime } from "@/lib/api";
import { statusText } from "@/lib/i18n";
import { textError, trim } from "@/lib/text";
import type { Invite, InviteCreated, Organization } from "@/lib/types";
import { useAction, usePage } from "@/lib/use-api";
import { useI18n } from "./i18n";
import { OtherRealm, RealmHeader } from "./realm";
import { CopyButton } from "./security";
import { useSession } from "./session";
import { Badge, ConfirmDialog, Mono, Notice, Pager, Panel, ResourceView, Table, type Tone } from "./ui";

function inviteStatus(invite: Invite): { label: "active" | "revoked" | "used" | "expired"; tone: Tone } {
  if (invite.revoked_at) return { label: "revoked", tone: "bad" };
  if (invite.use_count >= invite.max_uses) return { label: "used", tone: "neutral" };
  if (new Date(invite.expires_at).getTime() <= Date.now()) return { label: "expired", tone: "neutral" };
  return { label: "active", tone: "ok" };
}

function Field({ label, children }: { label: string; children: ReactNode }) {
  return (
    <label>
      <span className="muted block text-xs">{label}</span>
      {children}
    </label>
  );
}

/** A form of one create request. It keeps what was typed until the request succeeded. */
function CreateForm(props: { label: string; create: (field: (name: string) => string) => Promise<void>; onDone: () => void; children: ReactNode }) {
  const { t } = useI18n();
  const { busy, error, run } = useAction(props.onDone);
  const submit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const form = event.currentTarget;
    const data = new FormData(form);
    run(() => props.create((name) => trim(String(data.get(name) ?? ""))).then(() => form.reset()));
  };
  return (
    <form className="flex flex-wrap items-end gap-3 border-b border-slate-200 px-4 py-3 dark:border-slate-800" onSubmit={submit}>
      {props.children}
      <button type="submit" className="btn btn-primary" disabled={busy}>
        {busy ? t("invites.creating") : props.label}
      </button>
      {error && <Notice tone="bad">{error}</Notice>}
    </form>
  );
}

/** The page of a realm's invites. Only an `ecosystem` realm takes any, and operators never sign in to one. */
export function Invites({ realm }: { realm: string }) {
  const { t } = useI18n();
  const own = useSession().realm === realm;
  return (
    <>
      <RealmHeader realm={realm} current="invites" />
      {own ? (
        <Panel title={t("invites.title")}>
          <div className="space-y-3 px-4 py-3">
            <Notice tone="neutral">{t("invites.own_realm")}</Notice>
            <OtherRealm />
          </div>
        </Panel>
      ) : (
        <InviteCodes realm={realm} />
      )}
    </>
  );
}

function InviteCodes({ realm }: { realm: string }) {
  const { t } = useI18n();
  const csrf = useSession().csrf_token;
  const path = `/realms/${realm}/invites`;
  const invites = usePage<Invite>(path);
  // Held in memory until the dialog closes; never written to web storage.
  const [created, setCreated] = useState<InviteCreated | null>(null);
  const [target, setTarget] = useState<Invite | null>(null);
  const revoke = useAction(() => {
    setTarget(null);
    invites.reload();
  });
  const create = async (field: (name: string) => string) => {
    const body = { allowed_email: field("email") || null, max_uses: Number(field("uses")), ttl_secs: Number(field("ttl")) };
    setCreated(await api<InviteCreated>(path, { csrf, body }));
  };
  return (
    <>
      <Panel title={t("invites.title")}>
        <CreateForm label={t("invites.create")} create={create} onDone={invites.reload}>
          <Field label={t("invites.email")}>
            <input className="input" name="email" type="email" maxLength={254} placeholder={t("invites.anyone")} />
          </Field>
          <Field label={t("invites.uses")}>
            <input className="input w-24" name="uses" type="number" min={1} max={10_000} defaultValue={1} required />
          </Field>
          <Field label={t("invites.valid_for")}>
            <select className="input" name="ttl" defaultValue={604_800}>
              <option value={3600}>{t("invites.ttl_hour")}</option>
              <option value={86_400}>{t("invites.ttl_day")}</option>
              <option value={604_800}>{t("invites.ttl_week")}</option>
              <option value={2_592_000}>{t("invites.ttl_month")}</option>
            </select>
          </Field>
        </CreateForm>
        <ResourceView resource={invites} empty={{ when: (d) => d.items.length === 0, message: t("invites.empty") }}>
          {(data) => (
            <Table head={[t("invites.invite"), t("overview.status"), t("invites.for"), t("invites.uses"), t("overview.expires"), ""]}>
              {data.items.map((invite) => {
                const status = inviteStatus(invite);
                return (
                  <tr key={invite.id}>
                    <td>
                      <Mono>{invite.id}</Mono>
                      <div className="muted text-xs">{formatTime(invite.created_at)}</div>
                    </td>
                    <td>
                      <Badge tone={status.tone}>{statusText(t, status.label)}</Badge>
                    </td>
                    <td>{invite.allowed_email ?? t("invites.anyone")}</td>
                    <td className="whitespace-nowrap">{t("common.count_of", { count: invite.use_count, total: invite.max_uses })}</td>
                    <td className="whitespace-nowrap">{formatTime(invite.expires_at)}</td>
                    <td className="text-right">
                      {status.label === "active" && (
                        <button type="button" className="btn btn-danger" onClick={() => setTarget(invite)}>
                          {t("common.revoke")}
                        </button>
                      )}
                    </td>
                  </tr>
                );
              })}
            </Table>
          )}
        </ResourceView>
        <Pager pager={invites.pager} />
      </Panel>
      {created && (
        <ConfirmDialog title={t("invites.copy_title")} confirmLabel={t("common.done")} busy={false} error={null} onConfirm={() => setCreated(null)}>
          <Notice tone="warn">{t("invites.shown_once", { recipient: created.allowed_email ?? t("invites.invited_person") })}</Notice>
          <Mono>{created.code}</Mono>
          <CopyButton text={created.code} label={t("invites.copy_code")} />
        </ConfirmDialog>
      )}
      {target && (
        <ConfirmDialog
          title={t("invites.revoke_title")}
          confirmLabel={t("common.revoke_now")}
          danger
          busy={revoke.busy}
          error={revoke.error}
          onCancel={() => {
            setTarget(null);
            revoke.clearError();
          }}
          onConfirm={() => revoke.run(() => api(`${path}/${target.id}`, { csrf, method: "DELETE" }))}
        >
          <p>{t("invites.revoke_body")}</p>
          <Mono>{target.id}</Mono>
        </ConfirmDialog>
      )}
    </>
  );
}

// What the server and the CHECK constraints of `organizations` take.
const SLUG = String.raw`[a-z0-9][a-z0-9\-]{0,62}`;
const MAX_NAME_CHARS = 200;

export function Organizations({ realm }: { realm: string }) {
  const { t } = useI18n();
  const csrf = useSession().csrf_token;
  const path = `/realms/${realm}/organizations`;
  const organizations = usePage<Organization>(path);
  const create = async (field: (name: string) => string) => {
    await api<Organization>(path, { csrf, body: { slug: field("slug"), display_name: field("name") } });
  };
  return (
    <>
      <RealmHeader realm={realm} current="organizations" />
      <Panel title={t("realm.organizations")}>
        <CreateForm label={t("organizations.create")} create={create} onDone={organizations.reload}>
          <Field label={t("organizations.slug")}>
            <input className="input" name="slug" pattern={SLUG} title={t("organizations.slug_rule")} required />
          </Field>
          <Field label={t("organizations.name")}>
            <input className="input" name="name" title={t("organizations.name_rule")} onChange={(event) => event.target.setCustomValidity(textError(t, event.target.value, MAX_NAME_CHARS))} required />
          </Field>
        </CreateForm>
        <ResourceView resource={organizations} empty={{ when: (d) => d.items.length === 0, message: t("organizations.empty") }}>
          {(data) => (
            <Table head={[t("organizations.organization"), t("organizations.id"), t("organizations.slug"), t("overview.status"), t("organizations.created")]}>
              {data.items.map((organization) => (
                <tr key={organization.id}>
                  <td>{organization.display_name}</td>
                  <td>
                    <Mono>{organization.id}</Mono>
                  </td>
                  <td>
                    <Mono>{organization.slug}</Mono>
                  </td>
                  <td>
                    <Badge tone={organization.status === "active" ? "ok" : "neutral"}>{statusText(t, organization.status)}</Badge>
                  </td>
                  <td className="whitespace-nowrap">{formatTime(organization.created_at)}</td>
                </tr>
              ))}
            </Table>
          )}
        </ResourceView>
        <Pager pager={organizations.pager} />
      </Panel>
    </>
  );
}
