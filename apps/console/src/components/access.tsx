"use client";

import { useState, type FormEvent, type ReactNode } from "react";
import { api, formatTime } from "@/lib/api";
import type { Invite, InviteCreated, Organization } from "@/lib/types";
import { useAction, usePage } from "@/lib/use-api";
import { OtherRealm, RealmHeader } from "./realm";
import { CopyButton } from "./security";
import { useSession } from "./session";
import { Badge, ConfirmDialog, Mono, Notice, Pager, Panel, ResourceView, Table, type Tone } from "./ui";

function inviteStatus(invite: Invite): { label: string; tone: Tone } {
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
function CreateForm(props: { noun: string; create: (field: (name: string) => string) => Promise<void>; onDone: () => void; children: ReactNode }) {
  const { busy, error, run } = useAction(props.onDone);
  const submit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const form = event.currentTarget;
    const data = new FormData(form);
    run(() => props.create((name) => String(data.get(name) ?? "").trim()).then(() => form.reset()));
  };
  return (
    <form className="flex flex-wrap items-end gap-3 border-b border-slate-200 px-4 py-3 dark:border-slate-800" onSubmit={submit}>
      {props.children}
      <button type="submit" className="btn btn-primary" disabled={busy}>
        {busy ? "Creating…" : `Create ${props.noun}`}
      </button>
      {error && <Notice tone="bad">{error}</Notice>}
    </form>
  );
}

/** The page of a realm's invites. Only an `ecosystem` realm takes any, and operators never sign in to one. */
export function Invites({ realm }: { realm: string }) {
  const own = useSession().realm === realm;
  return (
    <>
      <RealmHeader realm={realm} current="Invites" />
      {own ? (
        <Panel title="Invite codes">
          <div className="space-y-3 px-4 py-3">
            <Notice tone="neutral">
              This is the operators’ realm. Nobody signs up to it, so it takes no invites. Invites belong to ecosystem realms.
            </Notice>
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
      <Panel title="Invite codes">
        <CreateForm noun="invite" create={create} onDone={invites.reload}>
          <Field label="Email (optional)">
            <input className="input" name="email" type="email" maxLength={254} placeholder="Anyone with the code" />
          </Field>
          <Field label="Uses">
            <input className="input w-24" name="uses" type="number" min={1} max={10_000} defaultValue={1} required />
          </Field>
          <Field label="Valid for">
            <select className="input" name="ttl" defaultValue={604_800}>
              <option value={3600}>1 hour</option>
              <option value={86_400}>1 day</option>
              <option value={604_800}>7 days</option>
              <option value={2_592_000}>30 days</option>
            </select>
          </Field>
        </CreateForm>
        <ResourceView resource={invites} empty={{ when: (d) => d.items.length === 0, message: "No invites exist in this realm." }}>
          {(data) => (
            <Table head={["Invite", "Status", "For", "Uses", "Expires", ""]}>
              {data.items.map((invite) => {
                const status = inviteStatus(invite);
                return (
                  <tr key={invite.id}>
                    <td>
                      <Mono>{invite.id}</Mono>
                      <div className="muted text-xs">{formatTime(invite.created_at)}</div>
                    </td>
                    <td>
                      <Badge tone={status.tone}>{status.label}</Badge>
                    </td>
                    <td>{invite.allowed_email ?? "Anyone with the code"}</td>
                    <td className="whitespace-nowrap">{`${invite.use_count} of ${invite.max_uses}`}</td>
                    <td className="whitespace-nowrap">{formatTime(invite.expires_at)}</td>
                    <td className="text-right">
                      {status.label === "active" && (
                        <button type="button" className="btn btn-danger" onClick={() => setTarget(invite)}>
                          Revoke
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
        <ConfirmDialog title="Copy the invite code" confirmLabel="Done" busy={false} error={null} onConfirm={() => setCreated(null)}>
          <Notice tone="warn">This code is shown only once. Send it to {created.allowed_email ?? "the invited person"} over a private channel.</Notice>
          <Mono>{created.code}</Mono>
          <CopyButton text={created.code} label="Copy code" />
        </ConfirmDialog>
      )}
      {target && (
        <ConfirmDialog
          title="Revoke this invite?"
          confirmLabel="Revoke now"
          danger
          busy={revoke.busy}
          error={revoke.error}
          onCancel={() => {
            setTarget(null);
            revoke.clearError();
          }}
          onConfirm={() => revoke.run(() => api(`${path}/${target.id}`, { csrf, method: "DELETE" }))}
        >
          <p>Nobody can sign up with its code any more. Accounts it already created are kept.</p>
          <Mono>{target.id}</Mono>
        </ConfirmDialog>
      )}
    </>
  );
}

// What the server and the CHECK constraints of `organizations` take. A name is trimmed, counted
// in code points and free of control characters; a `pattern` cannot say that, as its `.` leaves
// out U+2028 and U+2029 and lets a tab through.
const SLUG = String.raw`[a-z0-9][a-z0-9\-]{0,62}`;
const nameError = (typed: string) => {
  const name = typed.trim();
  const length = [...name].length;
  return length >= 1 && length <= 200 && !/\p{Cc}/u.test(name) ? "" : "Use 1 to 200 characters, without tabs or other control characters.";
};

export function Organizations({ realm }: { realm: string }) {
  const csrf = useSession().csrf_token;
  const path = `/realms/${realm}/organizations`;
  const organizations = usePage<Organization>(path);
  const create = async (field: (name: string) => string) => {
    await api<Organization>(path, { csrf, body: { slug: field("slug"), display_name: field("name") } });
  };
  return (
    <>
      <RealmHeader realm={realm} current="Organizations" />
      <Panel title="Organizations">
        <CreateForm noun="organization" create={create} onDone={organizations.reload}>
          <Field label="Slug">
            <input className="input" name="slug" pattern={SLUG} title="1 to 63 lowercase letters, digits or -, not starting with -" required />
          </Field>
          <Field label="Name">
            <input className="input" name="name" title="1 to 200 characters" onChange={(event) => event.target.setCustomValidity(nameError(event.target.value))} required />
          </Field>
        </CreateForm>
        <ResourceView resource={organizations} empty={{ when: (d) => d.items.length === 0, message: "No organizations exist in this realm." }}>
          {(data) => (
            <Table head={["Organization", "ID", "Slug", "Status", "Created"]}>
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
                    <Badge tone={organization.status === "active" ? "ok" : "neutral"}>{organization.status}</Badge>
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
