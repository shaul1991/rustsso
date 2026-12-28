"use client";

import Link from "next/link";
import { useLayoutEffect, useRef, useState, type FormEvent, type ReactNode } from "react";
import { api, ApiError, describeError, formatTime } from "@/lib/api";
import { useGuide } from "@/lib/guide";
import { agentPrompt, APP_TYPES, envVars, pkceSnippet, type AppType, type KitSource } from "@/lib/onboarding";
import type { AppConfig, ClientView, ConfigFile, Readiness, RealmConfig, RealmSummary, RealmView, SetupPreview, SetupStatus, VerificationRequirement } from "@/lib/types";
import { useAction, useApi, type Resource } from "@/lib/use-api";
import { useI18n } from "./i18n";
import { CopyButton } from "./security";
import { useSession } from "./session";
import { Badge, ConfirmDialog, Mono, Notice, Panel, ResourceView, Table } from "./ui";

/** `new` is the page that creates one. The server refuses it too. */
const NOT_NEW = "(?!\\s*new\\s*$).*";

function Heading({ children, back }: { children: ReactNode; back?: { href: string; label: string } }) {
  const { t } = useI18n();
  const { href, label } = back ?? { href: "/", label: t("nav.dashboard") };
  return (
    <div>
      <Link className="link text-xs" href={href}>
        ← {label}
      </Link>
      <h1 className="mt-1 text-xl font-semibold tracking-tight">{children}</h1>
    </div>
  );
}

/** `ResourceView`, but it says why when the server protects the realm or does not have the setup API. */
function SetupResource<T>({ resource, children }: { resource: Resource<T> & { reload: () => void }; children: (data: T) => ReactNode }) {
  const { t } = useI18n();
  if (resource.state === "error" && resource.error.code === "realm_protected") return <Notice tone="neutral">{describeError(resource.error, t)}</Notice>;
  return <ResourceView resource={resource}>{children}</ResourceView>;
}

/** Loads `/setup` first: without it, an older server, there is nothing to write to. */
function WithSetup({ children }: { children: (status: SetupStatus) => ReactNode }) {
  const { rich } = useI18n();
  const setup = useApi<SetupStatus>("/setup");
  if (setup.state === "error" && setup.error.status === 404) {
    return (
      <Notice tone="neutral">
        {rich("setup.unsupported", { realms: <Mono>realms/*.yaml</Mono>, clients: <Mono>apps/*.yaml</Mono>, command: <Mono>rustsso plan &lt;config-dir&gt;</Mono> })}
      </Notice>
    );
  }
  return (
    <SetupResource resource={setup}>
      {(status) => (
        <>
          {!status.direct_setup_enabled && (
            <Notice tone="neutral">{rich("setup.disabled", { variable: <Mono>RUSTSSO_ADMIN_DIRECT_SETUP_ENABLED</Mono> })}</Notice>
          )}
          {children(status)}
        </>
      )}
    </SetupResource>
  );
}

function CodeBlock({ label, text, children }: { label: string; text: string; children?: ReactNode }) {
  const { t } = useI18n();
  return (
    <section aria-label={label} className="space-y-1">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h3 className="font-medium">{label}</h3>
        <span className="flex items-center gap-2">
          {children}
          <CopyButton text={text} label={t("common.copy_named", { name: label })} />
        </span>
      </div>
      <pre className="max-h-96 overflow-auto rounded border border-slate-200 bg-slate-50 p-3 font-mono text-xs dark:border-slate-800 dark:bg-slate-950">{text}</pre>
    </section>
  );
}

/** A YAML file exactly as the server wrote it. */
function YamlFile({ file }: { file: ConfigFile }) {
  const { t } = useI18n();
  return (
    <CodeBlock label="YAML" text={file.content}>
      <Mono>{file.path}</Mono>
      <a className="btn" download={file.path.split("/").at(-1)} href={`data:application/yaml;charset=utf-8,${encodeURIComponent(file.content)}`}>
        {t("setup.export_yaml")}
      </a>
    </CodeBlock>
  );
}

export function NotServed({ realm }: { realm: string }) {
  const { t, rich } = useI18n();
  return (
    <Notice tone="warn">
      <p>
        <Badge tone="warn">{t("setup.not_served")}</Badge> {rich("setup.not_served_body", { realm: <strong>{realm}</strong> })}
      </p>
      <ol className="mt-1 list-decimal pl-5">
        <li>{rich("setup.not_served_yaml", { file: <Mono>realms/{realm}.yaml</Mono> })}</li>
        <li>
          {rich("setup.not_served_keys", {
            signing: <Mono>signing.pk8</Mono>,
            mac: <Mono>mac.key</Mono>,
            directory: <Mono>secrets/realms/{realm}/</Mono>,
            doc: <Mono>docs/quickstart.md</Mono>,
          })}
        </li>
        <li>{t("setup.not_served_restart")}</li>
      </ol>
    </Notice>
  );
}

/** What to know before using a stored configuration: whether it is the applied one, and whether it is served. */
function ViewState({ view }: { view: RealmView | ClientView }) {
  const { t } = useI18n();
  return (
    <>
      {view.source === "drifted" && (
        <Notice tone="bad">{t("setup.drifted")}</Notice>
      )}
      {view.source !== "applied" && (
        <Notice tone="warn">
          {t("setup.not_applied")}
          {view.assumed_fields.length > 0 && ` ${t("setup.assumed_fields", { fields: view.assumed_fields.join(", ") })}`}
        </Notice>
      )}
      {!view.served && <NotServed realm={view.realm_id} />}
    </>
  );
}

/** Takes the focus, and so scrolls into view: the form that saved is further down. */
function Written({ view }: { view: RealmView | ClientView }) {
  const { t, rich } = useI18n();
  const text = useRef<HTMLParagraphElement>(null);
  useLayoutEffect(() => text.current?.focus(), [view]);
  return (
    <Notice tone="warn">
      <p ref={text} tabIndex={-1}>
        <strong>{t(view.result === "unchanged" ? "setup.unchanged" : "setup.saved")}</strong> {rich("setup.commit_warning", { file: <Mono>{view.file.path}</Mono> })}
      </p>
    </Notice>
  );
}

function Field({ label, hint, children }: { label: string; hint?: ReactNode; children: ReactNode }) {
  return (
    <label className="block">
      <span className="muted block text-xs">{label}</span>
      {children}
      {hint && <span className="muted block text-xs">{hint}</span>}
    </label>
  );
}

const isObject = (value: unknown): value is Record<string, unknown> => typeof value === "object" && value !== null && !Array.isArray(value);
// Every list in these documents is a set, so its order is no change.
const canonical = (value: unknown) => JSON.stringify(Array.isArray(value) ? [...value].sort() : (value ?? null));

/** Paths of the values that differ, for the operator to confirm. */
export function changedFields(before: unknown, after: unknown, path = ""): string[] {
  if (isObject(before) && isObject(after)) {
    const keys = [...new Set([...Object.keys(before), ...Object.keys(after)])];
    return keys.flatMap((key) => changedFields(before[key], after[key], path ? `${path}.${key}` : key));
  }
  return canonical(before) === canonical(after) ? [] : [path];
}

interface Checked<C> {
  config: C;
  result: SetupPreview;
}

/** The fields of one document, then the server's YAML of it, then a confirmed save. The server decides what is valid. */
function ConfigForm<C extends RealmConfig | AppConfig, V extends RealmView | ClientView>(props: {
  kind: "realm" | "client";
  /** The stored document and its fingerprint; null to create one. */
  stored: { config: C; sha: string } | null;
  path: string;
  status: SetupStatus;
  build: () => C;
  onChecked?: (checked: { config: C; file: ConfigFile } | null) => void;
  onSaved: (view: V) => void;
  /** Shown with the YAML instead of the save button while direct setup is off. */
  exported?: (config: C, file: ConfigFile) => ReactNode;
  children: ReactNode;
}) {
  const { t, rich } = useI18n();
  const { kind, stored, path, status, build, onChecked, onSaved, exported, children } = props;
  const csrf = useSession().csrf_token;
  const [checked, setChecked] = useState<Checked<C> | null>(null);
  const [confirming, setConfirming] = useState(false);
  const [stepUp, setStepUp] = useState(false);
  const check = useAction(() => {});
  const save = useAction(() => setConfirming(false));

  const discard = () => {
    if (checked) onChecked?.(null);
    setChecked(null);
  };
  const preview = (event: FormEvent) => {
    event.preventDefault();
    const config = build();
    // What was accepted before says nothing about this answer, which may be a refusal.
    discard();
    check.run(async () => {
      const result = await api<SetupPreview>("/setup/preview", { csrf, body: { [kind]: config } });
      setChecked({ config, result });
      const [file] = result.files;
      onChecked?.(result.valid && file ? { config, file } : null);
    });
  };
  const write = ({ config }: Checked<C>) => {
    setStepUp(false);
    save.run(async () => {
      try {
        const init = stored ? { method: "PUT" as const, csrf, body: { config, expected_config_sha256: stored.sha } } : { csrf, body: { config } };
        onSaved(await api<V>(path, init));
      } catch (err) {
        setStepUp(err instanceof ApiError && err.code === "step_up_required");
        throw err;
      }
    });
  };

  const id = checked && ("app_id" in checked.config ? checked.config.app_id : checked.config.realm_id);
  const changes = checked && stored ? changedFields(stored.config, checked.config) : [];
  const file = checked?.result.valid ? checked.result.files[0] : undefined;
  const verb = stored ? "save" : "create";
  const label = t(`setup.${verb}_${kind}`);
  return (
    <div className="space-y-4 px-4 py-3">
      {/* Any edit makes the preview below stale, so it goes. */}
      <form onSubmit={preview} onChange={discard}>
        <fieldset disabled={check.busy || confirming} className="space-y-4">
          {children}
          <button type="submit" className="btn">
            {check.busy ? t("setup.checking") : t("setup.preview")}
          </button>
        </fieldset>
      </form>
      {check.error && <Notice tone="bad">{check.error}</Notice>}
      {checked && !checked.result.valid && (
        <Notice tone="bad">
          <p>{t("setup.refused")}</p>
          <ul className="list-disc pl-5">
            {checked.result.violations.map((v, i) => (
              <li key={i}>
                {v.rule} {v.resource}: {v.message}
              </li>
            ))}
          </ul>
        </Notice>
      )}
      {checked && file && (
        <section aria-label={t("setup.preview_section")} className="space-y-3 border-t border-slate-200 pt-3 dark:border-slate-800">
          <p>
            {t("setup.accepted")} {stored && (changes.length > 0 ? t("setup.changes", { fields: changes.join(", ") }) : t("setup.same"))}
          </p>
          <YamlFile file={file} />
          {status.direct_setup_enabled ? (
            <button type="button" className="btn btn-primary" disabled={stored !== null && changes.length === 0} onClick={() => setConfirming(true)}>
              {label}…
            </button>
          ) : (
            exported?.(checked.config, file)
          )}
        </section>
      )}
      {checked && file && confirming && (
        <ConfirmDialog
          title={t(`setup.${verb}_${kind}_title`, { id: id ?? "" })}
          confirmLabel={label}
          busy={save.busy}
          error={save.error}
          onCancel={() => {
            setConfirming(false);
            setStepUp(false);
            save.clearError();
          }}
          onConfirm={() => write(checked)}
        >
          <p>
            {stored ? t("setup.confirm_changes", { fields: changes.join(", ") }) : t("setup.confirm_new")} {t("setup.confirm_effect")}
          </p>
          <p>{rich("setup.confirm_commit", { file: <Mono>{file.path}</Mono> })}</p>
          {stepUp && (
            <p>
              {rich("setup.step_up", {
                link: (
                  <Link className="link" href="/login">
                    {t("common.sign_in_again")}
                  </Link>
                ),
              })}
            </p>
          )}
        </ConfirmDialog>
      )}
    </div>
  );
}

// ---------------------------------------------------------------------------------------------
// Realms

const NEW_REALM: RealmConfig = {
  schema_version: 1,
  realm_id: "",
  kind: "ecosystem",
  mfa_policy: "optional_step_up",
  session_idle_sec: 1800,
  prevent_email_merge: true,
  allow_self_recovery: false,
  impersonation_max_sec: 900,
  sms_daily_cap: 0,
};

function RealmForm({ view, status, onSaved }: { view: RealmView | null; status: SetupStatus; onSaved: (view: RealmView) => void }) {
  const { t } = useI18n();
  const base = view?.config ?? NEW_REALM;
  const [draft, setDraft] = useState(base);
  const number = (key: "session_idle_sec" | "impersonation_max_sec" | "sms_daily_cap") => ({
    className: "input w-28",
    type: "number",
    required: true,
    value: Number.isNaN(draft[key]) ? "" : draft[key],
    onChange: (event: { target: HTMLInputElement }) => setDraft({ ...draft, [key]: event.target.valueAsNumber }),
  });
  // Weakening these is what GitOps approval is for. A new realm has nothing to weaken yet.
  const mfaLocked = view?.config.mfa_policy === "required_passkey";
  const recoveryLocked = view?.config.allow_self_recovery === false;
  return (
    <ConfigForm<RealmConfig, RealmView>
      kind="realm"
      stored={view && { config: view.config, sha: view.config_sha256 }}
      path={view ? `/realms/${view.realm_id}/config` : "/realms"}
      status={status}
      build={() => draft}
      onSaved={onSaved}
      exported={() => <p className="muted">{t("setup.realm.prompt_later")}</p>}
    >
      <div className="grid gap-4 sm:grid-cols-2">
        <Field label={t("setup.realm.id")} hint={t(view ? "setup.realm.id_fixed" : "setup.realm.id_rule")}>
          <input className="input w-full" value={draft.realm_id} disabled={!!view} required pattern={NOT_NEW} title={t("setup.new_reserved")} maxLength={63} spellCheck={false} autoComplete="off" onChange={(event) => setDraft({ ...draft, realm_id: event.target.value.trim() })} />
        </Field>
        <Field label={t("overview.kind")} hint={t("setup.realm.kind_hint")}>
          <input className="input w-full" value={draft.kind} disabled />
        </Field>
        <Field label={t("dashboard.mfa_policy")} hint={mfaLocked && t("setup.realm.mfa_locked")}>
          <select className="input w-full" value={draft.mfa_policy} disabled={mfaLocked} onChange={(event) => setDraft({ ...draft, mfa_policy: event.target.value as RealmConfig["mfa_policy"] })}>
            <option value="optional_step_up">optional_step_up</option>
            <option value="required_passkey">required_passkey</option>
          </select>
        </Field>
        <Field label={t("setup.realm.idle")} hint={t("setup.range", { min: 300, max: 43_200 })}>
          <input {...number("session_idle_sec")} min={300} max={43_200} />
        </Field>
        <Field label={t("setup.realm.impersonation")} hint={view ? t("setup.realm.impersonation_locked", { min: 1, max: view.config.impersonation_max_sec }) : t("setup.range", { min: 1, max: 900 })}>
          <input {...number("impersonation_max_sec")} min={1} max={view?.config.impersonation_max_sec ?? 900} />
        </Field>
        <Field label={t("setup.realm.sms")} hint={t("setup.realm.sms_hint")}>
          <input {...number("sms_daily_cap")} min={0} max={20} />
        </Field>
        <Field label={t("setup.realm.recovery")} hint={recoveryLocked && t("setup.realm.recovery_locked")}>
          <input type="checkbox" checked={draft.allow_self_recovery} disabled={recoveryLocked} onChange={(event) => setDraft({ ...draft, allow_self_recovery: event.target.checked })} />
        </Field>
        <Field label={t("setup.realm.no_merge")} hint={t("setup.realm.always_on")}>
          <input type="checkbox" checked={draft.prevent_email_merge} disabled />
        </Field>
      </div>
    </ConfigForm>
  );
}

function RealmEditor({ loaded, status }: { loaded: RealmView | null; status: SetupStatus }) {
  const { t } = useI18n();
  const guide = useGuide();
  const [view, setView] = useState(loaded);
  const [written, setWritten] = useState(false);
  const onSaved = (saved: RealmView) => {
    setView(saved);
    setWritten(true);
    guide.note({ realm_id: saved.realm_id });
  };
  return (
    <>
      {written && view && <Written view={view} />}
      {view && (
        <Panel title={t("setup.stored")}>
          <div className="space-y-3 px-4 py-3">
            <ViewState view={view} />
            <YamlFile file={view.file} />
          </div>
        </Panel>
      )}
      {view && <RealmClients realm={view.realm_id} served={view.served} canCreate={status.can_manage_clients} />}
      <Panel title={view ? t("setup.realm.panel_edit") : t("setup.realm.panel_new")}>
        <RealmForm key={view?.config_sha256 ?? "new"} view={view} status={status} onSaved={onSaved} />
      </Panel>
    </>
  );
}

function RealmClients({ realm, served, canCreate }: { realm: string; served: boolean; canCreate: boolean }) {
  const { t } = useI18n();
  const base = `/setup/realms/${realm}/clients`;
  return (
    <Panel
      title={t("overview.clients")}
      action={
        canCreate && (
          <Link className="link" href={`${base}/new`}>
            {t("overview.create_client")}
          </Link>
        )
      }
    >
      {served ? <ServedClients realm={realm} base={base} /> : <p className="muted px-4 py-3">{t("setup.realm.clients_later")}</p>}
    </Panel>
  );
}

function ServedClients({ realm, base }: { realm: string; base: string }) {
  const { t } = useI18n();
  const summary = useApi<RealmSummary>(`/realms/${realm}/summary`);
  return (
    <ResourceView resource={summary} empty={{ when: (data) => data.clients.length === 0, message: t("overview.no_clients") }}>
      {(data) => (
        <Table head={[t("overview.client_id"), t("overview.allowed_scopes"), t("overview.redirect_uris")]}>
          {data.clients.map((client) => (
            <tr key={client.client_id}>
              <td>
                <Link className="link" href={`${base}/${client.client_id}`}>
                  {client.client_id}
                </Link>
              </td>
              <td>
                <Mono>{client.allowed_scopes.join(" ") || "—"}</Mono>
              </td>
              <td className="tabular-nums">{client.redirect_uri_count}</td>
            </tr>
          ))}
        </Table>
      )}
    </ResourceView>
  );
}

function StoredRealm({ realm, status }: { realm: string; status: SetupStatus }) {
  const view = useApi<RealmView>(`/realms/${realm}/config`);
  return <SetupResource resource={view}>{(data) => <RealmEditor loaded={data} status={status} />}</SetupResource>;
}

function NoPermission({ permission }: { permission: string }) {
  const { rich } = useI18n();
  return <Notice tone="neutral">{rich("setup.no_permission", { permission: <Mono>{permission}</Mono> })}</Notice>;
}

/** `/setup/realms/new` without `realm`, else `/setup/realms/{realm}`. */
export function RealmSetup({ realm }: { realm?: string }) {
  const { t } = useI18n();
  return (
    <>
      <Heading>{realm ? t("setup.realm.heading", { realm }) : t("setup.realm.heading_new")}</Heading>
      <WithSetup>
        {(status) =>
          realm ? <StoredRealm key={realm} realm={realm} status={status} /> : status.can_manage_realms ? <RealmEditor loaded={null} status={status} /> : <NoPermission permission="admin:realms:manage" />
        }
      </WithSetup>
    </>
  );
}

// ---------------------------------------------------------------------------------------------
// Clients

const newClient = (realm: string): AppConfig => ({
  schema_version: 1,
  app_id: "",
  realm,
  tier: "first_party",
  region_policy: { supported_regions: ["KR"], allowed_countries: ["KR"], cross_region_access: "deny" },
  auth_methods: ["passkey"],
  verification_requirements: {},
  oidc: {
    pkce_required: true,
    pkce_method: "S256",
    audience: "",
    access_token_ttl_sec: 300,
    refresh_token_rotation: true,
    redirect_uris: [],
    backchannel_logout_uri: null,
    allowed_scopes: ["openid"],
    token_exchange: { enabled: false, allowed_target_audiences: [], require_actor_claim: true },
    pairwise_sector: null,
    consent_required: true,
  },
  authz: { delegated_admin_enabled: false, cache_ttl_sec: 0, authoritative_actions: [] },
  legacy_migration: { allow_inbound_api_key: false, sunset_date: null, outbound_key_refs: [] },
});

/** The sign-in methods a direct write may add. Any other one a client already has can only be taken away. */
const AUTH_METHODS = ["passkey", "google", "apple", "kakao", "naver"];
const REDIRECT_EXAMPLE: Record<Exclude<AppType, "backend">, string> = {
  web: "https://shop.example.com/auth/callback",
  spa: "https://shop.example.com/auth/callback",
  ai_agent: "http://127.0.0.1:8765/callback",
};
const unique = (parts: string[]) => [...new Set(parts.map((part) => part.trim()).filter(Boolean))];
/** Region and country codes. */
const codes = (text: string) => unique(text.split(/[\s,]+/));
// A comma is a valid character of a redirect URI and of a scope, so it separates neither.
const lines = (text: string) => unique(text.split("\n"));
const words = (text: string) => unique(text.split(/\s+/));

/** The verification inputs of a new client. What a region needs is the server's to say. */
const VERSION_FIELDS = { EU: ["gdpr_terms_version", "setup.client.terms_eu"], US: ["terms_version", "setup.client.terms_us"] } as const;
type Verified = keyof typeof VERSION_FIELDS;

function ClientForm(props: {
  realm: string;
  view: ClientView | null;
  status: SetupStatus;
  appType: AppType;
  onAppType: (type: AppType) => void;
  onSaved: (view: ClientView) => void;
}) {
  const { t } = useI18n();
  const { realm, view, status, appType, onAppType, onSaved } = props;
  const guide = useGuide();
  const base = view?.config ?? newClient(realm);
  const [draft, setDraft] = useState({
    app_id: base.app_id,
    redirect_uris: base.oidc.redirect_uris.join("\n"),
    allowed_scopes: base.oidc.allowed_scopes.join(" "),
    supported_regions: base.region_policy.supported_regions.join(", "),
    allowed_countries: base.region_policy.allowed_countries.join(", "),
    cross_region_access: base.region_policy.cross_region_access as string,
    audience: base.oidc.audience,
    access_token_ttl_sec: String(base.oidc.access_token_ttl_sec),
    backchannel_logout_uri: base.oidc.backchannel_logout_uri ?? "",
  });
  const [methods, setMethods] = useState(base.auth_methods);
  const [verified, setVerified] = useState<Record<Verified, { min_age: string; version: string }>>({ EU: { min_age: "", version: "" }, US: { min_age: "", version: "" } });
  const bind = (key: keyof typeof draft) => ({
    className: "input w-full",
    value: draft[key],
    spellCheck: false,
    autoComplete: "off",
    onChange: (event: { target: { value: string } }) => setDraft({ ...draft, [key]: event.target.value }),
  });
  const regions = codes(draft.supported_regions);
  const asked = view ? [] : (Object.keys(VERSION_FIELDS) as Verified[]).filter((region) => regions.includes(region));

  const build = (): AppConfig => {
    const app_id = draft.app_id.trim();
    const requirements = asked.map((region): [string, VerificationRequirement] => {
      const { min_age, version } = verified[region];
      return [region, { min_age: min_age ? Number(min_age) : null, [VERSION_FIELDS[region][0]]: version.trim() || null }];
    });
    // Everything without an input above keeps the stored value.
    return {
      ...base,
      app_id,
      region_policy: {
        supported_regions: regions,
        allowed_countries: codes(draft.allowed_countries),
        cross_region_access: draft.cross_region_access as AppConfig["region_policy"]["cross_region_access"],
      },
      auth_methods: methods,
      verification_requirements: view ? base.verification_requirements : Object.fromEntries(requirements),
      oidc: {
        ...base.oidc,
        audience: draft.audience.trim() || `api:${app_id}`,
        access_token_ttl_sec: Number(draft.access_token_ttl_sec),
        redirect_uris: lines(draft.redirect_uris),
        backchannel_logout_uri: draft.backchannel_logout_uri.trim() || null,
        allowed_scopes: words(draft.allowed_scopes),
      },
    };
  };
  const kitOf = (config: AppConfig, file: ConfigFile): KitSource => {
    const issuer = view?.issuer ?? `${status.public_base_url.replace(/\/+$/, "")}/realms/${realm}`;
    return { client_id: config.app_id, issuer, discovery_url: view?.discovery_url ?? `${issuer}/.well-known/openid-configuration`, config, file };
  };

  return (
    <ConfigForm<AppConfig, ClientView>
      kind="client"
      stored={view && { config: view.config, sha: view.config_sha256 }}
      path={view ? `/realms/${realm}/clients/${view.client_id}/config` : `/realms/${realm}/clients`}
      status={status}
      build={build}
      onChecked={(checked) => {
        if (!status.direct_setup_enabled) guide.preview(checked && kitOf(checked.config, checked.file));
      }}
      onSaved={onSaved}
      exported={(config, file) => <CopyButton text={agentPrompt(kitOf(config, file), appType)} label={t("common.copy_named", { name: t("kit.prompt") })} />}
    >
      <Field label={t("setup.client.app_type")} hint={`${t(`app_type.${appType}_note`)} ${t("setup.client.app_type_hint")}`}>
        <AppTypeSelect value={appType} onChange={onAppType} />
      </Field>
      <div className="grid gap-4 sm:grid-cols-2">
        <Field label={t("overview.client_id")} hint={t(view ? "setup.client.id_fixed" : "setup.client.id_rule")}>
          <input {...bind("app_id")} disabled={!!view} required pattern={NOT_NEW} title={t("setup.new_reserved")} maxLength={64} />
        </Field>
        <Field label={t("setup.client.audience")} hint={t(view ? "common.gitops_only" : "setup.client.audience_default")}>
          <input {...bind("audience")} disabled={!!view} placeholder={`api:${draft.app_id.trim() || t("setup.client.id_placeholder")}`} />
        </Field>
        <Field label={t("overview.redirect_uris")} hint={t("setup.client.redirect_hint")}>
          <textarea {...bind("redirect_uris")} className="input h-20 w-full py-1 font-mono text-xs" placeholder={appType === "backend" ? t("setup.client.redirect_backend") : REDIRECT_EXAMPLE[appType]} />
        </Field>
        <Field label={t("overview.allowed_scopes")} hint={t("setup.client.scopes_hint")}>
          <textarea {...bind("allowed_scopes")} className="input h-20 w-full py-1 font-mono text-xs" required />
        </Field>
        <Field label={t("setup.client.regions")} hint={t("setup.client.regions_hint")}>
          <input {...bind("supported_regions")} required />
        </Field>
        <Field label={t("setup.client.countries")} hint={t("setup.client.countries_hint")}>
          <input {...bind("allowed_countries")} required />
        </Field>
        {asked.map((region) => {
          const [, versionLabel] = VERSION_FIELDS[region];
          const set = (patch: Partial<(typeof verified)[Verified]>) => setVerified({ ...verified, [region]: { ...verified[region], ...patch } });
          return (
            <div key={region} className="flex gap-4 sm:col-span-2">
              <Field label={t("setup.client.minimum_age", { region })}>
                <input className="input w-28" type="number" min={1} value={verified[region].min_age} onChange={(event) => set({ min_age: event.target.value })} />
              </Field>
              <Field label={t(versionLabel)}>
                <input className="input" value={verified[region].version} onChange={(event) => set({ version: event.target.value })} />
              </Field>
            </div>
          );
        })}
        <Field label={t("setup.client.cross_region")}>
          <select {...bind("cross_region_access")}>
            <option value="deny">deny</option>
            <option value="require_transfer_consent">require_transfer_consent</option>
          </select>
        </Field>
        <Field label={t("setup.client.token_ttl")} hint={t("setup.range", { min: 60, max: 900 })}>
          <input {...bind("access_token_ttl_sec")} className="input w-28" type="number" min={60} max={900} required />
        </Field>
        <Field label={t("setup.client.logout_uri")} hint={t("setup.client.https_only")}>
          <input {...bind("backchannel_logout_uri")} />
        </Field>
        <fieldset>
          <legend className="muted text-xs">{t("setup.client.methods")}</legend>
          <div className="flex flex-wrap gap-x-4 gap-y-1">
            {[...new Set([...AUTH_METHODS, ...base.auth_methods])].map((method) => (
              <label key={method} className="flex items-center gap-1.5">
                <input type="checkbox" checked={methods.includes(method)} onChange={(event) => setMethods(event.target.checked ? [...methods, method] : methods.filter((m) => m !== method))} />
                {method}
              </label>
            ))}
          </div>
          <span className="muted block text-xs">{t("setup.client.methods_hint")}</span>
        </fieldset>
      </div>
      <p className="muted text-xs">{t("setup.client.always_on")}</p>
      <GitopsOnly config={base} stored={!!view} />
    </ConfigForm>
  );
}

function GitopsOnly({ config, stored }: { config: AppConfig; stored: boolean }) {
  const { t } = useI18n();
  const fields: [string, unknown][] = [
    ["tier", config.tier],
    ["oidc.token_exchange", config.oidc.token_exchange],
    ["oidc.pairwise_sector", config.oidc.pairwise_sector],
    ["oidc.consent_required", config.oidc.consent_required],
    ["authz", config.authz],
    ["legacy_migration", config.legacy_migration],
    ...(stored ? [["verification_requirements", config.verification_requirements] as [string, unknown]] : []),
  ];
  return (
    <details>
      <summary className="muted cursor-pointer text-xs">{t("setup.client.gitops_fields")}</summary>
      <p className="muted py-2 text-xs">{t("setup.client.gitops_fields_why")}</p>
      <div className="grid gap-3 sm:grid-cols-2">
        {fields.map(([name, value]) => (
          <Field key={name} label={name}>
            <input className="input w-full font-mono text-xs" disabled value={typeof value === "string" ? value : JSON.stringify(value)} />
          </Field>
        ))}
      </div>
    </details>
  );
}

export function AppTypeSelect({ value, onChange }: { value: AppType; onChange: (type: AppType) => void }) {
  const { t } = useI18n();
  return (
    <select className="input w-full" value={value} onChange={(event) => onChange(event.target.value as AppType)}>
      {APP_TYPES.map((type) => (
        <option key={type} value={type}>
          {t(`app_type.${type}`)}
        </option>
      ))}
    </select>
  );
}

function ClientEditor({ realm, loaded, status }: { realm: string; loaded: ClientView | null; status: SetupStatus }) {
  const { t } = useI18n();
  const guide = useGuide();
  const [view, setView] = useState(loaded);
  const [written, setWritten] = useState(false);
  const [appType, setAppType] = useState<AppType>(guide.record?.app_type ?? "web");
  const onSaved = (saved: ClientView) => {
    setView(saved);
    setWritten(true);
    guide.note({ realm_id: realm, client_id: saved.client_id, app_type: appType });
  };
  return (
    <>
      {written && view && <Written view={view} />}
      {view && <ViewState view={view} />}
      {view && (
        <Panel title={t("setup.client.kit")}>
          <IntegrationKit source={view} served={view.served} appType={appType} dpop={status.dpop_supported} />
        </Panel>
      )}
      {view && (
        <Panel title={t("setup.client.check")}>
          <ReadinessCheck realm={realm} client={view.client_id} />
        </Panel>
      )}
      <Panel title={view ? t("setup.client.panel_edit") : t("setup.client.panel_new")}>
        <ClientForm
          key={view?.config_sha256 ?? "new"}
          realm={realm}
          view={view}
          status={status}
          appType={appType}
          onAppType={(type) => {
            setAppType(type);
            guide.note({ app_type: type });
          }}
          onSaved={onSaved}
        />
      </Panel>
    </>
  );
}

function StoredClient({ realm, client, status }: { realm: string; client: string; status: SetupStatus }) {
  const view = useApi<ClientView>(`/realms/${realm}/clients/${client}/config`);
  return <SetupResource resource={view}>{(data) => <ClientEditor realm={realm} loaded={data} status={status} />}</SetupResource>;
}

/** `/setup/realms/{realm}/clients/new` without `client`, else `/setup/realms/{realm}/clients/{client}`. */
export function ClientSetup({ realm, client }: { realm: string; client?: string }) {
  const { t } = useI18n();
  return (
    <>
      <Heading back={{ href: `/setup/realms/${realm}`, label: t("setup.client.back", { realm }) }}>{client ? t("setup.client.heading", { client }) : t("setup.client.heading_new", { realm })}</Heading>
      <WithSetup>
        {(status) => {
          if (client) return <StoredClient key={`${realm}/${client}`} realm={realm} client={client} status={status} />;
          if (!status.can_manage_clients) return <NoPermission permission="admin:clients:manage" />;
          // `/setup` lists ecosystem realms only, so a realm of operators never gets the form.
          if (!status.realms_truncated && !status.realms.some((r) => r.realm_id === realm)) {
            return <Notice tone="neutral">{t("setup.client.not_ecosystem", { realm })}</Notice>;
          }
          return <ClientEditor key={realm} realm={realm} loaded={null} status={status} />;
        }}
      </WithSetup>
    </>
  );
}

// ---------------------------------------------------------------------------------------------
// After the client exists

/** Everything an application needs to connect. There is no secret to show: these clients have none. */
export function IntegrationKit({ source, served, appType, dpop }: { source: KitSource; served: boolean; appType: AppType; dpop: boolean }) {
  const { t, rich } = useI18n();
  const { redirect_uris } = source.config.oidc;
  const values = [
    [t("kit.issuer"), t("kit.issuer"), source.issuer],
    [t(served ? "kit.discovery" : "kit.discovery_later"), t("kit.discovery"), source.discovery_url],
    [t("overview.client_id"), t("overview.client_id"), source.client_id],
  ] as const;
  return (
    <div className="space-y-4 px-4 py-3">
      <dl className="space-y-2">
        {values.map(([label, name, value]) => (
          <div key={label} className="flex flex-wrap items-center justify-between gap-2">
            <div className="min-w-0">
              <dt className="muted text-xs">{label}</dt>
              <dd>
                <Mono>{value}</Mono>
              </dd>
            </div>
            <CopyButton text={value} label={t("common.copy_named", { name })} />
          </div>
        ))}
      </dl>
      <p>{t("kit.no_secret")}</p>
      <p className="muted">{t(dpop ? "kit.dpop_supported" : "kit.dpop_unsupported")}</p>
      <CodeBlock label={t("kit.env")} text={envVars(source)} />
      {redirect_uris.length > 1 && <p className="muted text-xs">{t("kit.first_redirect", { count: redirect_uris.length })}</p>}
      <p className="muted">{t(`app_type.${appType}_note`)}</p>
      {redirect_uris.length > 0 ? (
        <CodeBlock label={t("kit.pkce")} text={pkceSnippet(source, appType)} />
      ) : (
        <p className="muted">{rich("kit.no_redirect", { audience: <Mono>{source.config.oidc.audience}</Mono> })}</p>
      )}
      <YamlFile file={source.file} />
      <CodeBlock label={t("kit.prompt")} text={agentPrompt(source, appType)} />
      <p className="muted text-xs">{t("kit.prompt_help")}</p>
    </div>
  );
}

function ReadinessCheck({ realm, client }: { realm: string; client: string }) {
  return <ReadinessView readiness={useApi<Readiness>(`/realms/${realm}/clients/${client}/readiness`)} />;
}

export function ReadinessView({ readiness }: { readiness: Resource<Readiness> & { reload: () => void } }) {
  const { t } = useI18n();
  return (
    <SetupResource resource={readiness}>
      {(data) => (
        <div className="space-y-2 px-4 py-3">
          <div className="flex items-center justify-between gap-2">
            <Badge tone={data.login_verified ? "ok" : "warn"}>{data.login_verified ? t("readiness.confirmed") : t("readiness.not_confirmed")}</Badge>
            <button type="button" className="btn" onClick={readiness.reload}>
              {t("readiness.check_again")}
            </button>
          </div>
          <dl>
            {[
              [t("readiness.realm_served"), t(data.realm_served ? "common.yes" : "common.no")],
              [t("readiness.client_registered"), t(data.client_registered ? "common.yes" : "common.no")],
              [t("overview.redirect_uris"), data.redirect_uri_count],
              [t("readiness.portal"), t(data.portal_enabled ? "common.on" : "common.off")],
              [t("readiness.last_code"), formatTime(data.last_code_issued_at)],
              [t("readiness.last_token"), formatTime(data.last_token_issued_at)],
            ].map(([label, value]) => (
              <div key={label} className="flex justify-between gap-3">
                <dt className="muted">{label}</dt>
                <dd>{value}</dd>
              </div>
            ))}
          </dl>
          <p className="muted text-xs">{t("readiness.source", { hours: data.window_hours })}</p>
        </div>
      )}
    </SetupResource>
  );
}
