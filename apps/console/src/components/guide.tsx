"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { useEffect, useLayoutEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { api, describeError } from "@/lib/api";
import { clearGuide, GuideContext, NEW_GUIDE, readGuide, useGuide, writeGuide, type Guide, type GuideRecord } from "@/lib/guide";
import type { ClientView, Overview, Readiness, RealmSummary, SetupStatus } from "@/lib/types";
import { useApi, useLoader, type Resource } from "@/lib/use-api";
import { useI18n } from "./i18n";
import { CopyButton } from "./security";
import { AppTypeSelect, IntegrationKit, NotServed, ReadinessView } from "./setup";
import { Badge, Mono, Notice } from "./ui";

const HEADER_BUTTON = "guide-header";
/** The record after a reset. It is on screen but not in storage until the operator does something. */
const RESET: GuideRecord = { ...NEW_GUIDE };

type State = Pick<Guide, "record" | "visible" | "previewed" | "revision" | "focus">;

/** The record with `patch`. A sign-in confirmed for one client says nothing about another, so the guide is then not completed. */
function choose({ record, visible }: State, patch: Partial<GuideRecord>): GuideRecord {
  const before = record ?? NEW_GUIDE;
  const after = { ...before, ...patch };
  const other = after.realm_id !== before.realm_id || after.client_id !== before.client_id;
  return other && after.status === "completed" ? { ...after, status: visible ? "open" : "dismissed" } : after;
}

/** Holds the guide of one operator. Key it by `sub`. */
export function GuideProvider({ sub, children }: { sub: string; children: ReactNode }) {
  const pathname = usePathname();
  const [state, setState] = useState<State>(() => {
    const record = readGuide(sub);
    return { record, visible: record?.status === "open", previewed: null, revision: 0, focus: 0 };
  });
  const opener = useRef(HEADER_BUTTON);
  const returnFocus = useRef(false);

  // The first visit to the dashboard. The record this leaves is why it happens once.
  if (state.record === null && pathname === "/") setState({ ...state, record: NEW_GUIDE, visible: true });

  // Before paint: once the guide was seen, it is on record, even if the page is reloaded at once.
  useLayoutEffect(() => {
    if (state.record && state.record !== RESET) writeGuide(sub, state.record);
  }, [sub, state.record]);

  useEffect(() => {
    if (state.visible || !returnFocus.current) return;
    returnFocus.current = false;
    (document.getElementById(opener.current) ?? document.getElementById(HEADER_BUTTON))?.focus();
  }, [state.visible]);

  const actions = useMemo<Omit<Guide, keyof State>>(() => {
    const update = (change: (record: GuideRecord, state: State) => Partial<State>) => setState((s) => ({ ...s, ...change(s.record ?? NEW_GUIDE, s) }));
    return {
      open: (from, step = 1) => {
        opener.current = from;
        update((record, { focus }) => ({ record: { ...record, status: "open", step }, visible: true, focus: focus + 1 }));
      },
      close: () => {
        returnFocus.current = true;
        update((record) => ({ record: { ...record, status: record.status === "completed" ? "completed" : "dismissed" }, visible: false }));
      },
      reset: () => {
        clearGuide(sub);
        update((_, { focus }) => ({ record: RESET, previewed: null, focus: focus + 1 }));
      },
      goTo: (step) => update((record, { focus }) => ({ record: { ...record, step }, focus: focus + 1 })),
      note: (patch) =>
        setState((s) => {
          if (!s.record) return s;
          // A client belongs to its realm: another realm means no client is chosen yet.
          const moved = patch.realm_id !== undefined && patch.realm_id !== s.record.realm_id;
          const record = choose(s, { ...(moved && { client_id: null }), ...patch });
          const picked = patch.realm_id !== undefined || patch.client_id !== undefined;
          return {
            ...s,
            record,
            previewed: picked ? null : s.previewed,
            revision: s.revision + (picked ? 1 : 0),
          };
        }),
      preview: (previewed) =>
        setState((s) => {
          if (!s.record || !previewed) return { ...s, previewed };
          // The guide is about the previewed client now. Another one chosen before no longer is.
          const realm_id = previewed.config.realm;
          const same = s.record.realm_id === realm_id && s.record.client_id === previewed.client_id;
          return { ...s, previewed, record: same ? s.record : choose(s, { realm_id, client_id: null }) };
        }),
    };
  }, [sub]);

  const guide = useMemo(() => ({ ...state, ...actions }), [state, actions]);
  return <GuideContext.Provider value={guide}>{children}</GuideContext.Provider>;
}

export function GuideButton({ id = HEADER_BUTTON }: { id?: string }) {
  const { t } = useI18n();
  const { open } = useGuide();
  return (
    <button id={id} type="button" className="btn btn-primary whitespace-nowrap" onClick={() => open(id)}>
      {t("guide.title")}
    </button>
  );
}

/** The guide controls of the Overview. A closed guide can be continued while there is no client to sign in with. */
export function OverviewGuide({ overview }: { overview: Overview | null }) {
  const { t } = useI18n();
  const { record, open } = useGuide();
  const ecosystem = overview?.realms.filter((realm) => realm.kind === "ecosystem");
  const unfinished = ecosystem?.every((realm) => realm.clients === 0);
  return (
    <>
      {record?.status === "dismissed" && unfinished && (
        <button id="guide-continue" type="button" className="btn whitespace-nowrap" onClick={() => open("guide-continue", record.step)}>
          {t("guide.continue")}
        </button>
      )}
      <GuideButton id="guide-overview" />
    </>
  );
}

const STEPS = ["guide.step.1", "guide.step.2", "guide.step.3", "guide.step.4", "guide.step.5"] as const;

/** The guide beside the page. It is no dialog: it traps no focus and the page stays usable. */
export function GuidePanel() {
  const { visible, record } = useGuide();
  return visible && record ? <OpenGuide record={record} /> : null;
}

function OpenGuide({ record }: { record: GuideRecord }) {
  const { t, rich } = useI18n();
  const { close, reset, goTo, note, previewed, revision, focus } = useGuide();
  const { step, realm_id, client_id } = record;
  const setup = useApi<SetupStatus>("/setup");
  const client = useLoader(
    useMemo(() => () => (realm_id && client_id ? api<ClientView>(`/realms/${realm_id}/clients/${client_id}/config`) : Promise.resolve(null)), [realm_id, client_id]),
  );
  const chosen = realm_id && client_id ? `/realms/${realm_id}/clients/${client_id}` : null;
  // Asked for in step 5, and for the mark on step 5 once it was reached.
  const asked = step === 5 || record.status === "completed" ? chosen : null;
  const readiness = useLoader(useMemo(() => async () => ({ of: asked, data: asked ? await api<Readiness>(`${asked}/readiness`) : null }), [asked]));
  const heading = useRef<HTMLHeadingElement>(null);
  const [kitRead, setKitRead] = useState(false);

  const { reload: reloadSetup } = setup;
  const { reload: reloadClient } = client;
  const { reload: reloadReadiness } = readiness;
  useEffect(() => {
    if (revision === 0) return;
    reloadSetup();
    reloadClient();
    reloadReadiness();
  }, [revision, reloadSetup, reloadClient, reloadReadiness]);

  useEffect(() => {
    if (focus > 0) heading.current?.focus();
  }, [focus]);

  useEffect(() => {
    // In the capture phase, so an open dialog is still there: Escape is then for the dialog.
    const onKey = (event: KeyboardEvent) => event.key === "Escape" && !document.querySelector('[role="dialog"]') && close();
    window.addEventListener("keydown", onKey, true);
    return () => window.removeEventListener("keydown", onKey, true);
  }, [close]);

  const status = setup.state === "ok" ? setup.data : null;
  const unsupported = setup.state === "error" && setup.error.status === 404;
  // Of the client chosen now, not of the one before it that is still on screen while loading.
  const view = client.state === "ok" && client.data?.client_id === client_id && client.data.realm_id === realm_id ? client.data : null;
  const kit = previewed ?? view;
  const answer = readiness.state === "ok" && readiness.data.of === chosen ? readiness.data.data : null;
  const verified = view !== null && answer !== null && answer.login_verified;
  useEffect(() => {
    if (verified && record.status !== "completed") note({ status: "completed" });
  }, [verified, record.status, note]);
  const done = [record.path !== null, !!status?.realms.length, kit !== null, kitRead, verified];
  const move = (to: GuideRecord["step"]) => {
    if (step === 4 && to === 5 && kit) setKitRead(true);
    goTo(to);
  };

  return (
    <aside aria-label={t("guide.title")} className="w-full shrink-0 space-y-4 self-start rounded-md border border-slate-300 bg-white p-4 xl:sticky xl:top-6 xl:max-h-[calc(100vh-3rem)] xl:w-96 xl:overflow-y-auto dark:border-slate-700 dark:bg-slate-900">
      <div className="flex items-center justify-between gap-2">
        <p className="font-semibold">{t("guide.heading")}</p>
        <button type="button" className="btn" onClick={close}>
          {t("guide.close")}
        </button>
      </div>
      <ol aria-label={t("guide.steps")} className="space-y-1">
        {STEPS.map((label, i) => (
          <li key={label}>
            <button
              type="button"
              aria-current={step === i + 1 ? "step" : undefined}
              className="flex w-full cursor-pointer items-center justify-between rounded px-2 py-1 text-left hover:bg-slate-100 aria-[current]:bg-slate-100 aria-[current]:font-semibold dark:hover:bg-slate-800 dark:aria-[current]:bg-slate-800"
              onClick={() => move((i + 1) as GuideRecord["step"])}
            >
              <span>
                {i + 1}. {t(label)}
              </span>
              {done[i] && <Badge tone="ok">{t("common.done")}</Badge>}
            </button>
          </li>
        ))}
      </ol>
      <section aria-labelledby="guide-step" className="space-y-3 border-t border-slate-200 pt-3 dark:border-slate-800">
        <h2 id="guide-step" ref={heading} tabIndex={-1} className="font-semibold">
          {t("guide.step_heading", { step, name: t(`guide.step.${step}`) })}
        </h2>
        {unsupported && <Notice tone="neutral">{t("guide.unsupported")}</Notice>}
        {setup.state === "error" && !unsupported && (
          <Notice tone="bad">
            {describeError(setup.error, t)}{" "}
            <button type="button" className="link" onClick={setup.reload}>
              {t("common.retry")}
            </button>
          </Notice>
        )}
        {status && !status.direct_setup_enabled && step > 1 && step < 4 && (
          <Notice tone="neutral">{t("guide.setup_disabled")}</Notice>
        )}
        {step === 1 && <PathStep record={record} />}
        {step === 2 && <RealmStep record={record} status={status} />}
        {step === 3 && <ClientStep record={record} status={status} />}
        {step === 4 &&
          (kit ? (
            <>
              {previewed && <Notice tone="warn">{t("guide.from_preview")}</Notice>}
              {view && !view.served && <NotServed realm={view.realm_id} />}
              <div className="-mx-4">
                <IntegrationKit source={kit} served={view?.served ?? !!status?.realms.find((r) => r.realm_id === kit.config.realm)?.served} appType={record.app_type ?? "web"} dpop={!!status?.dpop_supported} />
              </div>
            </>
          ) : (
            <>
              {client.state === "error" && <Notice tone="bad">{describeError(client.error, t)}</Notice>}
              <p>{t("guide.kit_later")}</p>
            </>
          ))}
        {step === 5 && <SignInStep realm={realm_id} view={view} readiness={readiness.state === "error" ? readiness : answer ? { state: "ok", data: answer, reload: reloadReadiness } : { state: "loading", reload: reloadReadiness }} />}
        <div className="flex justify-between gap-2">
          <button type="button" className="btn" disabled={step === 1} onClick={() => move((step - 1) as GuideRecord["step"])}>
            {t("guide.back")}
          </button>
          {step < 5 ? (
            <button type="button" className="btn btn-primary" onClick={() => move((step + 1) as GuideRecord["step"])}>
              {t("guide.next")}
            </button>
          ) : (
            <button type="button" className="btn btn-primary" onClick={close}>
              {t("guide.finish")}
            </button>
          )}
        </div>
      </section>
      <p className="muted border-t border-slate-200 pt-3 text-xs dark:border-slate-800">
        {rich("guide.reset_help", {
          button: (
            <button
              type="button"
              className="link"
              onClick={() => {
                reset();
                setKitRead(false);
              }}
            >
              {t("guide.reset")}
            </button>
          ),
        })}
      </p>
    </aside>
  );
}

function PathStep({ record }: { record: GuideRecord }) {
  const { t } = useI18n();
  const { note } = useGuide();
  const paths = [
    ["console", t("guide.path.console"), t("guide.path.console_text")],
    ["ai", t("guide.path.ai"), t("guide.path.ai_text")],
  ] as const;
  return (
    <fieldset className="space-y-2">
      <legend className="pb-2">{t("guide.path.question")}</legend>
      {paths.map(([path, label, text]) => (
        <label key={path} className="flex items-start gap-2">
          <input type="radio" name="guide-path" className="mt-1" checked={record.path === path} onChange={() => note({ path })} />
          <span>
            <span className="font-medium">{label}</span>
            <span className="muted block text-xs">{text}</span>
          </span>
        </label>
      ))}
    </fieldset>
  );
}

function RealmStep({ record, status }: { record: GuideRecord; status: SetupStatus | null }) {
  const { t, rich } = useI18n();
  const { note } = useGuide();
  // Served ones first: their clients work without a restart.
  const realms = [...(status?.realms ?? [])].sort((a, b) => Number(b.served) - Number(a.served));
  const picked = realms.find((realm) => realm.realm_id === record.realm_id);
  return (
    <>
      <p>{t("guide.realm.intro")}</p>
      {realms.length > 0 && (
        <fieldset className="space-y-1">
          <legend className="muted text-xs">{t("dashboard.ecosystem_realms")}</legend>
          {realms.map((realm) => (
            <label key={realm.realm_id} className="flex items-center gap-2">
              <input type="radio" name="guide-realm" checked={realm === picked} onChange={() => note({ realm_id: realm.realm_id })} />
              {realm.realm_id}
              <Badge tone={realm.served ? "ok" : "warn"}>{realm.served ? t("guide.realm.served") : t("setup.not_served")}</Badge>
            </label>
          ))}
        </fieldset>
      )}
      {status?.realms_truncated && <p className="muted text-xs">{t("guide.realm.truncated", { count: realms.length })}</p>}
      {picked && !picked.served && <NotServed realm={picked.realm_id} />}
      {status?.can_manage_realms && (
        <Link className="link" href="/setup/realms/new">
          {t("guide.realm.create")}
        </Link>
      )}
      {!status && (
        <p className="muted">{rich("guide.realm.gitops", { file: <Mono>realms/&lt;realm&gt;.yaml</Mono>, kind: <Mono>kind: ecosystem</Mono> })}</p>
      )}
    </>
  );
}

function ClientStep({ record, status }: { record: GuideRecord; status: SetupStatus | null }) {
  const { t, rich } = useI18n();
  const { note } = useGuide();
  const type = record.app_type ?? "web";
  const realm = status?.realms.find((r) => r.realm_id === record.realm_id);
  return (
    <>
      <label className="block">
        <span className="muted block text-xs">{t("guide.client.question")}</span>
        <AppTypeSelect value={type} onChange={(app_type) => note({ app_type })} />
      </label>
      <p className="muted">{t(`app_type.${type}_note`)}</p>
      <p>
        {t("guide.client.needs")}
        {status && ` ${t(status.dpop_supported ? "guide.client.dpop_supported" : "guide.client.dpop_unsupported")}`}
      </p>
      {realm?.served && <ExistingClients key={`${realm.realm_id}/${record.client_id}`} realm={realm.realm_id} chosen={record.client_id} />}
      {status && !record.realm_id && <p className="muted">{t("guide.client.realm_first")}</p>}
      {status?.can_manage_clients && record.realm_id && (
        <Link className="link" href={`/setup/realms/${record.realm_id}/clients/new`}>
          {t("guide.client.create", { realm: record.realm_id })}
        </Link>
      )}
      {!status && (
        <p className="muted">{rich("guide.client.gitops", { file: <Mono>apps/*.yaml</Mono>, command: <Mono>rustsso plan &lt;config-dir&gt;</Mono> })}</p>
      )}
    </>
  );
}

function ExistingClients({ realm, chosen }: { realm: string; chosen: string | null }) {
  const { t } = useI18n();
  const { note } = useGuide();
  const summary = useApi<RealmSummary>(`/realms/${realm}/summary`);
  if (summary.state !== "ok" || summary.data.clients.length === 0) return null;
  const ids = summary.data.clients.map((client) => client.client_id);
  return (
    <label className="block">
      <span className="muted block text-xs">{t("guide.client.existing")}</span>
      <select className="input w-full" value={chosen && ids.includes(chosen) ? chosen : ""} onChange={(event) => note({ client_id: event.target.value || null })}>
        <option value="">{t("common.none")}</option>
        {ids.map((id) => (
          <option key={id}>{id}</option>
        ))}
      </select>
    </label>
  );
}

function SignInStep({ realm, view, readiness }: { realm: string | null; view: ClientView | null; readiness: Resource<Readiness> & { reload: () => void } }) {
  const { t, rich } = useI18n();
  const curl = view && `curl -fsS '${view.discovery_url}'`;
  return (
    <>
      <p>{t("guide.sign_in.intro")}</p>
      {view ? (
        <div className="-mx-4">
          <ReadinessView readiness={readiness} />
        </div>
      ) : (
        <p>
          <Badge tone="warn">{t("readiness.not_confirmed")}</Badge> {t("guide.sign_in.no_client")}
        </p>
      )}
      {view && !view.served && <NotServed realm={view.realm_id} />}
      {view?.served && curl && (
        <div className="space-y-1">
          <p className="muted">{t("guide.sign_in.discovery")}</p>
          <Mono>{curl}</Mono> <CopyButton text={curl} label={t("guide.sign_in.copy_command")} />
        </div>
      )}
      {realm && (
        <p>
          {t("guide.sign_in.nobody")}{" "}
          <Link className="link" href={`/realms/${realm}/invites`}>
            {t("guide.sign_in.create_invite")}
          </Link>
        </p>
      )}
      <p className="muted">{rich("guide.sign_in.machine", { doc: <Mono>docs/quickstart.md</Mono> })}</p>
    </>
  );
}
