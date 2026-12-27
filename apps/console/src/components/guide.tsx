"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { useEffect, useLayoutEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { api, describeError } from "@/lib/api";
import { clearGuide, GuideContext, NEW_GUIDE, readGuide, useGuide, writeGuide, type Guide, type GuideRecord } from "@/lib/guide";
import { APP_TYPE_NOTES } from "@/lib/onboarding";
import type { ClientView, Overview, Readiness, RealmSummary, SetupStatus } from "@/lib/types";
import { useApi, useLoader, type Resource } from "@/lib/use-api";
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
  const { open } = useGuide();
  return (
    <button id={id} type="button" className="btn btn-primary whitespace-nowrap" onClick={() => open(id)}>
      Setup guide
    </button>
  );
}

/** The guide controls of the Overview. A closed guide can be continued while there is no client to sign in with. */
export function OverviewGuide({ overview }: { overview: Overview | null }) {
  const { record, open } = useGuide();
  const ecosystem = overview?.realms.filter((realm) => realm.kind === "ecosystem");
  const unfinished = ecosystem?.every((realm) => realm.clients === 0);
  return (
    <>
      {record?.status === "dismissed" && unfinished && (
        <button id="guide-continue" type="button" className="btn whitespace-nowrap" onClick={() => open("guide-continue", record.step)}>
          Continue setup
        </button>
      )}
      <GuideButton id="guide-overview" />
    </>
  );
}

const STEPS = ["Choose a path", "Realm", "OIDC client", "Integration kit", "Confirm a sign-in"] as const;

/** The guide beside the page. It is no dialog: it traps no focus and the page stays usable. */
export function GuidePanel() {
  const { visible, record } = useGuide();
  return visible && record ? <OpenGuide record={record} /> : null;
}

function OpenGuide({ record }: { record: GuideRecord }) {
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
    <aside aria-label="Setup guide" className="w-full shrink-0 space-y-4 self-start rounded-md border border-slate-300 bg-white p-4 xl:sticky xl:top-6 xl:max-h-[calc(100vh-3rem)] xl:w-96 xl:overflow-y-auto dark:border-slate-700 dark:bg-slate-900">
      <div className="flex items-center justify-between gap-2">
        <p className="font-semibold">Connect your first application</p>
        <button type="button" className="btn" onClick={close}>
          Close guide
        </button>
      </div>
      <ol aria-label="Guide steps" className="space-y-1">
        {STEPS.map((label, i) => (
          <li key={label}>
            <button
              type="button"
              aria-current={step === i + 1 ? "step" : undefined}
              className="flex w-full cursor-pointer items-center justify-between rounded px-2 py-1 text-left hover:bg-slate-100 aria-[current]:bg-slate-100 aria-[current]:font-semibold dark:hover:bg-slate-800 dark:aria-[current]:bg-slate-800"
              onClick={() => move((i + 1) as GuideRecord["step"])}
            >
              <span>
                {i + 1}. {label}
              </span>
              {done[i] && <Badge tone="ok">Done</Badge>}
            </button>
          </li>
        ))}
      </ol>
      <section aria-labelledby="guide-step" className="space-y-3 border-t border-slate-200 pt-3 dark:border-slate-800">
        <h2 id="guide-step" ref={heading} tabIndex={-1} className="font-semibold">
          Step {step} of 5: {STEPS[step - 1]}
        </h2>
        {unsupported && (
          <Notice tone="neutral">This admin API does not have direct setup yet, so the guide explains the steps only. Update the server to do them here.</Notice>
        )}
        {setup.state === "error" && !unsupported && (
          <Notice tone="bad">
            {describeError(setup.error)}{" "}
            <button type="button" className="link" onClick={setup.reload}>
              Retry
            </button>
          </Notice>
        )}
        {status && !status.direct_setup_enabled && step > 1 && step < 4 && (
          <Notice tone="neutral">Direct setup is turned off on this server. Preview the YAML here, then apply it through GitOps.</Notice>
        )}
        {step === 1 && <PathStep record={record} />}
        {step === 2 && <RealmStep record={record} status={status} />}
        {step === 3 && <ClientStep record={record} status={status} />}
        {step === 4 &&
          (kit ? (
            <>
              {previewed && <Notice tone="warn">From a preview. This client is not registered with these values until its YAML is applied.</Notice>}
              {view && !view.served && <NotServed realm={view.realm_id} />}
              <div className="-mx-4">
                <IntegrationKit source={kit} served={view?.served ?? !!status?.realms.find((r) => r.realm_id === kit.config.realm)?.served} appType={record.app_type ?? "web"} dpop={!!status?.dpop_supported} />
              </div>
            </>
          ) : (
            <>
              {client.state === "error" && <Notice tone="bad">{describeError(client.error)}</Notice>}
              <p>
                For the client of step 3 this shows the issuer, client ID, environment variables, a PKCE snippet, the YAML and a prompt for your coding agent. Clients have no
                secret.
              </p>
            </>
          ))}
        {step === 5 && <SignInStep realm={realm_id} view={view} readiness={readiness.state === "error" ? readiness : answer ? { state: "ok", data: answer, reload: reloadReadiness } : { state: "loading", reload: reloadReadiness }} />}
        <div className="flex justify-between gap-2">
          <button type="button" className="btn" disabled={step === 1} onClick={() => move((step - 1) as GuideRecord["step"])}>
            Back
          </button>
          {step < 5 ? (
            <button type="button" className="btn btn-primary" onClick={() => move((step + 1) as GuideRecord["step"])}>
              Next
            </button>
          ) : (
            <button type="button" className="btn btn-primary" onClick={close}>
              Finish
            </button>
          )}
        </div>
      </section>
      <p className="muted border-t border-slate-200 pt-3 text-xs dark:border-slate-800">
        <button
          type="button"
          className="link"
          onClick={() => {
            reset();
            setKitRead(false);
          }}
        >
          Reset progress
        </button>{" "}
        clears this guide’s progress in this browser. Realms and clients on the server stay.
      </p>
    </aside>
  );
}

function PathStep({ record }: { record: GuideRecord }) {
  const { note } = useGuide();
  const paths = [
    ["console", "Direct console", "Fill in a form here, check the YAML, and save it. You commit the YAML to Git afterwards."],
    [
      "ai",
      "AI agent",
      "Step 4 gives you a prompt for your coding agent. It uses the sso-mcp tools where you host them. The rustsso binary serves no MCP endpoint, so without them it uses rustsso schema, check and plan. A person approves every change.",
    ],
  ] as const;
  return (
    <fieldset className="space-y-2">
      <legend className="pb-2">How do you want to connect your application?</legend>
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
  const { note } = useGuide();
  // Served ones first: their clients work without a restart.
  const realms = [...(status?.realms ?? [])].sort((a, b) => Number(b.served) - Number(a.served));
  const picked = realms.find((realm) => realm.realm_id === record.realm_id);
  return (
    <>
      <p>An ecosystem realm holds the people who sign in to your applications. Use one the server already serves if you can: a new realm needs keys and a restart first.</p>
      {realms.length > 0 && (
        <fieldset className="space-y-1">
          <legend className="muted text-xs">Ecosystem realms</legend>
          {realms.map((realm) => (
            <label key={realm.realm_id} className="flex items-center gap-2">
              <input type="radio" name="guide-realm" checked={realm === picked} onChange={() => note({ realm_id: realm.realm_id })} />
              {realm.realm_id}
              <Badge tone={realm.served ? "ok" : "warn"}>{realm.served ? "Served" : "Not served yet"}</Badge>
            </label>
          ))}
        </fieldset>
      )}
      {status?.realms_truncated && <p className="muted text-xs">Only the first {realms.length} realms are listed.</p>}
      {picked && !picked.served && <NotServed realm={picked.realm_id} />}
      {status?.can_manage_realms && (
        <Link className="link" href="/setup/realms/new">
          Create a realm
        </Link>
      )}
      {!status && (
        <p className="muted">
          In GitOps: add <Mono>realms/&lt;realm&gt;.yaml</Mono> with <Mono>kind: ecosystem</Mono>, apply it, create its keys, and restart the server.
        </p>
      )}
    </>
  );
}

function ClientStep({ record, status }: { record: GuideRecord; status: SetupStatus | null }) {
  const { note } = useGuide();
  const type = record.app_type ?? "web";
  const realm = status?.realms.find((r) => r.realm_id === record.realm_id);
  return (
    <>
      <label className="block">
        <span className="muted block text-xs">What are you connecting?</span>
        <AppTypeSelect value={type} onChange={(app_type) => note({ app_type })} />
      </label>
      <p className="muted">{APP_TYPE_NOTES[type]}</p>
      <p>You need its redirect URIs, scopes and regions. PKCE S256 is always on.{status && ` DPoP is ${status.dpop_supported ? "supported" : "not supported"} by this server.`}</p>
      {realm?.served && <ExistingClients key={`${realm.realm_id}/${record.client_id}`} realm={realm.realm_id} chosen={record.client_id} />}
      {status && !record.realm_id && <p className="muted">Choose a realm in step 2 first.</p>}
      {status?.can_manage_clients && record.realm_id && (
        <Link className="link" href={`/setup/realms/${record.realm_id}/clients/new`}>
          Create a client in {record.realm_id}
        </Link>
      )}
      {!status && (
        <p className="muted">
          In GitOps: declare it in <Mono>apps/*.yaml</Mono> and review the change with <Mono>rustsso plan &lt;config-dir&gt;</Mono> before applying it.
        </p>
      )}
    </>
  );
}

function ExistingClients({ realm, chosen }: { realm: string; chosen: string | null }) {
  const { note } = useGuide();
  const summary = useApi<RealmSummary>(`/realms/${realm}/summary`);
  if (summary.state !== "ok" || summary.data.clients.length === 0) return null;
  const ids = summary.data.clients.map((client) => client.client_id);
  return (
    <label className="block">
      <span className="muted block text-xs">Use a client that exists</span>
      <select className="input w-full" value={chosen && ids.includes(chosen) ? chosen : ""} onChange={(event) => note({ client_id: event.target.value || null })}>
        <option value="">None</option>
        {ids.map((id) => (
          <option key={id}>{id}</option>
        ))}
      </select>
    </label>
  );
}

function SignInStep({ realm, view, readiness }: { realm: string | null; view: ClientView | null; readiness: Resource<Readiness> & { reload: () => void } }) {
  const curl = view && `curl -fsS '${view.discovery_url}'`;
  return (
    <>
      <p>Sign in through your application with a real account, then check here. Nothing but that sign-in confirms the setup.</p>
      {view ? (
        <div className="-mx-4">
          <ReadinessView readiness={readiness} />
        </div>
      ) : (
        <p>
          <Badge tone="warn">Not confirmed yet</Badge> No registered client is chosen in step 3.
        </p>
      )}
      {view && !view.served && <NotServed realm={view.realm_id} />}
      {view?.served && curl && (
        <div className="space-y-1">
          <p className="muted">Check from your application’s network that discovery answers with the issuer of step 4:</p>
          <Mono>{curl}</Mono> <CopyButton text={curl} label="Copy command" />
        </div>
      )}
      {realm && (
        <p>
          Nobody to sign in with?{" "}
          <Link className="link" href={`/realms/${realm}/invites`}>
            Create an invite
          </Link>
        </p>
      )}
      <p className="muted">
        A machine or an agent acting on its own does not sign in here. It needs a non-human identity, as step 4 of <Mono>docs/quickstart.md</Mono> shows.
      </p>
    </>
  );
}
