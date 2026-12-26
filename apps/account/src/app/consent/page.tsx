"use client";

import { useCallback, useState } from "react";
import { api, describeError, setCsrfToken } from "@/lib/api";
import type { Consent, ConsentResult } from "@/lib/types";
import { useAction, useLoader, useQuery } from "@/lib/use-api";
import { AuthShell, Loading, Notice } from "@/components/ui";

// The API's own shape of a consent id: 1 to 128 characters of `[A-Za-z0-9_-]`.
const CONSENT_ID = /^[A-Za-z0-9_-]{1,128}$/;
// Plain wording for the standard OIDC scopes; any other scope is shown by its name.
const SCOPES: Record<string, string> = {
  openid: "Confirm your identity",
  profile: "Read your name and basic profile",
  email: "Read your email address",
  offline_access: "Stay signed in and act for you while you are away",
};

function ConsentRequest({ id }: { id: string }) {
  // The decision is a POST behind the session, and this page was loaded anew: the request's
  // own answer carries the session's CSRF token.
  const load = useCallback(async () => {
    const request = await api<Consent>(`/auth/v1/consent/${id}`);
    setCsrfToken(request.csrf_token);
    return request;
  }, [id]);
  const consent = useLoader(load, true);
  const action = useAction(true);
  const [decided, setDecided] = useState(false);

  const decide = (decision: "approve" | "deny") =>
    action.run(
      () => api<ConsentResult>(`/auth/v1/consent/${id}`, { body: { decision } }),
      (result) => {
        // The client's registered redirect URI; anything that is not http(s) is not followed.
        const target = result?.redirect_uri ?? "";
        if (URL.canParse(target) && /^https?:$/.test(new URL(target).protocol)) window.location.assign(target);
        else setDecided(true);
      },
    );

  if (consent.state === "loading") return <AuthShell title="Authorize access">{<Loading />}</AuthShell>;
  if (consent.state === "error") {
    return (
      <AuthShell title="Authorize access">
        <Notice tone="bad">{describeError(consent.error)}</Notice>
      </AuthShell>
    );
  }
  const { client_name } = consent.data;
  // `requested_scopes` is a list of scope names; anything else in it is not shown.
  const scopes = (Array.isArray(consent.data.requested_scopes) ? consent.data.requested_scopes : []).filter((scope) => typeof scope === "string");
  if (decided) {
    return (
      <AuthShell title="Decision recorded">
        <Notice tone="ok">You can close this window and return to {client_name}.</Notice>
      </AuthShell>
    );
  }
  return (
    <AuthShell title={`Authorize ${client_name}`} subtitle={<>{client_name} is asking for permission to:</>}>
      <ul className="divide-y divide-slate-200 rounded-md border border-slate-200 dark:divide-slate-800 dark:border-slate-800">
        {scopes.map((scope) => (
          <li key={scope} className="px-3 py-2.5">
            <p className="font-medium">{SCOPES[scope] ?? scope}</p>
            {SCOPES[scope] && <code className="muted font-mono text-xs">{scope}</code>}
          </li>
        ))}
      </ul>
      {action.error && <Notice tone="bad">{action.error}</Notice>}
      <div className="grid grid-cols-2 gap-2">
        <button type="button" className="btn" disabled={action.busy} onClick={() => decide("deny")}>
          Deny
        </button>
        <button type="button" className="btn btn-primary" disabled={action.busy} onClick={() => decide("approve")}>
          Approve
        </button>
      </div>
      <p className="muted text-xs">Approving sends you back to {client_name}. Only approve applications you trust.</p>
    </AuthShell>
  );
}

export default function ConsentPage() {
  const query = useQuery();
  const id = query?.get("consent_id") ?? "";
  if (!query) return <AuthShell title="Authorize access">{<Loading />}</AuthShell>;
  if (!CONSENT_ID.test(id)) {
    return (
      <AuthShell title="Authorize access">
        <Notice tone="bad">This authorization link is invalid or incomplete. Return to the application and start again.</Notice>
      </AuthShell>
    );
  }
  return <ConsentRequest id={id} />;
}
