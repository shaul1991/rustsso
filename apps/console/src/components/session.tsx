"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { createContext, useContext, type ReactNode } from "react";
import { api, formatTime } from "@/lib/api";
import type { Session } from "@/lib/types";
import { useAction, useApi } from "@/lib/use-api";
import { Badge, ResourceView } from "./ui";

export const SessionContext = createContext<Session | null>(null);

export function useSession(): Session {
  const session = useContext(SessionContext);
  if (!session) throw new Error("useSession must be used inside the console shell");
  return session;
}

function SessionBar({ session }: { session: Session }) {
  const signOut = useAction(() => window.location.assign("/login"));
  return (
    <div className="flex items-center gap-3">
      {signOut.error && <span className="text-xs text-red-700 dark:text-red-400">{signOut.error}</span>}
      <span className="font-mono text-xs" title={`Session expires ${formatTime(session.expires_at)}`}>
        {session.sub}
      </span>
      <Badge>{session.realm}</Badge>
      {session.permissions.map((permission) => (
        <Badge key={permission}>{permission}</Badge>
      ))}
      <button
        type="button"
        className="btn"
        disabled={signOut.busy}
        onClick={() => signOut.run(() => api("/session/logout", { csrf: session.csrf_token }))}
      >
        Sign out
      </button>
    </div>
  );
}

const NAV = [
  { href: "/", label: "Dashboard" },
  { href: "/security", label: "Security" },
] as const;

/** Realm pages (overview, audit, approvals) are reached from the dashboard, so they light it up. */
function ConsoleNav() {
  const pathname = usePathname() ?? "/";
  const current = pathname.startsWith("/security") ? "/security" : "/";
  return (
    <nav aria-label="Console" className="flex gap-4">
      {NAV.map((item) => (
        <Link
          key={item.href}
          href={item.href}
          aria-current={item.href === current ? "page" : undefined}
          className="muted font-medium aria-[current]:text-slate-900 dark:aria-[current]:text-slate-100"
        >
          {item.label}
        </Link>
      ))}
    </nav>
  );
}

/** Loads the admin session once and gates every console page behind it. */
export function ConsoleShell({ children }: { children: ReactNode }) {
  const session = useApi<Session>("/session");
  return (
    <div className="min-h-screen">
      <header className="border-b border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900">
        <div className="mx-auto flex h-12 max-w-6xl items-center justify-between px-6">
          <div className="flex items-center gap-6">
            <Link href="/" className="font-semibold tracking-tight">
              rustsso <span className="muted font-normal">console</span>
            </Link>
            {session.state === "ok" && <ConsoleNav />}
          </div>
          {session.state === "ok" && <SessionBar session={session.data} />}
        </div>
      </header>
      <main className="mx-auto max-w-6xl space-y-6 px-6 py-6">
        <ResourceView resource={session}>
          {(data) => <SessionContext.Provider value={data}>{children}</SessionContext.Provider>}
        </ResourceView>
      </main>
    </div>
  );
}
