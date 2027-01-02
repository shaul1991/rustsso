"use client";

import { useEffect, useLayoutEffect, useRef, useState, type ComponentProps, type ReactNode } from "react";
import { describeError } from "@/lib/api";
import type { MessageKey } from "@/lib/i18n";
import { textError } from "@/lib/text";
import type { Resource } from "@/lib/use-api";
import { useI18n } from "./i18n";

const TONES = {
  ok: "border-emerald-600/30 bg-emerald-50 text-emerald-800 dark:bg-emerald-950 dark:text-emerald-300",
  warn: "border-amber-600/30 bg-amber-50 text-amber-900 dark:bg-amber-950 dark:text-amber-300",
  bad: "border-red-600/30 bg-red-50 text-red-800 dark:bg-red-950 dark:text-red-300",
  neutral: "border-slate-300 bg-slate-100 text-slate-700 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-300",
} as const;
export type Tone = keyof typeof TONES;

export function Badge({ tone = "neutral", children }: { tone?: Tone; children: ReactNode }) {
  return (
    <span className={`inline-flex items-center rounded border px-1.5 py-0.5 text-xs font-medium ${TONES[tone]}`}>
      {children}
    </span>
  );
}

export function Notice({ tone, children }: { tone: Tone; children: ReactNode }) {
  return (
    <div role={tone === "bad" ? "alert" : "status"} className={`rounded border px-3 py-2 ${TONES[tone]}`}>
      {children}
    </div>
  );
}

export function Panel({ title, action, children }: { title: ReactNode; action?: ReactNode; children: ReactNode }) {
  return (
    <section className="rounded-md border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900">
      <header className="flex items-center justify-between border-b border-slate-200 px-4 py-2.5 dark:border-slate-800">
        <h2 className="text-xs font-semibold tracking-wide text-slate-600 uppercase dark:text-slate-400">{title}</h2>
        {action}
      </header>
      {children}
    </section>
  );
}

export function Table({ head, children }: { head: string[]; children: ReactNode }) {
  return (
    <div className="overflow-x-auto">
      <table className="w-full text-left [&_td]:px-4 [&_td]:py-2.5 [&_td]:align-top [&_th]:px-4 [&_th]:py-2">
        <thead className="muted border-b border-slate-200 text-xs dark:border-slate-800">
          <tr>
            {head.map((label, i) => (
              <th key={i} scope="col" className="font-medium whitespace-nowrap">
                {label}
              </th>
            ))}
          </tr>
        </thead>
        <tbody className="divide-y divide-slate-100 dark:divide-slate-800">{children}</tbody>
      </table>
    </div>
  );
}

/** First/Next controls of a paged list; renders nothing for a list that fits one page. */
export function Pager({ pager }: { pager: { paged: boolean; first: () => void; next: (() => void) | null } }) {
  const { t } = useI18n();
  if (!pager.paged && !pager.next) return null;
  return (
    <div className="flex justify-end gap-2 border-t border-slate-200 px-4 py-2 dark:border-slate-800">
      <button type="button" className="btn" disabled={!pager.paged} onClick={pager.first}>
        {t("common.first_page")}
      </button>
      <button type="button" className="btn" disabled={!pager.next} onClick={pager.next ?? undefined}>
        {t("common.next_page")}
      </button>
    </div>
  );
}

export function Mono({ children }: { children: ReactNode }) {
  return <code className="font-mono text-xs break-all">{children}</code>;
}

/** A text input that refuses what the admin API would. It holds the reason, not its text: that follows the language. */
export function TextInput({ maxChars, onChange, ...input }: ComponentProps<"input"> & { maxChars: number }) {
  const { t } = useI18n();
  const field = useRef<HTMLInputElement>(null);
  const [problem, setProblem] = useState<MessageKey | null>(null);
  useLayoutEffect(() => field.current?.setCustomValidity(problem ? t(problem, { max: maxChars }) : ""), [problem, t, maxChars]);
  return (
    <input
      {...input}
      ref={field}
      type="text"
      onChange={(event) => {
        setProblem(textError(event.target.value, maxChars, !input.required));
        onChange?.(event);
      }}
    />
  );
}

/** Renders the loading, forbidden, error, and empty states shared by every data view. */
export function ResourceView<T>(props: {
  resource: Resource<T> & { reload: () => void };
  empty?: { when: (data: T) => boolean; message: string };
  children: (data: T) => ReactNode;
}) {
  const { t } = useI18n();
  const { resource, empty, children } = props;
  if (resource.state === "loading") {
    return (
      <p role="status" className="muted px-4 py-6">
        {t("common.loading")}
      </p>
    );
  }
  if (resource.state === "error") {
    const forbidden = resource.error.status === 403;
    return (
      <div role="alert" className="flex items-center justify-between gap-4 px-4 py-6">
        <p>{forbidden ? t("common.forbidden_data") : describeError(resource.error, t)}</p>
        {!forbidden && (
          <button type="button" className="btn" onClick={resource.reload}>
            {t("common.retry")}
          </button>
        )}
      </div>
    );
  }
  if (empty?.when(resource.data)) return <p className="muted px-4 py-6">{empty.message}</p>;
  return <>{children(resource.data)}</>;
}

export function ConfirmDialog(props: {
  title: string;
  confirmLabel: string;
  danger?: boolean;
  busy: boolean;
  error: string | null;
  onConfirm: () => void;
  /** Without it only the confirm button closes the dialog, and Escape does not. */
  onCancel?: () => void;
  children: ReactNode;
}) {
  const { title, confirmLabel, danger, busy, error, onConfirm, onCancel, children } = props;
  const { t } = useI18n();
  const cancelRef = useRef<HTMLButtonElement>(null);

  useEffect(() => {
    cancelRef.current?.focus();
    const onKey = (event: KeyboardEvent) => event.key === "Escape" && onCancel?.();
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onCancel]);

  return (
    <div className="fixed inset-0 z-10 grid place-items-center bg-slate-950/60 p-4">
      <div
        role="dialog"
        aria-modal="true"
        aria-labelledby="confirm-title"
        className="w-full max-w-md space-y-4 rounded-md border border-slate-200 bg-white p-5 shadow-xl dark:border-slate-700 dark:bg-slate-900"
      >
        <h2 id="confirm-title" className="text-base font-semibold">
          {title}
        </h2>
        <div className="space-y-2 text-slate-700 dark:text-slate-300">{children}</div>
        {error && <Notice tone="bad">{error}</Notice>}
        <div className="flex justify-end gap-2">
          {onCancel && (
            <button ref={cancelRef} type="button" className="btn" onClick={onCancel} disabled={busy}>
              {t("common.cancel")}
            </button>
          )}
          <button autoFocus={!onCancel} type="button" className={`btn ${danger ? "btn-danger" : "btn-primary"}`} onClick={onConfirm} disabled={busy}>
            {busy ? t("common.working") : confirmLabel}
          </button>
        </div>
      </div>
    </div>
  );
}
