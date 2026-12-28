import { createTranslator, DEFAULT_LOCALE, type MessageKey } from "./i18n";
import type { Violation } from "./types";

/** What some setup errors carry beside their code. */
export interface ErrorDetail {
  /** `gitops_only_field`: the fields only an approved GitOps change may set. */
  fields?: string[];
  /** `invalid_config`: the field whose value was refused. */
  field?: string;
  /** `policy_violation`: why the policy refused it. Shown as text only. */
  violations?: Violation[];
}

export class ApiError extends Error {
  readonly fields?: string[];
  readonly field?: string;
  readonly violations?: Violation[];

  constructor(
    readonly status: number,
    readonly code: string,
    detail: ErrorDetail = {},
  ) {
    super(`${status} ${code}`);
    this.fields = detail.fields;
    this.field = detail.field;
    this.violations = detail.violations;
  }
}

const isText = (value: unknown): value is string => typeof value === "string";
const isViolation = (value: unknown): value is Violation => {
  const v = value as Partial<Record<keyof Violation, unknown>> | null;
  return typeof v === "object" && v !== null && isText(v.rule) && isText(v.resource) && isText(v.message);
};

/** The known details of an error body; anything of another shape is left out. */
function errorDetail(body: Record<string, unknown>): ErrorDetail {
  const { fields, field, violations } = body;
  return {
    ...(Array.isArray(fields) && { fields: fields.filter(isText) }),
    ...(isText(field) && { field }),
    ...(Array.isArray(violations) && { violations: violations.filter(isViolation) }),
  };
}

/** Calls the same-origin BFF. `status` 0 means the request never got a response. */
export async function api<T>(path: string, init?: { body?: unknown; csrf?: string; method?: "PUT" | "DELETE" }): Promise<T> {
  const method = init?.method ?? (init ? "POST" : "GET");
  const sendsBody = method === "POST" || method === "PUT";
  let res: Response;
  try {
    res = await fetch(`/api/admin${path}`, {
      method,
      credentials: "same-origin",
      cache: "no-store",
      headers: {
        Accept: "application/json",
        ...(sendsBody && { "Content-Type": "application/json" }),
        ...(init?.csrf && { "X-CSRF-Token": init.csrf }),
      },
      body: sendsBody ? JSON.stringify(init?.body ?? {}) : undefined,
    });
  } catch {
    throw new ApiError(0, "network_error");
  }
  const data: unknown = await res.json().catch(() => null);
  if (!res.ok) {
    const body = typeof data === "object" && data !== null ? (data as Record<string, unknown>) : {};
    throw new ApiError(res.status, isText(body.error) ? body.error : "error", errorDetail(body));
  }
  return data as T;
}

const listed = (items: string[] | undefined) => (items?.length ? `: ${items.join(", ")}` : "");

/** The codes of the setup routes that say all there is to say. */
const SETUP_CODES: Record<string, MessageKey> = {
  realm_protected: "error.realm_protected",
  direct_setup_disabled: "error.direct_setup_disabled",
  realm_exists: "error.realm_exists",
  client_id_taken: "error.client_id_taken",
  audience_taken: "error.audience_taken",
  config_changed: "error.config_changed",
  config_drifted: "error.config_drifted",
  config_unreadable: "error.config_unreadable",
  applied_state_unreadable: "error.applied_state_unreadable",
  temporarily_unavailable: "error.temporarily_unavailable",
};

const english = createTranslator(DEFAULT_LOCALE);

/** Operator-facing explanation for a failed call. Of upstream bodies it repeats field names and policy violations only. */
export function describeError(err: unknown, t = english): string {
  if (!(err instanceof ApiError)) return t("error.unexpected");
  if (err.status === 0) return t("error.network");
  if (err.status === 401) return t("error.session_expired");
  if (err.status === 403 && err.code === "step_up_required") return t("error.step_up_required");
  const setup = Object.hasOwn(SETUP_CODES, err.code) ? SETUP_CODES[err.code] : undefined;
  if (setup) return t(setup);
  if (err.code === "gitops_only_field") return t("error.gitops_only_field", { details: listed(err.fields) });
  if (err.code === "invalid_config") return t("error.invalid_config", { details: listed(err.field ? [err.field] : []) });
  if (err.code === "policy_violation") {
    return t("error.policy_violation", { details: listed(err.violations?.map((v) => `${v.rule} ${v.resource} ${v.message}`)) });
  }
  if (err.code === "not_found") return t("error.not_found");
  if (err.code === "self_approval_forbidden") return t("error.self_approval_forbidden");
  if (err.code === "already_approved_by_caller") return t("error.already_approved_by_caller");
  if (err.code === "realm_not_invitable") return t("error.realm_not_invitable");
  if (err.code === "slug_taken") return t("error.slug_taken");
  if (err.code === "invalid_request") return t("error.invalid_request");
  if (err.code.startsWith("csrf")) return t("error.csrf");
  if (err.status === 403) return t("error.forbidden");
  if (err.code === "diff_mismatch" || err.status === 409) return t("error.conflict");
  if (err.status === 429) return t("error.too_many_attempts");
  if (err.status >= 500) return t("error.unavailable", { status: err.status });
  return t("error.request_failed", { status: err.status });
}

/** Formats an RFC 3339 time, or the Unix seconds the session DTO carries. */
export function formatTime(time: string | number | null): string {
  if (time === null || time === "") return "—";
  const date = new Date(typeof time === "number" ? time * 1000 : time);
  return Number.isNaN(date.getTime()) ? "—" : `${date.toISOString().slice(0, 16).replace("T", " ")} UTC`;
}
