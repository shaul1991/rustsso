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
const SETUP_CODES: Record<string, string> = {
  realm_protected: "This realm is protected. Its configuration and clients change through GitOps only.",
  direct_setup_disabled: "Direct setup is turned off on this server. Export the YAML and apply it through GitOps.",
  realm_exists: "A realm with this ID already exists with a different configuration.",
  client_id_taken: "This client ID is already in use. Client IDs are unique across all realms.",
  audience_taken: "This audience is already in use. Audiences are unique across all realms.",
  config_changed: "The configuration changed since it was loaded. Reload the page and make your change again.",
  config_drifted: "The database no longer matches the last applied configuration, so nothing was saved. Resolve the drift through GitOps first.",
  config_unreadable: "A stored configuration in this realm is not a valid document, so nothing was saved. Fix it through GitOps first.",
  applied_state_unreadable: "The last applied configuration could not be verified, so nothing was saved. Check the reconcile snapshots on the server.",
  temporarily_unavailable: "The database is busy or unavailable. Nothing was saved. Try again shortly.",
};

/** Operator-facing explanation for a failed call. Of upstream bodies it repeats field names and policy violations only. */
export function describeError(err: unknown): string {
  if (!(err instanceof ApiError)) return "Unexpected error.";
  if (err.status === 0) return "Network error. The console could not be reached.";
  if (err.status === 401) return "Your session has expired. Sign in again.";
  if (err.status === 403 && err.code === "step_up_required") {
    return "This action needs a recent passkey verification. Sign in again, then retry.";
  }
  const setup = Object.hasOwn(SETUP_CODES, err.code) ? SETUP_CODES[err.code] : undefined;
  if (setup) return setup;
  if (err.code === "gitops_only_field") return `Only an approved GitOps change may set this${listed(err.fields)}.`;
  if (err.code === "invalid_config") return `The server does not accept this value${listed(err.field ? [err.field] : [])}.`;
  if (err.code === "policy_violation") {
    return `The policy refuses this configuration${listed(err.violations?.map((v) => `${v.rule} ${v.resource} ${v.message}`))}.`;
  }
  if (err.code === "not_found") return "Not found. It may not exist, or this server may not have it.";
  if (err.code === "self_approval_forbidden") return "You cannot approve a request you made yourself.";
  if (err.code === "already_approved_by_caller") return "You have already approved this request.";
  if (err.code === "realm_not_invitable") return "This realm does not take invitations. Only ecosystem realms do.";
  if (err.code === "slug_taken") return "An organization with this slug already exists.";
  if (err.code === "invalid_request") return "The admin API rejected the request as malformed.";
  if (err.code.startsWith("csrf")) return "Session token is stale. Reload the page and retry.";
  if (err.status === 403) return "You do not have permission to do this.";
  if (err.code === "diff_mismatch" || err.status === 409) return "The request changed since it was loaded. Reload and review it again.";
  if (err.status === 429) return "Too many attempts. Wait a moment and try again.";
  if (err.status >= 500) return `The service is unavailable (${err.status}). Try again shortly.`;
  return `Request failed (${err.status}).`;
}

/** Formats an RFC 3339 time, or the Unix seconds the session DTO carries. */
export function formatTime(time: string | number | null): string {
  if (time === null || time === "") return "—";
  const date = new Date(typeof time === "number" ? time * 1000 : time);
  return Number.isNaN(date.getTime()) ? "—" : `${date.toISOString().slice(0, 16).replace("T", " ")} UTC`;
}
