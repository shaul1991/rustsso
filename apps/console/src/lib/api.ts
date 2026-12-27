export class ApiError extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
  ) {
    super(`${status} ${code}`);
  }
}

/** Calls the same-origin BFF. `status` 0 means the request never got a response. */
export async function api<T>(path: string, init?: { body?: unknown; csrf?: string; method?: "DELETE" }): Promise<T> {
  const method = init?.method ?? (init ? "POST" : "GET");
  const post = method === "POST";
  let res: Response;
  try {
    res = await fetch(`/api/admin${path}`, {
      method,
      credentials: "same-origin",
      cache: "no-store",
      headers: {
        Accept: "application/json",
        ...(post && { "Content-Type": "application/json" }),
        ...(init?.csrf && { "X-CSRF-Token": init.csrf }),
      },
      body: post ? JSON.stringify(init?.body ?? {}) : undefined,
    });
  } catch {
    throw new ApiError(0, "network_error");
  }
  const data: unknown = await res.json().catch(() => null);
  if (!res.ok) {
    const code = (data as { error?: unknown } | null)?.error;
    throw new ApiError(res.status, typeof code === "string" ? code : "error");
  }
  return data as T;
}

/** Operator-facing explanation for a failed call. Never echoes upstream bodies. */
export function describeError(err: unknown): string {
  if (!(err instanceof ApiError)) return "Unexpected error.";
  if (err.status === 0) return "Network error. The console could not be reached.";
  if (err.status === 401) return "Your session has expired. Sign in again.";
  if (err.status === 403 && err.code === "step_up_required") {
    return "This action needs a recent passkey verification. Sign in again, then retry.";
  }
  if (err.code === "self_approval_forbidden") return "You cannot approve a request you made yourself.";
  if (err.code === "already_approved_by_caller") return "You have already approved this request.";
  if (err.code === "realm_not_invitable") return "This realm does not take invitations. Only ecosystem realms do.";
  if (err.code === "slug_taken") return "An organization with this slug already exists.";
  if (err.code === "invalid_request") return "The admin API rejected the request as malformed.";
  if (err.code.startsWith("csrf")) return "Session token is stale. Reload the page and retry.";
  if (err.status === 403) return "You do not have permission to do this.";
  if (err.code === "diff_mismatch" || err.status === 409) return "The request changed since it was loaded. Reload and review it again.";
  if (err.status >= 500) return `The service is unavailable (${err.status}). Try again shortly.`;
  return `Request failed (${err.status}).`;
}

/** Formats an RFC 3339 time, or the Unix seconds the session DTO carries. */
export function formatTime(time: string | number | null): string {
  if (time === null || time === "") return "—";
  const date = new Date(typeof time === "number" ? time * 1000 : time);
  return Number.isNaN(date.getTime()) ? "—" : `${date.toISOString().slice(0, 16).replace("T", " ")} UTC`;
}
