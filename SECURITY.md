# Security policy

## Reporting a vulnerability

Do not open a public issue or pull request. Use **GitHub Private Vulnerability Reporting**:

<https://github.com/shaul1991/rustsso/security/advisories/new> (or the repository's Security tab → *Report a vulnerability*)

Please include:

- the affected version or commit
- steps to reproduce, with minimal code if you can
- the impact: what an attacker gains, and what they need first

Do not include real tokens, keys or personal data. Reproduce with synthetic data.

## What to expect

1. We acknowledge the report.
2. We reproduce it and assess the impact.
3. We release a fix and publish an advisory.

RustSSO has few maintainers, so we do not promise response or fix times. Please keep the details private until a fix is released.

## Supported versions

| Version | Security fixes |
| --- | --- |
| Latest `1.x` minor release | Yes |
| `main` | Yes |
| Anything older | No. Upgrade to the latest minor release |

## Security model

[`docs/architecture.md`](docs/architecture.md) (in Korean) has the details and points to the code behind them.

- **Forced row-level security:** tables scoped to a realm or tenant use `FORCE ROW LEVEL SECURITY`. A transaction that has not set `app.realm_id` sees no rows. The server refuses to start on a superuser or `BYPASSRLS` role, and `/readyz` repeats the check on every call.
- **Append-only audit log (WORM):** triggers reject `UPDATE`, `DELETE` and `TRUNCATE` on `audit_events` for every role, including the owner and superusers. The application role can insert into nine columns only, so it cannot choose `event_id` or `occurred_at`.
- **Human approval:** MCP tools read and propose; they cannot approve or apply. An approval is bound to the change's `diff_sha256`. Approvals by a non-human identity (NHI) or by the proposer are refused. Direct setup, off by default, lets one recently verified human operator create and edit `ecosystem` realms and their clients without a second person. Tools cannot reach it, and it refuses fields that loosen security.
- **Fail-closed defaults:** machine identities (`RUSTSSO_NHI_KEYS_DIR`), token introspection (`RUSTSSO_RESOURCE_SERVERS_DIR`) and the admin API (`RUSTSSO_ADMIN_*`) stay closed until configured. A partly configured admin API keeps the server from starting.
- **Key files:** key and registry files must be regular files that only their owner can read (`0600` or `0400`), with no symbolic link anywhere in the path. The images contain no keys, configuration or connection strings. The database holds only the SHA-256 of admin session tokens; the registry file holds only the SHA-256 of resource-server secrets.
- **Cryptographic profile:** RustSSO signs tokens with EdDSA or ES256 only, through `aws-lc-rs`. PKCE accepts `S256` only. `unsafe_code` is forbidden across the workspace.
- **Containers:** the images run as UID `10001`. The provided Compose files give the server a read-only root filesystem and drop all its capabilities. The self-hosting file publishes no host port; expose only the paths that the reverse proxy allows ([`deploy/Caddyfile.auth.example`](deploy/Caddyfile.auth.example)).
- **Outbound requests (SSRF):** back-channel logout, webhook, SSF push and external OIDC provider requests resolve the host once, refuse it if any address is not public, and connect to the address that was checked. Redirects are not followed.
- **Rate limiting (opt-in):** `RUSTSSO_RATE_LIMIT_ENABLED=true` limits requests per client address. It is **off by default**. Behind a proxy, set `trusted_proxies` in `RUSTSSO_RATE_LIMIT_CONFIG` first; otherwise all users share the proxy's limit. If the limiter cannot decide, it refuses the request.

## Scope and limits

- **No external security audit** has been done.
- The listeners speak plain HTTP. TLS ends at the proxy in front of them.
- Digests of resource-server secrets are unsalted, so the secrets must be random (`openssl rand -base64 32`).
- The connected role chooses its own realm and tenant settings. RLS contains application bugs; it does not stop an attacker who can run arbitrary SQL as that role. Only the all-tenants scope is tied to role membership.
