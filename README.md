# rustsso

[English](README.md) · [한국어](README.ko.md)

**Self-hosted, single-binary SSO and OpenID Connect server in Rust, for people and for non-human identities (NHI) such as services and AI agents, with tenant isolation enforced by PostgreSQL forced row-level security.**

People sign in with passkeys. Services, workloads and agents authenticate with their own keys, have a named owner and an expiry date, and stop passing introspection as soon as they are revoked. Configuration is YAML, checked against OPA policies before it is applied.

> The latest release is `v1.5.0`; `main` is preparing `v1.6.0`, which hardens rate limits, outbound address checks, security headers and supply-chain checks. Read its three [compatibility notes](CHANGELOG.md) before you upgrade. There has been no external security audit. Read [what is not there yet](#not-there-yet) before you plan around it.

## Try it locally in 60 seconds

You need Docker Compose and this repository. The images come prebuilt from GHCR, so nothing is compiled; most of the first start is the download.

```sh
git clone https://github.com/shaul1991/rustsso.git && cd rustsso
docker compose -f deploy/docker-compose.demo.yml up -d
docker compose -f deploy/docker-compose.demo.yml run --rm bootstrap-admin
```

The last command prints a single-use token, valid for 10 minutes. Then open:

| | |
| --- | --- |
| Admin Console | <http://localhost:3001/bootstrap>: paste the token, create the first operator's passkey, then sign in at `/login`. From `v1.5.0`, **Setup guide** walks you from there to an OIDC client in five steps |
| Account Portal | <http://localhost:3000/login>: end-user sign-in; anyone can create an account at `/signup` |
| API | <http://localhost:8080/realms/ecosystem/.well-known/openid-configuration> |

Use `localhost`, not `127.0.0.1`: passkeys are bound to the host name. The image tag defaults to `latest`; set `RUSTSSO_IMAGE_TAG=1.3.1` to pin it.

```sh
docker compose -f deploy/docker-compose.demo.yml down -v    # removes the generated keys and data too
```

**This stack is for local evaluation only.** It speaks plain HTTP on loopback, lets anyone sign up, and lets one operator create realms and clients without a second approver. For a real deployment, follow [`deploy/README.md`](deploy/README.md). To register a machine identity and issue, introspect and revoke its token, follow [`docs/quickstart.md`](docs/quickstart.md).

## Why rustsso, and why not

**One process and one database.** The server is a single Rust binary next to PostgreSQL 16. The two web apps (Next.js) are optional and hold no credentials of their own. There is no JVM or Python runtime to tune. Idle, the demo's server container showed 3.8–4.3 MiB in `docker stats` on ARM64 Linux; `VmRSS`, which also counts the mapped 46 MB binary, was about 23 MiB. These are single observations, not a benchmark.

**Isolation in the database, not only in the code.** Realm- and tenant-scoped tables use `FORCE ROW LEVEL SECURITY`, which binds even the table owner. Requests run as `rustsso_app`, a role that is neither superuser nor `BYPASSRLS`; a query that names no realm sees no rows. The server refuses to start with a more powerful role. The price is that PostgreSQL is the only supported database, and that you manage four roles, or five with the optional configuration-apply role.

**Machine identities are not client secrets.** An NHI authenticates with `private_key_jwt` (EdDSA or ES256) only. Each has an owner and lives at most 365 days. Assertions are single-use across instances and restarts, and an identity whose owner is deactivated is permanently revoked the next time it asks for a token. The price is that legacy clients that can only send a shared secret do not fit.

**Off unless configured.** Every optional feature has its own switch. A switch that is on with incomplete settings stops the server from starting. The price is more explicit configuration up front.

**Choose Keycloak or a hosted provider instead** if you need a long production record, a large extension ecosystem, LDAP, or an admin console that edits everything. rustsso has none of these. If you are moving, there is a [migration guide](docs/migration-from-keycloak.md).

## What `rustsso serve` does today

*Built in* needs no feature switch. *Opt-in* is wired into the server and off by default. *Library only* exists as a Rust API that no server decision uses. All switches are described in [`docs/architecture.md`](docs/architecture.md#11-기능-스위치-기본-꺼짐).

| Capability | Status | Notes |
| --- | --- | --- |
| Discovery, JWKS, token, introspection and revocation endpoints; per-realm issuer and keys | Built in | Refresh token rotation with reuse detection, token exchange (RFC 8693) with an `act` chain |
| Machine identities (`client_credentials`), resource-server introspection | Built in | Closed until `RUSTSSO_NHI_KEYS_DIR` and `RUSTSSO_RESOURCE_SERVERS_DIR` name a registry |
| Admin API, first-operator bootstrap, invitations, setup checklist and per-realm overview | Opt-in | `RUSTSSO_ADMIN_*`. A separate listener, never part of the public one |
| Admin Console UI in English and Korean (`English`, `한국어`) | Built in | From `v1.6.1`. Follows the browser's language until you pick one in the console. [Adding a language](apps/console/README.md#화면-언어-srclibi18n) |
| Creating and editing `ecosystem` realms and their OIDC clients in the console, with a five-step guide | Opt-in | `RUSTSSO_ADMIN_DIRECT_SETUP_ENABLED`. One operator is enough, so fields that loosen security are refused. Off, the console still checks a configuration and exports its YAML |
| End-user portal, authorization code flow (PKCE `S256` only), consent, back-channel logout | Opt-in | `RUSTSSO_PORTAL_ENABLED`. `ecosystem` realms only |
| OAuth for MCP: PAR, resource indicators, DPoP, device flow, protected resource metadata | Opt-in | `RUSTSSO_MCP_OAUTH_ENABLED`. You supply the page where a device code is entered |
| External OIDC and SAML 2.0 login | Opt-in | `RUSTSSO_EXTERNAL_IDP_ENABLED`. SAML signatures are verified; encrypted assertions are not supported |
| Forward-auth for Caddy, Traefik and nginx | Opt-in | `RUSTSSO_FORWARD_AUTH_ENABLED`. Protects paths on the portal's own host only |
| SCIM 2.0 `Users` and `Groups` | Opt-in | `RUSTSSO_SCIM_ENABLED`. Stores no names or e-mail addresses; groups grant nothing |
| SSF 1.0 / CAEP 1.0 events, audit webhook | Opt-in | `RUSTSSO_SSF_ENABLED`, `RUSTSSO_AUDIT_WEBHOOK_URL`. Best-effort delivery |
| Applying approved changes, signing-key rotation | Opt-in | Admin API only, no console screen. Rotation covers the operator realm's key |
| State shared by several instances | Opt-in | `RUSTSSO_HA_PG_STORE_ENABLED`. Has [gaps](#not-there-yet) |
| Rate limiting | Opt-in | `RUSTSSO_RATE_LIMIT_ENABLED` (default `false`). Eight classes of routes, each counted per client address. Behind a proxy and the web apps it also needs `trusted_proxies` and `CONSOLE_FORWARD_CLIENT_IP` / `ACCOUNT_FORWARD_CLIENT_IP`, both off by default: follow the [enablement order](deploy/README.md#요청-속도-제한을-켜는-순서-16) |
| Organizations | Partial | Create and list through the admin API; memberships and domains are library only |
| MCP server (`sso-mcp`): seven read-only tools and one that proposes a change, the prompt `connect_new_service`, seven resources | Library only | The binary opens no MCP endpoint |
| SPIFFE JWT-SVID, delegation, conditional access and authenticator policies | Library only | |

## Architecture

```
browser ──▶ apps/console (BFF) ──▶ admin listener  :8081 ─┐
browser ──▶ apps/account (BFF) ──▶ public listener :8080 ─┼─ rustsso serve ──▶ PostgreSQL 16
agents, APIs ──▶ TLS proxy ──────▶ public listener :8080 ─┘                    (forced RLS)
```

- `rustsso serve` opens the public listener and, if asked to, the admin listener. TLS ends at a proxy in front.
- The browser never talks to the admin API. The console's backend-for-frontend forwards an allowlist of 40 method and path pairs with the operator's own session.
- `rustsso check`, `plan` and `drift` evaluate the YAML bundle against 12 built-in guardrails (`OPA-01`–`OPA-12`). There is no `apply` command: approved realm and client changes go through the admin API, or in as SQL. With direct setup on, an operator can also write them from the console; the console then shows the YAML to commit. Machine identities go in as SQL only.
- The workspace has 11 crates. [`docs/architecture.md`](docs/architecture.md) maps them and the reasons behind the defaults.

## Security model

- **Audit log:** triggers reject `UPDATE`, `DELETE` and `TRUNCATE` on `audit_events` for every role, including the owner.
- **Human approval:** tools and agents can propose a change, not approve one. An approval is bound to the SHA-256 of the exact diff, and an NHI's approval gets a 403. [Direct setup](docs/architecture.md#직접-설정-15), off by default, is the one way around a second person: an operator with a passkey check from the last 15 minutes, for `ecosystem` realms only, and never through a tool.
- **Keys:** only regular files with mode `0600` or `0400` are read, and no symbolic link is followed. Signatures are EdDSA or ES256, through `aws-lc-rs`. `unsafe_code` is forbidden across the workspace.
- **Outbound requests:** webhooks, SSF pushes, back-channel logout and external IdP requests share one deny list of non-public addresses (`sso_domain::is_public_ip`). A host is resolved once, refused if any of its addresses is on the list, and connected to at the checked address. Redirects are not followed.
- **HTTP headers:** the API and both web apps send HSTS, `nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, a CSP, and `same-origin` COOP and CORP. API redirects omit COOP. The set was chosen against OWASP ASVS Level 2, which is a design target here, not a certification. [Exact values](docs/architecture.md#보안-헤더-16).
- **Containers:** the images run as UID `10001`. The provided Compose files add a read-only root filesystem for the server and web apps, and drop their capabilities.
- **Automated checks:** CodeQL, Trivy, `npm audit` and `cargo-deny` run on pull requests and on `main`, and again every week for new advisories. Dependabot proposes updates. Report a vulnerability as [`SECURITY.md`](SECURITY.md) describes.
- **Supply chain:** `linux/amd64` and `linux/arm64` images are built on native runners, with an SPDX SBOM and SLSA v1 provenance:

```sh
gh attestation verify oci://ghcr.io/shaul1991/rustsso:1.3.1 --repo shaul1991/rustsso
docker buildx imagetools inspect ghcr.io/shaul1991/rustsso:1.3.1 --format '{{ json .SBOM }}'
```

> **Set `RUSTSSO_ADMIN_RP_ID` before you enrol the first operator.** It gives the Admin Console a WebAuthn relying party (RP) ID of its own (from `v1.4.0`; by default it is `RUSTSSO_RP_ID`). A passkey works only under the RP ID it was enrolled with. Setting, changing or removing this value on a deployment that already has operators **locks out every operator** whose passkeys belong to the previous RP ID. TOTP does not sign in to the console, operators have no recovery codes, and `bootstrap-admin` refuses to run once an operator has a passkey: restore the previous value to get back in. See [`deploy/README.md`](deploy/README.md#콘솔의-rp-id와-db-연결-수-14).

Row-level security contains application bugs. It does not stop an attacker who can already run arbitrary SQL as the application role, because that role chooses its own realm. The full scope and how to report a vulnerability privately are in [`SECURITY.md`](SECURITY.md).

## Not there yet

- **Fully stateless instances.** Without `RUSTSSO_HA_PG_STORE_ENABLED`, run one instance: pending logins live in memory. With it, a passkey sign-up must still finish on the instance where it started, and webhook and SSF queues stay per instance.
- **Client secrets.** The server checks none, so the console issues none. Web, single-page and backend apps sign people in as public clients with PKCE `S256`; machines use an NHI.
- **A new realm without a restart.** Each realm needs its own key files, and the configuration is read once at startup. Until then the console marks the realm as not served yet. A new client in a served realm works at once.
- **CORS.** The token endpoint sends no CORS headers, so a single-page app needs a backend or proxy on its own origin.
- **Machine identities from the console.** They need a database row, [inserted with SQL](docs/quickstart.md#4-데이터베이스와-첫-realm): applying YAML does not create one. The console can only revoke an NHI.
- **Return to the app after an external IdP login.** The user lands on `/account/security` and has to start again from the app.
- **A check with real authenticators.** First-operator enrolment and the setup screens were tested with a simulated authenticator, not with a browser and hardware.
- **Also missing:** an MCP endpoint, a device-code page, signed SAML requests, a Helm repository, and an external audit.

## Documentation

Everything except this page is currently in Korean.

| Document | Contents |
| --- | --- |
| [`docs/quickstart.md`](docs/quickstart.md) | The demo, console onboarding, a first OIDC client, and a first NHI token from a source build |
| [`docs/architecture.md`](docs/architecture.md) | Crates, all settings and switches, RLS and audit design, fail-closed defaults |
| [`docs/ai-native-nhi.md`](docs/ai-native-nhi.md) | Agent identities: replay protection, revocation, delegation, introspection |
| [`docs/migration-from-keycloak.md`](docs/migration-from-keycloak.md) | Concept mapping and running both side by side |
| [`deploy/README.md`](deploy/README.md) | Images, Compose, Caddy, backup and restore, rollback |
| [`deploy/helm/rustsso`](deploy/helm/rustsso/README.md) | A minimal Helm chart |
| Integrations | [FastAPI resource server](examples/integrations/fastapi-nhi/README.md), [Next.js OIDC](examples/integrations/nextjs-oidc/README.md), [MCP agent](examples/integrations/mcp-agent/README.md) |
| Web apps | [Admin Console](apps/console/README.md), [Account Portal](apps/account/README.md) |
| [`CHANGELOG.md`](CHANGELOG.md) | Changes by version |

## Development

Rust 1.99 or later and a disposable PostgreSQL 16 named by `DATABASE_URL`; Node.js 22 for the web apps.

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo deny check all
```

[`CONTRIBUTING.md`](CONTRIBUTING.md) has the web app checks and the pull request process.

## License

[Apache-2.0](LICENSE)
