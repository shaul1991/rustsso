//! The `rustsso` server and operator CLI.
//!
//! - [`serve`] assembles the provider crates into one HTTP server, with `/healthz`,
//!   `/readyz` and `/metrics`, and refuses to start on an incomplete or unsafe setup.
//! - [`check`] runs `sso-policy::check_dir`; the binary exits non-zero unless every rule
//!   passes (`SEC-09`). [`gitops`] is `schema`, `plan` and `drift` on the same bundle.
//! - [`verify`] proves `REQ-01`..`REQ-12` end to end against a live PostgreSQL 16.
//! - [`break_glass`] verifies an M-of-N set of offline Ed25519 custodian signatures over an
//!   emergency challenge and, only after the `break_glass.invoked` audit event is committed,
//!   issues a short-lived receipt (`REQ-12`, `SEC-24`). It needs the database and nothing
//!   else: no identity provider, no passkey, no MCP server, no AI.
//! - [`db`] keeps the database URL, which carries a password, out of every output.

pub mod bootstrap;
pub mod break_glass;
pub mod check;
pub mod db;
pub mod gitops;
mod nofollow;
pub mod portal;
pub mod serve;
pub mod verify;
