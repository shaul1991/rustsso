# Local OIDC and OAuth release checks

Run from the repository root with `DATABASE_URL` pointing to a **disposable PostgreSQL 16 cluster**.
The integration tests migrate the database, seed synthetic identities and change login passwords
for test roles. Use the same owner privileges as the PG16 service in
[CI](../../.github/workflows/ci.yml). Never point these commands at a shared installation.

```sh
cargo test -p sso-cli --test release conformance::
cargo test -p sso-cli --test release adversarial::
cargo test --workspace --no-fail-fast
cargo run -p sso-cli --bin rustsso -- verify --all --allow-ephemeral-ddl
```

The [integration target](../../crates/sso-cli/tests/release.rs) requires the database even
outside CI. Once dependencies and the database are available, the tests need no Internet
access, external account or browser.

## What runs

[The host](host.rs) loads `examples/config`, builds the CLI services with separate
application and realm administrator pools, and serves `build_app_router` on ephemeral
loopback sockets. Hyper makes HTTP/1.1 calls without following redirects. Fresh keys
and a synthetic authenticated session, introspection caller and operator stand in for
deployment secrets and the host login layer. A second listener shares the issuer, keys
and database but has an independent authorization code store.

* Discovery, JWKS and the authorization code flow check issuer and endpoint consistency,
  redirect binding, state, nonce, timestamps, subject, audience and signature. The relying
  party selects the public JWK by `kid` and verifies the compact token with `jsonwebtoken`.
  The provider accepts EdDSA and ES256. RS256 and HS256 are both outside that profile.
* The [code flow](https://openid.net/specs/openid-connect-core-1_0.html#CodeFlowAuth)
  returns its ID token at the token endpoint. This provider omits `at_hash` and `c_hash`.
  The test checks their values if present. There is no front-channel ID token or hybrid flow.
* [PKCE](https://www.rfc-editor.org/rfc/rfc7636) uses the S256 example from Appendix B.
  [Introspection](https://www.rfc-editor.org/rfc/rfc7662) observes refresh rotation,
  reuse and family invalidation. [Revocation](https://www.rfc-editor.org/rfc/rfc7009)
  covers refresh tokens and repeated or unknown values.
* [Back-Channel Logout](https://openid.net/specs/openid-connect-backchannel-1_0.html)
  checks the signed logout JWT, recipient, event, identifier and absence of a nonce.
  For this case and the machine identity cases the host supplies an OIDC state with a
  recording logout dispatcher, local NHI public keys and a PostgreSQL replay store.
  The logout request crosses TCP. The outbound RP transport ends at the dispatcher.
  The default CLI does not configure these host services.
* SEC-21 exercises the federation consent and pairwise services directly. The CLI
  authorization endpoint currently refuses third-party clients. These checks do not
  demonstrate third-party ID token issuance or a browser sign-in journey.

## Running the external OpenID Foundation suite separately

These local assertions cover selected protocol requirements. No external plan or
certification result is implied. Follow the [Foundation instructions](https://openid.net/certification/instructions/)
and the suite's [Build & Run guide](https://gitlab.com/openid/conformance-suite/-/wikis/Developers/Build-%26-Run).
For a private lab, pin a reviewed [suite revision](https://gitlab.com/openid/conformance-suite)
and the corresponding published image tag. From that checkout, map
`localhost.emobix.co.uk` to loopback on the test host, review the Compose port bindings
and limit them to the lab. Use the prebuilt stack with its documented base URL.

```sh
docker compose -f docker-compose-prebuilt.yml config
docker compose -f docker-compose-prebuilt.yml up -d
# After the run and evidence export
docker compose -f docker-compose-prebuilt.yml down
```

1. Run a persistent test OP with HTTPS and a hostname resolvable from both the browser
   and the suite container. The Rust test listener disappears when its test ends.
   Container loopback points to the container itself. Configure trust for lab certificates.
2. Open `https://localhost.emobix.co.uk:8443/` and select an OpenID Connect OP code-flow
   plan. Choose static registration and a public client with S256 where the plan supports
   those options. Set the issuer to `https://<lab-host>/realms/ecosystem` and check discovery
   at the issuer plus `/.well-known/openid-configuration`. Register the exact callback URI
   shown by the suite and enter the registered client ID, `openid` scope and supported
   signing algorithm in the plan. Export the generated plan configuration outside Git.
3. Supply a real host session adapter and test account for interactive authorization,
   authenticated introspection and a delivery transport for logout tests. The stock
   binary alone cannot complete those steps. Check each plan's mandatory signing,
   client authentication, UserInfo and dynamic registration requirements before claiming
   coverage. Record unsupported modules and unrun cases alongside the result.
4. Retain the suite revision, image tag, plan variants and redacted results. The hosted
   runner needs network reachability to the OP. An isolated lab needs preloaded images
   and local dependencies, and cannot exercise public reachability or external services.
