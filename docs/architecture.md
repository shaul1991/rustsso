# 아키텍처

커밋 `97f768e`의 코드로 작성했고, 이후 `6657035`까지 병합된 기능을 반영했다. 각 절 끝에 근거 파일을 적었다.

## 구성 요소

```
브라우저 ─▶ apps/console (Next.js BFF, :3000) ─▶ admin 리스너 (:8081, /admin/v1, 기본 꺼짐)
                                                    │
에이전트·자원 서버 ─▶ TLS 프록시(경로 허용 목록) ─▶ 공개 리스너 (:8080) ── rustsso serve
                                                    │
                                   PostgreSQL 16 ◀──┴── rustsso_app 풀 + rustsso_realm_admin 풀

브라우저 ─▶ apps/account (Next.js BFF, :3000) ─▶ build_portal_router (/auth/v1, /account/v1)
                                                 라이브러리 라우터. serve는 아직 마운트하지 않는다
```

`rustsso serve` 프로세스 하나가 리스너 두 개를 연다. 공개 리스너는 평문 HTTP이며 앞단 프록시가 TLS를 끝낸다. admin 라우트는 공개 라우터에 포함되지 않으므로 프록시 설정 실수로 노출되지 않는다.

## 크레이트 지도

`sso-domain`·`sso-crypto`·`sso-policy`·`sso-storage`는 다른 워크스페이스 크레이트에 의존하지 않는다. 프로바이더 크레이트(`sso-oidc`, `sso-webauthn`, `sso-pdp`, `sso-federation`, `sso-gateway`, `sso-mcp`)가 그 위에 서고, `sso-cli`가 전부를 묶는다. 프로바이더 크레이트끼리는 서로 의존하지 않는다.

| 크레이트 | 역할 | I/O |
| --- | --- | --- |
| `sso-domain` | 도메인 모델과 불변식. 시계·네트워크·저장소가 없고 `now`를 인자로 받는다 | 없음 |
| `sso-crypto` | EdDSA/ES256 서명과 엄격한 검증, JWKS 회전 상태 기계와 `KeyRotationManager`, Argon2id, SHA-256, 사용자별 PII 데이터 키와 crypto-shredding. 프리미티브는 모두 `aws-lc-rs` | 없음 |
| `sso-policy` | `realms/`·`apps/`·`partners/`·`nhi/` YAML 로더, `regorus`로 평가하는 가드레일 `OPA-01`~`OPA-12`, plan/diff/drift, JSON Schema | 파일 |
| `sso-storage` | PostgreSQL 16 접근. realm/테넌트 트랜잭션, 마이그레이션, 감사 이벤트 추가 | DB |
| `sso-oidc` | realm별 OAuth 2.1 / OIDC: discovery, JWKS, authorize(PKCE `S256`), token, introspect, revoke, logout, impersonation, NHI, `jti` 재사용 방지 저장소. 호스트용 대화형 동의 엔진과 Back-Channel Logout 전송기 | DB, 전송은 호스트가 주입 |
| `sso-webauthn` | Passkey 등록·로그인(사용자 검증 필수), 복구 코드와 쿨다운, 2인 승인 admin 복구, TOTP(RFC 6238) 2단계, 탈퇴 | DB |
| `sso-pdp` | 인가 결정(fail-closed), 권한 상한 위임, `LISTEN/NOTIFY` 무효화 캐시 | DB |
| `sso-federation` | 테넌트 IdP(OIDC·SAML) 브로커, 외부 OIDC IdP 브로커와 SAML 2.0 브리지, 동의와 pairwise `sub`, SCIM 2.0 회수, 지역 정책, SMS 한도 | DB, 전송·XML 서명 검증은 호스트가 주입 |
| `sso-gateway` | `Authorization: Bearer`와 `X-Legacy-Api-Key`를 하나의 principal로 정규화, `act` 가드, outbound 키 브로커 | 호스트가 주입 |
| `sso-mcp` | `rmcp` 도구 표면(읽기 4 + 제안 1), 감사 triage, 사람 승인 게이트, `PgChangeApplier`, `WebhookDispatcher`. 라이브러리이며 전송 계층은 호스트 몫 | DB, 파일 |
| `sso-cli` | `rustsso` 바이너리: `serve`와 운영 CLI, `/admin/v1`, `/healthz`·`/readyz`·`/metrics`. 라이브러리로 `portal::build_portal_router` 제공 | 전부 |
| `apps/console` | Next.js 16.5.3 standalone 운영 콘솔. 자체 자격 증명과 DB 접근이 없는 BFF. `/security`는 운영자 본인의 Passkey·TOTP 관리 | HTTP |
| `apps/account` | Next.js 16.5.3 standalone 최종 사용자 인증(`/login`, `/signup`, `/mfa`, `/consent`)과 계정 포털(`/account/security`). 허용 목록 21개 경로의 BFF | HTTP |

근거: 각 크레이트의 `src/lib.rs` 머리말, `crates/sso-cli/src/serve/mod.rs`.

### `serve`가 아직 연결하지 않는 모듈

아래 모듈은 `main`에 있고 테스트되지만 `rustsso serve`에는 이를 켜는 설정이 없다. 호스트 프로그램이 라이브러리로 가져다 배선해야 하며, `serve`에 연결하는 것은 다음 마일스톤이다.

| 모듈 | 하는 일 | 호스트가 채울 것 |
| --- | --- | --- |
| `sso-oidc`의 `authorize_step`·`decide_consent` | 로그인 요구, 동의 요구, 인가 코드 발급을 판정한다. 동의는 `(realm, 주체, 클라이언트, 스코프)` 단위이고 승인은 화면에 보인 바로 그 요청에 MAC으로 묶인다. 재인증 바인딩은 10분 안에 한 번만 쓸 수 있으며, 사용 기록은 프로세스 메모리에 있다 | 로그인·동의 화면, 브라우저 세션 |
| `sso-oidc`의 `validate_end_session` | RP 주도 로그아웃 요청을 검증한다 | 엔드포인트, 로그아웃 후 redirect URI 등록부 |
| `BackchannelLogoutDispatcher` | Logout Token을 공개 주소의 `https`로만 보낸다. 확인한 주소로 접속하고 리다이렉트를 따르지 않는다 | HTTPS `LogoutTransport`(내장 구현은 루프백 테스트용 `http`뿐) |
| `sso-federation`의 `start_broker_auth`·`complete_broker_auth` | 외부 OIDC IdP와 인가 코드 + PKCE로 로그인하고 클레임을 로컬 역할로 매핑한다 | HTTPS `BrokerHttp`, 콜백 경로, 로컬 계정 생성·연결 |
| `sso-federation`의 `validate_saml_assertion` | 서명된 SAML 2.0 응답을 검증해 같은 형태의 신원으로 바꾼다 | `XmlSignatureVerifier`(XML-DSig 구현이 저장소에 없다), ACS 경로 |
| `sso-cli`의 `build_portal_router` | `/auth/v1/*`(가입, Passkey 로그인, 2단계, 동의)와 `/account/v1/*`(Passkey, 복구 코드, TOTP, 세션, 외부 계정) | `PortalConfig`와 마운트. `ConsentStore`가 없으면 동의 경로는 404, TOTP 키가 없으면 TOTP 경로는 503 |
| `sso-mcp`의 `PgChangeApplier` | 승인된 realm·클라이언트 변경을 게이트의 트랜잭션 안에서 쓴다. 다른 종류의 변경은 거부한다 | 실행 진입점, `realms` 쓰기 권한을 더한 별도 DB 롤(마이그레이션은 이 권한을 주지 않는다) |
| `sso-crypto`의 `KeyRotationManager` | 다음 키 게시 → 승격 → 만료 키 제거. 이전 키는 발급한 토큰이 만료될 때까지 검증에 남는다 | 키 보관과 인스턴스 간 동기화. `serve`는 기동할 때 realm마다 `signing.pk8` 하나를 읽는다 |
| `sso-mcp`의 `WebhookDispatcher` | 가명 처리된 감사 배치를 HMAC-SHA256으로 서명해 보낸다. 공개 주소의 `https`만 허용한다 | HTTPS `WebhookTransport`, 전송 주기 |

포털의 진행 중인 가입(`signup/start`와 `finish` 사이)과 소비된 재인증 바인딩의 기록은 프로세스 메모리에 있다. 인스턴스를 여러 개 두면 한 브라우저의 요청을 같은 인스턴스로 보내야 한다. 그렇지 않으면 가입이 끝나지 않고, 재인증 바인딩의 1회용 보장은 인스턴스마다 따로 적용된다.

근거: `crates/sso-oidc/src/authorize_session.rs`, `crates/sso-oidc/src/backchannel.rs`, `crates/sso-federation/src/broker/external.rs`, `crates/sso-federation/src/saml_bridge.rs`, `crates/sso-cli/src/portal/mod.rs`, `crates/sso-mcp/src/pg_applier.rs`, `crates/sso-mcp/src/webhook.rs`, `crates/sso-crypto/src/rotation.rs`.

### `rustsso` 명령

| 명령 | 하는 일 | 종료 코드 |
| --- | --- | --- |
| `check <dir> [--policy FILE]` | 번들을 읽고 가드레일을 평가 | 0 통과, 1 위반, 2 검사 불가 |
| `schema [--out DIR]` | 설정 문서 종류별 JSON Schema | |
| `plan <dir> [--policy FILE]` | 적용 시 바뀔 내용, `config_sha256`, `diff_sha256` | 0 계획, 1 위반, 2 계획 불가 |
| `drift <dir>` | 마지막 적용 스냅샷과 비교 | 0 일치, 2 드리프트, 1 비교 불가 |
| `serve` | HTTP 서버 | |
| `verify --all --allow-ephemeral-ddl` | `REQ-01`~`REQ-12`를 일회용 PostgreSQL에서 끝까지 검증 | 0 전부 통과 |
| `break-glass challenge \| public-key \| sign \| invoke` | M-of-N 오프라인 관리인 서명으로 하는 비상 복구 | |

DB URL은 인자로 받지 않는다. 프로세스 목록에 보이기 때문이며, `DATABASE_URL` 환경 변수에서 읽는다. 근거: `crates/sso-cli/src/main.rs`.

### `serve` 설정

| 환경 변수 | 필수 | 뜻 |
| --- | --- | --- |
| `DATABASE_URL` | 예 | `rustsso_app` 롤 접속 문자열 |
| `RUSTSSO_REALM_ADMIN_DATABASE_URL` | 예 | `rustsso_realm_admin` 롤 접속 문자열 |
| `RUSTSSO_CONFIG_DIR` | 예 | 설정 번들 디렉터리. 기동할 때 한 번 읽는다 |
| `RUSTSSO_SECRETS_DIR` | 예 | `realms/<realm>/signing.pk8`, `realms/<realm>/mac.key`, `re-enrollment.key`, `subject-digest.key` |
| `RUSTSSO_BASE_URL` | 예 | 공개 origin. `https://`만, 루프백 호스트는 `http://`도 허용 |
| `RUSTSSO_LISTEN_ADDR` | 아니오 | 기본 `0.0.0.0:8080` |
| `RUSTSSO_RP_ID` | 아니오 | WebAuthn RP ID. 기본은 base URL의 호스트 |
| `RUSTSSO_RECOVERY_COOLDOWN_HOURS` | 아니오 | 복구 후 고위험 동작 잠금 시간, 24~72 |
| `RUSTSSO_NHI_KEYS_DIR` | 아니오 | `nhi-keys.json` 위치. 없으면 `client_credentials` 전부 거부 |
| `RUSTSSO_RESOURCE_SERVERS_DIR` | 아니오 | `resource-servers.json` 위치. 없으면 조회 호출자 없음 |
| `RUSTSSO_ADMIN_LISTEN_ADDR`, `RUSTSSO_ADMIN_RP_ORIGIN`, `RUSTSSO_ADMIN_COOKIE_SECRET` | 아니오 | 셋 다 있어야 admin 리스너가 열린다 |
| `RUSTSSO_ADMIN_DEV_LOOPBACK` | 아니오 | `true`면 루프백 `http://` origin 허용(로컬 개발 전용) |
| `RUSTSSO_TOTP_ENCRYPTION_KEY` | 아니오 | TOTP 비밀값을 암호화하는 32바이트 키(base64url 또는 hex). 없으면 `/admin/v1/me/totp/*`는 503, 형식이 틀리면 기동 거부 |

## 데이터 격리: 강제 RLS

- **롤 4개.** `rustsso_owner`(스키마 소유, 마이그레이션), `rustsso_app`(요청 처리), `rustsso_realm_admin`(테넌트를 넘는 흐름과 `jti` 저장소), `rustsso_legal_hold`(`legal_hold_vault` 전용). 어느 것도 슈퍼유저·`BYPASSRLS`가 아니다.
- **트랜잭션 단위 문맥.** `sso-storage`가 트랜잭션마다 `app.realm_id`(와 `app.tenant_id`)를 설정한다. 설정이 없거나 빈 문자열이면 보호 테이블은 0행이고 모든 쓰기가 거부된다. UUID가 아닌 테넌트 값은 오류다.
- **`FORCE`.** 정책은 테이블 소유자에게도 적용된다. 정책 모양은 세 가지다: realm만(`realm_isolation`), realm + 테넌트(`realm_tenant_isolation`), 운영자 realm이 소유하고 대상 realm은 읽기만 하는 `impersonation_sessions`.
- **`0005`·`0006`도 같은 규칙.** `totp_enrollments`, `user_portal_sessions`, `realm_signup_invites`는 `realm_isolation` 정책의 강제 RLS이고 `rustsso_app`만 `SELECT`·`INSERT`·`UPDATE`할 수 있다. 세션 토큰과 초대 코드는 SHA-256만, TOTP 비밀값은 AES-256-GCM 암호문만 저장한다.
- **전 테넌트 범위**(`app.tenant_scope = 'all'`)는 `rustsso_realm_admin` 멤버에게만 유효하다. `rustsso_app`은 그 값을 설정할 수는 있어도 멤버가 아니므로 효과가 없다.
- **realm을 넘는 참조 차단.** 자식 행은 `realm_id`를 포함한 복합 키로 부모를 참조한다. 외래 키 검사 자체는 RLS를 받지 않기 때문이다.
- **기동 시와 `/readyz`에서 확인.** 두 풀이 각자의 롤이며 그 이상이 아닌지, `legal_hold_vault`에 닿지 못하는지 본다. `deploy/apply-migrations.sh`는 테이블·컬럼 권한이 마이그레이션이 준 것과 정확히 같은지까지 대조한다.

근거: `migrations/0002_forced_rls_and_audit_worm.sql`, `migrations/0005_totp_mfa.sql`, `migrations/0006_user_portal_sessions.sql`, `crates/sso-storage/src/lib.rs`, `crates/sso-cli/src/serve/observe.rs`.

## 감사 로그: WORM

- `audit_events`는 추가 전용이다. 행 트리거(`audit_events_worm_row`)와 TRUNCATE 트리거(`audit_events_worm_truncate`)가 소유자와 슈퍼유저를 포함한 모든 롤의 변경을 거부한다.
- 애플리케이션 롤의 INSERT 권한은 9개 컬럼(`realm_id`, `tenant_id`, `subject_sub`, `actor_sub`, `auth_method`, `event_type`, `outcome`, `ip_country`, `metadata`)뿐이다. `event_id`와 `occurred_at`은 DB가 정한다.
- 변경과 감사 이벤트는 한 트랜잭션이다. admin 변경, NHI 발급 판정, 고아 신원 회수 모두 감사 이벤트를 쓸 수 없으면 변경도 일어나지 않는다.
- 감사 로그는 판정의 근거가 아니다. assertion 재사용 여부는 전용 저장소만 답한다. 감사 행을 쓸 수 있는 누군가가 `jti`를 미리 소진시키지 못하게 하기 위해서다.
- MCP와 콘솔의 감사 triage는 알려진 액션 코드, 결과, 가명 처리된 주체만 돌려준다. 메타데이터와 자유 텍스트는 나가지 않는다.

근거: `migrations/0002_forced_rls_and_audit_worm.sql`, `crates/sso-oidc/src/replay.rs`, `crates/sso-mcp/src/server.rs`.

## Fail-closed 기본값

| 조건 | 결과 |
| --- | --- |
| 설정 번들이 가드레일을 하나라도 위반 | `serve` 기동 거부 |
| realm마다 서명 키·MAC 키(32바이트 이상)가 없거나, 자리표시자 패턴이거나, 권한이 넓거나, 경로에 심볼릭 링크 | 기동 거부 |
| DB 풀이 슈퍼유저·`BYPASSRLS`이거나 롤이 뒤바뀜 | 기동 거부, `/readyz` 실패 |
| `RUSTSSO_NHI_KEYS_DIR` 없음 | `client_credentials` 전부 `invalid_client` |
| NHI 키는 있는데 `jti` 저장소가 없거나 `rustsso_app`이 닿을 수 있음 | 기동 거부 |
| `RUSTSSO_RESOURCE_SERVERS_DIR` 없음, 또는 조회 요청에 자격 증명 없음·불일치 | 401 |
| 조회 대상 토큰이 호출자 `audience`의 것이 아님 | 이유와 무관하게 `{"active": false}` |
| `RUSTSSO_ADMIN_*` 일부만 설정 | 기동 거부 |
| 로그인한 사용자·운영자를 넘겨 줄 호스트 계층 없음 | 해당 경로 401 또는 `login_required` |
| PDP의 무효화 리스너 heartbeat 끊김 | 캐시를 비우고 끔. 고위험 동작은 항상 DB에서 판정 |
| 프록시 허용 목록 밖 경로, `//`·`/../`·퍼센트 인코딩·쿼리 문자열 | 프록시가 404, 업스트림에 닿지 않음 |

근거: `crates/sso-cli/src/serve/mod.rs`, `crates/sso-cli/src/serve/keyfile.rs`, `crates/sso-oidc/src/introspect.rs`, `crates/sso-pdp/src/lib.rs`, `deploy/Caddyfile.auth.example`.

## 변경 통제: 사람만 승인

1. 에이전트나 운영자가 번들을 `sso_propose_change`(또는 `rustsso plan`)로 계획한다. 가드레일을 위반한 번들은 접수되지 않는다.
2. 접수된 요청은 변경의 `diff_sha256`(모든 파일의 원본 바이트를 덮는다)과 필요한 승인 수를 가진다.
3. 사람이 승인한다. 콘솔의 `POST /admin/v1/realms/{realm}/policy-requests/{id}/approve`는 15분 이내의 사용자 검증, 라우트 권한, CSRF 토큰을 요구하고, NHI·제안자 본인·중복 승인을 거부한다.
4. 실행은 승인된 요청의 다이제스트를 적용 직전의 번들에서 다시 계산해 한 바이트라도 다르면 거부한다. 실행과 break-glass는 콘솔에 없다. realm·클라이언트 변경을 DB에 쓰는 구현은 `PgChangeApplier`이며, 이를 부르는 명령이나 경로는 아직 없다.

근거: `crates/sso-mcp/src/lib.rs`, `crates/sso-mcp/src/gate.rs`, `crates/sso-cli/src/serve/admin/mutate.rs`.
