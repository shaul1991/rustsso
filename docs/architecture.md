# 아키텍처

v1.1.0 준비 시점의 코드를 기준으로 한다. 각 절 끝에 근거 파일을 적었다.

## 구성 요소

```
브라우저 ─▶ apps/console (Next.js BFF, :3000) ─▶ admin 리스너 (:8081, /admin/v1, 기본 꺼짐)
                                                    │
에이전트·자원 서버 ─▶ TLS 프록시(경로 허용 목록) ─▶ 공개 리스너 (:8080) ── rustsso serve
                                                    │
                                   PostgreSQL 16 ◀──┴── rustsso_app 풀 + rustsso_realm_admin 풀

브라우저 ─▶ 포털 origin의 프록시 ─┬▶ apps/account (Next.js, :3000): 화면과 /api/bff/*
                                  └▶ 공개 리스너 (:8080): /auth/v1/realms/*/{idp,saml}/*,
                                     /realms/*/oauth2/{authorize,logout}   (1.1, 기본 꺼짐)
              apps/account의 BFF ─▶ 공개 리스너의 /auth/v1, /account/v1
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
| `sso-oidc` | realm별 OAuth 2.1 / OIDC: discovery, JWKS, authorize(PKCE `S256`), token, introspect, revoke, logout, impersonation, NHI, `jti` 재사용 방지 저장소. 호스트용 대화형 동의 엔진과 Back-Channel Logout 전송기 | DB, HTTPS 전송은 `serve`가 제공 |
| `sso-webauthn` | Passkey 등록·로그인(사용자 검증 필수), 복구 코드와 쿨다운, 2인 승인 admin 복구, TOTP(RFC 6238) 2단계, 탈퇴 | DB |
| `sso-pdp` | 인가 결정(fail-closed), 권한 상한 위임, `LISTEN/NOTIFY` 무효화 캐시 | DB |
| `sso-federation` | 테넌트 IdP(OIDC·SAML) 브로커, 외부 OIDC IdP 브로커와 SAML 2.0 브리지, 동의와 pairwise `sub`, SCIM 2.0 회수, 지역 정책, SMS 한도 | DB, HTTPS 전송은 `serve`가 제공, XML 서명 검증은 호스트가 주입 |
| `sso-gateway` | `Authorization: Bearer`와 `X-Legacy-Api-Key`를 하나의 principal로 정규화, `act` 가드, outbound 키 브로커 | 호스트가 주입 |
| `sso-mcp` | `rmcp` 도구 표면(읽기 4 + 제안 1), 감사 triage, 사람 승인 게이트, `PgChangeApplier`, `WebhookDispatcher`. 라이브러리이며 전송 계층은 호스트 몫 | DB, 파일 |
| `sso-cli` | `rustsso` 바이너리: `serve`와 운영 CLI, `/admin/v1`, `/healthz`·`/readyz`·`/metrics`. 1.1 기능(포털, 외부 IdP, 적용·키 회전·웹훅)은 스위치 뒤에 있다 | 전부 |
| `apps/console` | Next.js 16.5.3 standalone 운영 콘솔. 자체 자격 증명과 DB 접근이 없는 BFF. `/security`는 운영자 본인의 Passkey·TOTP 관리 | HTTP |
| `apps/account` | Next.js 16.5.3 standalone 최종 사용자 인증(`/login`, `/signup`, `/mfa`, `/consent`)과 계정 포털(`/account/security`). 허용 목록 21개 경로의 BFF | HTTP |

근거: 각 크레이트의 `src/lib.rs` 머리말, `crates/sso-cli/src/serve/mod.rs`.

### 1.1에서 `serve`에 연결된 모듈

모두 기본 꺼짐이고 스위치마다 따로 켠다([1.1 기능 스위치](#11-기능-스위치-기본-꺼짐)).

| 모듈 | `serve`에서 하는 일 | 제한 |
| --- | --- | --- |
| `serve::portal_oidc` | 포털 라우터(`/auth/v1/*`, `/account/v1/*`)를 공개 리스너에 마운트하고 `GET /oauth2/authorize`를 `sso-oidc` 대신 처리한다. 로그인 안 된 브라우저는 포털 origin의 `/login`으로, 동의가 필요하면 `/consent`로 보낸다. 동의 id는 realm·주체·브라우저 세션에 MAC으로 묶인 1회용이다 | `ecosystem` realm만. 운영자 realm의 `authorize`는 포털이 켜지면 404다 |
| 같은 모듈의 `GET /oauth2/logout` | 브라우저 세션 자신의 ID 토큰일 때만 세션을 끝내고 쿠키를 지운다. 힌트가 없거나 다른 realm의 요청이면 쿠키를 그대로 둔다. 그 세션(`sid`)에서 토큰을 받은 RP에만 Logout Token을 공개 주소의 HTTPS로 보낸다. 확인한 주소로 접속하고 리다이렉트를 따르지 않는다. 최대 3회 시도하고 결과를 감사 이벤트로 남긴다 | 재시도 상태는 메모리에 있다. discovery 문서는 `end_session_endpoint`를 광고하지 않는다 |
| `serve::federation_broker` | 외부 OIDC IdP 로그인과 SAML ACS. 시작한 브라우저의 쿠키에 묶인 1회용 응답만 받는다. 계정은 이메일로 연결하지 않고, 제공자별 `jit`가 있을 때만 새로 만든다. 토큰의 `amr`는 `["fed"]`, `auth_time`은 로그인한 시각이다. `auth_methods`가 `passkey`·`password`·`sms_otp`뿐인 클라이언트는 `unmet_authentication_requirements`로 거부한다. 코드 발급 뒤에 클라이언트가 그렇게 바뀌면 코드 교환이 `invalid_grant`다 | 포털과 같은 origin. `mfa_policy: optional_step_up`인 `ecosystem` realm만. SAML은 아래 참고 |
| `serve::ops_runtime`의 적용 | 승인된 `policy_apply` 요청을 `PgChangeApplier`로 실행한다. 승인된 바이트와 다르면 거부한다. 클라이언트 행은 잠근 뒤 컬럼까지 대조해, 손으로 고친 행이면 `target_drifted`로 끝내고 그대로 둔다 | realm·클라이언트 변경만. 적용 기록이 없는 클라이언트는 컬럼이 없는 필드를 함께 바꾸면 거부한다. 새 realm은 키 파일과 재시작이 필요하다 |
| `serve::ops_runtime`의 키 회전 | `KeyRotationManager`의 상태를 공개 `jwks.json`·서명과 공유한다. 이전 키는 발급한 토큰이 만료될 때까지 검증용으로 게시된다 | 운영자 realm의 키만. 새 키는 메모리에만 있다. 다른 realm의 키는 `signing.pk8` 교체와 재시작으로 바꾼다 |
| `serve::ops_runtime`의 웹훅 | 커밋된 admin 감사 이벤트를 HMAC-SHA256으로 서명해 HTTPS로 보낸다. 주체는 싣지 않고 `event_id`로 원본을 찾는다. 요청을 막지 않는다 | 최선 노력. 대기열은 256건. 공개 리스너의 감사 이벤트(토큰 발급 등)는 보내지 않는다 |

**인스턴스 하나.** 진행 중인 가입·동의·외부 로그인, 인가 코드의 재인증 바인딩, SAML 재사용 방지 기록, 회전된 키, 웹훅 대기열은 프로세스 메모리에 있다. 1.1 기능을 켠 배포는 인스턴스를 하나만 둔다. 재시작하면 진행 중이던 흐름은 끊기고, 회전된 키로 서명한 토큰은 검증되지 않으며 `signing.pk8`이 다시 서명한다. 회전을 영구히 하려면 `signing.pk8`을 바꾸고 재시작해야 한다.

**SAML과 XML-DSig.** 저장소에는 `XmlSignatureVerifier` 구현이 없다. 그래서 `rustsso serve`는 제공자 파일에 SAML 항목이 하나라도 있으면 기동을 거부한다. `serve` 모듈을 라이브러리로 쓰는 호스트가 검증된 XML-DSig 구현을 `HostPorts::with_saml_verifier`로 넣어야 SAML 로그인이 열린다. 서명 검증을 끄는 설정은 없다.

근거: `crates/sso-cli/src/serve/wiring.rs`, `crates/sso-cli/src/serve/portal_oidc.rs`, `crates/sso-cli/src/serve/federation_broker.rs`, `crates/sso-cli/src/serve/ops_runtime.rs`, `crates/sso-cli/tests/serve_v11_wiring.rs`.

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

### 1.1 기능 스위치 (기본 꺼짐)

스위치는 `true` 또는 `false`만 받는다. 꺼진 기능의 나머지 설정은 보지 않는다(웹훅만 예외로, URL과 비밀값 중 하나만 있으면 기동을 거부한다).

| 환경 변수 | 필수 | 뜻 |
| --- | --- | --- |
| `RUSTSSO_PORTAL_ENABLED` | 스위치 | 포털과 대화형 OIDC |
| `RUSTSSO_PORTAL_ORIGIN` | 포털 | 포털 화면의 origin. 소문자 `https://`, 경로 없음. `RUSTSSO_RP_ID`에 속해야 한다 |
| `RUSTSSO_OIDC_CONSENT_HMAC_KEY` | 포털 | 동의 id의 MAC 키, 32바이트(hex 또는 base64url). TOTP 키와 달라야 한다 |
| `RUSTSSO_PORTAL_SIGNUP_MODES` | 아니오 | `{"<realm>": "closed"\|"invite_only"\|"open"}`. 없는 realm은 `closed` |
| `RUSTSSO_PORTAL_HOME_REGION`, `RUSTSSO_PORTAL_DECLARED_COUNTRY` | 가입을 연 realm이 있으면 | 가입한 계정의 지역(`KR`·`JP`·`EU`·`US`)과 국가 코드. 추측한 기본값은 없다 |
| `RUSTSSO_PORTAL_POST_LOGOUT_URIS` | 아니오 | `{"<client_id>": ["https://..."]}`. 설정 번들에 선언된 클라이언트만 |
| `RUSTSSO_PORTAL_DEV_LOOPBACK` | 아니오 | `true`면 루프백 `http://` origin(로컬 개발 전용) |
| `RUSTSSO_EXTERNAL_IDP_ENABLED` | 스위치 | 외부 IdP 로그인. 포털이 켜져 있어야 한다 |
| `RUSTSSO_EXTERNAL_IDP_ORIGIN` | 외부 IdP | 콜백 origin. `RUSTSSO_PORTAL_ORIGIN`과 같아야 한다 |
| `RUSTSSO_EXTERNAL_IDP_STATE_KEY` | 외부 IdP | 브라우저에 묶는 쿠키의 MAC 키, 32바이트 |
| `RUSTSSO_EXTERNAL_IDP_CONFIG_PATH` | 외부 IdP | 제공자 목록 JSON의 절대 경로. 모드 `0600`·`0400`(실행 비트도 거부), 심볼릭 링크 불가. 형식은 `federation_broker::load_providers` 문서에 있다 |
| `RUSTSSO_EXTERNAL_IDP_LOOPBACK_DEV` | 아니오 | `true`면 콜백 origin만 루프백 `http://` |
| `RUSTSSO_ADMIN_POLICY_APPLY_ENABLED` | 스위치 | 승인된 변경의 적용. admin 리스너가 필요하다 |
| `RUSTSSO_APPLY_DATABASE_URL` | 적용 | 적용 전용 롤의 접속 문자열(아래 SQL) |
| `RUSTSSO_JWKS_ROTATION_ENABLED` | 스위치 | 운영자 realm의 키 회전. admin 리스너가 필요하다 |
| `RUSTSSO_AUDIT_WEBHOOK_URL`, `RUSTSSO_AUDIT_WEBHOOK_SECRET` | 스위치(둘 다) | `https://` 주소와 32바이트 이상의 서명 키. admin 리스너가 필요하다 |

포털을 켜면 `RUSTSSO_SECRETS_DIR`에 두 파일이 더 필요하다. 다른 키 파일과 같은 검사를 받는다.

- `pii-kek.key`: 사용자별 PII 키를 감싸는 마스터 키, 정확히 32바이트. 잃으면 저장된 이메일을 다시 읽을 수 없다.
- `email-hash.key`: `identities.email_hash`의 HMAC 키, 32바이트 이상. 바꾸면 기존 이메일과 대조되지 않는다.

적용 전용 롤은 마이그레이션이 만들지 않는다. 실제로 행사할 수 있는 권한이 아래와 정확히 같아야 하고, 모자라거나 넘치면 기동을 거부한다. `NOINHERIT` 롤, `realms`나 `audit_events`의 `DELETE`, 다른 롤의 멤버십, `SUPERUSER`, `BYPASSRLS`가 모두 여기에 걸린다.

```sql
CREATE ROLE rustsso_apply LOGIN IN ROLE rustsso_realm_admin;
GRANT INSERT, UPDATE ON realms TO rustsso_apply;
GRANT INSERT ON reconcile_snapshots TO rustsso_apply;
```

세션 쿠키는 호스트 전용이므로 브라우저가 포털 origin에서 `/realms/*/oauth2/authorize`, `/realms/*/oauth2/logout`, `/auth/v1/realms/*/idp/*`에 닿아야 한다. `RUSTSSO_BASE_URL`을 포털 origin과 같게 두는 구성이 가장 단순하다. `deploy/Caddyfile.auth.example`의 허용 목록에는 이 경로가 없으므로 켤 때 직접 추가한다.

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
| 1.1 스위치를 켜고 필요한 값이 없거나 서로 맞지 않음(포털 없는 외부 IdP, admin 리스너 없는 적용·회전·웹훅, 검증기 없는 SAML) | 기동 거부 |
| 1.1 스위치를 켜지 않음(적용·키 회전을 하나만 켠 경우의 나머지 포함) | 해당 경로 404(로그인 여부를 보기 전에) |
| 로그인한 사용자·운영자를 넘겨 줄 호스트 계층 없음 | 해당 경로 401 또는 `login_required` |
| PDP의 무효화 리스너 heartbeat 끊김 | 캐시를 비우고 끔. 고위험 동작은 항상 DB에서 판정 |
| 프록시 허용 목록 밖 경로, `//`·`/../`·퍼센트 인코딩·쿼리 문자열 | 프록시가 404, 업스트림에 닿지 않음 |

근거: `crates/sso-cli/src/serve/mod.rs`, `crates/sso-cli/src/serve/keyfile.rs`, `crates/sso-oidc/src/introspect.rs`, `crates/sso-pdp/src/lib.rs`, `deploy/Caddyfile.auth.example`.

## 변경 통제: 사람만 승인

1. 에이전트나 운영자가 번들을 `sso_propose_change`(또는 `rustsso plan`)로 계획한다. 가드레일을 위반한 번들은 접수되지 않는다.
2. 접수된 요청은 변경의 `diff_sha256`(모든 파일의 원본 바이트를 덮는다)과 필요한 승인 수를 가진다.
3. 사람이 승인한다. 콘솔의 `POST /admin/v1/realms/{realm}/policy-requests/{id}/approve`는 15분 이내의 사용자 검증, 라우트 권한, CSRF 토큰을 요구하고, NHI·제안자 본인·중복 승인을 거부한다.
4. 실행은 승인된 요청의 다이제스트를 적용 직전의 번들에서 다시 계산해 한 바이트라도 다르면 거부한다. 실행은 `RUSTSSO_ADMIN_POLICY_APPLY_ENABLED`를 켠 배포의 `POST /admin/v1/realms/{realm}/policy-requests/{id}/apply`이며, 승인과 같은 조건(15분 이내 사용자 검증, 권한 `admin:policy_apply:execute`, 사람)을 요구한다. 이 조건은 요청 행의 잠금을 얻은 뒤 같은 트랜잭션에서 DB 시각으로 다시 확인하므로, 잠금을 기다리는 동안 세션이 끝나거나 검증이 오래되면 되돌리고 401 또는 403이다. `PgChangeApplier`가 별도 롤로 쓴다. 콘솔 화면에는 실행과 break-glass가 없다.

근거: `crates/sso-mcp/src/lib.rs`, `crates/sso-mcp/src/gate.rs`, `crates/sso-cli/src/serve/admin/mutate.rs`, `crates/sso-cli/src/serve/ops_runtime.rs`.
