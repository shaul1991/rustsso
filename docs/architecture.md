# 아키텍처

v1.3.0 준비 시점의 코드를 기준으로 하고, "1.4", "1.5", "1.6"으로 표시한 항목은 각각 v1.4.0, v1.5.0, v1.6.0 준비 시점의 코드를 기준으로 한다. 각 절 끝에 근거 파일을 적었다.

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

아래는 모두 공개 리스너이고 기본 꺼짐(1.2·1.3)
MCP 클라이언트·기기 ─▶ /realms/*/oauth2/{par,device_authorization,token}
리버스 프록시       ─▶ /api/authz/forward-auth
IdP·HR 시스템      ─▶ /realms/*/scim/v2/{Users,Groups}
rustsso serve      ─▶ SSF 수신자 (서명된 SET을 HTTPS로 push)
```

`rustsso serve` 프로세스 하나가 리스너 두 개를 연다. 공개 리스너는 평문 HTTP이며 앞단 프록시가 TLS를 끝낸다. admin 라우트는 공개 라우터에 포함되지 않으므로 프록시 설정 실수로 노출되지 않는다.

## 크레이트 지도

`sso-domain`·`sso-crypto`·`sso-policy`·`sso-storage`는 다른 워크스페이스 크레이트에 의존하지 않는다. 프로바이더 크레이트(`sso-oidc`, `sso-webauthn`, `sso-pdp`, `sso-federation`, `sso-gateway`, `sso-mcp`)가 그 위에 서고, `sso-cli`가 전부를 묶는다. 프로바이더 크레이트끼리는 서로 의존하지 않는다.

| 크레이트 | 역할 | I/O |
| --- | --- | --- |
| `sso-domain` | 도메인 모델과 불변식. 시계·네트워크·저장소가 없고 `now`를 인자로 받는다 | 없음 |
| `sso-crypto` | EdDSA/ES256 서명과 엄격한 검증, JWKS 회전 상태 기계와 `KeyRotationManager`, Argon2id, SHA-256, 사용자별 PII 데이터 키와 crypto-shredding. 프리미티브는 모두 `aws-lc-rs` | 없음 |
| `sso-policy` | `realms/`·`apps/`·`partners/`·`nhi/` YAML 로더, `regorus`로 평가하는 가드레일 `OPA-01`~`OPA-12`, plan/diff/drift, JSON Schema. 위임·조건부 접근·인증기 정책(미연결) | 파일 |
| `sso-storage` | PostgreSQL 16 접근. realm/테넌트 트랜잭션, 마이그레이션, 감사 이벤트 추가, 공유 상태·암호화된 서명 키·조직·SCIM·속도 카운터 저장소 | DB |
| `sso-oidc` | realm별 OAuth 2.1 / OIDC: discovery, JWKS, authorize(PKCE `S256`), token, introspect, revoke, logout, impersonation, NHI, `jti` 재사용 방지 저장소, PAR·Device Flow·DPoP·Resource Indicators. 호스트용 대화형 동의 엔진과 Back-Channel Logout 전송기 | DB, HTTPS 전송은 `serve`가 제공 |
| `sso-webauthn` | Passkey 등록·로그인(사용자 검증 필수), 복구 코드와 쿨다운, 2인 승인 admin 복구, TOTP(RFC 6238) 2단계, 탈퇴 | DB |
| `sso-pdp` | 인가 결정(fail-closed), 권한 상한 위임, `LISTEN/NOTIFY` 무효화 캐시 | DB |
| `sso-federation` | 테넌트 IdP(OIDC·SAML) 브로커, 외부 OIDC IdP 브로커와 SAML 2.0 브리지, 내장 XML-DSig 검증기, SPIFFE JWT-SVID 인증기(미연결), 동의와 pairwise `sub`, SCIM 2.0 회수, 지역 정책, SMS 한도 | DB, HTTPS 전송은 `serve`가 제공 |
| `sso-gateway` | `Authorization: Bearer`와 `X-Legacy-Api-Key`를 하나의 principal로 정규화, `act` 가드, outbound 키 브로커 | 호스트가 주입 |
| `sso-mcp` | `rmcp` 도구 표면(읽기 7 + 제안 1), 프롬프트 `connect_new_service`와 고정 리소스 7개(1.5), 감사 triage, 사람 승인 게이트, `PgChangeApplier`, `WebhookDispatcher`, SSF/CAEP 송신기. 라이브러리이며 전송 계층은 호스트 몫 | DB, 파일 |
| `sso-cli` | `rustsso` 바이너리: `serve`와 운영 CLI, `/admin/v1`, `/healthz`·`/readyz`·`/metrics`. 1.1 기능(포털, 외부 IdP, 적용·키 회전·웹훅)과 1.2·1.3 기능은 스위치 뒤에 있다 | 전부 |
| `apps/console` | Next.js 16.5.3 standalone 운영 콘솔. 자체 자격 증명과 DB 접근이 없는, 허용 목록의 메서드·경로 조합 40개짜리 BFF. 첫 화면은 설정 체크리스트와 realm별 현황(1.4), `/setup/*`은 realm과 클라이언트의 [직접 설정](#직접-설정-15)과 가이드(1.5), `/bootstrap`은 첫 운영자의 Passkey 등록, `/security`는 운영자 본인의 Passkey·TOTP 관리 | HTTP |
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
| `serve::ops_runtime`의 키 회전 | `KeyRotationManager`의 상태를 공개 `jwks.json`·서명과 공유한다. 이전 키는 발급한 토큰이 만료될 때까지 검증용으로 게시된다 | 운영자 realm의 키만. 새 키는 메모리에만 있다(DB 키를 켜면 DB에 있다). 다른 realm의 키는 `signing.pk8` 교체와 재시작으로 바꾼다 |
| `serve::ops_runtime`의 웹훅 | 커밋된 admin 감사 이벤트를 HMAC-SHA256으로 서명해 HTTPS로 보낸다. 주체는 싣지 않고 `event_id`로 원본을 찾는다. 요청을 막지 않는다 | 최선 노력. 대기열은 256건. 공개 리스너의 감사 이벤트(토큰 발급 등)는 보내지 않는다 |

**인스턴스 하나가 기본.** `RUSTSSO_HA_PG_STORE_ENABLED`를 켜지 않으면 진행 중인 가입·동의·외부 로그인, 인가 코드의 재인증 바인딩, SAML 재사용 방지 기록, 회전된 키, 웹훅 대기열은 프로세스 메모리에 있다. 이때 1.1 기능을 켠 배포는 인스턴스를 하나만 둔다. 재시작하면 진행 중이던 흐름은 끊기고, 회전된 키로 서명한 토큰은 검증되지 않으며 `signing.pk8`이 다시 서명한다. 여러 인스턴스는 [상태 공유](#여러-인스턴스)를 본다.

**SAML과 XML-DSig.** 제공자 파일의 SAML 항목에 IdP의 서명 인증서(`certificates`)나 공개키(`public_keys`)를 PEM으로 적으면 내장 `sso_federation::XmlDsigVerifier`가 서명을 확인한다. 응답은 그 제공자에 등록된 키로 서명된 것만 통과하고, 문서에 들어 있는 인증서는 믿지 않는다. 키 지문은 `key_pins`로도 적을 수 있지만 등록한 키의 지문과 정확히 같아야 한다. 키가 없는 SAML 제공자는 기동을 거부한다. `serve` 모듈을 라이브러리로 쓰는 호스트는 `HostPorts::with_saml_verifier`로 다른 검증기를 넣을 수 있다. 서명 검증을 끄는 설정은 없다. 암호화된 assertion과 서명된 AuthnRequest는 지원하지 않는다.

```json
[{"realm": "ecosystem", "slug": "partner", "display_name": "Partner",
  "jit": {"home_region": "KR", "declared_country": "KR"},
  "saml": {"tenant_id": "<UUID>", "idp_entity_id": "https://idp.example.com/saml",
           "sso_url": "https://idp.example.com/sso", "sp_entity_id": "https://account.example.com/saml",
           "certificates": ["-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----\n"]}}]
```

근거: `crates/sso-cli/src/serve/wiring.rs`, `crates/sso-cli/src/serve/portal_oidc.rs`, `crates/sso-cli/src/serve/federation_broker.rs`, `crates/sso-cli/src/serve/ops_runtime.rs`, `crates/sso-cli/tests/serve_v11_wiring.rs`.

### 1.2·1.3에서 `serve`에 연결된 모듈

모두 기본 꺼짐이다([1.2·1.3 기능 스위치](#1213-기능-스위치-기본-꺼짐)). 켜고 끄는 일은 `serve::platform` 한 곳에서 한다.

| 모듈 | `serve`에서 하는 일 | 제한 |
| --- | --- | --- |
| `sso-oidc`의 확장 | `POST /oauth2/par`(RFC 9126), `resource` 매개변수(RFC 8707), DPoP로 묶인 토큰(RFC 9449, PAR에서 정한 키는 코드 교환까지 이어진다), `POST /oauth2/device_authorization`(RFC 8628, `RUSTSSO_DEVICE_VERIFICATION_URI`가 없으면 404), `GET /.well-known/oauth-protected-resource`(RFC 9728). discovery 문서에 광고된다. RFC 8693 교환과 응답의 `iss`(RFC 9207)는 1.1부터 있던 것이고 스위치와 무관하다 | 꺼져 있으면 1.1과 같이 동작하고 새 매개변수는 무시한다. DPoP proof를 자원 서버 쪽에서 확인하는 일은 자원 서버의 몫이다. `authorization_details`(RFC 9396)는 타입만 있고 받지 않는다 |
| `serve::portal_oidc`의 기기 승인 | `GET`·`POST /auth/v1/realms/{realm}/device`: 로그인한 사용자가 기기 코드를 확인하고 승인하거나 거부한다. 포털의 세션·`Origin`·CSRF 검사를 그대로 받고, 세션마다 5분에 20번까지만 시도할 수 있다 | 화면은 없다. `RUSTSSO_DEVICE_VERIFICATION_URI`가 가리키는 페이지를 운영자가 만든다 |
| `serve::forward_auth` | `GET /api/authz/forward-auth`: 규칙 파일에서 처음 맞는 규칙으로 판정한다. 200(`Remote-User` 등), 302(로그인으로), 401, 403. 맞는 규칙이 없으면 거부 | 프록시가 `X-Forwarded-*`를 덮어쓰고 클라이언트가 보낸 `Remote-*`를 지워야 한다. 세션 쿠키가 호스트 전용이라 포털 호스트의 경로만 보호된다 |
| `serve::rate_limit` | [분류 8개](#요청-속도-제한-분류-16)의 요청 수를 클라이언트 주소별로 센다(IPv6는 /64 단위). 넘으면 429와 `Retry-After`, 저장소가 답하지 않거나 피어 주소를 모르면 503. 꺼져 있으면 기동할 때 경고를 한 번 남긴다(1.6) | 계정별 제한은 라이브러리에 있지만 `serve`는 계정을 알려 주지 않는다. `trusted_proxies`를 적지 않으면 프록시 뒤의 모두가 한 클라이언트다. PostgreSQL에 셀 때는 고정 창이다 |
| `serve::ssf` | `audit_events`를 2초마다 읽어 `session-revoked`·`credential-change`를 서명된 SET으로 push한다(RFC 8935). `GET /realms/{realm}/.well-known/ssf-configuration`은 스트림이 있는 realm만 답한다 | 최선 노력. 켠 인스턴스마다 전부 보내므로 하나에서만 켠다. 스트림 관리 API는 없고 메타데이터에도 적지 않는다. issuer가 `https://`여야 한다 |
| `serve::scim` | `/realms/{realm}/scim/v2/Users`·`Groups`의 목록·조회·생성·교체·부분 수정·삭제. 클라이언트는 자기 `provider`의 사용자만 본다. 사용자 `DELETE`는 계정을 정지하고 세션과 토큰을 끝낸다 | 저장하는 것은 `externalId`와 `active`다. `filter`는 `eq` 하나만 받는다. `Bulk`, `ServiceProviderConfig`, `Schemas`, 정렬, ETag는 없다. 그룹은 권한을 주지 않는다 |
| `serve::admin::{access, bootstrap}` | 초대·조직의 `/admin/v1` 경로와 첫 운영자의 Passkey 등록. 스위치가 따로 없고 admin 리스너와 함께 열린다 | 초대와 조직은 운영자 realm이 아니라 대상 realm의 것이므로, 조회에도 이름 붙은 권한을 요구한다 |

**연결되지 않은 것.** `sso_federation::spiffe`(JWT-SVID 인증), `sso_policy`의 `delegation_policy`·`conditional_access`·`attestation_policy`, `sso_storage::PgOrganizationStore`의 멤버십·도메인은 라이브러리 API로만 있고 `serve`의 어떤 판정에도 쓰이지 않는다.

근거: `crates/sso-cli/src/serve/platform.rs`, `crates/sso-cli/src/serve/admin/access.rs`, `crates/sso-cli/tests/serve_v13_integration.rs`.

### 여러 인스턴스

`RUSTSSO_HA_PG_STORE_ENABLED=true`면 아래가 PostgreSQL에 있고 재시작을 넘긴다. 항목은 다이제스트로만 찾으며 코드나 `request_uri` 원문은 저장하지 않는다. 저장소가 답하지 않으면 요청은 거부된다.

| 공유한다 | 공유하지 않는다 |
| --- | --- |
| 인가 코드, 동의, 재인증 바인딩, PAR, 기기 코드, DPoP `jti` | 포털에서 진행 중인 Passkey 가입: 시작한 인스턴스에서 끝나야 하므로 프록시에 고정 세션이 필요하다 |
| 외부 IdP 로그인의 진행 상태와 SAML 재사용 방지 기록 | 감사 웹훅과 SSF의 대기열 |
| 요청 속도 카운터 | 기기 코드 입력의 세션별 시도 횟수 |
| `RUSTSSO_SIGNING_KEY_ENCRYPTION_KEY`까지 있으면 서명 키(AES-256-GCM) | 그 키가 없을 때 회전된 서명 키 |

DB 서명 키를 켜면 키가 없는 realm은 처음 한 번 `signing.pk8`을 가져오고, 그 뒤로는 DB가 기준이다. 파일을 바꿔도 서명 키는 바뀌지 않는다. 다른 인스턴스는 3초마다 확인하므로, 회전 직후 그동안은 새 `kid`로 서명된 토큰을 거부할 수 있다. 회전·폐기와 그 감사 이벤트는 한 트랜잭션이라 감사를 남기지 못하면 키도 바뀌지 않는다. 만료된 항목은 60초마다 지운다. 속도 카운터의 클라이언트 주소와 기기 흐름의 `user_code`는 원문 대신 `subject-digest.key`로 만든 HMAC으로 저장하므로, 모든 인스턴스가 같은 파일을 써야 한다. `auth_rate_limit_buckets`의 행은 `rustsso_app`에 `DELETE` 권한이 없어 서버가 지우지 않는다. 운영자가 주기적으로 지운다.

이 스위치는 연결 8개짜리 풀을 하나 더 쓴다. 풀 상한이 기본값(16과 4)이면 무효화 리스너와 그 heartbeat가 쓰는 2개를 더해 인스턴스마다 최대 30개다. `RUSTSSO_ADMIN_POLICY_APPLY_ENABLED`나 `RUSTSSO_ADMIN_DIRECT_SETUP_ENABLED`(1.5)를 켜면 4개가 더 든다. 둘은 풀 하나를 같이 쓴다. 이를 기준으로 `max_connections`를 정하거나, 1.4부터는 `RUSTSSO_DB_MAX_CONNECTIONS`와 `RUSTSSO_REALM_ADMIN_DB_MAX_CONNECTIONS`로 상한을 바꾼다.

근거: `crates/sso-cli/src/serve/shared_state.rs`, `crates/sso-cli/src/serve/db_keys.rs`, `crates/sso-storage/src/ephemeral.rs`.

### `rustsso` 명령

| 명령 | 하는 일 | 종료 코드 |
| --- | --- | --- |
| `check <dir> [--policy FILE]` | 번들을 읽고 가드레일을 평가 | 0 통과, 1 위반, 2 검사 불가 |
| `schema [--out DIR]` | 설정 문서 종류별 JSON Schema | |
| `plan <dir> [--policy FILE]` | 적용 시 바뀔 내용, `config_sha256`, `diff_sha256` | 0 계획, 1 위반, 2 계획 불가 |
| `drift <dir>` | 마지막 적용 스냅샷과 비교 | 0 일치, 2 드리프트, 1 비교 불가 |
| `serve` | HTTP 서버 | |
| `verify --all --allow-ephemeral-ddl` | `REQ-01`~`REQ-12`를 일회용 PostgreSQL에서 끝까지 검증 | 0 전부 통과 |
| `bootstrap-admin [--realm admin] --home-region R --country C` | `workforce_admin` realm이 없으면 만들고 첫 운영자와 10분짜리 1회용 토큰을 만든다. 토큰은 표준 출력에 한 번만 나온다. `realms`에 쓸 수 있는 롤이 필요하다(`rustsso_app`은 안 된다) | 0 발급, 1 거부 |
| `invite create \| list \| revoke --realm R` | `invite_only` realm의 가입 초대. 코드는 `create`가 한 번만 출력한다. `rustsso_app`으로 충분하다 | 0 성공, 1 거부 |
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
| `RUSTSSO_ADMIN_RP_ID` (1.4) | 아니오 | admin API만의 WebAuthn RP ID. `RUSTSSO_ADMIN_RP_ORIGIN`의 호스트이거나 그 상위 도메인. 기본은 `RUSTSSO_RP_ID`. 운영자가 있는 배포에서 바꾸면 기존 운영자 Passkey로 로그인할 수 없다([`deploy/README.md`](../deploy/README.md#콘솔의-rp-id와-db-연결-수-14)) |
| `RUSTSSO_DB_MAX_CONNECTIONS` (1.4) | 아니오 | `rustsso_app` 풀의 연결 상한, 2~64. 기본 16 |
| `RUSTSSO_REALM_ADMIN_DB_MAX_CONNECTIONS` (1.4) | 아니오 | `rustsso_realm_admin` 풀의 연결 상한, 1~16. 기본 4 |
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
| `RUSTSSO_ADMIN_DIRECT_SETUP_ENABLED` (1.5) | 스위치 | 콘솔의 [직접 설정](#직접-설정-15). admin 리스너가 필요하고, 위 적용 스위치와는 독립이다 |
| `RUSTSSO_APPLY_DATABASE_URL` | 적용, 직접 설정 | 적용 전용 롤의 접속 문자열(아래 SQL) |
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

### 1.2·1.3 기능 스위치 (기본 꺼짐)

규칙은 1.1과 같다. `true`와 `false`만 받고, 꺼진 기능의 설정은 보지 않으며, 켠 기능의 설정이 모자라거나 틀리면 기동을 거부한다. 예외로 `RUSTSSO_SIGNING_KEY_ENCRYPTION_KEY`는 `RUSTSSO_HA_PG_STORE_ENABLED` 없이 있으면 기동을 거부한다. `*_CONFIG_PATH` 파일은 절대 경로, 모드 `0600`·`0400`, 심볼릭 링크 불가, 64KiB 이하다.

| 환경 변수 | 필수 | 뜻 |
| --- | --- | --- |
| `RUSTSSO_MCP_OAUTH_ENABLED` | 스위치 | PAR, Resource Indicators, DPoP |
| `RUSTSSO_DEVICE_VERIFICATION_URI` | 아니오 | 사용자가 기기 코드를 입력하는 페이지. 포털 origin의 URL이어야 하고 포털이 켜져 있어야 한다. 없으면 Device Flow가 없다 |
| `RUSTSSO_PROTECTED_RESOURCES` | 아니오 | realm별 RFC 9728 메타데이터: `{"ecosystem": {"resource": "https://mcp.example.com/", "scopes": ["orders:read"]}}` |
| `RUSTSSO_FORWARD_AUTH_ENABLED` | 스위치 | 포털이 필요하다 |
| `RUSTSSO_FORWARD_AUTH_CONFIG_PATH` | Forward-Auth | 규칙 파일(아래). 규칙이 하나 이상 있어야 한다 |
| `RUSTSSO_RATE_LIMIT_ENABLED` | 스위치 | 두 리스너 모두에 적용된다 |
| `RUSTSSO_RATE_LIMIT_CONFIG` | 아니오 | JSON: `{"trusted_proxies": ["10.0.0.0/8"], "limits": {"auth_login": {"per_ip": {"max_requests": 20, "window_secs": 60}, "per_account": {"max_requests": 40, "window_secs": 60}}}}`. 분류는 [아래 8개](#요청-속도-제한-분류-16)이고, 적지 않은 분류는 기본값을 쓴다. `max_requests`는 1~65,536이고 벗어나면 기동을 거부한다(1.6) |
| `RUSTSSO_HA_PG_STORE_ENABLED` | 스위치 | [여러 인스턴스](#여러-인스턴스) |
| `RUSTSSO_SIGNING_KEY_ENCRYPTION_KEY` | 아니오 | DB 서명 키를 암호화하는 32바이트(base64url 또는 hex). 모든 인스턴스가 같은 값. 잃으면 DB의 키를 쓸 수 없다 |
| `RUSTSSO_SSF_ENABLED`, `RUSTSSO_SSF_CONFIG_PATH` | 스위치 | 수신자 목록(아래) |
| `RUSTSSO_SCIM_ENABLED`, `RUSTSSO_SCIM_CONFIG_PATH` | 스위치 | 클라이언트 목록(아래) |

```json
// RUSTSSO_FORWARD_AUTH_CONFIG_PATH. access: deny, bypass, one_factor, two_factor
{"default_realm": "ecosystem", "allowed_redirect_hosts": ["account.example.com"],
 "target_headers": "forwarded", "remote_email": false,
 "rules": [{"host": "account.example.com", "path_prefix": "/wiki", "access": "one_factor"}]}
// RUSTSSO_SSF_CONFIG_PATH. bearer_token과 hmac_secret은 하나만
[{"realm": "ecosystem", "stream_id": "crm", "endpoint_url": "https://crm.example.com/events",
  "audience": "https://crm.example.com", "events": ["session-revoked", "credential-change"],
  "bearer_token": "<수신자가 준 토큰>"}]
// RUSTSSO_SCIM_CONFIG_PATH. 토큰은 openssl rand -base64 32, 파일에는 SHA-256만
[{"realm": "ecosystem", "provider": "b2b_oidc:external:corp", "home_region": "KR",
  "declared_country": "KR", "token_sha256": "<hex 64자>", "scopes": ["scim:read", "scim:write"],
  "expires_at": "2027-06-30T00:00:00Z"}]
```

실제 파일에는 주석을 넣지 않는다. nginx의 `auth_request`에는 `"target_headers": "original_url"`을 쓴다. SCIM의 `provider`를 `b2b_oidc:external:<slug>`로 두고 `externalId`를 그 IdP의 `sub`로 보내면, 프로비저닝된 계정으로 외부 로그인이 이어진다.

`deploy/Caddyfile.auth.example`의 허용 목록에는 이 경로들이 없다. 켠 기능의 경로만 직접 추가한다. `/api/authz/forward-auth`는 프록시가 내부에서만 부르게 하고 외부에 열지 않는다.

### 요청 속도 제한 분류 (1.6)

위에서부터 처음 맞는 분류 하나로 센다. 표에 없는 요청은 세지 않는다.

| 분류 | 요청 | 주소별 기본값 |
| --- | --- | --- |
| `admin_auth` | `POST /admin/v1/session/{start,finish}`, `POST /admin/v1/bootstrap/{start,finish}` | 60초에 20회 |
| `admin_api` | 나머지 `/admin/v1/*` | 60초에 300회 |
| `account_api` | `/account/v1/*` 중 `GET`·`HEAD`·`OPTIONS`가 아닌 것 | 60초에 60회 |
| `auth_login` | 로그인과 복구(`login/`, `webauthn/login/`, `recovery/`)의 `POST`, 외부 IdP와 SAML(`idp/`, `saml/`)의 모든 메서드 | 60초에 20회 |
| `auth_signup` | 가입(`signup/`)의 `POST` | 600초에 10회 |
| `auth_mfa` | `POST /auth/v1/mfa/verify`, 기기 코드 승인(`device`)의 모든 메서드 | 300초에 10회 |
| `oauth_token` | `POST`의 `oauth2/token`, `oauth2/par`, `oauth2/device_authorization` | 60초에 120회 |
| `oauth_introspect` | `POST`의 `oauth2/introspect`, `oauth2/revoke` | 60초에 1,200회 |

**메모리 저장소의 상한.** 키 16,384개와, 모든 키의 기록을 합쳐 262,144건이다. 둘 중 하나에 닿으면 창이 끝난 키를 버리고, 그래도 모자라면 가장 오래 쉰 키부터 상한의 7/8까지 버린다. 지금 판정하는 키는 버리지 않으므로 한도에 걸린 클라이언트가 자기 요청으로 풀려나지 않는다. `max_requests`의 상한 65,536은 키 하나가 저장소를 채우지 못하게 한다. PostgreSQL 저장소에는 이 상한이 없고, 오래된 행은 [운영자가 지운다](#여러-인스턴스).

**클라이언트 주소.** 기본은 연결의 피어다. 피어가 `trusted_proxies`에 있을 때만 `X-Forwarded-For`를 오른쪽부터 읽어, 목록에 없는 첫 주소를 클라이언트로 본다. 목록에 없는 피어가 보낸 값은 무시한다. 콘솔과 계정 포털의 BFF는 `CONSOLE_FORWARD_CLIENT_IP`·`ACCOUNT_FORWARD_CLIENT_IP`가 정확히 `true`이고, 헤더가 1,024자 이하이며 모든 항목이 포트 없는 IPv4·IPv6 주소일 때만 이 헤더를 넘긴다. BFF는 API의 `Retry-After`를 `u64` 범위의 10진 정수일 때만 브라우저에 돌려준다. 켜는 순서는 [`deploy/README.md`](../deploy/README.md#요청-속도-제한을-켜는-순서-16)에 있다.

근거: `crates/sso-cli/src/serve/rate_limit.rs`, `apps/console/src/lib/bff.ts`, `apps/account/src/lib/bff.ts`.

## 데이터 격리: 강제 RLS

- **롤 4개.** `rustsso_owner`(스키마 소유, 마이그레이션), `rustsso_app`(요청 처리), `rustsso_realm_admin`(테넌트를 넘는 흐름과 `jti` 저장소), `rustsso_legal_hold`(`legal_hold_vault` 전용). 어느 것도 슈퍼유저·`BYPASSRLS`가 아니다.
- **트랜잭션 단위 문맥.** `sso-storage`가 트랜잭션마다 `app.realm_id`(와 `app.tenant_id`)를 설정한다. 설정이 없거나 빈 문자열이면 보호 테이블은 0행이고 모든 쓰기가 거부된다. UUID가 아닌 테넌트 값은 오류다.
- **`FORCE`.** 정책은 테이블 소유자에게도 적용된다. 정책 모양은 세 가지다: realm만(`realm_isolation`), realm + 테넌트(`realm_tenant_isolation`), 운영자 realm이 소유하고 대상 realm은 읽기만 하는 `impersonation_sessions`.
- **`0005`·`0006`도 같은 규칙.** `totp_enrollments`, `user_portal_sessions`, `realm_signup_invites`는 `realm_isolation` 정책의 강제 RLS이고 `rustsso_app`만 `SELECT`·`INSERT`·`UPDATE`할 수 있다. 세션 토큰과 초대 코드는 SHA-256만, TOTP 비밀값은 AES-256-GCM 암호문만 저장한다.
- **`0007`의 테이블 8개도 같은 규칙.** `ephemeral_state_entries`, `realm_signing_keys`, `organizations`, `organization_domains`, `organization_memberships`, `scim_groups`, `scim_group_members`, `auth_rate_limit_buckets`는 `realm_isolation` 정책의 강제 RLS이고 `rustsso_app`만 쓴다. 행을 지울 수 있는 것은 `ephemeral_state_entries`와 `organization_domains`뿐이다. 서명 키는 AES-256-GCM 암호문만 저장한다. `0001`~`0007`을 적용한 데이터베이스의 테이블은 `_sqlx_migrations`와 `rustsso_oidc.nhi_jti_claims`를 포함해 40개다.
- **전 테넌트 범위**(`app.tenant_scope = 'all'`)는 `rustsso_realm_admin` 멤버에게만 유효하다. `rustsso_app`은 그 값을 설정할 수는 있어도 멤버가 아니므로 효과가 없다.
- **realm을 넘는 참조 차단.** 자식 행은 `realm_id`를 포함한 복합 키로 부모를 참조한다. 외래 키 검사 자체는 RLS를 받지 않기 때문이다.
- **기동 시와 `/readyz`에서 확인.** 두 풀이 각자의 롤이며 그 이상이 아닌지, `legal_hold_vault`에 닿지 못하는지 본다. `deploy/apply-migrations.sh`는 테이블·컬럼 권한이 마이그레이션이 준 것과 정확히 같은지까지 대조하고, 소유자가 아닌 롤에 `WITH GRANT OPTION`으로 준 권한이 있으면 실패한다.

근거: `migrations/0002_forced_rls_and_audit_worm.sql`, `migrations/0005_totp_mfa.sql`, `migrations/0006_user_portal_sessions.sql`, `migrations/0007_v12_v13_enterprise.sql`, `crates/sso-storage/src/lib.rs`, `crates/sso-cli/src/serve/observe.rs`.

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
| `RUSTSSO_ADMIN_RP_ID`가 admin origin의 호스트나 그 상위 도메인이 아님, 또는 DB 풀 상한이 범위 밖(1.4) | DB에 연결하기 전에 기동 거부 |
| 1.1 스위치를 켜고 필요한 값이 없거나 서로 맞지 않음(포털 없는 외부 IdP, admin 리스너 없는 적용·회전·웹훅, 키 없는 SAML) | 기동 거부 |
| 1.2·1.3 스위치를 켜고 필요한 값이 없거나 서로 맞지 않음(포털 없는 Forward-Auth·Device Flow, 규칙 없는 Forward-Auth, 권한이 넓은 설정 파일) | 기동 거부 |
| `RUSTSSO_ADMIN_DIRECT_SETUP_ENABLED`를 켰는데 admin 리스너나 적용 롤이 없거나 롤의 권한이 다름(1.5) | 기동 거부 |
| 직접 설정이 꺼진 채로 realm·클라이언트를 쓰려 함(1.5) | 409 `direct_setup_disabled`. 경로는 있고 조회와 미리보기는 된다 |
| Forward-Auth에 맞는 규칙이 없음 | 403 |
| SCIM 토큰이 없거나 틀리거나 만료됨, 또는 스코프 부족 | 401, 403 |
| 부트스트랩 토큰이 틀리거나 만료·사용됨, 또는 운영자에게 이미 Passkey가 있음 | 401 `invalid_bootstrap_token`(이유는 말하지 않음) |
| 공유 저장소나 속도 제한 저장소가 답하지 않음 | 요청 거부(503 등). 제한을 풀지 않는다 |
| 속도 제한의 `max_requests`나 `window_secs`가 0이거나, `max_requests`가 65,536보다 큼(상한은 1.6부터) | 기동 거부 |
| `trusted_proxies`에 없는 피어가 `X-Forwarded-For`를 보냄 | 헤더를 무시하고 피어 주소로 센다 |
| BFF의 클라이언트 주소 전달이 꺼져 있거나 `X-Forwarded-For`가 1,024자를 넘거나 빈 항목·포트·IP 주소가 아닌 항목이 하나라도 있음(1.6) | 넘기지 않는다. API는 BFF의 주소로 센다 |
| 외부로 보내는 요청의 호스트가 공개 주소가 아닌 주소로 하나라도 해석됨 | 연결하지 않는다 |
| 1.1~1.3 스위치를 켜지 않음(적용·키 회전을 하나만 켠 경우의 나머지 포함) | 해당 경로 404(로그인 여부를 보기 전에) |
| 로그인한 사용자·운영자를 넘겨 줄 호스트 계층 없음 | 해당 경로 401 또는 `login_required` |
| PDP의 무효화 리스너 heartbeat 끊김 | 캐시를 비우고 끔. 고위험 동작은 항상 DB에서 판정 |
| 프록시 허용 목록 밖 경로, `//`·`/../`·퍼센트 인코딩·쿼리 문자열 | 프록시가 404, 업스트림에 닿지 않음 |

근거: `crates/sso-cli/src/serve/mod.rs`, `crates/sso-cli/src/serve/keyfile.rs`, `crates/sso-oidc/src/introspect.rs`, `crates/sso-pdp/src/lib.rs`, `deploy/Caddyfile.auth.example`.

### 외부 요청의 주소 검사 (1.6)

웹훅·SSF push, Back-Channel Logout, 외부 IdP(discovery·토큰·JWKS) 요청은 호스트를 한 번만 해석하고, 나온 주소를 모두 검사하고, 검사한 주소로 접속한다. 리다이렉트는 따르지 않는다. 이 동작은 1.5와 같다. 1.6에서는 전송마다 따로 있던 주소 목록 세 벌을 `sso_domain::is_public_ip`(`crates/sso-domain/src/net.rs`) 하나로 합쳤다.

- **IPv4**: 사설, 루프백, 링크 로컬(클라우드 메타데이터 포함), CGNAT, 문서용, 벤치마크, 6to4 릴레이, 멀티캐스트, 예약 대역과 Azure 플랫폼 주소 `168.63.129.16`을 거부한다.
- **IPv6**: `2000::/3`만 허용하고 그 안의 `2001::/23`, `2001:db8::/32`, `2002::/16`, `3fff::/20`은 거부한다.
- **IPv4를 품은 주소**: Back-Channel Logout과 외부 IdP는 IPv4-mapped 주소를 그 안의 IPv4 주소로 판정한다. NAT64(`64:ff9b::/96`)는 외부 IdP만 그렇게 판정하고 나머지는 거부한다.

근거: `crates/sso-domain/src/net.rs`, `crates/sso-mcp/src/webhook.rs`, `crates/sso-oidc/src/backchannel.rs`, `crates/sso-federation/src/broker/ssrf.rs`.

### 보안 헤더 (1.6)

API의 두 리스너는 404·429·503을 포함한 모든 응답에, 두 웹 앱은 화면·BFF·정적 파일에 아래 헤더를 보낸다.

| 헤더 | API(공개·admin 리스너) | `apps/console`, `apps/account` |
| --- | --- | --- |
| `X-Content-Type-Options` | `nosniff` | `nosniff` |
| `X-Frame-Options` | `DENY` | `DENY` |
| `Referrer-Policy` | `no-referrer` | `no-referrer` |
| `Strict-Transport-Security` | `max-age=31536000; includeSubDomains` | 같음 |
| `Cross-Origin-Resource-Policy` | `same-origin` | `same-origin` |
| `Cross-Origin-Opener-Policy` | `same-origin`. **3xx에는 없다** | `same-origin` |
| `Content-Security-Policy` | `default-src 'none'; frame-ancestors 'none'` | 화면은 요청별 nonce CSP(`src/proxy.ts`), 나머지는 `default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'` |
| `Permissions-Policy` | 없음(기능을 쓸 문서가 없다) | `camera=(), display-capture=(), geolocation=(), hid=(), microphone=(), midi=(), payment=(), serial=(), usb=(), publickey-credentials-create=(self), publickey-credentials-get=(self)` |
| `Cache-Control` | 응답이 스스로 정하지 않으면 `no-store`. discovery와 JWKS도 `no-store`다. admin API의 응답은 항상 `no-store` | 화면과 BFF는 `no-store` |

- 3xx에서 COOP를 빼는 것은 팝업으로 연 `authorize`의 리다이렉트만으로 `window.opener`가 끊기지 않게 하기 위해서다. 그래도 계정 포털의 화면을 거치면 끊긴다. 로그인은 전체 페이지 이동으로 연다.
- CORP는 브라우저의 `no-cors` 요청만 막는다. 서버 간 호출에는 영향이 없다.

근거: `crates/sso-cli/src/serve/observe.rs`, `crates/sso-cli/tests/e2e_verify.rs`, `apps/console/next.config.ts`, `apps/account/next.config.ts`.

## 변경 통제: 사람만 승인

1. 에이전트나 운영자가 번들을 `sso_propose_change`(또는 `rustsso plan`)로 계획한다. 가드레일을 위반한 번들은 접수되지 않는다.
2. 접수된 요청은 변경의 `diff_sha256`(모든 파일의 원본 바이트를 덮는다)과 필요한 승인 수를 가진다.
3. 사람이 승인한다. 콘솔의 `POST /admin/v1/realms/{realm}/policy-requests/{id}/approve`는 15분 이내의 사용자 검증, 라우트 권한, CSRF 토큰을 요구하고, NHI·제안자 본인·중복 승인을 거부한다.
4. 실행은 승인된 요청의 다이제스트를 적용 직전의 번들에서 다시 계산해 한 바이트라도 다르면 거부한다. 실행은 `RUSTSSO_ADMIN_POLICY_APPLY_ENABLED`를 켠 배포의 `POST /admin/v1/realms/{realm}/policy-requests/{id}/apply`이며, 승인과 같은 조건(15분 이내 사용자 검증, 권한 `admin:policy_apply:execute`, 사람)을 요구한다. 이 조건은 요청 행의 잠금을 얻은 뒤 같은 트랜잭션에서 DB 시각으로 다시 확인하므로, 잠금을 기다리는 동안 세션이 끝나거나 검증이 오래되면 되돌리고 401 또는 403이다. `PgChangeApplier`가 별도 롤로 쓴다. 콘솔 화면에는 실행과 break-glass가 없다.

근거: `crates/sso-mcp/src/lib.rs`, `crates/sso-mcp/src/gate.rs`, `crates/sso-cli/src/serve/admin/mutate.rs`, `crates/sso-cli/src/serve/ops_runtime.rs`.

### 직접 설정 (1.5)

위 절차에는 승인자가 1명(클라이언트)이나 2명(realm) 필요하다. `RUSTSSO_ADMIN_DIRECT_SETUP_ENABLED`(기본 꺼짐)를 켜면 운영자 한 명이 콘솔에서 `ecosystem` realm과 그 클라이언트를 바로 만들고 고친다. 두 경로는 함께 쓸 수 있고, 다음 점이 다르다.

| | GitOps 승인 | 직접 설정 |
| --- | --- | --- |
| 대상 | 번들 전체의 realm·클라이언트 변경 | realm 하나 또는 클라이언트 하나의 생성·수정. 삭제는 없다 |
| 사람 | 제안자 외의 승인자 1~2명과 실행자 | 권한 `admin:realms:manage`나 `admin:clients:manage`가 있고 15분 이내에 사용자 검증을 한 운영자 1명. NHI는 거부한다 |
| 운영자 realm | 바꿀 수 있다 | 읽기와 쓰기 모두 403 `realm_protected`. DB의 `realms.kind`로 판정한다 |
| 보안을 완화하는 필드 | 바꿀 수 있다 | 403 `gitops_only_field`: 신뢰 등급, 토큰 교환, pairwise sector, 동의 생략, 위임 관리, 레거시 키, MFA·셀프 복구 완화, 대리 접속 시간 연장 |
| 도구·에이전트 | 제안까지만 | 닿을 수 없다. MCP 도구는 이 API를 부르지 않는다 |

`admin:*`를 가진 운영자(`bootstrap-admin`이 만든 운영자 포함)는 스위치를 켜는 즉시 두 권한을 갖는다.

**쓰기는 적용 롤의 트랜잭션 하나다.** GitOps 적용과 같은 advisory lock을 얻고, 세션·권한·사용자 검증을 다시 확인하고, 행을 잠가 현재 내용과 `expected_config_sha256`을 대조하고, OPA로 평가한 뒤 행과 `reconcile_snapshots`의 새 `applied` 스냅샷과 두 realm의 감사 이벤트를 쓴다. 하나라도 실패하면 아무것도 남지 않는다. 적용 롤은 두 기능이 같은 것을 쓴다. 새 마이그레이션과 새 권한은 없다.

스냅샷을 남기므로 GitOps가 이어진다. 대신 지킬 것이 있다.

- **저장한 뒤 화면의 YAML을 Git에 커밋한다.** 커밋하면 다음 `plan`에 그 리소스의 변경이 나오지 않는다. 커밋하지 않은 클라이언트는 다음 `plan`에 삭제로 나오고, 적용하면 지워진다. 커밋하지 않은 realm은 지워지지 않는 대신 GitOps를 막는다. realm 삭제는 지원하지 않아 `plan`에 삭제로 나온 변경을 적용할 때 `unsupported_change`로 전체가 거부되고, 그 realm의 클라이언트만 커밋했으면 `plan`부터 `unknown realm`으로 실패한다.
- 직접 쓰기 전에 받은 GitOps 승인은 기준 상태가 달라져 무효다. 다시 제안한다.
- 손으로 고친 행은 덮어쓰지 않는다(409 `config_drifted`). SQL로 만든 클라이언트는 컬럼이 없는 필드를 기본값으로 채우고 `assumed_fields`로 알려 준다.
- SQL로 넣고 한 번도 적용하지 않은 realm은 클라이언트를 처음 쓸 때 부모 realm만 스냅샷에 함께 등록된다. 운영자 realm은 여전히 `plan`에 생성으로 나온다.

**바로 되는 것과 안 되는 것.** 서버는 클라이언트를 요청마다 DB에서 읽으므로 서비스 중인 realm의 새 클라이언트는 재시작 없이 동작한다. 새 realm은 `served: false`다. YAML을 `RUSTSSO_CONFIG_DIR`에 넣고 `signing.pk8`과 `mac.key`를 만든 뒤 재시작해야 서비스된다. `new`는 콘솔의 생성 화면 경로(`/setup/realms/new`)와 겹치므로 새 realm과 클라이언트의 id로 쓸 수 없다. 클라이언트 시크릿은 서버가 검증하지 않으므로 발급하지 않는다.

근거: `crates/sso-cli/src/serve/admin/setup.rs`, `crates/sso-cli/src/serve/admin/setup/{rules,store}.rs`, `crates/sso-cli/tests/admin_setup.rs`.
