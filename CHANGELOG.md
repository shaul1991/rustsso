# 변경 이력

형식은 [Keep a Changelog](https://keepachangelog.com/ko/1.1.0/)를 따른다. 괄호 안 번호는 이 저장소의 PR이다.

## [1.6.1] — 미배포

Admin Console 화면을 한국어로도 볼 수 있다. API, 마이그레이션, 환경 변수, 의존성은 바뀌지 않는다.

### 추가

- **Admin Console 다국어 화면**: 영어(`en`, 기본)와 한국어(`ko`)를 지원한다. 헤더와 `/login`, `/bootstrap`에서 언어를 고른다. 서버가 쿠키 `rustsso_console_locale`, `Accept-Language`, `en` 순서로 언어를 정해 첫 화면부터 그 언어로 그린다. 언어 쿠키는 admin API에 전달하지 않는다.
- **언어를 추가할 수 있는 구조**: 새 언어는 카탈로그 파일 하나와 `REGISTRY` 항목 하나로 추가한다. 빠진 문구는 컴파일 오류가 된다. 방법은 [`apps/console/README.md`](apps/console/README.md#화면-언어-srclibi18n)에 있다.

### 변경

- **브라우저의 선호 언어가 한국어면 콘솔이 처음부터 한국어로 열린다.** 언어 선택 상자에서 `English`를 고르면 그 뒤로는 영어로 열린다. 영어 문구는 아래 수정 두 가지를 빼면 그대로다. 복사용 AI 프롬프트와 코드는 언어와 무관하게 영어다.

### 수정

- **`/security`에서 복구 코드 재생성 버튼을 없앴다.** 콘솔에는 `workforce_admin` realm의 운영자만 로그인하는데, 이 realm에서는 재생성이 한 번도 성공할 수 없었다(`SEC-12`). 이제 그 제한과 대안(두 번째 Passkey, TOTP)을 먼저 안내하고, Passkey를 모두 잃으면 break-glass만으로는 다시 로그인할 수 없다는 점도 알린다.
- **승인 화면이 적용 방법을 바르게 설명한다.** 적용이 오프라인 CLI 작업이라고 안내했지만 CLI에는 적용 명령이 없다. 승인된 변경은 `RUSTSSO_ADMIN_POLICY_APPLY_ENABLED=true`인 서버의 admin API로 적용하고, 꺼져 있으면 SQL로 반영한다.

## [1.6.0] — 미배포

OWASP ASVS L2를 기준으로 요청 속도 제한, 외부 요청의 주소 검사, 보안 헤더, 공급망 점검을 강화한다. 새 마이그레이션, 새 DB 권한, 새 외부 의존성은 없다. 요청 속도 제한과 BFF의 클라이언트 주소 전달은 기본 꺼짐이다.

### 호환성

올리기 전에 세 가지를 확인한다.

- **로그인을 팝업으로 여는 다른 출처의 앱**: `apps/account`가 `Cross-Origin-Opener-Policy: same-origin`을 보낸다. 포털 화면을 거친 팝업에서는 `window.opener`가 끊겨 콜백이 연 창에 결과를 넘길 수 없다. 전체 페이지 이동으로 로그인하는 앱은 영향이 없다.
- **`RUSTSSO_RATE_LIMIT_CONFIG`의 `max_requests`**: 65,536보다 크면 기동을 거부한다. 이전에는 받았다.
- **운영자 로그인과 첫 운영자 등록의 한도**: `POST /admin/v1/session/{start,finish}`와 `POST /admin/v1/bootstrap/{start,finish}`가 `admin_api`(60초에 300회)에서 새 분류 `admin_auth`(60초에 20회)로 옮겨 갔다. 속도 제한을 켠 배포에만 해당한다. `limits.admin_api`를 바꿔 쓰던 배포는 `limits.admin_auth`를 따로 정한다.

### 추가

- **속도 제한 분류 `admin_auth`와 `account_api`**: 분류는 모두 8개다. `account_api`는 `/account/v1/*`의 변경 요청(60초에 60회)이고 조회는 세지 않는다. 이전에 세지 않던 `POST /oauth2/revoke`는 `oauth_introspect`(60초에 1,200회)에 함께 센다.
- **`CONSOLE_FORWARD_CLIENT_IP`, `ACCOUNT_FORWARD_CLIENT_IP`(기본 꺼짐)**: 정확히 `true`일 때만 BFF가 받은 `X-Forwarded-For`를 API에 넘긴다. API의 `trusted_proxies`에 BFF의 주소가 있어야 쓰인다. 켜는 순서는 [`deploy/README.md`](deploy/README.md#요청-속도-제한을-켜는-순서-16)에 있다.
- **보안 헤더**: API의 두 리스너가 `Cross-Origin-Resource-Policy: same-origin`과, 3xx가 아닌 응답에 `Cross-Origin-Opener-Policy: same-origin`을 보낸다. admin 리스너의 429와 503에도 전체 헤더가 붙는다. 두 웹 앱은 HSTS, COOP, CORP를 더하고 `Permissions-Policy`에서 Passkey만 같은 출처에 허용한다.
- **공급망 점검**: CodeQL, `npm audit`, Trivy, 주간 RustSec 점검(`.github/workflows/security.yml`)과 Dependabot 버전 업데이트(`.github/dependabot.yml`). `deny.toml`은 주소 고정을 우회할 수 있는 HTTP 클라이언트 크레이트를 금지한다.

### 변경

- **외부 요청의 주소 검사 통합**: 웹훅·SSF push, Back-Channel Logout, 외부 IdP 요청이 공개 주소 판정 `sso_domain::is_public_ip` 하나를 쓴다. 이전에는 목록 세 벌이 조금씩 달랐다. 사설·루프백·링크 로컬·메타데이터 주소는 이전에도 세 곳 모두 막았고, 이번에는 6to4·Teredo·문서용 대역처럼 일부만 막던 대역을 맞춘 심층 방어다. 외부 IdP의 NAT64 주소는 그 안의 IPv4 주소로 판정한다.
- **메모리 속도 카운터의 상한**: 키 65,536개에서 키 16,384개와 전체 기록 262,144건으로 바뀌었다. 넘으면 창이 끝난 키, 가장 오래 쉰 키 순으로 버린다.
- 속도 제한이 꺼져 있으면 서버가 기동할 때 경고를 한 번 남긴다.
- 콘솔 BFF가 `Retry-After`를 브라우저에 돌려주고, 콘솔이 429를 "Too many attempts. Wait a moment and try again."으로 알린다.
- 계정 포털의 정적 CSP가 콘솔과 같은 `default-src 'none'`이 됐다. 화면(문서)의 요청별 nonce CSP는 그대로다.
- 두 웹 앱의 런타임 이미지에서 npm과 yarn을 빼고 Alpine 패키지를 최신으로 올린다. 컨테이너 안에서 `npm`을 실행할 수 없다.
- `SECURITY.md`를 영어로 다시 쓰고 지원 버전을 최신 `1.x`로 고쳤다.

### 알려진 제한

- **`auth_rate_limit_buckets`는 여전히 자동으로 정리되지 않는다.** `RUSTSSO_HA_PG_STORE_ENABLED`로 카운터를 PostgreSQL에 두면 오래된 행은 운영자가 지운다. 자동 정리에는 `rustsso_app`에 `DELETE`를 주는 마이그레이션이 필요한데 이번 버전에는 마이그레이션이 없다.
- **외부 보안 감사를 받지 않았다.** ASVS L2는 설계 기준으로 썼고 인증이나 적합성 판정이 아니다.
- **새 헤더에서 Passkey 등록과 로그인을 실제 브라우저로 확인하지 않았다.** 릴리스 전에 사람이 확인해야 한다.
- 속도 제한은 클라이언트 주소별로만 센다. 계정별 제한은 라이브러리에만 있다.

## [1.5.0] — 2026-12-28

새 마이그레이션, 새 DB 권한, 새 외부 의존성은 없다. 새 스위치는 기본 꺼짐이다.

### 추가

- **콘솔에서 realm과 OIDC 클라이언트 직접 설정**: `ecosystem` realm과 그 클라이언트를 만들고 고친다. API는 `/admin/v1` 아래 9개 경로(`GET /setup`, `POST /setup/preview`, `POST /realms`, `GET`·`PUT /realms/{realm}/config`, `POST /realms/{realm}/clients`, `GET`·`PUT .../clients/{client}/config`, `GET .../clients/{client}/readiness`)이고 권한은 `admin:realms:manage`와 `admin:clients:manage`다. 쓰기에는 15분 이내의 사용자 검증이 필요하다. BFF 허용 경로는 40개가 됐고 `PUT`을 받는다.
- **`RUSTSSO_ADMIN_DIRECT_SETUP_ENABLED`(기본 `false`)**: 위 쓰기 4개를 연다. admin 리스너와 적용 롤(`RUSTSSO_APPLY_DATABASE_URL`)이 필요하고, 롤의 권한이 다르면 기동을 거부한다. 운영자 한 명으로 끝나므로 보안을 완화하는 필드와 운영자 realm은 거부한다. 쓰기는 행, 적용 스냅샷, 감사 이벤트를 한 트랜잭션에 남겨 GitOps가 이어진다.
- **Setup guide**: 경로 선택, realm, 클라이언트, 연동 정보, 로그인 확인의 5단계 패널. 언제든 다시 열 수 있다. 연동 정보에는 issuer, 환경 변수, PKCE 코드, YAML, 코딩 에이전트용 프롬프트가 있다.
- **`sso-mcp` 온보딩**: 읽기 전용 도구 `sso_generate_onboarding`, `sso_validate_onboarding`, `sso_check_discovery`, 프롬프트 `connect_new_service`, 고정 리소스 7개. 도구는 모두 8개다. 승인·실행·직접 쓰기 도구는 없다.
- **감사 이벤트 8개**: `admin.{realm,client}.{created,updated}`, `realm.{config,client}.{create,update}`. 감사 triage가 이 이름을 안다.

### 변경

- 로컬 데모(`deploy/docker-compose.demo.yml`)가 적용 롤을 만들고 직접 설정을 켠다. **데모에서만 켜져 있다.** 데모에서 가입한 계정의 지역은 `US`에서 `KR`로 바뀌었다. 콘솔에서 새 클라이언트를 만들 때의 기본 지역과 같다.

### 알려진 제한

- **클라이언트 시크릿이 없다.** 서버에 검증하는 코드가 없어 발급하지 않는다. 웹·백엔드 로그인은 public client와 PKCE `S256`, 기계 접근은 NHI를 쓴다.
- **`rustsso` 바이너리는 MCP 엔드포인트를 열지 않는다.** `sso-mcp`는 라이브러리다. 콘솔의 AI 프롬프트는 MCP 도구가 없으면 `rustsso schema`·`check`·`plan`을 쓰게 한다.
- **새 realm은 재시작 전에 서비스되지 않는다.** 설정 디렉터리의 YAML과 `signing.pk8`·`mac.key`도 필요하다. 콘솔은 그때까지 "Not served yet"로 표시한다. 서비스 중인 realm의 새 클라이언트는 바로 동작한다.
- 콘솔에서 저장한 YAML을 커밋하지 않으면 다음 `plan`이 그 리소스를 삭제하려 한다.
- `new`는 새 realm과 클라이언트의 id로 쓸 수 없다. 삭제는 콘솔에 없다.
- 토큰 엔드포인트가 CORS 헤더를 보내지 않으므로 SPA에는 같은 출처의 백엔드나 프록시가 필요하다.
- 가이드와 설정 화면은 실제 브라우저와 하드웨어 인증기로 확인하지 않았다.

## [1.4.0] — 2026-12-27

### 추가

- **60초 로컬 데모** (`deploy/docker-compose.demo.yml`): GHCR 이미지로 서버, 콘솔, 포털, PostgreSQL을 띄운다. 키 생성과 마이그레이션이 자동이고 포트는 루프백에만 연다. `bootstrap-admin` 서비스가 첫 운영자의 토큰을 출력한다. 로컬 데모 전용이다.
- **콘솔 첫 화면의 설정 체크리스트와 전체 realm 현황**: 운영자 Passkey, 백업 수단(TOTP 또는 남은 복구 코드), 애플리케이션 realm, OIDC 클라이언트, 초대, NHI의 준비 상태와 realm별 개수를 보여 준다. API는 `GET /admin/v1/overview`와 `GET /admin/v1/realms/{realm}/summary`이고 읽기 전용이다. BFF 허용 경로에도 더해져 31개가 됐다.
- **`RUSTSSO_ADMIN_RP_ID`**: admin API의 WebAuthn RP ID를 공개 서버와 따로 정한다. 없으면 이전처럼 `RUSTSSO_RP_ID`를 쓴다. **운영자가 이미 있는 배포에서 바꾸면 이전 RP ID로 등록한 Passkey로는 로그인할 수 없다.**
- **`RUSTSSO_DB_MAX_CONNECTIONS`(2~64, 기본 16), `RUSTSSO_REALM_ADMIN_DB_MAX_CONNECTIONS`(1~16, 기본 4)**: 두 DB 풀의 상한. 기본값은 이전의 고정값과 같고, 범위를 벗어나면 기동을 거부한다.
- **영문 README**: `README.md`는 영어이고 한국어판은 `README.ko.md`로 옮겼다.

## [1.3.1] — 2026-12-27

### 추가

- **콘솔의 첫 운영자 등록 화면** (`/bootstrap`): `rustsso bootstrap-admin`의 1회용 토큰으로 첫 Passkey를 등록한다. BFF 허용 경로에 `POST /bootstrap/start`·`/bootstrap/finish`가 더해져 29개가 됐다. 실제 브라우저와 하드웨어 인증기로는 확인하지 않았다. (#3)
- **컨테이너 이미지 게시**: `v*` 태그를 push하면 `rustsso`, `rustsso-console`, `rustsso-account`의 `linux/amd64`·`linux/arm64` 이미지를 SBOM·provenance와 함께 GHCR에 올린다.

## [1.3.0] — 2026-12-27

v1.2(AI 네이티브 OAuth, 여러 인스턴스, 엣지, 첫 운영자)와 v1.3(XML-DSig, SPIFFE, SSF/CAEP, 조직, SCIM 2.0)을 함께 담는다. 새 스위치는 **모두 기본 꺼짐**이다. 켜지 않은 배포에서 공개 리스너의 경로는 v1.1과 같다. 켰는데 설정이 일부만 있거나 틀리면 기동을 거부한다. 새 마이그레이션은 `0007` 하나이고 테이블 8개를 더해 40개가 된다.

### 추가 — v1.2

- **MCP용 OAuth 2.1** (`RUSTSSO_MCP_OAUTH_ENABLED`): PAR(RFC 9126), Resource Indicators(RFC 8707), DPoP(RFC 9449), Device Authorization Grant(RFC 8628, `RUSTSSO_DEVICE_VERIFICATION_URI`), Protected Resource Metadata(RFC 9728, `RUSTSSO_PROTECTED_RESOURCES`). 기기 승인 API는 `/auth/v1/realms/{realm}/device`다. PAR의 `DPoP` 헤더나 `dpop_jkt`로 정한 키는 인가 코드까지 이어져, 같은 키의 증명 없이는 코드를 토큰으로 바꿀 수 없다. `RUSTSSO_DEVICE_VERIFICATION_URI`가 없으면 `device_authorization` 경로는 404다.
- **여러 인스턴스** (`RUSTSSO_HA_PG_STORE_ENABLED`): 인가 코드, 동의, PAR, 기기 코드, DPoP `jti`, 외부 로그인 상태, 속도 카운터를 PostgreSQL에 둔다. `RUSTSSO_SIGNING_KEY_ENCRYPTION_KEY`를 더하면 서명 키를 AES-256-GCM으로 암호화해 DB에 두고, 회전이 재시작과 다른 인스턴스에 이어진다. 이때 키 변경과 감사 이벤트는 한 트랜잭션이라, 감사를 남기지 못하면 키도 바뀌지 않는다.
- **Forward-Auth** (`RUSTSSO_FORWARD_AUTH_ENABLED`): Caddy·Traefik·nginx용 `GET /api/authz/forward-auth`. 규칙에 맞지 않으면 거부한다.
- **요청 속도 제한** (`RUSTSSO_RATE_LIMIT_ENABLED`): 경로 분류와 클라이언트 주소별 제한. `X-Forwarded-For`는 `trusted_proxies`에 적은 프록시의 것만 믿는다. DB에는 주소 대신 `subject-digest.key`로 만든 HMAC만 남는다.
- **첫 운영자**: `rustsso bootstrap-admin`과 `/admin/v1/bootstrap/{start,finish}`. 토큰은 10분, 1회용이고 DB에는 SHA-256만 있다.
- **가입 초대**: `rustsso invite create|list|revoke`, `GET`·`POST /admin/v1/realms/{realm}/invites`, `DELETE .../invites/{id}`, 콘솔 화면. 권한 `admin:invites:manage`.

### 추가 — v1.3

- **내장 SAML XML-DSig 검증기**: SAML 제공자에 `certificates`나 `public_keys`를 등록하면 외부 구현 없이 SAML 로그인이 동작한다. `HostPorts::with_saml_verifier`로 바꿀 수 있다.
- **SSF 1.0 / CAEP 1.0** (`RUSTSSO_SSF_ENABLED`): `session-revoked`와 `credential-change`를 서명된 SET으로 push하고 `/.well-known/ssf-configuration`을 제공한다.
- **SCIM 2.0** (`RUSTSSO_SCIM_ENABLED`): `/realms/{realm}/scim/v2/Users`·`Groups`. Bearer 토큰, 스코프 `scim:read`·`scim:write`. `externalId`와 `active`만 저장한다.
- **조직**: `GET`·`POST /admin/v1/realms/{realm}/organizations`와 콘솔 화면. 권한 `admin:organizations:manage`.
- **라이브러리로만 추가**: SPIFFE JWT-SVID 인증(`sso_federation::spiffe`), 위임·조건부 접근·인증기 정책(`sso_policy`), 조직 멤버십·도메인 저장소. `serve`는 아직 쓰지 않는다.

### 변경

- refresh token을 쓸 때마다 그 시점의 클라이언트가 세션의 인증 방식을 받는지 다시 확인한다. 인증 문맥이 없는 이전 refresh token은 그대로 쓸 수 있다. **스위치와 무관하게 적용된다.**
- 비밀번호로 로그인한 세션(`amr`에 `pwd`)은 `auth_methods`에 `password`가 있는 클라이언트만 받는다. 코드 발급, 코드 교환, refresh 모두에 적용된다. **스위치와 무관하게 적용된다.**
- 코드를 토큰으로 바꿀 때 승인된 스코프가 그 시점의 `allowed_scopes`를 벗어나면 `invalid_scope`로 거부한다. **스위치와 무관하게 적용된다.**
- `deploy/apply-migrations.sh`는 테이블이나 열에 `WITH GRANT OPTION`으로 준 권한이 있으면 종료 코드 1로 끝난다.
- admin 리스너를 켠 배포에는 초대·조직·부트스트랩 경로가 함께 열린다.
- `HostPorts`와 `AppParts`에 `platform`이 생겼고, SAML 제공자의 `key_pins`는 키를 등록하면 생략할 수 있다(라이브러리 사용자에게만 해당).
- `apps/console`의 보안 설정 테스트에서 시간에 의존하던 대기를 상태 대기로 바꿨다.

### 알려진 제한

- 포털의 진행 중인 Passkey 가입은 인스턴스 사이에 공유되지 않는다. 여러 인스턴스에는 고정 세션이 필요하다.
- 기기 코드 입력 화면과 첫 운영자 등록 화면은 없다. API만 있다.
- 속도 제한은 주소별만 적용된다. PostgreSQL 카운터의 오래된 행은 서버가 지우지 않는다.
- SSF는 최선 노력 전송이고 켠 인스턴스마다 전부 보낸다. 하나에서만 켠다.
- Forward-Auth는 세션 쿠키가 호스트 전용이라 포털 호스트의 경로만 보호한다.
- SCIM의 `Bulk`, `ServiceProviderConfig`, `Schemas`, `eq` 외의 필터는 없다. 그룹은 권한을 주지 않는다.

## [1.1.0] — 미배포

v1.0의 라이브러리 모듈을 `rustsso serve`에 연결했다. **모두 기본 꺼짐**이며, 스위치를 켜지 않은 배포의 경로와 응답은 v1.0.0과 같다. 켰는데 설정이 일부만 있거나 틀리면 기동을 거부한다.

### 추가

- **포털과 대화형 OIDC** (`RUSTSSO_PORTAL_ENABLED`): `/auth/v1/*`, `/account/v1/*`, 브라우저용 `GET /oauth2/authorize`(로그인 → 동의 → 코드)와 `GET /oauth2/logout`. 로그아웃은 Logout Token을 HTTPS로 전달하고 결과를 감사 이벤트로 남긴다. `RUSTSSO_PORTAL_SIGNUP_MODES`(기본 전부 `closed`)와 `RUSTSSO_PORTAL_POST_LOGOUT_URIS`로 realm별 가입 방식과 클라이언트별 로그아웃 후 URI를 정한다. 비밀 디렉터리에 `pii-kek.key`와 `email-hash.key`가 필요하다.
- **외부 IdP 로그인** (`RUSTSSO_EXTERNAL_IDP_ENABLED`): OIDC(PKCE `S256`, `state`, `nonce`)의 시작·콜백 경로와 SAML 2.0 ACS 경로. 등록된 제공자는 포털 `config`의 `external_idps`로 나가 `/login`에 버튼으로 보인다. 이메일로 계정을 연결하지 않는다. 이 세션의 토큰은 `amr: ["fed"]`이고, `auth_methods`에 `passkey`·`password`·`sms_otp` 말고 다른 방식이 없는 클라이언트에는 코드를 발급하지 않는다. 코드를 토큰으로 바꿀 때도 그 시점의 클라이언트로 다시 확인한다.
- **승인된 변경의 적용** (`RUSTSSO_ADMIN_POLICY_APPLY_ENABLED`): `POST /admin/v1/realms/{realm}/policy-requests/{id}/apply`가 `PgChangeApplier`를 별도 DB 롤(`RUSTSSO_APPLY_DATABASE_URL`)로 실행한다. 요청 행의 잠금을 얻은 뒤 운영자의 세션·사용자 검증·권한·NHI 여부를 다시 확인하고, 손으로 고친 클라이언트 행은 덮어쓰지 않는다(`target_drifted`). 적용 롤은 권한이 정해진 것과 정확히 같아야 기동한다.
- **JWKS 회전** (`RUSTSSO_JWKS_ROTATION_ENABLED`): `/admin/v1/keys/jwks-status`, `/rotate`, `/{kid}/retire`. 끄면 세 경로 모두 404다. 결과는 공개 `jwks.json`과 서명에 즉시 반영된다. 대상은 운영자 realm의 키뿐이다.
- **SIEM 웹훅** (`RUSTSSO_AUDIT_WEBHOOK_URL`, `RUSTSSO_AUDIT_WEBHOOK_SECRET`): 커밋된 admin 감사 이벤트(세션, NHI 회수, 승인, 적용, 키 회전, 본인 보안 설정)를 HMAC-SHA256으로 서명해 HTTPS로 보낸다.
- `HostPorts::with_saml_verifier`: `serve`를 라이브러리로 쓰는 호스트가 XML-DSig 검증기를 넣는 자리.
- `sso_mcp::HitlGateService`의 세션 확인 실행(`execute_approved_change_in_session`, `ExecutorSession`): 승인된 변경을 운영자 세션에 묶어 실행한다. 거부 사유로 `Error::SessionEnded`와 `Error::StepUpRequired`가 생겼다.
- `sso_oidc::router_without_authorize`: `authorize`를 직접 처리하는 호스트용 라우터.

### 변경

- `HostPorts::from_env`가 비밀 디렉터리 경로를 두 번째 인자로 받고, `AppParts`에 `portal`, `external_idp`, `ops` 필드가 생겼다(라이브러리 사용자에게만 해당).
- `token.issue` 감사 이벤트의 메타데이터에 세션 id(`sid`)가, 적용 스냅샷의 `summary`에 앱 선언(`apps`)이 들어간다.

### 알려진 제한

- 진행 중인 동의·가입·외부 로그인, 회전된 키, 웹훅 대기열은 프로세스 메모리에 있다. 이 기능을 켜면 인스턴스 하나로 운영한다. 재시작하면 회전된 키는 사라지고 `signing.pk8`로 다시 서명한다.
- 배포 바이너리에는 XML-DSig 검증기가 없어 SAML 제공자를 등록하면 기동하지 않는다.
- 웹훅은 최선 노력 전송이다. 대기열(256건)이 차거나 프로세스가 끝나면 잃는다. 원본 기록은 `audit_events`다.
- 포털은 `ecosystem` realm만 서비스한다. 운영자 realm의 대화형 로그인은 admin 리스너에만 있다.
- `apps/account`의 외부 IdP 버튼은 `next`를 넘기지 않아, 로그인 뒤 요청한 앱이 아니라 `/account/security`로 간다.

## v1.0.0-rc.1 — 미배포

첫 릴리스 후보다. 태그를 찍기 전까지 크레이트 버전은 `0.1.0`이고 `rustsso --version`도 그렇게 답한다. 아직 없는 기능은 [`README.ko.md`](README.ko.md#아직-없는-것)에 있다.

### Wave 0 — 뼈대

- 11개 크레이트 Cargo 워크스페이스, 워크스페이스 단일 린트(`unsafe_code = "forbid"`, clippy `all`·`pedantic` deny), PostgreSQL 16 서비스 컨테이너를 쓰는 CI와 `cargo-deny` (#1)

### Wave 1 — 기반

- `sso-domain`: I/O 없는 도메인 모델과 proptest 불변식 (#3)
- `sso-policy`: 선언형 YAML 로더, JSON Schema 내보내기, `regorus`로 평가하는 가드레일 `OPA-01`~`OPA-12` (#2)
- `sso-crypto`: EdDSA/ES256 서명과 엄격한 검증, JWKS 3단계 회전(`staged`→`active`→`retiring`), Argon2id, 사용자별 PII 데이터 키 (#4)
- `sso-storage`: 통합 스키마(`0001`), 강제 RLS와 WORM 감사 로그(`0002`) (#5)

### Wave 2 — 인증 코어

- `sso-oidc` 코어: 이중 realm, 인가 코드 + PKCE `S256`, refresh token 패밀리 회전과 재사용 탐지, `aud` 격리 (#8)
- `sso-webauthn`: 사용자 검증 필수 Passkey, 복구 코드·쿨다운·2인 승인 복구, crypto-shredding 탈퇴 (#7)
- `sso-gateway`: 레거시 API 키와 JWT를 하나의 principal로 정규화, `act` 가드, outbound 키 브로커 (#6)

### Wave 3 — 위임·인가·연합·제어면

- `sso-oidc` 확장: RFC 8693 토큰 교환, Back-Channel Logout, 읽기 전용 impersonation(`imp_ro`), NHI `client_credentials` (#12)
- `sso-pdp`: fail-closed 인가 결정, 권한 상한 위임, `LISTEN/NOTIFY` 캐시 무효화 (#9)
- `sso-federation`: B2B OIDC·SAML 브로커, 동의와 pairwise `sub`, SCIM 2.0 회수, opt-in 지역 정책 (#11)
- `sso-mcp`: 읽기 전용 MCP 도구, `diff_sha256`에 묶인 사람 승인 게이트, break-glass CLI (#10)

### Wave 4 — 바이너리와 릴리스 게이트

- `sso-cli`(`rustsso`): `check`, `schema`, `plan`, `drift`, `serve`, `verify --all`, `break-glass`와 다단계 Dockerfile (#13)
- 고아 NHI 영구 회수(`SEC-19`), 위임 스코프 가드(`SEC-20`), 가입 연령 게이트(`SEC-23`) (#19)
- PostgreSQL 릴리스 게이트와 OIDC 적합성·공격 시나리오 테스트 (#18)

### 보안 강화

- 승인 헤더 바인딩과 키 반사 검사 (#14), SAML 키 핀을 RFC 7638로 통일 (#15)
- 인가 코드 발급·재사용 판정을 여러 인스턴스에 걸쳐 직렬화 (#16)
- admin 재등록 전달 경로 분리와 잠금 아래 WebAuthn 상태 재확인 (#17)
- MCP 결과 크기 제한, break-glass 소비 기록을 전용 테이블로 분리(`0003`) (#20)

### NHI R1–R3 — `serve`에서의 머신 신원

- R1: `RUSTSSO_NHI_KEYS_DIR`로 공개키 레지스트리와 `PgJtiReplayStore`를 opt-in 연결 (#21)
- R2: `RUSTSSO_RESOURCE_SERVERS_DIR`에 등록된 자원 서버에게만 토큰 조회 허용 (#22)
- R3: 격리된 `serve`에서 발급·조회·회수·재사용 거부 E2E, 설정이 일부만 있으면 기동 거부 (#23)

### ARM64 배포 패키지

- `linux/arm64` 이미지 빌드 스크립트, 전용 PostgreSQL 16 compose, Caddy 경로 허용 목록, 권한까지 검증하는 마이그레이션 적용 스크립트, 백업·복원 검증, 운영 가이드 (#24)

### Next.js 운영 콘솔

- 기본 꺼짐인 별도 리스너의 `/admin/v1`과 workforce Passkey 세션 인증(`0004`) (#26)
- `apps/console`: Next.js 16 standalone 콘솔과 허용 목록 BFF (#25, #28)
- 읽기 전용 인벤토리, 감사 triage, 정책 요청 조회 (#27)
- 변경 2종: NHI 회수, 정책 요청 승인(실행은 하지 않음) (#29)

### TOTP 2단계 인증과 운영자 보안 설정

- `sso-webauthn`: RFC 6238 TOTP. 비밀값은 realm·주체·키 id를 묶은 AES-256-GCM 암호문으로만 저장하고, 코드 재사용을 거부하며, 연속 5회 실패하면 5분 잠근다. 강제 RLS(`0005`) (#30)
- `/admin/v1/me/*`: 운영자 본인의 Passkey, 복구 코드, TOTP 관리. TOTP는 `RUSTSSO_TOTP_ENCRYPTION_KEY`가 있을 때만 동작한다 (#36)
- `apps/console`의 `/security`: 의존성 없는 클라이언트 측 SVG QR을 쓰는 TOTP 등록과 Passkey 관리 (#35)

### v1.0 라이브러리 모듈

아래는 `main`에 병합되고 테스트되지만 `rustsso serve`가 아직 연결하지 않는다. 호스트가 배선해야 한다.

- `sso-oidc`: 대화형 `/oauth2/authorize` 동의 엔진(요청에 MAC으로 묶인 동의, 1회용 재인증 바인딩), `end_session` 검증, SSRF를 막는 `BackchannelLogoutDispatcher`. HTTPS 전송은 호스트 몫 (#32)
- `sso-federation`: PKCE를 쓰는 외부 OIDC IdP 브로커와 SAML 2.0 assertion 브리지, 클레임·역할 매핑. HTTPS 전송과 XML 서명 검증기는 호스트 몫 (#34)
- `sso-mcp`: 승인된 realm·클라이언트 변경을 게이트의 트랜잭션 안에서 반영하는 `PgChangeApplier`, HMAC-SHA256으로 서명하고 SSRF를 막는 `WebhookDispatcher`. HTTPS 전송은 호스트 몫 (#33)
- `sso-crypto`: 게시 → 승격 → 만료 제거 순서로 무중단 JWKS 회전을 하는 `KeyRotationManager` (#33)

### 최종 사용자 인증과 계정 포털

- `sso-cli::portal`의 `build_portal_router`: 가입(닫힘·초대·공개), Passkey 로그인, TOTP·복구 코드 2단계, 동의(`/auth/v1/*`)와 계정 관리(`/account/v1/*`). 세션과 초대는 강제 RLS(`0006`). `serve`는 아직 마운트하지 않는다 (#39)
- `apps/account`: Next.js 16.5.3 standalone 포털(`/login`, `/signup`, `/mfa`, `/consent`, `/account/security`)과 허용 목록 21개 경로의 BFF (#38)

### 문서와 패키징

- 공개용 README, `SECURITY.md`, `CONTRIBUTING.md`, 기술 가이드(`docs/`), 연동 예제(`examples/integrations/`), 최소 Helm 차트(`deploy/helm/rustsso`) (#31)
- 병합된 v1.0 기능에 맞춘 문서 갱신, `apps/console`과 `apps/account`의 Node 22 CI(테스트, 린트, 타입 검사, 빌드)
