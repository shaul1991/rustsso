# rustsso

[English](README.md) · [한국어](README.ko.md)

**AI-Native Enterprise SSO & Non-Human Identity (NHI) Server in Rust**

사람(Passkey)과 사람 아닌 주체(서비스·워크로드·AI 에이전트)를 같은 서버가 발급·조회·회수하는 OAuth 2.1 / OpenID Connect 프로바이더다. 설정은 YAML과 OPA 정책으로 선언하고, 테넌트 격리는 PostgreSQL 16의 강제 RLS가, 변경 승인은 사람만 통과하는 게이트가 맡는다.

> 상태: 최신 릴리스는 `v1.5.0`이고 `main`은 요청 속도 제한, 외부 요청의 주소 검사, 보안 헤더, 공급망 점검을 강화하는 `v1.6.0`을 준비한다. 올리기 전에 `CHANGELOG.md`의 호환성 3건을 확인한다. 외부 보안 감사는 받지 않았다. [`CHANGELOG.md`](CHANGELOG.md)에 들어 있는 것과 [아직 없는 것](#아직-없는-것)을 먼저 읽기 바란다.

## 60초 로컬 데모

Docker Compose와 이 저장소만 있으면 된다. GHCR의 이미지를 받아 쓰므로 컴파일이 없다. 첫 실행 시간은 대부분 이미지 다운로드다.

```sh
git clone https://github.com/shaul1991/rustsso.git && cd rustsso
docker compose -f deploy/docker-compose.demo.yml up -d
docker compose -f deploy/docker-compose.demo.yml run --rm bootstrap-admin    # 10분짜리 1회용 토큰
```

- 운영 콘솔: <http://localhost:3001/bootstrap>에 토큰을 붙여 넣어 첫 Passkey를 만들고, 이어서 `/login`으로 로그인한다. 1.5부터 **Setup guide** 버튼이 첫 OIDC 클라이언트까지 5단계로 안내한다.
- 최종 사용자 포털: <http://localhost:3000/login>. 가입은 `/signup`에서 누구나 할 수 있다.
- API: <http://localhost:8080/realms/ecosystem/.well-known/openid-configuration>

Passkey가 `localhost`에 묶이므로 `127.0.0.1`로 열지 않는다. 이미지 버전은 `RUSTSSO_IMAGE_TAG=1.3.1`처럼 고정할 수 있고 기본은 `latest`다. `docker compose -f deploy/docker-compose.demo.yml down -v`가 키와 데이터까지 지운다. **로컬 데모 전용이다.** 평문 HTTP에 가입이 열려 있고 운영자 한 명이 승인 없이 realm과 클라이언트를 만들 수 있으므로, 운영에는 [`deploy/README.md`](deploy/README.md)를 따른다.

## 무엇을 하는가

- **머신 신원(NHI)**: `client_credentials` + `private_key_jwt`(EdDSA/ES256). assertion의 `jti`는 PostgreSQL에 한 번만 기록되어 여러 인스턴스와 재시작을 넘어 재사용이 거부된다. 신원마다 소유자와 만료일이 있고, 회수는 다음 조회부터 바로 적용된다. → [`docs/ai-native-nhi.md`](docs/ai-native-nhi.md)
- **OIDC 코어**: realm별 issuer·서명 키, 인가 코드 + PKCE `S256` 전용, refresh token 회전과 재사용 탐지, RFC 8693 토큰 교환(`act` 체인), RFC 7662 조회, RFC 7009 회수, Back-Channel Logout.
- **강제 RLS와 WORM 감사**: realm·테넌트 범위 테이블은 `FORCE ROW LEVEL SECURITY`이고, `audit_events`는 갱신·삭제·TRUNCATE가 트리거로 막힌다.
- **보안 모델(1.6)**: 웹훅·SSF·Back-Channel Logout·외부 IdP 요청은 비공개 주소 차단 목록 하나(`sso_domain::is_public_ip`)로 검사하고, 검사한 주소로만 접속하며 리다이렉트를 따르지 않는다. API와 두 웹 앱은 OWASP ASVS L2를 설계 기준으로 고른 [보안 헤더](docs/architecture.md#보안-헤더-16)를 보낸다(인증을 받은 것은 아니다). CodeQL·Trivy·`npm audit`·`cargo-deny`가 PR과 `main`에서, 그리고 매주 돌고 Dependabot이 업데이트를 제안한다. 취약점은 [`SECURITY.md`](SECURITY.md)의 절차로 신고한다.
- **선언형 설정**: `rustsso check | plan | drift`가 YAML 번들을 내장 가드레일 `OPA-01`~`OPA-12`로 평가한다.
- **사람만 승인(`SEC-24`)**: `sso-mcp`의 도구 8개 중 7개는 읽기 전용, 1개는 변경 "제안"만 한다. 승인은 `diff_sha256`에 묶이고 NHI의 승인은 403이다. 예외는 아래의 직접 설정뿐이고, 이것도 사람인 운영자만 쓸 수 있다.
- **AI 온보딩**: `sso-mcp`의 프롬프트 `connect_new_service`와 리소스 7개, 온보딩 도구 3개가 새 서비스의 YAML 생성, 검증, discovery 확인을 돕는다. 승인과 실행은 사람 몫이고, 전송 계층은 호스트가 붙인다(라이브러리).
- **콘솔에서 직접 설정(1.5, 선택 기능)**: `RUSTSSO_ADMIN_DIRECT_SETUP_ENABLED`를 켜면 운영자가 `ecosystem` realm과 OIDC 클라이언트를 콘솔에서 만들고 고친다. 두 번째 승인자가 없으므로 보안을 완화하는 필드는 거부한다. 저장한 뒤에는 Git에 커밋할 YAML과 연동 정보(issuer, 환경 변수, PKCE 코드, AI 프롬프트)를 보여 준다. 화면의 **Setup guide** 버튼은 "가이드 다시 보기(재설명)"다. 닫은 뒤에도 언제든 1단계부터 다시 연다. → [`docs/architecture.md`](docs/architecture.md#직접-설정-15)
- **운영 콘솔**: Next.js 16.5.3 standalone BFF(`apps/console`)가 별도 리스너의 `/admin/v1`(기본 꺼짐)만, 허용 목록의 메서드·경로 조합 40개로 호출한다. 첫 화면은 설정 체크리스트와 모든 realm의 현황을 보여 준다(1.4). `/security`에서 운영자가 본인의 Passkey와 TOTP를 관리하며, TOTP QR은 외부 의존성 없이 브라우저 안에서 SVG로 그린다. 화면은 1.6.1부터 영어(`English`)와 한국어(`한국어`)를 지원하고, 한국어 화면에서 **Setup guide** 버튼은 "설정 가이드"로 표시된다.
- **최종 사용자 포털**: Next.js 16.5.3 standalone 앱(`apps/account`)이 `/login`, `/signup`, `/mfa`, `/consent`, `/account/security` 화면을 제공한다. 짝이 되는 API와 대화형 OIDC 흐름은 `RUSTSSO_PORTAL_ENABLED=true`일 때 `serve`가 연다.

## 어디까지 연결되어 있는가

1.1부터 추가된 `serve`의 기능은 모두 명시적 스위치 뒤에 있고 기본은 꺼짐이다. 스위치를 켜지 않으면 해당 경로는 404이고, 켰는데 설정이 일부만 있거나 틀리면 기동을 거부한다. 예외는 admin 리스너를 켜면 함께 열리는 `/admin/v1` 경로(초대, 조직, 첫 운영자 등록)뿐이다. 환경 변수 전체는 [`docs/architecture.md`](docs/architecture.md)의 [1.1](docs/architecture.md#11-기능-스위치-기본-꺼짐)·[1.2·1.3](docs/architecture.md#1213-기능-스위치-기본-꺼짐) 스위치 절에 있다.

| 기능 | 위치 | `rustsso serve`에서 |
| --- | --- | --- |
| discovery, JWKS, token, introspect, revoke | `sso-oidc` | 공개 리스너에서 제공. NHI 발급과 조회는 등록 파일을 설정해야 열린다 |
| `/admin/v1`: Passkey 세션, 설정 체크리스트와 realm별 현황, realm·클라이언트·NHI 조회, NHI 회수, 정책 요청 승인, `/me/*` Passkey·TOTP 관리 | `sso-cli` | 별도 리스너. 기본 꺼짐. TOTP는 `RUSTSSO_TOTP_ENCRYPTION_KEY`도 필요 |
| `/admin/v1/setup*`, realm·클라이언트의 설정 조회·생성·수정, 로그인 준비 점검(1.5) | `sso-cli` | admin 리스너. 권한 `admin:realms:manage`·`admin:clients:manage`. 조회와 미리보기는 늘 되고, 쓰기는 `RUSTSSO_ADMIN_DIRECT_SETUP_ENABLED`와 적용 롤(`RUSTSSO_APPLY_DATABASE_URL`)이 있어야 한다 |
| 대화형 `/oauth2/authorize`: 로그인 → 동의 → 코드, `GET /oauth2/logout`(RP 주도 로그아웃) | `sso-oidc`, `serve::portal_oidc` | `RUSTSSO_PORTAL_ENABLED`. 꺼져 있으면 `authorize`는 `login_required`로 끝난다. `ecosystem` realm만 대상이다 |
| Back-Channel Logout HTTPS 전송(SSRF 방어, 최대 3회 시도) | `sso-oidc`, `serve::portal_oidc` | 포털과 함께 켜진다 |
| 외부 OIDC IdP 로그인(`/auth/v1/realms/{realm}/idp/{slug}/*`) | `sso-federation`, `serve::federation_broker` | `RUSTSSO_EXTERNAL_IDP_ENABLED`. 포털이 필요하다 |
| SAML 2.0 로그인(`.../saml/{slug}/acs`) | 같음 | 위와 같은 스위치. 제공자의 인증서(`certificates`)나 공개키(`public_keys`)를 등록하면 내장 XML-DSig 검증기(`XmlDsigVerifier`)가 서명을 확인한다. 둘 다 없는 SAML 제공자는 기동을 거부한다 |
| 최종 사용자 포털 API(`/auth/v1/*`, `/account/v1/*`) | `sso-cli::portal` | `RUSTSSO_PORTAL_ENABLED` |
| `PgChangeApplier`: 승인된 realm·클라이언트 변경을 DB에 반영 | `sso-mcp`, `serve::ops_runtime` | admin 리스너의 `.../policy-requests/{id}/apply`. `RUSTSSO_ADMIN_POLICY_APPLY_ENABLED`와 별도 DB 롤(`RUSTSSO_APPLY_DATABASE_URL`) |
| `KeyRotationManager`: 무중단 JWKS 회전 | `sso-crypto`, `serve::ops_runtime` | admin 리스너의 `/admin/v1/keys/*`. `RUSTSSO_JWKS_ROTATION_ENABLED`. **운영자 realm의 키만** 회전한다. 새 키는 메모리에만 있고, `RUSTSSO_SIGNING_KEY_ENCRYPTION_KEY`를 함께 켜면 암호화해 DB에 둔다 |
| `WebhookDispatcher`: 서명된 admin 감사 이벤트를 SIEM으로 HTTPS 전송(SSRF 방어) | `sso-mcp`, `serve::ops_runtime` | `RUSTSSO_AUDIT_WEBHOOK_URL`과 `RUSTSSO_AUDIT_WEBHOOK_SECRET`. 최선 노력 전송 |
| 첫 운영자: `rustsso bootstrap-admin`, `/admin/v1/bootstrap/{start,finish}` | `sso-cli` | CLI가 10분짜리 1회용 토큰을 한 번 출력하고, 그 토큰으로 첫 Passkey를 등록한다. 경로는 admin 리스너에만 있고 유효한 토큰이 없으면 401이다. 콘솔의 `/bootstrap` 화면이 BFF(`/api/admin/bootstrap/{start,finish}`)를 거쳐 호출한다 |
| 초대와 조직: `rustsso invite`, `/admin/v1/realms/{realm}/{invites,organizations}` | `sso-cli`, `sso-storage` | admin 리스너. 권한 `admin:invites:manage`·`admin:organizations:manage`. 조직은 만들고 조회하는 데까지만 연결되어 있다 |
| MCP용 OAuth 2.1: PAR(RFC 9126), Resource Indicators(RFC 8707), DPoP(RFC 9449), Device Flow(RFC 8628), Protected Resource Metadata(RFC 9728) | `sso-oidc`, `serve::platform` | `RUSTSSO_MCP_OAUTH_ENABLED`. Device Flow는 포털과 `RUSTSSO_DEVICE_VERIFICATION_URI`도 필요하고, 코드 입력 화면은 운영자가 만들어야 한다(`apps/account`에는 없다) |
| Forward-Auth(`GET /api/authz/forward-auth`): Caddy·Traefik·nginx용 인가 판정 | `serve::forward_auth` | `RUSTSSO_FORWARD_AUTH_ENABLED`. 포털이 필요하다. 세션 쿠키가 호스트 전용이라 포털과 같은 호스트의 경로만 보호할 수 있다 |
| 요청 속도 제한(`429`) | `serve::rate_limit` | `RUSTSSO_RATE_LIMIT_ENABLED`(기본 `false`). 경로 분류 8개를 클라이언트 주소별로만 센다. 프록시와 웹 앱 뒤에서는 `trusted_proxies`와 `CONSOLE_FORWARD_CLIENT_IP`·`ACCOUNT_FORWARD_CLIENT_IP`(기본 꺼짐)도 필요하다. [켜는 순서](deploy/README.md#요청-속도-제한을-켜는-순서-16)를 따른다 |
| 여러 인스턴스의 상태 공유, DB 서명 키 | `sso-storage`, `serve::shared_state`, `serve::db_keys` | `RUSTSSO_HA_PG_STORE_ENABLED`, `RUSTSSO_SIGNING_KEY_ENCRYPTION_KEY`. [공유하지 않는 것](#아직-없는-것)이 있다 |
| SSF 1.0 / CAEP 1.0 송신(`session-revoked`, `credential-change`) | `sso-mcp`, `serve::ssf` | `RUSTSSO_SSF_ENABLED`. 수신자는 설정 파일로 정한다. 최선 노력 전송이고 인스턴스 하나에서만 켠다 |
| SCIM 2.0 `Users`·`Groups` | `sso-storage`, `serve::scim` | `RUSTSSO_SCIM_ENABLED`. Bearer 토큰과 `scim:read`·`scim:write`. 이름·이메일은 저장하지 않는다 |
| SPIFFE JWT-SVID 인증, 위임·조건부 접근·인증기 정책 | `sso-federation`, `sso-policy` | **연결되지 않았다.** 라이브러리 API로만 있다 |

> **`RUSTSSO_ADMIN_RP_ID`는 첫 운영자를 등록하기 전에 정한다.** 콘솔의 WebAuthn RP ID를 공개 서버와 따로 두는 값이다(1.4부터, 기본은 `RUSTSSO_RP_ID`). Passkey는 등록할 때의 RP ID에서만 쓸 수 있다. 운영자가 이미 있는 배포에서 이 값을 새로 넣거나 바꾸거나 지우면 **이전 RP ID로 등록한 운영자 전원이 콘솔에 로그인할 수 없다.** TOTP로는 콘솔에 로그인할 수 없고 운영자에게는 복구 코드가 없으며 `bootstrap-admin`은 Passkey가 등록된 운영자가 있으면 거부하므로, 이전 값으로 되돌려야 다시 들어갈 수 있다. → [`deploy/README.md`](deploy/README.md#콘솔의-rp-id와-db-연결-수-14)

## Keycloak과의 비교

rustsso 열은 이 저장소의 코드와 2026-12-27 로컬 실행에서 확인한 내용이다. Keycloak 열은 일반적으로 알려진 구조를 적은 것으로, 이번 작업에서 공식 문서로 다시 확인하지 않았다(`unverified`). 도입 판단에는 사용하는 Keycloak 버전의 문서를 기준으로 삼기 바란다.

| 항목 | rustsso | Keycloak |
| --- | --- | --- |
| 런타임·메모리 | 단일 Rust 바이너리. 배포 compose의 상한은 512MB / 0.5 CPU이고, 유휴 상태 컨테이너의 `docker stats` 관측값은 linux/arm64에서 3.8~4.3MiB였다(벤치마크 아님. 매핑된 바이너리까지 세는 `VmRSS`는 약 23MiB) | JVM(Quarkus) 기반. 이 저장소에서 측정하지 않았다 |
| ARM64 | `linux/arm64`가 1차 빌드 대상(`deploy/build-arm64.sh`), `linux/amd64`도 같은 Dockerfile로 빌드 | 멀티 아키텍처 이미지 제공 |
| 머신 신원 | `nhi_principals`가 1급 모델: 종류(`m2m_client`·`workload_oidc`·`ai_agent`), 소유자, 최대 365일 만료, 소유자 비활성 시 영구 회수 | 클라이언트의 Service Account |
| 클라이언트 인증 | NHI는 `private_key_jwt`만. 클라이언트 시크릿이 없다 | 클라이언트 시크릿, Signed JWT 등 선택 |
| assertion 재사용 방지 | PostgreSQL 테이블(`rustsso_oidc.nhi_jti_claims`), 요청 처리 롤이 닿지 못하는 스키마 | 버전·설정에 따라 다름 |
| AI 에이전트 제어면 | `sso-mcp`(라이브러리 크레이트): 읽기 전용 도구 + 사람 전용 승인 게이트 | 해당 기능을 확인하지 않았다 |
| 멀티테넌트 격리 | DB 강제 RLS(소유자 롤에도 적용) + realm별 키 | realm 단위 격리(애플리케이션 계층) |
| 사람 인증 | Passkey/WebAuthn(사용자 검증 필수)이 1차 수단. TOTP(RFC 6238)는 2단계용이며, 로그인 단계로 요구하는 것은 포털 라우터뿐이다 | Passkey, OTP 등 다수 |
| 관리 콘솔 | Next.js standalone, 허용 목록에 있는 경로만 전달하는 BFF. 첫 운영자의 Passkey 등록, 조회, 변경(NHI 회수, 정책 요청 승인, 초대 생성·회수, 조직 생성, 켰을 때 realm·클라이언트 직접 설정), 운영자 본인의 Passkey·TOTP 관리. 정책 적용·키 회전은 admin API에만 있고 콘솔 화면은 없다 | 전체 기능 Admin Console |
| 성숙도 | 외부 감사와 운영 사례가 없다 | 오랜 운영 사례와 넓은 생태계 |

Keycloak에서 옮기는 방법은 [`docs/migration-from-keycloak.md`](docs/migration-from-keycloak.md)에 있다.

## 소스에서 빌드해 첫 NHI 토큰까지

직접 빌드한 이미지로 realm, 머신 신원, 자원 서버를 등록하고 토큰을 발급·조회·회수하는 절차는 [`docs/quickstart.md`](docs/quickstart.md#소스-빌드로-첫-nhi-토큰까지)에 있다. 이 절차와 데모는 같은 포트(`3000`, `8080`)를 쓰므로 하나씩 실행한다.

## 문서

| 문서 | 내용 |
| --- | --- |
| [`docs/quickstart.md`](docs/quickstart.md) | 60초 데모, 첫 운영자와 콘솔, 첫 OIDC 클라이언트, 소스 빌드로 첫 NHI 토큰 |
| [`docs/architecture.md`](docs/architecture.md) | 크레이트 구성, 강제 RLS·WORM 감사 모델, fail-closed 기본값 |
| [`docs/ai-native-nhi.md`](docs/ai-native-nhi.md) | 에이전트 NHI, 재사용 방지, 회수, `act`·`imp_ro`, 조회 |
| [`docs/migration-from-keycloak.md`](docs/migration-from-keycloak.md) | 개념 대응표와 단계별 병행 운영 |
| [`deploy/README.md`](deploy/README.md) | ARM64 이미지, [GHCR 이미지](deploy/README.md#미리-빌드한-이미지-ghcr), compose, Caddy 허용 목록, 백업·복원, 롤백 |
| [`deploy/helm/rustsso`](deploy/helm/rustsso/README.md) | Kubernetes용 최소 Helm 차트 |
| [`examples/integrations`](examples/integrations) | [FastAPI 자원 서버](examples/integrations/fastapi-nhi/README.md), [Next.js OIDC](examples/integrations/nextjs-oidc/README.md), [MCP 에이전트](examples/integrations/mcp-agent/README.md) |
| [`apps/console/README.md`](apps/console/README.md) | 운영 콘솔의 보안 불변식 |
| [`apps/account/README.md`](apps/account/README.md) | 최종 사용자 포털의 보안 불변식과 API 계약 |
| [`SECURITY.md`](SECURITY.md) · [`CONTRIBUTING.md`](CONTRIBUTING.md) · [`CHANGELOG.md`](CHANGELOG.md) | 취약점 신고, 기여 절차, 변경 이력 |

## 아직 없는 것

과장 없이 적는다. 아래는 `main`에 없다.

- **완전한 무상태 인스턴스**: `RUSTSSO_HA_PG_STORE_ENABLED`를 켜지 않으면 포털·외부 IdP·MCP 기능의 진행 중 상태가 프로세스 메모리에 있으므로 인스턴스 하나로 운영한다. 켜도 포털의 진행 중인 Passkey 가입은 시작한 인스턴스에서 끝나야 하고(고정 세션 필요), 웹훅·SSF 대기열은 인스턴스별 메모리에 있다. `RUSTSSO_SIGNING_KEY_ENCRYPTION_KEY`가 없으면 회전된 키는 공유되지 않고 재시작하면 `signing.pk8`로 돌아간다.
- **SAML 암호화 assertion과 서명된 AuthnRequest**: 내장 검증기는 assertion 서명 확인만 한다. 서명을 건너뛰는 설정은 없다.
- **SPIFFE와 새 정책 모듈의 `serve` 연결**: `client_assertion_type` `jwt-spiffe`는 토큰 엔드포인트가 받지 않고, 위임·조건부 접근·인증기 정책은 어떤 로그인이나 발급 판정에도 쓰이지 않는다.
- **조직 기능**: 멤버십, 도메인, 조직별 로그인은 테이블과 저장소 코드만 있다. 조직은 토큰에 나타나지 않는다. SCIM 그룹도 권한을 주지 않는다.
- **클라이언트 시크릿**: 서버에 검증하는 코드가 없으므로 발급하지도 표시하지도 않는다. 사람의 로그인은 public client와 PKCE `S256`, 기계의 접근은 NHI로 한다.
- **재시작 없는 새 realm**: realm마다 `signing.pk8`과 `mac.key`가 필요하고 설정은 기동할 때 한 번 읽는다. 콘솔에서 만든 realm은 그때까지 "Not served yet"로 표시된다. 이미 서비스 중인 realm에 만든 클라이언트는 바로 동작한다.
- **CORS**: 토큰 엔드포인트가 CORS 헤더를 보내지 않는다. SPA는 앱과 같은 출처의 백엔드나 프록시를 거쳐야 한다.
- **화면**: 기기 코드 입력 페이지와 NHI 등록 화면이 없다. 기기 코드는 API만 있고, NHI는 콘솔에서 회수만 할 수 있다.
- **실물 인증기 검증**: 콘솔의 첫 운영자 등록(`/bootstrap`)과 직접 설정은 소프트웨어 인증기와 jsdom 테스트로만 확인했다. 실제 브라우저와 하드웨어 인증기로는 확인하지 않았다.
- **외부 IdP 로그인 뒤 원래 앱으로 돌아가기**: `apps/account`의 IdP 버튼은 `next`를 넘기지 않는다. 앱의 `authorize`에서 시작했어도 외부 IdP로 로그인하면 `/account/security`에서 끝나고, 앱에서 다시 시작하면 이어진다.
- **`apply` 명령**: CLI는 없다. 승인된 realm·클라이언트 변경은 admin API의 적용 경로로 반영하고, 직접 설정을 켜면 콘솔에서도 쓴다. NHI는 어느 경로로도 만들어지지 않으므로 항상 SQL로 넣는다([`docs/quickstart.md`](docs/quickstart.md#4-데이터베이스와-첫-realm) 4단계). 새 realm은 키 파일을 두고 재시작해야 서비스된다. 스위치를 켜지 않은 배포에서는 필요한 행을 SQL로 넣는다([`deploy/README.md`](deploy/README.md) 3단계).
- **MCP 전송 계층**: `sso-mcp`는 `rmcp` 서버 핸들러를 제공하는 라이브러리다. `rustsso` 바이너리는 MCP 엔드포인트를 열지 않는다.
- **`v1.3.0` 이하의 공개 컨테이너 이미지**: [GHCR 이미지](deploy/README.md#미리-빌드한-이미지-ghcr)는 `v1.3.1` 태그부터 게시한다.
- Helm 저장소, 외부 보안 감사.

## 개발

Rust 1.99 이상(edition 2024), PostgreSQL 16. 린트와 의존성 버전은 루트 `Cargo.toml`에서 한 번만 정한다(`unsafe_code = "forbid"`, `clippy::all`·`clippy::pedantic` deny).

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace            # DATABASE_URL이 가리키는 일회용 PostgreSQL 16 필요
cargo deny check all
```

웹 앱은 Node.js 22에서 `apps/console`과 `apps/account` 각각 다음을 통과해야 한다. CI도 같은 명령을 실행한다.

```sh
npm ci && npm test && npm run lint && npx tsc --noEmit && npm run build
```

자세한 절차는 [`CONTRIBUTING.md`](CONTRIBUTING.md)를 따른다.

## 라이선스

[Apache-2.0](LICENSE)
