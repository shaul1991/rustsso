# rustsso

**AI-Native Enterprise SSO & Non-Human Identity (NHI) Server in Rust**

사람(Passkey)과 사람 아닌 주체(서비스·워크로드·AI 에이전트)를 같은 서버가 발급·조회·회수하는 OAuth 2.1 / OpenID Connect 프로바이더다. 설정은 YAML과 OPA 정책으로 선언하고, 테넌트 격리는 PostgreSQL 16의 강제 RLS가, 변경 승인은 사람만 통과하는 게이트가 맡는다.

> 상태: `v1.0.0-rc.1` 준비 단계. [`CHANGELOG.md`](CHANGELOG.md)에 들어 있는 것과 [아직 없는 것](#아직-없는-것)을 먼저 읽기 바란다.

## 무엇을 하는가

- **머신 신원(NHI)**: `client_credentials` + `private_key_jwt`(EdDSA/ES256). assertion의 `jti`는 PostgreSQL에 한 번만 기록되어 여러 인스턴스와 재시작을 넘어 재사용이 거부된다. 신원마다 소유자와 만료일이 있고, 회수는 다음 조회부터 바로 적용된다. → [`docs/ai-native-nhi.md`](docs/ai-native-nhi.md)
- **OIDC 코어**: realm별 issuer·서명 키, 인가 코드 + PKCE `S256` 전용, refresh token 회전과 재사용 탐지, RFC 8693 토큰 교환(`act` 체인), RFC 7662 조회, RFC 7009 회수, Back-Channel Logout.
- **강제 RLS와 WORM 감사**: realm·테넌트 범위 테이블은 `FORCE ROW LEVEL SECURITY`이고, `audit_events`는 갱신·삭제·TRUNCATE가 트리거로 막힌다.
- **선언형 설정**: `rustsso check | plan | drift`가 YAML 번들을 내장 가드레일 `OPA-01`~`OPA-12`로 평가한다.
- **사람만 승인(`SEC-24`)**: `sso-mcp`의 도구 5개 중 4개는 읽기 전용, 1개는 변경 "제안"만 한다. 승인은 `diff_sha256`에 묶이고 NHI의 승인은 403이다.
- **운영 콘솔**: Next.js 16.5.3 standalone BFF(`apps/console`)가 별도 리스너의 `/admin/v1`(기본 꺼짐)만 호출한다. `/security`에서 운영자가 본인의 Passkey와 TOTP를 관리하며, TOTP QR은 외부 의존성 없이 브라우저 안에서 SVG로 그린다.
- **최종 사용자 포털**: Next.js 16.5.3 standalone 앱(`apps/account`)이 `/login`, `/signup`, `/mfa`, `/consent`, `/account/security` 화면을 제공한다. 짝이 되는 API는 라이브러리 라우터이고 `serve`는 아직 마운트하지 않는다(아래 표).

## 어디까지 연결되어 있는가

`main`에 있는 코드가 모두 `rustsso serve`에서 켜지는 것은 아니다.

| 기능 | 위치 | `rustsso serve`에서 |
| --- | --- | --- |
| discovery, JWKS, token, introspect, revoke | `sso-oidc` | 공개 리스너에서 제공. NHI 발급과 조회는 등록 파일을 설정해야 열린다 |
| `/admin/v1`: Passkey 세션, realm·클라이언트·NHI 조회, NHI 회수, 정책 요청 승인, `/me/*` Passkey·TOTP 관리 | `sso-cli` | 별도 리스너. 기본 꺼짐. TOTP는 `RUSTSSO_TOTP_ENCRYPTION_KEY`도 필요 |
| 대화형 `/oauth2/authorize` 동의 엔진(요청에 묶인 동의, 1회용 재인증 바인딩), `end_session` 검증 | `sso-oidc` | 연결 안 됨. 로그인·동의 화면을 가진 호스트가 호출하는 라이브러리 API |
| `BackchannelLogoutDispatcher`(SSRF 방어) | `sso-oidc` | 연결 안 됨. 호스트가 HTTPS 전송을 넣어야 한다 |
| 외부 OIDC IdP 브로커, SAML 2.0 assertion 브리지 | `sso-federation` | 연결 안 됨. HTTPS 전송과 XML 서명 검증기를 호스트가 넣어야 한다 |
| 최종 사용자 포털 API(`/auth/v1/*`, `/account/v1/*`) | `sso-cli::portal`의 `build_portal_router` | 마운트 안 됨. 호스트가 설정을 만들어 마운트해야 한다 |
| `PgChangeApplier`: 승인된 realm·클라이언트 변경을 DB에 반영 | `sso-mcp` | 연결 안 됨. 호출하는 CLI·HTTP 경로가 없다 |
| `KeyRotationManager`: 무중단 JWKS 회전 | `sso-crypto` | 연결 안 됨. `serve`는 기동할 때 realm마다 키 하나를 읽는다 |
| `WebhookDispatcher`: 서명된 감사 배치를 SIEM으로 전송(SSRF 방어) | `sso-mcp` | 연결 안 됨. 호스트가 HTTPS 전송을 넣어야 한다 |

## Keycloak과의 비교

rustsso 열은 이 저장소의 코드와 2026-12-27 로컬 실행에서 확인한 내용이다. Keycloak 열은 일반적으로 알려진 구조를 적은 것으로, 이번 작업에서 공식 문서로 다시 확인하지 않았다(`unverified`). 도입 판단에는 사용하는 Keycloak 버전의 문서를 기준으로 삼기 바란다.

| 항목 | rustsso | Keycloak |
| --- | --- | --- |
| 런타임·메모리 | 단일 Rust 바이너리. 배포 compose의 상한은 512MB / 0.5 CPU이고, 유휴 상태 컨테이너 1회 관측값은 약 3.5MiB였다(벤치마크 아님) | JVM(Quarkus) 기반. 이 저장소에서 측정하지 않았다 |
| ARM64 | `linux/arm64`가 1차 빌드 대상(`deploy/build-arm64.sh`), `linux/amd64`도 같은 Dockerfile로 빌드 | 멀티 아키텍처 이미지 제공 |
| 머신 신원 | `nhi_principals`가 1급 모델: 종류(`m2m_client`·`workload_oidc`·`ai_agent`), 소유자, 최대 365일 만료, 소유자 비활성 시 영구 회수 | 클라이언트의 Service Account |
| 클라이언트 인증 | NHI는 `private_key_jwt`만. 클라이언트 시크릿이 없다 | 클라이언트 시크릿, Signed JWT 등 선택 |
| assertion 재사용 방지 | PostgreSQL 테이블(`rustsso_oidc.nhi_jti_claims`), 요청 처리 롤이 닿지 못하는 스키마 | 버전·설정에 따라 다름 |
| AI 에이전트 제어면 | `sso-mcp`(라이브러리 크레이트): 읽기 전용 도구 + 사람 전용 승인 게이트 | 해당 기능을 확인하지 않았다 |
| 멀티테넌트 격리 | DB 강제 RLS(소유자 롤에도 적용) + realm별 키 | realm 단위 격리(애플리케이션 계층) |
| 사람 인증 | Passkey/WebAuthn(사용자 검증 필수)이 1차 수단. TOTP(RFC 6238)는 2단계용이며, 로그인 단계로 요구하는 것은 포털 라우터뿐이다 | Passkey, OTP 등 다수 |
| 관리 콘솔 | Next.js standalone, 허용 목록 22개 경로만 전달하는 BFF. 조회, 변경 2종(NHI 회수, 정책 요청 승인), 운영자 본인의 Passkey·TOTP 관리 | 전체 기능 Admin Console |
| 성숙도 | 릴리스 후보. 외부 감사와 운영 사례가 없다 | 오랜 운영 사례와 넓은 생태계 |

Keycloak에서 옮기는 방법은 [`docs/migration-from-keycloak.md`](docs/migration-from-keycloak.md)에 있다.

## 5분 Docker Quickstart

서버를 띄우는 데는 Docker와 OpenSSL만 있으면 된다(토큰 요청 예제는 Python 3). 아래는 뼈대이고, 전체 절차와 각 단계의 설명은 [`docs/quickstart.md`](docs/quickstart.md)에 있다.

```sh
docker build -t rustsso:selfhost .
docker network create rustsso_quickstart_edge
cp deploy/.env.auth.example deploy/.env.quickstart && chmod 600 deploy/.env.quickstart   # 값 채우기 (1단계)
dc() { docker compose --env-file deploy/.env.quickstart \
    -f deploy/docker-compose.auth.yml -f docs/quickstart.compose.yml "$@"; }
# 키·설정 디렉터리와 등록 파일 준비 (docs/quickstart.md 2~3단계)
dc up -d rustsso-postgres
RUSTSSO_ENV_FILE=deploy/.env.quickstart \
COMPOSE_FILE=deploy/docker-compose.auth.yml:docs/quickstart.compose.yml deploy/apply-migrations.sh
# 첫 realm과 NHI 행 추가 (4단계)
dc up -d --build
curl -s http://localhost:8080/readyz                                       # {"status":"ready"}
```

덮어쓰기 파일이 프로젝트·볼륨·네트워크 이름을 `rustsso-quickstart` 계열로 따로 두므로, 같은 호스트의 운영 스택과 섞이지 않는다.

## 문서

| 문서 | 내용 |
| --- | --- |
| [`docs/quickstart.md`](docs/quickstart.md) | 로컬 Docker + PostgreSQL 16, 첫 realm, 첫 NHI 토큰, 콘솔 |
| [`docs/architecture.md`](docs/architecture.md) | 크레이트 구성, 강제 RLS·WORM 감사 모델, fail-closed 기본값 |
| [`docs/ai-native-nhi.md`](docs/ai-native-nhi.md) | 에이전트 NHI, 재사용 방지, 회수, `act`·`imp_ro`, 조회 |
| [`docs/migration-from-keycloak.md`](docs/migration-from-keycloak.md) | 개념 대응표와 단계별 병행 운영 |
| [`deploy/README.md`](deploy/README.md) | ARM64 이미지, compose, Caddy 허용 목록, 백업·복원, 롤백 |
| [`deploy/helm/rustsso`](deploy/helm/rustsso/README.md) | Kubernetes용 최소 Helm 차트 |
| [`examples/integrations`](examples/integrations) | [FastAPI 자원 서버](examples/integrations/fastapi-nhi/README.md), [Next.js OIDC](examples/integrations/nextjs-oidc/README.md), [MCP 에이전트](examples/integrations/mcp-agent/README.md) |
| [`apps/console/README.md`](apps/console/README.md) | 운영 콘솔의 보안 불변식 |
| [`apps/account/README.md`](apps/account/README.md) | 최종 사용자 포털의 보안 불변식과 API 계약 |
| [`SECURITY.md`](SECURITY.md) · [`CONTRIBUTING.md`](CONTRIBUTING.md) · [`CHANGELOG.md`](CHANGELOG.md) | 취약점 신고, 기여 절차, 변경 이력 |

## 아직 없는 것

과장 없이 적는다. 아래는 `main`에 없으며, 앞의 두 항목이 다음 마일스톤이다.

- **바로 쓰는 사람 로그인**: 화면(`apps/account`), 포털 API, 동의 엔진은 있지만 `rustsso serve`가 이들을 잇지 않는다. 그래서 `serve`의 `/oauth2/authorize`는 `login_required`로 끝난다. 포털 라우터와 동의 엔진을 잇는 `ConsentStore` 구현도 없다. NHI 발급과 조회는 이와 무관하게 동작한다.
- **외부로 나가는 HTTPS 전송**: Back-Channel Logout, 외부 IdP, SIEM 웹훅 모듈은 전송 계층을 인터페이스로만 둔다. 서버 크레이트에는 이들을 위한 HTTPS 클라이언트 구현이 없다.
- **`apply` 명령**: 승인된 설정 번들을 DB에 반영하는 CLI가 없다. 반영 로직(`PgChangeApplier`)은 라이브러리에만 있다. Phase 1에서는 필요한 행을 SQL로 넣는다([`deploy/README.md`](deploy/README.md) 3단계).
- **MCP 전송 계층**: `sso-mcp`는 `rmcp` 서버 핸들러를 제공하는 라이브러리다. `rustsso` 바이너리는 MCP 엔드포인트를 열지 않는다.
- 공개 컨테이너 이미지와 Helm 저장소, 외부 보안 감사.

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
