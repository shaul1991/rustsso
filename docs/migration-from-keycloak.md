# Keycloak에서 rustsso로 옮기기

Keycloak을 쓰는 조직이 rustsso로 옮길 때의 개념 대응과 단계별 병행 운영 절차다.

> rustsso 쪽 내용은 커밋 `97f768e`의 코드로 작성했고, 이후 `6657035`까지 병합된 기능을 반영했다. Keycloak 쪽 용어와 동작은 일반적으로 알려진 내용이며 이번 작업에서 공식 문서로 다시 확인하지 않았다(`unverified`). 사용하는 Keycloak 버전의 문서와 실제 realm export로 대조한 뒤 진행한다.

## 먼저 판단할 것

rustsso는 Keycloak의 대체품 전체가 아니다. 아래에 해당하면 지금 옮길 대상이 아니다.

| 필요한 것 | rustsso의 상태 |
| --- | --- |
| 브라우저 로그인 화면과 테마 | 화면(`apps/account`), 포털 API(`build_portal_router`), 동의 엔진은 있지만 `serve`가 연결하지 않는다. 직접 배선하지 않으면 `/oauth2/authorize`는 `login_required`로 끝난다. 테마 기능은 없다 |
| 비밀번호·OTP(TOTP) 로그인 | 비밀번호 로그인은 없다. 1차 수단은 Passkey이고 TOTP는 2단계로만 쓴다. 로그인 단계로 요구하는 것은 포털 라우터이고, 운영자 콘솔에서는 등록·확인·해제만 한다 |
| LDAP·Kerberos 사용자 연합, 사용자 정의 SPI | 없다 |
| SAML IdP 역할(rustsso가 assertion 발급) | 없다. SAML은 테넌트 IdP로부터 받는 쪽(브로커)만 있다 |
| confidential 클라이언트(시크릿), implicit·password grant | 없다. 사람용 클라이언트는 public + PKCE `S256`, 머신은 `private_key_jwt` |
| realm·클라이언트를 만드는 Admin REST API | 없다. 선언형 번들과 SQL이다 |

반대로 **머신 간 호출과 AI 에이전트 신원**은 호스트 계층 없이 지금 동작한다. 그래서 권하는 순서는 Service Account를 먼저 옮기고, 사람 로그인은 Keycloak에 두는 것이다.

## 개념 대응표

| Keycloak | rustsso | 차이 |
| --- | --- | --- |
| Realm | realm (`realms/<id>.yaml`) | 종류가 둘로 고정이다: 운영자용 `workforce_admin`(admin API를 켜려면 정확히 하나), 서비스용 `ecosystem`. issuer는 `<base>/realms/<id>` |
| Realm 서명 키(주로 RS256) | `secrets/realms/<realm>/signing.pk8` | EdDSA(Ed25519)·ES256만. RS256·HS256 토큰은 발급도 검증도 하지 않는다 |
| Client (public) | app (`apps/<id>.yaml`의 `oidc`) | `pkce_required: true`, `pkce_method: S256`, `refresh_token_rotation: true`, access token 최대 900초가 가드레일로 강제된다(`OPA-03`, `OPA-05`) |
| Client의 audience mapper | `oidc.audience` | 클라이언트마다 고유한 `aud` 하나. 토큰은 그 audience에만 통한다 |
| Client scope | `oidc.allowed_scopes` | 문자열 목록. 프로토콜 매퍼는 없다 |
| Service Account (client credentials + secret) | NHI (`nhi/<id>.yaml`, `nhi_principals`) | 시크릿 대신 `private_key_jwt`. 소유자와 만료일(최대 365일)이 필수 |
| Client 인증 "Signed JWT" | NHI의 유일한 인증 방식 | assertion은 5분 이내 1회용, `jti`는 PostgreSQL에 기록 |
| Token introspection (client 자격 증명) | `POST /realms/{realm}/oauth2/introspect` | 자원 서버가 자기 비밀값(`Authorization: Bearer`)으로 인증하고 자기 audience의 토큰만 본다 |
| Token exchange | RFC 8693 교환 | 같은 realm 안에서 좁히기만 한다. `act` 체인 최대 3단계 |
| Impersonation | 읽기 전용 impersonation(`imp_ro`) | 사람 승인, 사건 번호, 최대 900초, 읽기 스코프만 |
| Identity Provider(브로커링) | `partners/<id>.yaml` + `sso-federation` | 테넌트별 OIDC·SAML IdP, 이메일 도메인 제한. 이메일로 계정을 병합하지 않는다(`OPA-04`). 외부 OIDC IdP 브로커와 SAML 2.0 브리지는 라이브러리이며 로그인 경로, HTTPS 전송, XML 서명 검증기를 호스트가 채워야 한다 |
| Groups, Realm/Client roles | 테넌트 멤버십 + 권한, `sso-pdp` | 역할 매퍼가 아니라 인가 결정 API(`/realms/{realm}/pdp/evaluate`)로 판정 |
| Required action: Configure OTP | `sso-webauthn` TOTP | RFC 6238, SHA-1·6자리·30초. 등록 정보는 옮기지 않고 새로 등록한다. 키(`RUSTSSO_TOTP_ENCRYPTION_KEY`)가 없으면 운영자용 TOTP 경로는 503이다 |
| Account Console | `apps/account`의 `/account/security` | Passkey, TOTP, 복구 코드, 세션, 외부 계정. 포털 라우터를 마운트해야 동작한다 |
| User registration | `/signup` + `realm_signup_invites` | realm마다 닫힘(기본)·초대·공개. 역시 포털 라우터가 필요하다 |
| Realm 키 회전 | `sso-crypto`의 `KeyRotationManager` | 무중단 회전 절차를 가진 라이브러리. `serve`에는 연결되어 있지 않다 |
| Required action: WebAuthn | `sso-webauthn` Passkey | 사용자 검증 필수. `workforce_admin` realm은 Passkey 필수이고 셀프 복구가 없다(`OPA-06`) |
| Admin Console | `apps/console` | 조회(realm, 클라이언트, NHI, 자원 서버, 감사 triage, 정책 요청)와 변경 2종(NHI 회수, 정책 요청 승인), 운영자 본인의 Passkey·TOTP 관리(`/security`) |
| realm export/import, 선언형 도구 | `rustsso check`, `plan`, `drift` | 번들을 가드레일 `OPA-01`~`OPA-12`로 평가하고 `config_sha256`으로 드리프트를 본다. `apply` 명령은 아직 없다(반영 로직 `PgChangeApplier`는 라이브러리에만 있다) |
| Events(로그인·admin 이벤트) | `audit_events` | 추가 전용(WORM). 갱신·삭제 불가. SIEM 전송용 `WebhookDispatcher`는 라이브러리이며 HTTPS 전송을 호스트가 넣어야 한다 |
| Infinispan 캐시(세션, 1회용 토큰) | PostgreSQL | 별도 캐시 클러스터가 없다. 상태는 모두 DB에 있다 |

## 설정을 옮기는 방법

자동 변환기는 없다. Keycloak의 realm export(JSON)를 보고 YAML 번들을 손으로 쓴다. 시작점은 `examples/config`이고, 문서 형식은 `rustsso schema --out <dir>`이 내는 JSON Schema가 기준이다(모르는 키는 거부된다).

1. realm마다 `realms/<id>.yaml`을 쓴다. 운영자용 하나와 서비스용을 나눈다.
2. public 클라이언트마다 `apps/<id>.yaml`을 쓴다. redirect URI는 정확히 일치해야 하고 와일드카드는 `OPA-02`가 거부한다.
3. Service Account마다 `nhi/<id>.yaml`을 쓴다. 소유자를 정하지 못한 계정은 옮기지 않는다. 이참에 정리한다.
4. `rustsso check <dir>`이 통과할 때까지 고친다. 위반은 규칙 번호와 함께 나온다.
5. CI에 `rustsso check`를, 배포 후에는 `rustsso drift`(종료 코드 2 = 드리프트)를 건다.

Keycloak 기본값과 달라 자주 걸리는 것:

- access token 수명이 15분을 넘으면 `OPA-05` 위반이다.
- RS256을 가정한 자원 서버의 JWT 검증 코드는 EdDSA/ES256을 받도록 고쳐야 한다. `alg`을 JWKS의 키에서 고르고, `none`·HS256을 허용하지 않는지 확인한다.
- `aud`가 `account` 같은 공용 값이 아니라 API별 값이다. 자원 서버가 `aud`를 검사하지 않았다면 지금 추가한다.
- refresh token은 회전하며, 옛 토큰을 다시 쓰면 패밀리 전체가 끊긴다. 동시에 갱신하는 클라이언트는 직렬화해야 한다.

## Service Account → NHI

| 단계 | Keycloak에서 | rustsso에서 |
| --- | --- | --- |
| 자격 증명 | client id + client secret | Ed25519 키 쌍. 공개키만 `nhi-keys.json`에 등록 |
| 토큰 요청 | `grant_type=client_credentials` + secret | 같은 grant + `client_assertion`(JWT) + `audience` |
| 권한 | service account roles | `allowed_audiences`, `allowed_scopes` |
| 회전 | secret 재발급 | 새 키를 등록 파일에 추가 → 재시작 → 클라이언트 전환 → 옛 키 제거 |
| 폐기 | client 비활성화 | `revoked_at`(즉시, 되돌릴 수 없음) |

클라이언트 코드에서 바뀌는 것은 토큰 요청 한 곳이다. 참조 구현: [`examples/integrations/mcp-agent/nhi_token.py`](../examples/integrations/mcp-agent/nhi_token.py). 자원 서버 쪽: [`examples/integrations/fastapi-nhi`](../examples/integrations/fastapi-nhi/README.md). 세부 규칙: [`ai-native-nhi.md`](ai-native-nhi.md).

## 단계별 병행 운영

두 IdP를 동시에 돌리고 호출 경로를 하나씩 옮긴다. 각 단계는 앞 단계가 안정된 뒤에 시작하고, 단계마다 되돌리는 방법이 있다.

**0단계 — 조사.** Keycloak realm export에서 클라이언트를 세 부류로 나눈다: Service Account, public 클라이언트(SPA·모바일), confidential 웹 앱. 각 자원 서버가 토큰을 어떻게 검증하는지(로컬 JWT, 조회, 둘 다) 적는다.

**1단계 — rustsso를 옆에 세운다.** 별도 호스트 이름(예: `auth.example.com`)으로 배포하고([`deploy/README.md`](../deploy/README.md)), 프록시는 허용 목록의 경로만 연다. 이 단계에서는 아무 트래픽도 옮기지 않는다. 되돌리기: 프록시에서 사이트 블록을 뺀다.

**2단계 — 자원 서버가 두 issuer를 모두 받게 한다.** 토큰의 `iss`를 보고 검증 경로를 고른다. Keycloak 토큰은 기존대로, rustsso 토큰은 조회(`/oauth2/introspect`)나 rustsso JWKS로 검증한다. 미리 정한 두 issuer 외에는 거부하고, 토큰이 준 `iss`로 JWKS 주소를 만들지 않는다. 되돌리기: rustsso 경로를 기능 플래그로 끈다.

**3단계 — Service Account를 하나씩 옮긴다.** 호출량이 적고 읽기만 하는 것부터 한다. NHI를 등록하고, 호출 측의 토큰 요청을 바꾸고, 자원 서버 로그에서 rustsso issuer로 들어오는 것을 확인한 뒤 Keycloak의 해당 클라이언트를 비활성화한다. 되돌리기: 호출 측 설정을 Keycloak으로 돌린다(Keycloak 클라이언트는 한 주기 동안 지우지 않는다).

**4단계 — 사람 로그인.** `authorize`에 사용자를 넘겨 줄 호스트 계층과 Passkey 등록 경로가 준비된 뒤에만 진행한다. 화면(`apps/account`), 포털 라우터, 동의 엔진은 저장소에 있지만 `serve`에 연결되어 있지 않으므로, 배포된 `rustsso serve`만으로는 아직 할 수 없다. 무엇을 배선해야 하는지는 [`architecture.md`](architecture.md#serve가-아직-연결하지-않는-모듈)에 있다. 준비되면 테넌트 IdP 브로커(`partners/`)로 Keycloak을 상위 IdP로 두는 구성을 검토할 수 있으나, 이 조합은 이 저장소에서 검증하지 않았다. 사용자 비밀번호 해시는 옮기지 않는다. 사용자는 Passkey를 새로 등록한다.

**5단계 — Keycloak 축소.** 옮긴 클라이언트를 지우고, 자원 서버에서 Keycloak issuer 경로를 제거한다. 사람 로그인이 Keycloak에 남아 있는 동안은 두 IdP가 계속 공존한다.

## 옮기기 전 점검표

- [ ] 모든 Service Account에 소유자(사람)와 만료일을 정했다.
- [ ] 자원 서버가 `iss`, `aud`, `exp`, 스코프를 검사하고 EdDSA/ES256을 받는다.
- [ ] 회수가 즉시 반영되어야 하는 API는 조회를 쓴다.
- [ ] `secrets/`와 등록 파일의 백업 위치를 DB 백업과 따로 정했다.
- [ ] `rustsso verify --all --allow-ephemeral-ddl`을 일회용 PostgreSQL 16에서 통과시켰다.
- [ ] 단계마다 되돌리는 절차를 실제로 한 번 해 봤다.
