# AI-Native NHI: 에이전트 신원 심층 안내

사람이 아닌 주체(Non-Human Identity, NHI)를 rustsso가 어떻게 인증하고, 무엇에 묶고, 어떻게 끊는지 설명한다. 기준 커밋은 `97f768e`이고, 발급·조회·회수·재사용 거부는 2026-12-27 로컬 스택에서 직접 확인했다([`quickstart.md`](quickstart.md)).

## 모델

머신 신원은 `nhi_principals` 테이블의 한 행이다.

| 필드 | 뜻 | 강제하는 곳 |
| --- | --- | --- |
| `nhi_id` | UUID. 토큰의 `sub`이자 `client_id` | 스키마 |
| `kind` | `m2m_client`, `workload_oidc`, `ai_agent`. 토큰에 `nhi_kind`로 실린다 | 스키마 CHECK |
| `owner_sub` | 소유자인 사람(같은 realm의 subject). 필수 | 외래 키, `OPA-08` |
| `allowed_audiences` | 토큰을 받을 수 있는 API(`aud`) 목록 | 발급 시 |
| `allowed_scopes` | 받을 수 있는 스코프의 상한 | 발급 시 |
| `expires_at` | 필수, 생성 후 최대 365일 | 스키마 CHECK, `OPA-08` |
| `revoked_at` | 한 번 채워지면 지워지지 않는다 | 발급·조회 시 |

`ai_agent`는 `admin`·`payout`·`delete`로 시작하는 스코프나 `*`를 직접 가질 수 없다(`OPA-09`). 설정 번들 단계에서 `rustsso check`가 거부한다.

공개키는 DB가 아니라 `RUSTSSO_NHI_KEYS_DIR`의 `nhi-keys.json`에 있다. 신원당 키는 최대 4개(회전용)이고, 파일은 기동할 때 한 번 읽는다. 개인키는 에이전트를 떠나지 않으며 서버에는 클라이언트 시크릿이라는 것이 없다.

## 인증: `private_key_jwt`

에이전트는 직접 서명한 JWT(assertion)로 토큰을 요청한다(RFC 7523 §2.2).

```
POST /realms/{realm}/oauth2/token
grant_type=client_credentials
audience=api:orders
scope=orders:read                      (생략하면 allowed_scopes 전체)
client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer
client_assertion=<JWT>
```

assertion이 지켜야 하는 것:

| 항목 | 규칙 |
| --- | --- |
| 알고리즘 | `EdDSA` 또는 `ES256`. 등록된 키 중 하나로 서명 |
| `iss`, `sub` | 둘 다 `nhi_id`(소문자 하이픈 표기 UUID) |
| `aud` | 이 realm의 토큰 엔드포인트 URL 하나뿐 |
| `exp` | 미래이고 지금부터 5분 이내. `iat`가 있으면 `exp - iat`도 5분 이내 |
| `jti` | 비어 있지 않고 128자 이하. 요청마다 새 값 |
| 크기 | 4096자 이하 |

거부 사유는 구분해서 알려 주지 않는다. 알 수 없는 신원, 틀린 키, 재사용, 만료, 회수 모두 같은 `401 invalid_client`다. 참조 구현은 [`examples/integrations/mcp-agent/nhi_token.py`](../examples/integrations/mcp-agent/nhi_token.py)다.

발급되는 토큰은 realm 서명 키(EdDSA 또는 ES256)로 서명한 JWT이고 수명은 300초(대상 API의 `access_ttl_sec`가 더 짧으면 그 값)다. refresh token은 없다. 만료되면 새 assertion으로 다시 받는다.

## 재사용 방지: PostgreSQL `jti` 저장소

- assertion의 서명을 검증한 **뒤에** `jti`를 저장소에 기록한다. 키 없이 남의 `jti`를 미리 소진시킬 수 없다.
- 저장소는 `rustsso_oidc.nhi_jti_claims` 테이블이다. 기본 키 `(realm_id, assertion_sha256)`가 동시에 들어온 요청 중 정확히 하나만 통과시킨다. 테이블에 있으므로 인스턴스가 여러 개여도, 재시작해도 한 번 쓴 assertion은 쓴 상태로 남는다.
- 이 스키마는 `rustsso_realm_admin`만 쓸 수 있다. 요청 처리 롤 `rustsso_app`이 닿을 수 있으면 `serve`가 기동을 거부한다.
- 재사용 판정의 유일한 근거는 이 저장소다. 감사 로그는 결과를 기록할 뿐 판정에 쓰이지 않는다.
- 기본값이 없다. NHI 키를 켰는데 저장소가 없으면 서버가 만들어지지 않는다.

재사용된 assertion은 `nhi.assertion.replayed`, 발급과 거부는 `nhi.token.issued`·`nhi.token.denied`로 감사 로그에 남는다. assertion 자체가 아니라 지문(신원과 `jti`의 SHA-256)만 기록된다.

## 소유자 결속과 즉시 회수

발급 시점에 한 트랜잭션 안에서 신원과 소유자 행을 잠그고 DB 시계로 확인한다.

1. 회수되지 않았는가(`revoked_at IS NULL`)
2. 만료되지 않았는가(`expires_at`이 `clock_timestamp()`보다 뒤)
3. 소유자가 활성 subject인가(`SEC-19`)
4. assertion의 `exp`가 잠금을 기다리는 동안 지나지 않았는가

소유자가 비활성으로 확인되면 그 신원은 **고아**다. 확인한 트랜잭션이 곧바로 `revoked_at`을 채우고 `nhi.orphan.revoked`와 거부 이벤트를 함께 커밋한다. 소유자가 다시 활성이 되어도 풀리지 않으며, 새 신원을 등록해야 한다. 퇴사자의 에이전트가 계속 돌아가는 상황을 구조적으로 막는 장치다.

회수 방법은 두 가지다.

- 콘솔: `POST /admin/v1/realms/{realm}/nhi/{uuid}/revoke`. `admin:nhi:revoke` 권한과 15분 이내의 사용자 검증이 필요하다.
- SQL: `UPDATE nhi_principals SET revoked_at = now() WHERE nhi_id = '...'`(`rustsso_owner`, `app.realm_id` 지정).

회수는 다음 온라인 확인부터 적용된다. 이미 발급된 토큰도 조회에서 `{"active": false}`가 되고, 새 토큰 요청은 401이다. 단, 토큰의 서명 자체는 `exp`(최대 300초)까지 유효하므로, **서명만 로컬에서 검증하는 자원 서버는 그 시간만큼 늦게 알게 된다.** 즉시성이 필요하면 조회를 쓴다.

## 자원 서버의 조회

`POST /realms/{realm}/oauth2/introspect`(RFC 7662)는 인증된 호출자에게만 답한다.

- 자원 서버는 `Authorization: Bearer <비밀값>`으로 인증한다. `RUSTSSO_RESOURCE_SERVERS_DIR`의 `resource-servers.json`에는 그 SHA-256만 있다. 비밀값은 32~512바이트의 무작위 값이어야 한다.
- 비밀값을 낸 쪽이 곧 그 항목의 자원 서버다. 자기 `realm`의, 자기 `audience`를 `aud`로 가진 access token에 대해서만 답을 받는다. 요청의 다른 헤더나 파라미터는 호출자 식별에 쓰이지 않는다.
- 그 밖의 모든 경우(만료, 회수, 다른 audience, 위조, 모르는 토큰)는 똑같이 `{"active": false}`다.
- 활성 응답: `active`, `token_type`, `iss`, `sub`, `aud`, `client_id`, `scope`, `exp`, `iat`, `jti`, 그리고 해당할 때 `nhi_kind`, `act`, `imp_ro`.

자원 서버 쪽 참조 구현은 [`examples/integrations/fastapi-nhi/verify.py`](../examples/integrations/fastapi-nhi/verify.py)다.

## `act` 위임 체인

에이전트가 사용자를 대신해 다른 API를 부를 때는 RFC 8693 토큰 교환을 쓴다(`grant_type=urn:ietf:params:oauth:grant-type:token-exchange`). 클라이언트가 사용자의 access token을 `subject_token`으로, 에이전트의 NHI 토큰을 `actor_token`으로 낸다.

- 새 토큰의 `sub`은 그대로 사용자이고, `act`의 맨 바깥에 에이전트가 추가된다: `{"sub": "<nhi_id>", "kind": "ai_agent", "realm": "...", "act": {...}}`.
- 교환은 좁히기만 한다. 대상 audience는 클라이언트의 `allowed_exchange_auds`에 있어야 하고(다른 realm은 불가, `SEC-14`), 스코프는 원 토큰·대상 클라이언트·행위자의 교집합 이내여야 한다. 초과 요청은 잘라 주지 않고 거부한다.
- 체인은 최대 3단계이고, 같은 주체가 두 번 나오거나 `sub` 자신이 행위자가 될 수 없다. 이미 `act`가 있는 토큰은 다음 행위자를 지명해야만 교환된다.
- `act`가 있는 토큰에는 민감 스코프가 실리지 않는다. 결제·지급, 관리, 역할·권한, 삭제, Passkey·복구, impersonation을 가리키는 세그먼트와 와일드카드가 해당한다.
- 수명은 원 토큰, 행위자 토큰, 대상의 TTL 중 가장 짧은 것이고 refresh token은 없다. 사용자가 로그아웃하면 교환된 토큰도 끝난다(`SEC-15`).

자원 서버는 `act`를 보고 "누가 실제로 호출하는가"를 판단한다. `sso-gateway`의 `ActGuard`와 `sso-pdp`는 `act`나 `imp_ro`가 있는 호출의 민감 동작을 업스트림에 닿기 전에 막는다(`SEC-20`).

## `imp_ro`: 읽기 전용 impersonation

운영자가 지원 업무로 사용자 계정을 "그 사용자가 보는 대로" 볼 때 쓴다.

- `workforce_admin` realm의 운영자만, `ecosystem` realm의 subject에 대해서만 시작할 수 있다.
- 시작하려면 다른 운영자의 사람 승인이 있어야 한다. 승인은 이 요청(운영자, 대상, 클라이언트, 사건 번호, 수명, 스코프)의 `diff_sha256`에 묶여 한 번만 쓰인다.
- 사건 참조(`ABC-123` 형식)와 사유가 필수이고, 세션은 최대 900초다. 더 길게 요청하면 줄여 주지 않고 거부한다.
- 토큰에는 `imp_ro = true`와 `act = {sub: 운영자, kind: admin_impersonation, realm}`이 실리고, 마지막 세그먼트가 `read`·`list`·`view`인 비민감 스코프만 들어간다. `/impersonation/stop`이나 운영자의 로그아웃으로 즉시 끝난다.

자원 서버는 `imp_ro`가 참인 토큰으로 어떤 쓰기도 받아서는 안 된다.

## 운영 체크리스트

- 신원마다 키를 따로 만들고, 에이전트가 도는 곳 밖으로 개인키를 내보내지 않는다.
- `allowed_audiences`와 `allowed_scopes`는 실제로 쓰는 것만 준다. 요청 시 `scope`를 명시해 더 좁힌다.
- 만료일을 짧게 잡고(예제는 90일), 회전할 때는 새 키를 `nhi-keys.json`에 더한 뒤 재시작하고, 전환이 끝나면 옛 키를 뺀다.
- 자원 서버는 조회 결과에서 `iss`, `aud`, `scope`, `nhi_kind`, `act`, `imp_ro`를 모두 확인한다.
- 등록 파일 두 개와 `secrets/`는 DB 백업에 들어 있지 않다. 따로 보관한다.

## 한계

- 등록 파일은 기동 시 한 번만 읽는다. 키 추가·삭제에는 재시작이 필요하다.
- `workload_oidc` 종류와 `trust_issuer` 컬럼은 스키마에 있지만, `serve`가 여는 발급 경로는 `private_key_jwt` 하나다.
- 신원 등록(행 추가)은 아직 SQL로 한다. 콘솔은 조회와 회수만 한다.
