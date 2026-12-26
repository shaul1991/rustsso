# FastAPI 자원 서버: rustsso 토큰 검증

API(자원 서버)가 들어온 Bearer 토큰을 rustsso의 조회 엔드포인트(RFC 7662)로 검증하는 참조 구현이다. [`verify.py`](verify.py) 하나이고, 핵심 함수는 표준 라이브러리만 쓴다.

2026-12-27에 로컬 rustsso 스택을 상대로 실행해 확인했다: 유효한 NHI 토큰은 통과, 임의 문자열·회수된 신원의 토큰은 거부, 틀린 자원 서버 비밀값은 fail-closed.

## 준비

rustsso 쪽에 이 API가 등록되어 있어야 한다([`docs/quickstart.md`](../../../docs/quickstart.md) 3~4단계).

- `clients` 행: 이 API의 `audience`(예: `api:orders`)와 `allowed_scopes`
- `resource-servers.json` 항목: 같은 `audience`와 비밀값의 SHA-256

```sh
export RUSTSSO_INTROSPECTION_URL=https://auth.example.com/realms/ecosystem/oauth2/introspect
export RUSTSSO_RESOURCE_SECRET=...      # 등록한 비밀값 원문. 시크릿 관리자에서 주입한다
export RUSTSSO_EXPECTED_ISSUER=https://auth.example.com/realms/ecosystem
export RUSTSSO_EXPECTED_AUDIENCE=api:orders
```

## 명령줄로 확인

```sh
python3 verify.py "$TOKEN"      # 검증된 클레임을 출력하거나 "rejected: ..."로 종료 코드 1
```

## FastAPI에 붙이기

```python
from fastapi import Depends, FastAPI
from verify import Caller, require_scope

app = FastAPI()

@app.get("/orders")
def list_orders(caller: Caller = Depends(require_scope("orders:read"))):
    return {"caller": caller.sub, "kind": caller.nhi_kind}

@app.post("/orders")
def create_order(caller: Caller = Depends(require_scope("orders:write", write=True))):
    ...
```

| 상황 | 응답 |
| --- | --- |
| `Authorization` 헤더 없음, 비활성·위조·다른 audience의 토큰 | 401 |
| 스코프 부족, `write=True` 경로에 위임 토큰(`act`·`imp_ro`) | 403 |
| rustsso에 닿지 못함, 자원 서버 비밀값이 틀림 | 503 (통과시키지 않는다) |

## 무엇을 확인하는가

1. `active`가 정확히 `true`인가. rustsso는 이 자원 서버의 것이 아닌 모든 토큰에 `{"active": false}`만 답한다.
2. `token_type`이 `Bearer`인가.
3. `iss`와 `aud`가 기대한 값과 같은가. 조회가 이미 audience로 걸러 주지만, 설정 실수(다른 realm의 URL, 다른 API의 비밀값)를 여기서 한 번 더 잡는다.
4. 필요한 스코프가 있는가.
5. 쓰기 경로라면 위임 토큰이 아닌가. `act`는 누군가(에이전트, 운영자)가 `sub`를 대신한다는 뜻이고, `imp_ro`는 읽기 전용 impersonation이다.

`Caller`에는 `sub`, `client_id`, `scopes`, `nhi_kind`(`m2m_client`·`workload_oidc`·`ai_agent`, 사람의 토큰이면 `None`), `act`, `read_only`가 들어 있다. 테넌트나 워크스페이스 같은 API 고유의 권한은 `sub`를 키로 API 쪽에서 매핑한다.

## 설계 메모

- **캐시하지 않는다.** 신원 회수, 만료, 소유자 비활성은 조회 응답에 즉시 반영된다. 응답을 캐시하면 그만큼 늦게 알게 된다. 부하 때문에 캐시가 필요하면 TTL을 몇 초로 두고, 쓰기 경로는 캐시를 건너뛴다.
- **로컬 JWT 검증만으로 대체하지 않는다.** 서명은 `exp`(최대 300초)까지 유효하므로 회수가 그만큼 늦게 보인다. 로컬 검증을 앞에 두고 조회를 뒤에 두는 것은 괜찮다.
- **리다이렉트를 따라가지 않는다.** 조회 엔드포인트가 3xx를 답하면 거부한다. 따라가면 자원 서버 비밀값이 `Location`이 가리키는 호스트로 넘어간다. 환경 변수의 프록시 설정도 쓰지 않는다. `python3 -m unittest test_verify`가 이를 확인한다.
- **토큰을 로그에 남기지 않는다.** `Rejected`의 메시지에는 토큰이 없다.
- 이 파일은 요청마다 연결을 새로 연다. 호출량이 많으면 연결을 재사용하는 HTTP 클라이언트로 `introspect()`만 바꾼다.
