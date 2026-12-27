# Quickstart

- [60초 데모](#60초-데모): 게시된 이미지로 콘솔과 포털을 열어 본다. 컴파일과 설정이 없다.
- [소스 빌드로 첫 NHI 토큰까지](#소스-빌드로-첫-nhi-토큰까지): 직접 빌드한 이미지에 머신 신원을 등록하고 토큰을 발급·조회·회수한다.

둘은 포트 `3000`과 `8080`을 함께 쓰므로 하나씩 실행한다.

## 60초 데모

필요한 것은 Docker Compose와 이 저장소뿐이다. 명령은 저장소 루트에서 실행한다. **로컬 데모 전용이며 운영에 쓰지 않는다.**

```sh
docker compose -f deploy/docker-compose.demo.yml up -d
curl -s http://localhost:8080/readyz                                        # {"status":"ready"}
docker compose -f deploy/docker-compose.demo.yml run --rm bootstrap-admin   # 토큰을 한 번만 출력한다
```

1. 10분 안에 <http://localhost:3001/bootstrap>을 열어 토큰을 붙여 넣고 Passkey를 만든다. 시간이 지났으면 `bootstrap-admin`을 다시 실행한다. Passkey를 등록한 뒤에는 거부된다.
2. <http://localhost:3001/login>에서 그 Passkey로 로그인한다. 등록만으로는 로그인되지 않는다.
3. `/security`에서 백업용 TOTP를 등록하고, 가능하면 다른 인증기로 두 번째 Passkey도 만든다. 콘솔 로그인은 Passkey로만 된다. 운영자 realm(`workforce_admin`)은 복구 코드를 발급하지 않는다. 데모에는 TOTP에 필요한 `RUSTSSO_TOTP_ENCRYPTION_KEY`가 설정되어 있다.
4. 콘솔 첫 화면으로 돌아간다. 1.4부터는 설정 체크리스트와 realm별 현황이 있어 남은 일을 볼 수 있다. 데모의 `ecosystem` realm에는 OIDC 클라이언트와 NHI가 없으므로 두 항목은 `To do`로 남는다. 클라이언트는 [아래](#첫-oidc-클라이언트-15)에서 만든다. 1.3.1의 첫 화면에는 체크리스트가 없다.
5. <http://localhost:3000/signup>에서 최종 사용자 계정을 만들고 `/account/security`를 본다.

주소는 `localhost`로 연다. Passkey의 RP ID가 `localhost`라 `127.0.0.1`에서는 등록할 수 없다. 이미지 버전을 고정하려면 명령 앞에 `RUSTSSO_IMAGE_TAG=1.3.1`을 붙인다. 구성과 제한은 [`deploy/README.md`](../deploy/README.md#로컬-데모)에 있다.

### 첫 OIDC 클라이언트 (1.5)

콘솔에 로그인하면 **Setup guide** 패널이 처음 한 번 열린다. 닫은 뒤에는 화면 위의 `Setup guide` 버튼으로 1단계부터 다시 볼 수 있다. 1.5.0보다 오래된 이미지에는 이 화면이 없다.

1. **경로 선택**: 여기서는 "Direct console"을 고른다. "AI agent"를 고르면 4단계에서 코딩 에이전트에 붙여 넣을 프롬프트를 쓴다.
2. **Realm**: 이미 서비스 중인 `ecosystem`을 고른다. 새 realm도 만들 수 있지만 키를 만들고 재시작하기 전에는 서비스되지 않는다.
3. **Client**: "Create a client in ecosystem"을 눌러 Client ID(예: `my-web`)와 redirect URI(예: `http://localhost:3999/auth/callback`)를 넣는다. "Preview YAML"로 정책 검사와 YAML을 확인하고 저장한다. 비밀값은 없다. 이 클라이언트는 PKCE `S256`만 쓴다.
4. **Integration kit**: issuer, client ID, 환경 변수, PKCE 코드, YAML, AI 프롬프트를 복사한다. 실제 배포에서는 이 YAML을 설정 저장소에 커밋한다. 커밋하지 않으면 다음 `rustsso plan`이 이 클라이언트를 삭제하려 한다.
5. **로그인 확인**: 앱에서 실제로 로그인한 뒤 "Check again"을 누른다. 토큰이 발급되기 전에는 "Not confirmed yet"이다.

서버를 재시작하지 않아도 새 클라이언트가 바로 동작한다. `client_id`를 넣은 `authorize` 요청이 만들기 전에는 400, 만든 뒤에는 포털 로그인으로 가는 303이다.

데모는 포털(`3000`)과 API(`8080`)의 출처가 달라, 앱에서 시작한 로그인은 포털 로그인 뒤에 `authorize`로 돌아오지 못한다. 5단계를 끝까지 해 보려면 <http://localhost:3000/login>에서 먼저 로그인하고 같은 브라우저로 앱의 로그인을 시작한다. 데모에서 가입한 계정의 지역은 `KR`이므로 클라이언트의 `Supported regions`에도 `KR`이 있어야 한다.

직접 설정은 데모에서만 켜져 있다. 다른 배포에서 켜는 방법은 [`deploy/README.md`](../deploy/README.md#콘솔에서-직접-설정-15)에 있다.

### 확인한 범위

2026-12-28에 이 커밋에서 빌드한 이미지로 데모를 띄워, 소프트웨어 인증기로 첫 운영자 등록과 로그인, 클라이언트 미리보기와 생성, 최종 사용자의 가입·로그인·동의·토큰 발급, `login_verified: true`까지 콘솔 BFF와 API 요청으로 확인했다. 내보낸 YAML을 넣은 `rustsso plan`에서 그 클라이언트의 변경은 0건이었다(소스 빌드 서버에서 확인). **가이드와 설정 화면을 실제 브라우저에서 조작하는 단계는 확인하지 않았다.**

2026-12-27에 macOS(arm64) Docker에서 `1.3.1` 이미지로 기동, 재기동, 토큰 발급, 두 웹 앱의 화면과 등록 시작 응답까지 확인했다. **실제 브라우저와 인증기로 Passkey를 만드는 단계(1~5의 화면 조작)는 확인하지 않았다.**

```sh
docker compose -f deploy/docker-compose.demo.yml down -v    # 키와 데이터까지 삭제
```

## 소스 빌드로 첫 NHI 토큰까지

이 절차의 명령은 커밋 `97f768e`에서 빌드한 이미지로 2026-12-27에 macOS(arm64) Docker에서 끝까지 실행해 확인했다(6단계의 첫 운영자 등록은 예외이며, 확인 범위를 그 절에 적었다). 운영 배포는 [`deploy/README.md`](../deploy/README.md)를 따른다. 여기서는 그 compose 파일에 로컬용 덮어쓰기([`quickstart.compose.yml`](quickstart.compose.yml))를 얹는다.

로컬 구성이 운영과 다른 점은 세 가지다. API를 `http://localhost:8080`으로 열고, TLS가 없으며, admin API를 루프백 개발 모드로 켠다. 셋 다 운영에서 쓰면 안 된다.

필요한 것: Docker(compose 포함), OpenSSL 3 이상, Python 3과 `cryptography`(토큰 요청 스크립트용). 명령은 저장소 루트에서 실행한다.

### 1. 이미지와 환경 파일

```sh
docker build -t rustsso:selfhost .
docker network create rustsso_quickstart_edge   # compose가 외부 네트워크로 참조한다

cp deploy/.env.auth.example deploy/.env.quickstart && chmod 600 deploy/.env.quickstart
```

Quickstart는 운영 배포와 이름이 겹치지 않는다. 환경 파일은 `deploy/.env.quickstart`(Git이 무시한다)이고, 덮어쓰기 파일이 compose 프로젝트를 `rustsso-quickstart`, DB 볼륨을 `rustsso_quickstart_pg_data`, 내부 네트워크를 `rustsso_quickstart_internal`로 바꾼다. 같은 호스트에 `deploy/README.md`대로 띄운 스택(`rustsso-auth`, `rustsso_pg_data`, `deploy/.env.auth`)이 있어도 아래의 `down -v`가 그 볼륨을 지우지 않는다.

`deploy/.env.quickstart`에서 `CADDY_DOCKER_NETWORK=rustsso_quickstart_edge`로 바꾸고, 비밀번호 3개(`RUSTSSO_PG_SUPERUSER_PASSWORD`, `RUSTSSO_APP_DB_PASSWORD`, `RUSTSSO_REALM_ADMIN_DB_PASSWORD`)를 각각 `openssl rand -hex 32`로 채우고, 아래 두 줄을 더한다.

```sh
RUSTSSO_STATE_DIR=/absolute/path/to/rustsso-quickstart     # 원하는 빈 디렉터리의 절대 경로
RUSTSSO_ADMIN_COOKIE_SECRET=<openssl rand -base64 48 의 출력>
```

이후 명령에서 쓰는 줄임과 변수다.

```sh
dc() { docker compose --env-file deploy/.env.quickstart \
    -f deploy/docker-compose.auth.yml -f docs/quickstart.compose.yml "$@"; }
S=/absolute/path/to/rustsso-quickstart     # RUSTSSO_STATE_DIR과 같은 값

dc config --format json | grep -E '"name": "rustsso'    # 모두 rustsso-quickstart / rustsso_quickstart_* 여야 한다
```

이름에 `rustsso-auth`나 `rustsso_pg_data`가 보이면 `-f docs/quickstart.compose.yml`이 빠진 것이다. 멈추고 `dc` 정의를 고친다.

### 2. 설정과 키

`serve`는 설정 번들이 가드레일을 통과하고, 번들이 선언한 realm마다 키가 있어야 기동한다. 예제 번들(`examples/config`)은 realm 두 개를 선언한다: 운영자용 `admin`(`workforce_admin`)과 서비스용 `ecosystem`.

```sh
install -d -m 0755 $S $S/config && cp -R examples/config/. $S/config/
install -d -m 0700 $S/secrets $S/secrets/realms $S/registry
for realm in admin ecosystem; do
    install -d -m 0700 $S/secrets/realms/$realm
    openssl genpkey -algorithm ed25519 -outform DER -out $S/secrets/realms/$realm/signing.pk8
    openssl rand -out $S/secrets/realms/$realm/mac.key 32
done
openssl rand -out $S/secrets/re-enrollment.key 32
openssl rand -out $S/secrets/subject-digest.key 32

docker run --rm -v $S/config:/c:ro rustsso:selfhost check /c
# check passed: 7 resources, config_sha256 ...
```

`check`가 `OPA-08`로 실패하면 `nhi/agent-triage.yaml`의 `expires_at`이 지났거나 365일보다 멀다. 오늘부터 1년 이내 날짜로 고친다.

### 3. 첫 머신 신원과 자원 서버 등록

에이전트의 Ed25519 키를 만든다. 서버에는 공개키만 준다.

```sh
openssl genpkey -algorithm ed25519 -out agent.pem
X=$(openssl pkey -in agent.pem -pubout -outform DER | tail -c 32 | base64 | tr '+/' '-_' | tr -d '=')
NHI_ID=$(uuidgen | tr A-Z a-z)
OWNER=$(uuidgen | tr A-Z a-z)              # 이 신원을 소유하는 사람(subject)
RS_SECRET=$(openssl rand -base64 32)       # 자원 서버가 조회할 때 내는 비밀값
RS_SHA=$(printf %s "$RS_SECRET" | openssl dgst -sha256 -r | cut -d' ' -f1)

cat > $S/registry/nhi-keys.json <<EOF
[{"realm": "ecosystem", "nhi_id": "$NHI_ID",
  "keys": [{"kty": "OKP", "crv": "Ed25519", "kid": "agent-1", "x": "$X"}]}]
EOF
cat > $S/registry/resource-servers.json <<EOF
[{"realm": "ecosystem", "audience": "api:orders", "secret_sha256": "$RS_SHA"}]
EOF
find $S/secrets $S/registry -type f -exec chmod 0600 {} +
```

Linux에서는 컨테이너의 uid `10001`이 읽을 수 있도록 `sudo chown -R 10001:10001 $S/secrets $S/registry`도 실행한다. 파일이 `0600`/`0400`이 아니거나 경로에 심볼릭 링크가 있으면 `serve`가 기동을 거부한다.

### 4. 데이터베이스와 첫 realm

```sh
dc up -d rustsso-postgres
RUSTSSO_ENV_FILE=deploy/.env.quickstart \
COMPOSE_FILE=deploy/docker-compose.auth.yml:docs/quickstart.compose.yml deploy/apply-migrations.sh
# ... ok: schema, roles and grants are in place
```

저장소에는 아직 설정을 DB에 반영하는 `apply` 명령이 없고, admin API의 적용 경로도 NHI는 쓰지 않는다. `nhi/*.yaml`만으로는 신원이 생기지 않는다. 필요한 행은 스키마 소유자 롤로 넣는다. 강제 RLS는 소유자에게도 적용되므로 `app.realm_id`를 지정해야 한다.

```sh
dc exec -T rustsso-postgres psql -X -v ON_ERROR_STOP=1 --single-transaction -U rustsso_owner -d rustsso <<SQL
INSERT INTO realms (realm_id, kind, mfa_policy, session_idle_sec, allow_self_recovery)
VALUES ('admin', 'workforce_admin', 'required_passkey', 900, FALSE),
       ('ecosystem', 'ecosystem', 'optional_step_up', 1800, TRUE)
ON CONFLICT (realm_id) DO NOTHING;
SELECT set_config('app.realm_id', 'ecosystem', TRUE);
-- 토큰의 aud가 될 API
INSERT INTO clients (client_id, realm_id, tier, audience, redirect_uris, allowed_scopes,
                     region_policy_json, auth_methods, access_ttl_sec, config_sha256)
VALUES ('orders-api', 'ecosystem', 'first_party', 'api:orders', '{}', '{orders:read}',
        '{"supported_regions": ["KR"], "cross_region_access": "deny"}', '{passkey}', 300, repeat('0', 64));
-- 신원의 소유자. 비활성이 되면 신원은 영구 회수된다.
INSERT INTO subjects (sub, realm_id, status, home_region, declared_country)
VALUES ('$OWNER', 'ecosystem', 'active', 'KR', 'KR');
INSERT INTO nhi_principals (nhi_id, realm_id, kind, name, owner_sub, allowed_scopes,
                            allowed_audiences, expires_at)
VALUES ('$NHI_ID', 'ecosystem', 'ai_agent', 'orders-agent', '$OWNER',
        '{orders:read}', '{api:orders}', now() + interval '90 days');
SQL
```

### 5. 기동과 첫 토큰

```sh
dc up -d --build
dc ps                                                   # api와 postgres가 healthy
dc logs rustsso-api | grep 'is serving'                 # machine_identities=true resource_servers=true

curl -s http://localhost:8080/readyz                    # {"status":"ready"}
curl -s http://localhost:8080/realms/ecosystem/.well-known/openid-configuration
```

에이전트가 `private_key_jwt`로 토큰을 받는다. [`nhi_token.py`](../examples/integrations/mcp-agent/nhi_token.py)가 assertion을 만들어 토큰 엔드포인트에 보낸다.

```sh
python3 -m venv /tmp/rustsso-venv && /tmp/rustsso-venv/bin/pip install cryptography
export NHI_ID NHI_KID=agent-1 NHI_KEY_FILE=agent.pem NHI_AUDIENCE=api:orders NHI_SCOPE=orders:read
export RUSTSSO_ISSUER=http://localhost:8080/realms/ecosystem
TOKEN=$(/tmp/rustsso-venv/bin/python examples/integrations/mcp-agent/nhi_token.py)
```

자원 서버 입장에서 그 토큰을 조회한다.

```sh
curl -s http://localhost:8080/realms/ecosystem/oauth2/introspect \
    -H "Authorization: Bearer $RS_SECRET" --data-urlencode "token=$TOKEN"
# {"active":true,"aud":"api:orders","client_id":"<NHI_ID>","iss":"http://localhost:8080/realms/ecosystem",
#  "nhi_kind":"ai_agent","scope":"orders:read","sub":"<NHI_ID>","token_type":"Bearer",...}
```

자격 증명 없이 조회하면 401이다. 신원을 회수하면 이미 발급된 토큰도 다음 조회에서 바로 비활성이 된다.

```sh
dc exec -T rustsso-postgres psql -X -q -U rustsso_owner -d rustsso <<SQL
BEGIN;
SELECT set_config('app.realm_id', 'ecosystem', TRUE);
UPDATE nhi_principals SET revoked_at = now() WHERE nhi_id = '$NHI_ID';
COMMIT;
SQL
curl -s http://localhost:8080/realms/ecosystem/oauth2/introspect \
    -H "Authorization: Bearer $RS_SECRET" --data-urlencode "token=$TOKEN"     # {"active":false}
```

회수는 되돌릴 수 없다. 계속하려면 새 `nhi_id`로 3~4단계의 신원 부분을 다시 한다. 개념과 보증은 [`ai-native-nhi.md`](ai-native-nhi.md)에 있다.

### 6. 콘솔

덮어쓰기 파일은 `apps/console`을 빌드해 API 컨테이너와 같은 네트워크 네임스페이스에 띄운다. 루프백 개발 모드에서는 admin 리스너가 `127.0.0.1:8081`에만 묶이기 때문이다.

```sh
curl -s -o /dev/null -w '%{http_code}\n' http://localhost:3000/login          # 200
curl -s http://localhost:3000/api/admin/session                               # {"error":"unauthenticated"}
curl -s -o /dev/null -w '%{http_code}\n' http://localhost:8080/admin/v1/status   # 404: 공개 리스너에는 admin 라우트가 없다
```

브라우저에서 `http://localhost:3000/login`을 열면 Passkey 로그인 화면이 나온다. 로그인하려면 먼저 첫 운영자의 Passkey를 등록한다.

```sh
PW=$(sed -n 's/^RUSTSSO_PG_SUPERUSER_PASSWORD=//p' deploy/.env.quickstart)
DATABASE_URL="postgres://postgres:$PW@rustsso-postgres:5432/rustsso" \
    dc run --rm --no-deps -e DATABASE_URL rustsso-api bootstrap-admin --home-region KR --country KR
# bootstrap token, shown once, valid until ...
```

10분 안에 `http://localhost:3000/bootstrap`을 열어 토큰을 붙여 넣고 Passkey를 만든다. 등록은 로그인이 아니므로 이어서 `/login`에서 그 Passkey로 로그인한다. 토큰의 재사용과 재발급은 [`deploy/README.md`](../deploy/README.md#첫-운영자)에 있다.

이 절차는 커밋 `c4ca8ae`에서 토큰 발급과 콘솔 BFF의 `/api/admin/bootstrap/start` 응답까지 실행해 확인했다. **실제 브라우저와 인증기로 Passkey를 만드는 단계는 확인하지 않았다.** 콘솔이 하는 일은 [`apps/console/README.md`](../apps/console/README.md)와 [`architecture.md`](architecture.md)에 있다.

### 정리

```sh
dc down -v --rmi local                      # rustsso-quickstart 프로젝트와 rustsso_quickstart_pg_data만 지운다
docker network rm rustsso_quickstart_edge
rm -rf $S agent.pem /tmp/rustsso-venv deploy/.env.quickstart
```

`dc`는 반드시 1단계에서 정의한 것(덮어쓰기 파일 포함)을 쓴다. `-f deploy/docker-compose.auth.yml`만으로 `down -v`를 실행하면 운영용 `rustsso_pg_data` 볼륨이 대상이 된다.

### 다음 단계

- 자원 서버에 검증 붙이기: [`examples/integrations/fastapi-nhi`](../examples/integrations/fastapi-nhi/README.md)
- 에이전트에 NHI 토큰과 MCP 연결하기: [`examples/integrations/mcp-agent`](../examples/integrations/mcp-agent/README.md)
- TLS 프록시 뒤 운영 배포: [`deploy/README.md`](../deploy/README.md), Kubernetes: [`deploy/helm/rustsso`](../deploy/helm/rustsso/README.md)
