# rustsso Phase 1 배포

기존 Caddy 뒤에 `rustsso serve`와 전용 PostgreSQL 16을 올려, 머신 신원(NHI)의 토큰 발급과 자원 서버의 토큰 조회(introspection)만 외부에 여는 절차다.

| 파일 | 역할 |
| --- | --- |
| `docker-compose.demo.yml` | [로컬 데모](#로컬-데모). 이 문서의 나머지와 무관하다 |
| `../Dockerfile`, `build-arm64.sh` | `linux/arm64` 이미지 빌드와 전송용 tar 생성 |
| `docker-compose.auth.yml`, `.env.auth.example` | `rustsso-api` + `rustsso-postgres` |
| `Caddyfile.auth.example` | 외부에 여는 경로 allowlist |
| `apply-migrations.sh` | 롤·스키마·`jti` 저장소·로그인 비밀번호 적용과 검증 |
| `backup.sh`, `restore-check.sh`, `table-counts.sql` | 백업과 복원 검증 |

아래 명령은 저장소 루트에서 실행한다. `dc`는 다음 줄임이다.

```sh
dc() { docker compose --env-file deploy/.env.auth -f deploy/docker-compose.auth.yml "$@"; }
```

## 로컬 데모

`docker-compose.demo.yml`은 GHCR 이미지로 서버, 콘솔, 포털, PostgreSQL을 이 컴퓨터에만 띄운다. **운영에 쓰지 않는다.** 평문 HTTP이고, 누구나 가입할 수 있고, 운영자 한 명이 승인 없이 realm과 클라이언트를 만들 수 있고(1.5), 키가 Docker 볼륨에 암호화되지 않은 채 있다.

```sh
demo() { docker compose -f deploy/docker-compose.demo.yml "$@"; }
demo up -d
demo run --rm bootstrap-admin       # 콘솔 http://localhost:3001/bootstrap 에 넣을 토큰
demo down -v                        # 키와 데이터까지 삭제
```

- `init`이 첫 기동에 키와 비밀번호를 만들고, `migrate`가 `apply-migrations.sh`를 그대로 실행한 뒤 realm 두 개와 적용 롤 `rustsso_apply`를 넣는다(1.5). 1.4 이하의 데모 볼륨에도 다음 `up`에서 더해진다. 다시 `up`해도 기존 키와 데이터를 쓴다.
- 포트는 `127.0.0.1`의 `8080`(API), `3000`(포털), `3001`(콘솔)이다. admin 리스너(`8081`)는 컨테이너의 루프백에만 있고, 콘솔이 같은 네트워크 네임스페이스에서 부른다.
- `RUSTSSO_IMAGE_TAG`로 세 이미지의 태그를 정한다(기본 `latest`). 마이그레이션은 체크아웃한 저장소의 것을 쓰므로 태그와 체크아웃의 버전을 맞춘다.
- 콘솔의 [직접 설정](#콘솔에서-직접-설정-15)이 켜져 있어 [첫 OIDC 클라이언트](../docs/quickstart.md#첫-oidc-클라이언트-15)를 바로 만들 수 있다. 이 저장소에서 켜 둔 compose는 이것뿐이다.
- 앱에서 시작한 로그인(`/oauth2/authorize`)이 포털 로그인 뒤에 돌아오려면 포털과 API를 한 origin으로 묶는 프록시가 필요하고, 이 데모에는 없다. 포털에 먼저 로그인한 브라우저라면 동의 화면으로 바로 이어진다. NHI는 등록하지 않는다. 토큰 발급은 [`docs/quickstart.md`](../docs/quickstart.md#소스-빌드로-첫-nhi-토큰까지)에서 해 본다.

## 구성

- **호스트 포트 없음.** Caddy는 자신의 Docker 네트워크(`CADDY_DOCKER_NETWORK`)로 `rustsso-api:8080`에 닿는다. PostgreSQL은 외부 경로가 없는 `rustsso_internal`에만 붙는다.
- **`rustsso-api`**: uid `10001`, 읽기 전용 루트 파일시스템, `cap_drop: ALL`, `no-new-privileges`, 512MB·0.5 CPU. 설정·키는 읽기 전용 바인드 마운트로만 받는다.
- **`rustsso-postgres`**: `postgres:16-alpine`, 볼륨 `rustsso_pg_data`, 1GB·0.25 CPU, `max_connections=40`(API는 기본값에서 최대 22개를 쓰고, `RUSTSSO_HA_PG_STORE_ENABLED`면 인스턴스마다 8개를 더 쓴다. 인스턴스를 늘리면 이 값도 올린다).
- **DB 롤 분리**

  | 롤 | 용도 | 접속 |
  | --- | --- | --- |
  | `postgres` | 부트스트랩 슈퍼유저. 롤 생성, 백업 | 스크립트가 컨테이너 내부 소켓으로만 |
  | `rustsso_owner` | 스키마 소유자, 마이그레이션. 슈퍼유저·`CREATEROLE`·`BYPASSRLS` 아님 | 비밀번호가 없어 내부 소켓으로만 |
  | `rustsso_app` | 요청 처리. 강제 RLS 아래에서만 읽고 쓴다 | `DATABASE_URL` |
  | `rustsso_realm_admin` | 테넌트를 넘는 흐름, `jti` 재사용 방지 저장소 | `RUSTSSO_REALM_ADMIN_DATABASE_URL` |

## 1. 이미지 빌드와 전송

서버에서는 Rust를 컴파일하지 않는다. Apple Silicon(M1/M4)이나 CI에서 빌드해 옮긴다.

```sh
SAVE_DIR=dist deploy/build-arm64.sh                 # rustsso:<커밋 12자> + dist/*.tar.gz, *.sha256
scp dist/rustsso-<tag>-arm64.tar.gz* <target-host>:/tmp/
ssh <target-host> 'cd /tmp && sha256sum -c rustsso-<tag>-arm64.tar.gz.sha256 \
    && gunzip -c rustsso-<tag>-arm64.tar.gz | docker load'
```

이미지에는 바이너리와 정책 파일만 있다. 설정·키·접속 문자열은 들어 있지 않다.

### 미리 빌드한 이미지 (GHCR)

`v*` 태그를 push하면 [`release-images.yml`](../.github/workflows/release-images.yml)이 `linux/amd64`·`linux/arm64` 이미지를 게시한다. `v1.3.0` 이하의 태그에는 이미지가 없다.

| 이미지 | Dockerfile |
| --- | --- |
| `ghcr.io/shaul1991/rustsso` | `Dockerfile` |
| `ghcr.io/shaul1991/rustsso-console` | `apps/console/Dockerfile` |
| `ghcr.io/shaul1991/rustsso-account` | `apps/account/Dockerfile` |

| 태그 | 예 | 바뀌는가 |
| --- | --- | --- |
| 버전 | `1.3.1`(`v` 없음) | 릴리스마다 하나 |
| 마이너 | `1.3` | 다음 패치 릴리스로 옮겨 간다 |
| 커밋 | `sha-<커밋 7자>` | 커밋마다 하나 |
| `latest` | | 마지막으로 게시한 정식 버전 |

`v1.4.0-rc.1` 같은 사전 릴리스는 버전 태그와 커밋 태그만 받는다. 운영에서는 버전이나 다이제스트로 고정한다. 이미지에는 SBOM과 빌드 출처(provenance)가 붙고, 출처는 GitHub 서명으로도 확인할 수 있다.

```sh
docker pull ghcr.io/shaul1991/rustsso:1.3.1         # .env.auth의 RUSTSSO_IMAGE에도 이 이름을 적는다
docker buildx imagetools inspect ghcr.io/shaul1991/rustsso:1.3.1 --format '{{ json .SBOM }}'
gh attestation verify oci://ghcr.io/shaul1991/rustsso:1.3.1 --repo shaul1991/rustsso
```

Actions에서 수동으로 실행하면 빌드만 한다. `push_images`를 켜야 게시하고, 브랜치에서 실행했다면 커밋 태그만 붙는다. 포크에서는 `ghcr.io/<포크 소유자>/` 아래에 게시한다. 처음 게시한 뒤에는 GitHub의 패키지 설정에서 공개 여부를 확인한다.

## 2. 서버 준비

`deploy/.env.auth.example`을 `deploy/.env.auth`로 복사하고(`chmod 600`) 값을 채운다. 비밀번호 세 개는 각각 `openssl rand -hex 32`로 만든다. `RUSTSSO_IMAGE`에는 1단계에서 올린 태그나 GHCR 이미지 이름을 적는다.

`RUSTSSO_STATE_DIR`(기본 `/opt/rustsso`) 아래 세 디렉터리를 만든다.

| 디렉터리 | 내용 | 소유·권한 |
| --- | --- | --- |
| `config/` | `realms/`, `apps/`, `partners/`, `nhi/` YAML. `examples/config`에서 시작해 `rustsso check`로 검사한다 | uid `10001`이 읽을 수 있으면 된다 |
| `secrets/` | `realms/<realm>/signing.pk8`, `realms/<realm>/mac.key`, `re-enrollment.key`, `subject-digest.key` | 디렉터리 `0700`, 파일 `0600`, 모두 `10001:10001` |
| `registry/` | `nhi-keys.json`, `resource-servers.json` | 위와 같음 |

`serve`는 `secrets/`와 `registry/`의 파일이 `0600`/`0400`이 아니거나, uid `10001`이 읽을 수 없거나, 심볼릭 링크를 거치면 기동을 거부한다. `config/`가 선언한 realm마다 키가 있어야 한다.

```sh
S=/opt/rustsso
sudo install -d -m 0755 $S $S/config
sudo cp -R examples/config/. $S/config/
sudo install -d -m 0700 $S/secrets $S/secrets/realms $S/registry
for realm in admin ecosystem; do                    # config/realms 의 realm 전부
    sudo install -d -m 0700 $S/secrets/realms/$realm
    sudo openssl genpkey -algorithm ed25519 -outform DER -out $S/secrets/realms/$realm/signing.pk8
    sudo openssl rand -out $S/secrets/realms/$realm/mac.key 32
done
sudo openssl rand -out $S/secrets/re-enrollment.key 32
sudo openssl rand -out $S/secrets/subject-digest.key 32
```

### 머신 신원과 자원 서버 등록

에이전트 쪽에서 Ed25519 키를 만들고 공개키만 넘겨받는다. 개인키는 에이전트를 떠나지 않는다.

```sh
openssl genpkey -algorithm ed25519 -out agent.pem
openssl pkey -in agent.pem -pubout -outform DER | tail -c 32 | base64 | tr '+/' '-_' | tr -d '='   # JWK x
uuidgen | tr A-Z a-z                                # nhi_id (소문자 UUID)
```

하위 자원 서버(downstream resource server)의 비밀값은 `openssl rand -base64 32`로 만들고, 파일에는 그 SHA-256만 적는다(`printf %s "$SECRET" | sha256sum`).

```json
// registry/nhi-keys.json
[{"realm": "ecosystem", "nhi_id": "<nhi_id>",
  "keys": [{"kty": "OKP", "crv": "Ed25519", "kid": "agent-1", "x": "<x>"}]}]
// registry/resource-servers.json
[{"realm": "ecosystem", "audience": "api:example", "secret_sha256": "<hex 64자>"}]
```

실제 파일에는 주석을 넣지 않는다. 마지막으로 소유자와 권한을 맞춘다. 두 파일은 기동할 때 한 번 읽으므로, 고친 뒤에는 `dc restart rustsso-api`가 필요하다.

```sh
sudo chown -R 10001:10001 $S/secrets $S/registry
sudo find $S/secrets $S/registry -type f -exec chmod 0600 {} +
```

## 3. 기동

```sh
dc up -d rustsso-postgres
deploy/apply-migrations.sh
```

`apply-migrations.sh`는 다시 실행해도 안전하다. `migrations/*.sql`을 `rustsso_owner`로, 파일마다 한 트랜잭션(`ON_ERROR_STOP`, `lock_timeout=5s`)으로 적용하고, `sso_storage::run_migrations`(sqlx)와 같은 `_sqlx_migrations` 기록(SHA-384 체크섬)을 남긴다. 이어서 `jti` 저장소를 만들고, 두 런타임 롤의 로그인 비밀번호를 `.env.auth` 값으로 맞춘 뒤, 결과를 검사한다. `assert_legal_hold_vault_isolated()`를 실행하고, 세 그룹 롤의 테이블 단위 권한과 컬럼 단위 권한(`audit_events`의 `INSERT` 9개 컬럼 포함)이 마이그레이션 `0001`~`0007`이 준 것과 정확히 같은지, RLS 대상 테이블이 모두 활성(`relrowsecurity`)이면서 강제(`relforcerowsecurity`)인지, 롤 속성·멤버십·소유자가 맞는지 본다. 권한이 하나 많아도 하나 적어도 어긋난 항목을 출력하고 0이 아닌 값으로 끝난다. 소유자가 아닌 롤이 `WITH GRANT OPTION`으로 받은 테이블·컬럼 권한이 있어도 마찬가지다. 테이블이나 권한을 더하는 마이그레이션을 추가할 때는 이 검사도 함께 고친다.

`0005_totp_mfa.sql`은 TOTP 2단계 인증 등록 테이블(`totp_enrollments`)을, `0006_user_portal_sessions.sql`은 최종 사용자 포털 세션과 가입 초대 테이블(`user_portal_sessions`, `realm_signup_invites`)을 더한다. 셋 다 강제 RLS이고 `rustsso_app`만 `SELECT`·`INSERT`·`UPDATE`할 수 있다. 테이블이 있다고 기능이 켜지는 것은 아니다. 운영자 TOTP에는 admin 리스너와 `RUSTSSO_TOTP_ENCRYPTION_KEY`가 필요하고, 포털에는 `RUSTSSO_PORTAL_ENABLED`가 필요하다. 이 디렉터리의 compose는 둘 다 설정하지 않는다.

`0007_v12_v13_enterprise.sql`은 테이블 8개를 더한다: 여러 인스턴스의 공유 상태(`ephemeral_state_entries`), 암호화된 서명 키(`realm_signing_keys`), 조직(`organizations`, `organization_domains`, `organization_memberships`), SCIM 그룹(`scim_groups`, `scim_group_members`), 속도 카운터(`auth_rate_limit_buckets`). 모두 강제 RLS이고 `rustsso_app`만 쓰며, 스위치를 켜지 않은 서버는 조직 테이블(admin 리스너의 조직 화면) 말고는 쓰지 않는다. `0001`~`0007`을 모두 적용하면 테이블은 40개다(`_sqlx_migrations`와 `rustsso_oidc.nhi_jti_claims` 포함).

저장소에는 아직 설정을 DB에 반영하는 `apply` 명령이 없다. Phase 1에 필요한 행은 `rustsso_owner`로 직접 넣는다. 강제 RLS는 소유자에게도 적용되므로 realm을 지정한다.

```sh
dc exec -T rustsso-postgres psql -X -v ON_ERROR_STOP=1 --single-transaction -U rustsso_owner -d rustsso <<'SQL'
INSERT INTO realms (realm_id, kind, mfa_policy, session_idle_sec, allow_self_recovery)
VALUES ('admin', 'workforce_admin', 'required_passkey', 900, FALSE),
       ('ecosystem', 'ecosystem', 'optional_step_up', 1800, TRUE)
ON CONFLICT (realm_id) DO NOTHING;
SELECT set_config('app.realm_id', 'ecosystem', TRUE);
-- 토큰의 aud가 될 API
INSERT INTO clients (client_id, realm_id, tier, audience, redirect_uris, allowed_scopes,
                     region_policy_json, auth_methods, access_ttl_sec, config_sha256)
VALUES ('example-api', 'ecosystem', 'first_party', 'api:example', '{}', '{example:tasks:read}',
        '{"supported_regions": ["KR"], "cross_region_access": "deny"}', '{passkey}', 300, repeat('0', 64));
-- 신원의 소유자. 비활성이 되면 신원은 영구 회수된다.
INSERT INTO subjects (sub, realm_id, status, home_region, declared_country)
VALUES ('<owner_sub UUID>', 'ecosystem', 'active', 'KR', 'KR');
INSERT INTO nhi_principals (nhi_id, realm_id, kind, name, owner_sub, allowed_scopes,
                            allowed_audiences, expires_at)
VALUES ('<nhi_id>', 'ecosystem', 'ai_agent', 'example-agent', '<owner_sub UUID>',
        '{example:tasks:read}', '{api:example}', now() + interval '90 days');
SQL
dc up -d
dc ps                                               # 둘 다 healthy
dc logs rustsso-api | grep 'rustsso is serving'     # machine_identities=true resource_servers=true
```

### 첫 운영자

admin 리스너(`RUSTSSO_ADMIN_*` 3개)를 켠 배포에서만 필요하다. 이 디렉터리의 compose는 켜지 않는다. `bootstrap-admin`은 `realms`에 쓰므로 `rustsso_app`이 아니라 부트스트랩 슈퍼유저로 접속한다. 접속 문자열은 인자가 아니라 환경 변수로 넘긴다.

```sh
PW=$(sed -n 's/^RUSTSSO_PG_SUPERUSER_PASSWORD=//p' deploy/.env.auth)
DATABASE_URL="postgres://postgres:$PW@rustsso-postgres:5432/rustsso" \
    dc run --rm --no-deps -e DATABASE_URL rustsso-api bootstrap-admin --home-region KR --country KR
```

`admin` realm이 없으면 만들고, 운영자 한 명과 10분 동안 유효한 1회용 토큰을 만들어 토큰을 화면에 한 번만 출력한다. 로그에는 남지 않는다. 콘솔(`apps/console`)의 `/bootstrap`을 열어 토큰을 붙여 넣으면 첫 Passkey가 등록되고, 이어서 `/login`에서 그 Passkey로 로그인한다.

브라우저는 콘솔의 `/api/admin/bootstrap/{start,finish}`만 부르고, BFF가 이를 admin 리스너로 전달한다. `/admin/v1`은 계속 외부에 열지 않는다. 이 화면은 실제 브라우저와 하드웨어 인증기로 확인하지 않았다.

등록 도중 프롬프트를 닫았으면 10분 안에 같은 토큰을 다시 쓸 수 있다. 인증기의 응답이 검증에서 거부되면 토큰은 이미 소모된 뒤라 새로 받아야 한다. Passkey를 등록하기 전에는 명령을 다시 실행해 새 토큰을 받을 수 있고(이전 토큰은 무효), 등록한 뒤에는 명령이 거부된다.

`invite_only` realm의 초대는 콘솔이나 CLI로 만든다. CLI는 `rustsso_app` 접속으로 충분하다.

```sh
dc run --rm --no-deps rustsso-api invite create --realm ecosystem --max-uses 1     # 코드는 한 번만 출력된다
dc run --rm --no-deps rustsso-api invite list --realm ecosystem
```

### 콘솔의 RP ID와 DB 연결 수 (1.4)

세 변수 모두 선택이고 1.3.1 이하는 읽지 않는다. `docker-compose.auth.yml`은 이 값을 넘기지 않으므로 덮어쓰기 파일의 `rustsso-api.environment`에 적는다.

| 변수 | 기본 | 뜻 |
| --- | --- | --- |
| `RUSTSSO_ADMIN_RP_ID` | `RUSTSSO_RP_ID` | admin API의 Passkey만 묶는 RP ID. `RUSTSSO_ADMIN_RP_ORIGIN`의 호스트이거나 그 상위 도메인 |
| `RUSTSSO_DB_MAX_CONNECTIONS` | `16` | `rustsso_app` 풀의 상한, 2~64 |
| `RUSTSSO_REALM_ADMIN_DB_MAX_CONNECTIONS` | `4` | `rustsso_realm_admin` 풀의 상한, 1~16 |

- 서버가 `auth.example.com`, 콘솔이 `admin.example.com`이면 `RUSTSSO_ADMIN_RP_ID=admin.example.com`으로 둔다. 두 호스트를 묶으려고 `RUSTSSO_RP_ID`를 `example.com`으로 넓힐 필요가 없다.
- **경고: `RUSTSSO_ADMIN_RP_ID`는 첫 운영자를 등록하기 전에 정한다.** Passkey는 등록할 때의 RP ID에 묶인다. 운영자가 이미 있는 배포에서 이 값을 새로 넣거나 바꾸거나 지우면 이전 RP ID로 등록한 운영자 전원이 콘솔에 로그인할 수 없다. 서버는 이를 감지하지 못하고 정상으로 기동한다. TOTP는 콘솔 로그인 수단이 아니고 운영자 realm은 복구 코드를 발급하지 않으며 `bootstrap-admin`은 Passkey가 등록된 운영자가 있으면 거부한다. 잠겼다면 이전 값으로 되돌리고 재시작한다.
- `http://` origin은 호스트가 `localhost`나 루프백 주소일 때만 허용된다. `http://admin.localhost`는 거부되므로, RP ID를 나눈 구성은 로컬에서도 `https://` origin이 필요하다.
- 인스턴스 하나의 최대 연결 수는 두 풀의 합에 2(캐시 무효화 리스너와 그 heartbeat)를 더한 값이다. `RUSTSSO_HA_PG_STORE_ENABLED`면 8, `RUSTSSO_ADMIN_POLICY_APPLY_ENABLED`나 `RUSTSSO_ADMIN_DIRECT_SETUP_ENABLED`면 4(둘 다여도 4)를 더한다. 모든 인스턴스의 합이 PostgreSQL의 `max_connections`(이 compose는 40)보다 작아야 하고, 백업과 마이그레이션이 쓸 여유도 남긴다.

### 콘솔에서 직접 설정 (1.5)

`RUSTSSO_ADMIN_DIRECT_SETUP_ENABLED=true`면 운영자 한 명이 콘솔에서 `ecosystem` realm과 OIDC 클라이언트를 만들고 고친다. 기본은 `false`다. 꺼져 있어도 콘솔은 설정을 검사하고 YAML을 내보낸다. 켜기 전에 [승인 절차와의 차이](../docs/architecture.md#직접-설정-15)를 읽는다. `admin:*`를 가진 운영자는 모두 곧바로 이 권한을 갖는다.

admin 리스너와 적용 롤이 필요하다. 롤은 `apply-migrations.sh`가 만들지 않는다. 비밀번호를 `openssl rand -hex 32`로 만들어 `.env.auth`의 `RUSTSSO_APPLY_DB_PASSWORD`에 적고 한 번 실행한다. 비밀번호는 표준 입력으로만 넘어간다.

```sh
{ cat <<'SQL'
CREATE ROLE rustsso_apply LOGIN IN ROLE rustsso_realm_admin;
GRANT INSERT, UPDATE ON realms TO rustsso_apply;
GRANT INSERT ON reconcile_snapshots TO rustsso_apply;
SQL
  sed -n "s/^RUSTSSO_APPLY_DB_PASSWORD=\(.*\)/ALTER ROLE rustsso_apply PASSWORD '\1';/p" deploy/.env.auth
} | dc exec -T rustsso-postgres psql -X -q -v ON_ERROR_STOP=1 --single-transaction -U postgres -d rustsso
```

`docker-compose.auth.yml`은 이 값을 넘기지 않으므로 덮어쓰기 파일에 적는다. admin 리스너의 `RUSTSSO_ADMIN_*` 설정도 같은 곳에 있어야 한다.

```yaml
services:
  rustsso-api:
    environment:
      RUSTSSO_ADMIN_DIRECT_SETUP_ENABLED: "true"
      RUSTSSO_APPLY_DATABASE_URL: postgres://rustsso_apply:${RUSTSSO_APPLY_DB_PASSWORD:?set RUSTSSO_APPLY_DB_PASSWORD}@rustsso-postgres:5432/rustsso
```

- 롤의 권한이 위와 정확히 같지 않거나 접속 문자열이 없으면 `serve`가 기동을 거부한다. 정책 적용(`RUSTSSO_ADMIN_POLICY_APPLY_ENABLED`)을 이미 쓰고 있으면 같은 롤을 그대로 쓴다.
- **저장할 때마다 화면의 YAML을 설정 저장소에 커밋하고 서버의 `config/`에도 넣는다.** 그러지 않으면 다음 `plan`이 그 리소스를 삭제하려 한다.
- 새 realm은 `config/realms/`의 YAML과 `secrets/realms/<realm>/`의 키를 넣고 재시작한 뒤에 서비스된다. 서비스 중인 realm의 새 클라이언트는 재시작이 필요 없다.
- 끄려면 스위치를 지우고 재시작한다. 이미 만든 realm과 클라이언트는 남는다.

### 1.2·1.3 기능

모두 기본 꺼짐이고 이 디렉터리의 compose는 어느 것도 켜지 않는다. 환경 변수와 설정 파일 형식은 [`docs/architecture.md`](../docs/architecture.md#1213-기능-스위치-기본-꺼짐)에 있다. 설정 파일(`forward-auth`, SSF, SCIM, 외부 IdP)은 `registry/`처럼 `0600`, `10001:10001`로 두고 읽기 전용으로 마운트한다. 요청 속도 제한은 아래 순서로 켠다.

#### 요청 속도 제한을 켜는 순서 (1.6)

브라우저의 요청은 프록시 → BFF(`apps/console`, `apps/account`) → API로 온다. API가 보는 피어는 BFF이므로, 준비 없이 4번부터 켜면 모든 이용자가 주소 하나로 세어져 서로의 로그인을 막는다. 반드시 이 순서로 한다.

1. **앞단 프록시가 `X-Forwarded-For`를 쓰는지 확인한다.** 클라이언트가 보낸 값을 덮어쓰거나 그 뒤에 실제 주소를 덧붙여야 하고, 두 앱에는 이 프록시로만 닿을 수 있어야 한다. 아니면 클라이언트가 주소를 위조할 수 있으므로 여기서 멈춘다. Caddy의 `reverse_proxy`는 기본으로 덮어쓴다. nginx는 `proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;`가 필요하다.
2. **BFF의 전달을 켠다.** 콘솔에 `CONSOLE_FORWARD_CLIENT_IP=true`, 계정 포털에 `ACCOUNT_FORWARD_CLIENT_IP=true`를 주고 재시작한다. 정확히 `true`만 켜짐이다. 프록시는 포트 없이 주소만 적어야 한다. `1.2.3.4:1234`처럼 IP 주소가 아닌 항목이 하나라도 있으면 BFF가 헤더 전체를 버리고, 요청은 BFF의 주소로 세어진다. 3번 전까지 API는 이 헤더를 믿지 않는다.
3. **`trusted_proxies`에 프록시와 BFF의 대역을 적는다.** API에 직접 연결하는 프록시와 BFF, 그리고 그 앞에 프록시가 더 있으면 그 대역까지 모두 적는다. 이 대역의 모든 호스트는 클라이언트 주소를 마음대로 정할 수 있으므로 좁게 적는다. Docker 네트워크의 대역은 `docker network inspect <네트워크> --format '{{(index .IPAM.Config 0).Subnet}}'`로 본다.

   ```sh
   RUSTSSO_RATE_LIMIT_CONFIG='{"trusted_proxies": ["172.20.0.0/24", "172.21.0.0/24"]}'
   ```

4. **`RUSTSSO_RATE_LIMIT_ENABLED=true`로 API를 재시작한다.** 기동 로그에 `no trusted_proxies` 경고가 없어야 한다. 서로 다른 두 주소에서 접속해, 한쪽이 429를 받는 동안 다른 쪽은 받지 않는지 확인한다.

3번과 4번의 값은 `docker-compose.auth.yml`이 넘기지 않으므로 덮어쓰기 파일의 `rustsso-api.environment`에 적는다. 분류별 기본값과 바꾸는 방법은 [`docs/architecture.md`](../docs/architecture.md#요청-속도-제한-분류-16)에 있다. 콘솔이 부르는 admin 리스너에도 같은 설정이 적용된다. 끌 때는 4번부터 거꾸로 한다.

여러 인스턴스에서 속도 카운터를 PostgreSQL에 두면(`RUSTSSO_HA_PG_STORE_ENABLED`) `auth_rate_limit_buckets`의 오래된 행은 서버가 지우지 않는다. `rustsso_app`에 `DELETE` 권한이 없으므로 운영자가 주기적으로 지운다.

## 4. Caddy

`Caddyfile.auth.example`의 사이트 블록을 기존 Caddyfile에 넣고, Caddy 환경에 `AUTH_DOMAIN`을 주거나 자리표시자를 호스트 이름으로 바꾼 뒤 reload한다. 통과하는 경로는 아래가 전부이고 나머지는 Caddy가 404로 답한다(`/metrics`, `/admin/v1`, authorize, revoke, logout, impersonation, webauthn, recovery, pdp, scim 포함). 비교 대상은 Caddy가 정리하기 전의 요청 원문이라, `//`, `/./`, `/../`, 퍼센트 인코딩, 역슬래시, 쿼리 문자열이 붙은 요청은 업스트림에 닿지 않고 404다.

| 메서드 | 경로 |
| --- | --- |
| `GET` | `/healthz`, `/readyz` |
| `GET` | `/realms/{realm}/.well-known/openid-configuration`, `/realms/{realm}/.well-known/jwks.json` |
| `POST` | `/realms/{realm}/oauth2/token`, `/realms/{realm}/oauth2/introspect` |

```sh
curl -s https://$AUTH_DOMAIN/readyz                                          # {"status":"ready"}
curl -s https://$AUTH_DOMAIN/realms/ecosystem/.well-known/openid-configuration
curl -s -o /dev/null -w '%{http_code}\n' https://$AUTH_DOMAIN/metrics        # 404
```

## 5. 하위 자원 서버 연동

에이전트는 `private_key_jwt`로 토큰을 받는다. assertion은 헤더 `{"alg":"EdDSA","kid":"<등록한 kid>"}`, 클레임 `iss` = `sub` = `nhi_id`, `aud` = `https://<AUTH_DOMAIN>/realms/ecosystem/oauth2/token` 하나, 매번 새 `jti`, `exp`는 5분 이내다. 같은 assertion은 한 번만 쓸 수 있고 두 번째는 401이다.

```sh
curl -s https://$AUTH_DOMAIN/realms/ecosystem/oauth2/token \
    -d grant_type=client_credentials -d audience=api:example -d scope=example:tasks:read \
    -d client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer \
    --data-urlencode client_assertion="$ASSERTION"
```

자원 서버에는 다음 값을 설정한다. 설정 이름은 자원 서버의 구현에 따른다.

| 항목 | 값 |
| --- | --- |
| 조회 엔드포인트 | `https://<AUTH_DOMAIN>/realms/ecosystem/oauth2/introspect` |
| 조회용 비밀값 | `resource-servers.json`에 SHA-256을 적은 비밀값 원문 |
| 허용할 issuer | `https://<AUTH_DOMAIN>/realms/ecosystem` |
| 허용할 audience | `api:example` |
| 주체 대응표 | 조회 응답의 `iss`, `client_id`, `sub`(둘 다 `nhi_id`)를 자원 서버 자신의 테넌트·주체에 잇는 표 |

자원 서버는 `Authorization: Bearer <비밀값>`으로 조회한다. 자기 `audience`의 토큰에만 `active: true`를 받고, 자격 증명이 없거나 틀리면 401이다.

## 6. 백업과 복원

```sh
deploy/backup.sh /var/backups/rustsso               # .dump, .counts, .globals.sql (모두 0600)
deploy/restore-check.sh /var/backups/rustsso/rustsso-<UTC>.dump
```

- `backup.sh`는 한 스냅샷에서 `pg_dump -Fc`와 테이블별 행 수(`.counts`)를 뜨고, 롤 정의(`.globals.sql`, 비밀번호 제외)를 함께 남긴 뒤 `pg_restore --list`로 덤프를 다시 읽어 확인한다. 강제 RLS 때문에 슈퍼유저로 컨테이너 내부 소켓에서 실행하며, 비밀번호는 쓰지 않는다.
- 암호화: `BACKUP_ENCRYPT_CMD='age -r age1...'` 또는 `'gpg --encrypt -r <KEYID>'`를 주면 `.dump.enc`만 남긴다. 검증할 때는 `BACKUP_DECRYPT_CMD='age -d -i key.txt'`처럼 짝을 준다.
- 작업은 백업 디렉터리 밖의 임시 디렉터리(`$TMPDIR`, `0700`, 덤프 크기만큼 여유 필요)에서 하고 완성된 파일만 옮긴다. 암호화할 때 평문 덤프는 백업 디렉터리에 들어가지 않으며, 어느 단계에서 실패하든 백업 디렉터리에는 이번 실행의 파일이 남지 않는다.
- `restore-check.sh`는 네트워크·볼륨 없는 일회용 `postgres:16-alpine`에 복원해 `.counts`와 비교하고, 성공·실패와 무관하게 컨테이너를 지운다. 모두 일치할 때만 0으로 끝난다. 운영 스택은 건드리지 않는다.
- 백업 파일은 서버 밖에도 둔다. 덤프에는 서명 키와 등록 파일이 없으므로 `secrets/`와 `registry/`는 따로 보관한다.

빈 볼륨으로 실제 복원:

```sh
dc stop rustsso-api
dc up -d rustsso-postgres
B=/var/backups/rustsso/rustsso-<UTC>
dc exec -T rustsso-postgres psql -X -v ON_ERROR_STOP=1 -U postgres -d postgres -f - <$B.globals.sql
dc exec -T rustsso-postgres pg_restore -U postgres -d rustsso --exit-on-error --single-transaction <$B.dump
deploy/apply-migrations.sh                          # 소유권·비밀번호 재설정과 검증
dc up -d
```

## 7. 롤백

| 상황 | 조치 |
| --- | --- |
| 새 이미지가 문제 | `.env.auth`의 `RUSTSSO_IMAGE`를 이전 태그로 되돌리고 `dc up -d rustsso-api`. 이전 이미지는 서버에서 지우지 않는다 |
| 마이그레이션 뒤 문제 | 마이그레이션은 전진만 한다. 적용 전에 `backup.sh`를 실행해 두고, 되돌릴 때는 위의 실제 복원 절차를 쓴다 |
| 연동만 끊기 | 자원 서버에서 NHI 토큰 수락을 끈다. rustsso는 그대로 둔다 |
| 신원 하나 회수 | `UPDATE nhi_principals SET revoked_at = now() WHERE nhi_id = '...'`(`rustsso_owner`, realm 지정). 즉시 적용되고 되돌릴 수 없다. 키는 `nhi-keys.json`에서 지우고 재시작한다 |
| 자원 서버 비밀값 교체 | 같은 `audience`로 새 항목을 추가하고 재시작, 자원 서버의 비밀값을 바꾼 뒤 옛 항목을 지우고 재시작 |
| 외부 차단 | Caddy에서 사이트 블록을 빼고 reload하거나 `dc stop rustsso-api` |
