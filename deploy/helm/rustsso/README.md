# rustsso Helm 차트 (최소 구성)

`rustsso serve`와, 선택적으로 운영 콘솔(`apps/console`)을 Kubernetes에 올린다. PostgreSQL, Ingress, 인증서, 마이그레이션은 이 차트에 없다.

검증 범위(2026-12-27): `helm lint` 통과, 렌더링 결과가 `kubeconform -strict`(Kubernetes 1.30 스키마)를 통과, init 컨테이너 스크립트를 심볼릭 링크로 된 볼륨에 대해 Docker로 실행해 `rustsso check` 통과, 콘솔 이미지가 읽기 전용 루트에서 `/login` 200. **실제 클러스터에 설치해 보지는 않았다.**

## 차트가 하는 일

- 모든 컨테이너: uid/gid `10001`, `runAsNonRoot`, `readOnlyRootFilesystem`, `allowPrivilegeEscalation: false`, `capabilities.drop: [ALL]`, `seccompProfile: RuntimeDefault`, ServiceAccount 토큰 미마운트, 요청·상한 지정.
- 프로브: liveness·startup은 `/healthz`, readiness는 `/readyz`(DB 접속과 롤까지 확인).
- init 컨테이너 `materialize`: `serve`는 키와 등록 파일을 심볼릭 링크를 거치지 않는 `0600`/`0400` 일반 파일로만 읽는데, Kubernetes는 Secret과 ConfigMap을 링크로 투영한다. 그래서 메모리 `emptyDir`로 복사하고, 키 이름의 `__`를 `/`로 바꾼다.
- NetworkPolicy: API 파드는 기본 차단. 8080은 `networkPolicy.ingressFrom`에서만, 8081(admin)은 콘솔 파드에서만, 나가는 쪽은 DNS와 `networkPolicy.databaseTo`만.
- PodDisruptionBudget: `replicaCount`가 2 이상일 때 `minAvailable: 1`.
- admin 리스너는 별도 ClusterIP Service(`<release>-admin`)다. 공개 Service에는 8081이 없다.

## 미리 준비할 것

1. **이미지.** `v1.3.1`부터 게시하는 [GHCR 이미지](../../README.md#미리-빌드한-이미지-ghcr)를 쓰거나, 저장소의 `Dockerfile`과 `apps/console/Dockerfile`로 빌드해 자신의 레지스트리에 올린다. 어느 쪽이든 `image.repository`·`image.tag`(콘솔은 `console.image.*`)를 지정한다.
2. **PostgreSQL 16.** `migrations/*.sql`을 적용하고 롤 4개와 `jti` 저장소를 만든다. 기준은 [`deploy/apply-migrations.sh`](../../apply-migrations.sh)가 하는 일과 그 검증 쿼리다(이 스크립트 자체는 compose용이다).
3. **Secret과 ConfigMap.**

```sh
# DB 접속 문자열 (롤이 서로 달라야 한다)
kubectl create secret generic rustsso-db \
    --from-literal=DATABASE_URL='postgres://rustsso_app:<pw>@<host>:5432/rustsso' \
    --from-literal=RUSTSSO_REALM_ADMIN_DATABASE_URL='postgres://rustsso_realm_admin:<pw>@<host>:5432/rustsso'

# 설정 번들: <디렉터리>__<파일>
args=(); for f in config/*/*.yaml; do args+=(--from-file="$(basename "$(dirname "$f")")__$(basename "$f")=$f"); done
kubectl create configmap rustsso-config "${args[@]}"

# 키: realm마다 signing.pk8과 mac.key, 그리고 공용 키 2개
kubectl create secret generic rustsso-keys \
    --from-file=realms__admin__signing.pk8=secrets/realms/admin/signing.pk8 \
    --from-file=realms__admin__mac.key=secrets/realms/admin/mac.key \
    --from-file=realms__ecosystem__signing.pk8=secrets/realms/ecosystem/signing.pk8 \
    --from-file=realms__ecosystem__mac.key=secrets/realms/ecosystem/mac.key \
    --from-file=re-enrollment.key=secrets/re-enrollment.key \
    --from-file=subject-digest.key=secrets/subject-digest.key

# 선택: 머신 신원과 자원 서버 등록
kubectl create secret generic rustsso-registry \
    --from-file=nhi-keys.json=registry/nhi-keys.json \
    --from-file=resource-servers.json=registry/resource-servers.json
```

키와 등록 파일을 만드는 방법은 [`docs/quickstart.md`](../../../docs/quickstart.md) 2~3단계에 있다.

## 설치

```sh
helm install rustsso deploy/helm/rustsso \
    --set image.repository=registry.example.com/rustsso --set image.tag=<tag> \
    --set baseUrl=https://auth.example.com \
    --set database.existingSecret=rustsso-db \
    --set config.existingConfigMap=rustsso-config \
    --set secrets.existingSecret=rustsso-keys \
    --set registry.existingSecret=rustsso-registry \
    --set 'networkPolicy.databaseTo[0].ipBlock.cidr=10.0.12.34/32' \
    --set 'networkPolicy.ingressFrom[0].namespaceSelector.matchLabels.kubernetes\.io/metadata\.name=ingress-nginx'
```

`baseUrl`, `database.existingSecret`, `config.existingConfigMap`, `secrets.existingSecret`이 없으면 렌더링이 실패한다. 나머지 값은 [`values.yaml`](values.yaml)의 주석을 본다.

## 꼭 알아야 할 것

- **Ingress에 경로 허용 목록을 직접 구현한다.** `serve`는 `/metrics`, authorize, webauthn, pdp, scim 등 더 많은 경로를 연다. 외부에는 [`deploy/Caddyfile.auth.example`](../../Caddyfile.auth.example)이 통과시키는 경로만 내보낸다: `GET /healthz`, `/readyz`, `/realms/{realm}/.well-known/openid-configuration`, `/realms/{realm}/.well-known/jwks.json`, `POST /realms/{realm}/oauth2/token`, `/realms/{realm}/oauth2/introspect`.
- **TLS는 Ingress가 끝낸다.** 파드는 평문 HTTP다.
- **설정·키·등록 파일은 기동 시 한 번 읽는다.** Secret이나 ConfigMap을 바꾼 뒤에는 `kubectl rollout restart deployment/<release>`가 필요하다.
- **NetworkPolicy 기본값은 아무도 들이지 않는다.** `ingressFrom`과 `databaseTo`를 채우지 않으면 파드가 준비 상태가 되지 않는다. CNI가 NetworkPolicy를 집행하지 않는 클러스터에서는 이 정책이 효과가 없다.
- **콘솔**은 `admin.enabled=true`, `admin.origin`, `admin.existingSecret`(키 `RUSTSSO_ADMIN_COOKIE_SECRET`), `console.enabled=true`로 켠다. `admin.origin`은 RP ID(`rpId`, 기본은 `baseUrl`의 호스트)에 속해야 한다. 콘솔의 Cloudflare Access 검증을 켜려면 환경 변수와 외부 egress가 더 필요한데, 이 차트는 그 값을 노출하지 않는다.
