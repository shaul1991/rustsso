# rustsso console (`apps/console`)

rustsso 운영자용 웹 콘솔이다. Next.js 16 App Router standalone 빌드이며, 브라우저는 같은 출처의
BFF(`/api/admin/*`)만 호출한다. BFF는 허용 목록의 메서드·경로 조합 31개만 `RUSTSSO_ADMIN_INTERNAL_URL` +
`/admin/v1/<경로>`로 전달한다.

## 보안 불변식 (`src/lib/bff.ts`)

- 허용 목록 밖의 경로, `..`, 디코딩된 `%2f`는 `404`, 허용되지 않은 메서드는 `405`다. realm은 admin API의
  slug(`[a-z][a-z0-9_-]{0,62}`), NHI·정책 요청 id는 UUID만 통과한다.
- 쿼리는 목록 경로의 `limit`·`cursor`, `audit/triage`의 `since`·`until`·`action_prefix`·`limit`만, 각각
  한 번, 128자 이하로 전달한다. 그 외 쿼리는 `404`다.
- BFF는 자체 자격 증명이 없다. 호출자의 admin 세션 쿠키와 `X-CSRF-Token`만 전달한다. DB 접근, 공유 admin
  토큰, CORS 헤더가 없다.
- 세션 쿠키 이름은 `admin/mod.rs`와 같다. 기본은 `__Host-rustsso_admin` 하나뿐이고, 그 외 쿠키는 upstream으로
  보내지 않는다. `RUSTSSO_ADMIN_DEV_LOOPBACK=true`이면서 `CONSOLE_ALLOWED_ORIGIN`이 `http://127.0.0.1[:port]`
  또는 `http://localhost[:port]`일 때만 `rustsso_admin_dev`도 허용한다(로컬 E2E 전용).
- `Set-Cookie`는 `/session/finish`·`/session/logout`의 2xx 응답에서 위 세션 쿠키만 돌려준다. 그 외 경로와
  비 2xx 응답의 `Set-Cookie`는 모두 버린다.
- `POST`는 `Origin`이 `CONSOLE_ALLOWED_ORIGIN`과 정확히 일치해야 하고, 세션이 없는 단계인
  `/session/start`·`/session/finish`·`/bootstrap/start`·`/bootstrap/finish`를 제외하면 비어 있지 않은
  `X-CSRF-Token`이 필요하다. `/bootstrap/*`에는 세션 쿠키도 전달하지 않는다.
- `RUSTSSO_ADMIN_INTERNAL_URL`이 없거나 경로를 포함하면, 또는 `CONSOLE_ALLOWED_ORIGIN`이 없으면 `503`이다.
- 요청 본문 256 KiB(`413`), upstream 응답 1 MiB(`502`), 헤더와 본문을 합친 upstream 제한 15초(`504`).
  오류를 포함한 모든 응답이 `Cache-Control: no-store`다.
- Cloudflare Access 검증(`src/lib/cf-access.ts`)은 기본 OFF다. 켜면 설정 누락, JWT 누락, `exp` 없는
  JWT, 검증 실패 시 `403`으로 닫힌다.
- 문서 응답은 `src/proxy.ts`의 요청별 nonce CSP, 그 외 응답은 `next.config.ts`의 정적 보안 헤더를 받는다.
- 정책 적용과 break-glass는 콘솔에 없다. 오프라인 CLI 전용이다.
- `..`와 `%2e%2e`는 Next.js 서버가 라우팅 전에 정규화하므로, 정규화된 경로가 허용 목록 검사를 받는다.

## 설정 점검과 전체 realm (`/`)

첫 화면은 설정 6항목의 완료 여부와 설정된 모든 realm을 보여준다. realm을 고르면 OIDC 클라이언트와 NHI 목록을 읽기 전용으로 표시한다.

- BFF 경로는 `GET /overview`와 `GET /realms/{realm}/summary`이고 쿼리를 받지 않는다(있으면 `404`). summary의 realm은
  다른 경로와 같은 slug만 통과하고, 그 외는 upstream에 보내지 않고 `404 not_found`다. 선언되지 않은 realm에 admin API가 주는 답과 같다.
- summary의 두 목록은 각각 100개까지다. NHI 목록에는 회수·만료된 것도 있지만 개수는 활성인 것만 센다. 목록이 100개에
  이르렀거나 개수보다 적게 실렸으면 목록 아래에 표시한다. 활성 NHI가 하나도 없어도 같다.
- 두 번째 항목 "Operator backup factor ready"는 로그인한 운영자에게 활성 TOTP나 쓰지 않은 기존 복구 코드 중 하나가 있으면
  완료다. API는 어느 쪽인지 알려 주지 않는다. 운영자 realm(`workforce_admin`)은 복구 코드를 새로 발급하지 않으므로(SEC-12) 이 항목이 비어 있으면 TOTP 등록을 안내한다. 서버에
  `RUSTSSO_TOTP_ENCRYPTION_KEY`가 필요하다. 콘솔 로그인은 Passkey로만 되므로 두 번째 Passkey도 등록하도록 안내한다.
- NHI는 `nhi_principals` 행이 있어야 생긴다. `nhi/*.yaml`을 적용해도 행은 만들어지지 않으므로
  [`docs/quickstart.md`](../../docs/quickstart.md#4-데이터베이스와-첫-realm) 4단계처럼 DB에 직접 넣는다.
- `/overview`가 `404`인 이전 버전의 admin API에서는 안내만 표시하고 나머지 화면은 그대로 동작한다.

## 첫 운영자 등록 (`/bootstrap`)

서버에서 `rustsso bootstrap-admin`이 출력한 10분짜리 1회용 토큰으로 첫 운영자의 Passkey를 등록한다. `/login`에서
링크로 연결된다. BFF 허용 경로는 `POST /bootstrap/start`와 `POST /bootstrap/finish`이고 쿼리를 받지 않는다(있으면 `404`).

- 세션이 없는 단계라 CSRF 토큰은 요구하지 않지만 `Origin` 일치와 Cloudflare Access 검증은 `/login`과 같다.
  쿠키는 어느 방향으로도 전달하지 않는다.
- 요청·응답은 `crates/sso-cli/src/serve/admin/bootstrap.rs`와 같다: `start`는 `{ token }` → `{ challenge_id, options }`,
  `finish`는 `{ token, challenge_id, credential, label? }` → `{ credential_id, label }`. 라벨이 비어 있으면 필드를 뺀다.
- `start`는 토큰을 소모하지 않으므로 프롬프트를 닫았으면 같은 토큰을 다시 붙여 넣으면 된다. `finish`는 Passkey를 검증하기 전에
  토큰을 소모하므로, 거부되면 새 토큰이 필요하다.
- 토큰 입력란은 비제어 입력이라 토큰이 React state나 HTML `value` 속성에 남지 않는다. 제출하는 즉시 입력란을 비우고,
  페이지를 떠나면 입력란을 비운 뒤 프롬프트를 취소하고 `finish`를 보내지 않는다. `localStorage`·`sessionStorage`에 쓰지 않는다.
- 등록은 로그인이 아니다. 성공 화면의 버튼으로 `/login`에 가서 새 Passkey로 로그인한다.

## 초대 코드와 조직 (`/realms/{realm}/invites`, `/realms/{realm}/organizations`)

BFF 허용 경로는 `GET`·`POST /realms/{realm}/invites`, `DELETE /realms/{realm}/invites/{uuid}`,
`GET`·`POST /realms/{realm}/organizations`다. 목록만 `limit`·`cursor`를 받고, 변경 요청의 `Origin`·CSRF 규칙은 위와 같다.
초대 코드는 생성 응답에서 한 번만 표시한다. React state에만 있고 창을 닫으면 비우며, 웹 저장소와 URL에 쓰지 않는다.
이 화면은 짝이 되는 admin API가 연결된 서버에서만 동작한다. 없는 서버에서는 `404` 오류를 표시한다.

## 본인 보안 설정 (`/security`)

`/security`는 로그인한 운영자 본인의 Passkey, 인증 앱(TOTP), 복구 코드를 다룬다. 운영자 realm에서 복구 코드 생성은 항상 `403`이다(아래 SEC-12). BFF 허용 경로는 아래 9개이고
모두 쿼리를 받지 않는다(있으면 `404`). 변경 요청(`POST`·`DELETE`)은 `Origin` 일치와 `X-CSRF-Token`이 필요하며,
`/me/*` 응답의 `Set-Cookie`는 상태 코드와 무관하게 전달하지 않는다.

- `GET /me/security`
- `POST /me/passkeys/register/start`, `POST /me/passkeys/register/finish`
- `DELETE /me/passkeys/{credential_id}`: id는 `^[A-Za-z0-9_-]{8,256}$`만 통과하고, 요청 본문은 읽지도 전달하지도 않는다.
- `POST /me/recovery-codes/regenerate`
- `POST /me/totp/enroll/start`, `/me/totp/enroll/confirm`, `/me/totp/verify`, `/me/totp/disable`

화면 쪽 불변식(`src/components/security.tsx`):

- TOTP QR은 `src/lib/qr-svg.ts`(의존성 없는 ISO/IEC 18004 인코더, 바이트 모드·오류 정정 M·버전 1~40)가
  브라우저 메모리에서 인라인 `<svg>` 경로로 그린다. 외부 QR 서비스나 이미지 요청이 없어 CSP를 바꾸지 않는다.
  `test/qr-svg.test.ts`가 버전 1~40 전체를 독립 디코더(`jsqr`, 개발 의존성)로 되읽어 검증한다.
- `otpauth_uri`·`secret_base32`·복구 코드는 React state에만 있고, 확인·취소·닫기 시 즉시 비운다.
  `localStorage`·`sessionStorage`에 쓰지 않는다. 클립보드 복사는 사용자가 버튼을 누를 때만 한다.
- Passkey가 1개 이하면 삭제 버튼을 비활성화하고 이유를 표시한다. 서버의 `409 last_passkey_forbidden`도 그대로 안내한다.
- `invalid_totp_code`는 `401`이어도 로그인 화면으로 보내지 않는다. `403 step_up_required`만 Passkey 재인증 안내와
  `/login` 링크를 보여준다. `403 admin_self_recovery_forbidden`(SEC-12)은 정책 안내만 하고, 그 외 `403`은 권한 오류로 표시한다.

요청 본문은 M2 브랜치의 `crates/sso-cli/src/serve/admin/me.rs`와 대조했다: `register/start`는 `{ label? }`,
`register/finish`는 `{ challenge_id, label?, credential }`(라벨은 finish에서 저장되고, 비어 있으면 필드를 뺀다),
`enroll/confirm`·`verify`는 `{ code }`, 나머지 `POST`는 `{}`.

## 개발과 검증

환경 변수는 `.env.example` 참고. `npm ci` 후 `npm test`, `npm run lint`, `npm run typecheck`,
`npm run build`. 이미지는 저장소 루트에서 `docker build --platform linux/arm64 -t rustsso-console apps/console`
(`uid 10001`, 3000번 포트, 256 MiB / 0.25 CPU 기준).

DTO(`src/lib/types.ts`)는 `crates/sso-cli/src/serve/admin`(C0 세션, C1ab 조회)의 응답 필드와 1:1로 맞췄다.
C2 변경 응답(`NhiRevoked`, `PolicyApproval`)은 C2가 `main`에 없던 시점의 작업 명세 기준이다.
`/me/*` DTO(M2)도 M2가 `main`에 없던 시점의 작업 명세 기준이다.
