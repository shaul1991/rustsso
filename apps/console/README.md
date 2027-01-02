# rustsso console (`apps/console`)

rustsso 운영자용 웹 콘솔이다. Next.js 16 App Router standalone 빌드이며, 브라우저는 같은 출처의
BFF(`/api/admin/*`)만 호출한다. BFF는 허용 목록의 메서드·경로 조합 40개만 `RUSTSSO_ADMIN_INTERNAL_URL` +
`/admin/v1/<경로>`로 전달한다.

## 보안 불변식 (`src/lib/bff.ts`)

- 허용 목록 밖의 경로, `..`, 디코딩된 `%2f`는 `404`, 허용되지 않은 메서드는 `405`다. realm은 admin API의
  slug(`[a-z][a-z0-9_-]{0,62}`), 클라이언트 id는 `[a-z0-9_-]{1,64}`, NHI·정책 요청 id는 UUID만 통과한다. `PATCH`를 받는 경로는 없다.
- 쿼리는 목록 경로의 `limit`·`cursor`, `audit/triage`의 `since`·`until`·`action_prefix`·`limit`만, 각각
  한 번, 128자 이하로 전달한다. 그 외 쿼리는 `404`다.
- BFF는 자체 자격 증명이 없다. 호출자의 admin 세션 쿠키와 `X-CSRF-Token`만 전달한다(클라이언트 주소는 아래 옵트인). DB 접근, 공유 admin
  토큰, CORS 헤더가 없다.
- 세션 쿠키 이름은 `admin/mod.rs`와 같다. 기본은 `__Host-rustsso_admin` 하나뿐이고, 그 외 쿠키는 upstream으로
  보내지 않는다. `RUSTSSO_ADMIN_DEV_LOOPBACK=true`이면서 `CONSOLE_ALLOWED_ORIGIN`이 `http://127.0.0.1[:port]`
  또는 `http://localhost[:port]`일 때만 `rustsso_admin_dev`도 허용한다(로컬 E2E 전용).
- 클라이언트 주소는 기본으로 upstream에 보내지 않는다. `CONSOLE_FORWARD_CLIENT_IP`가 정확히 `true`이고 받은 `X-Forwarded-For`가 1,024자
  이하이며 쉼표로 나눈 모든 항목이 IPv4나 IPv6 주소일 때만 전달한다. 빈 항목, 포트, 이름, zone이 하나라도 있으면 헤더 전체를 버린다.
  `[IPv6]`는 대괄호를 벗기고 항목 사이를 `, `로 맞춰 보낸다. 앞단 프록시가 `X-Forwarded-For`를 덮어쓰거나 덧붙이고, 앱에 그 프록시로만
  닿을 수 있을 때만 켠다. 그렇지 않으면 클라이언트가 주소를 위조할 수 있다. API의 `trusted_proxies`에는 BFF의 주소를 넣는다. 꺼져 있거나
  형식이 틀리면 API의 요청 제한은 BFF 주소로 센다. `Forwarded`, `CF-Connecting-IP`, `X-Real-IP`는 어느 경우에도 전달하지 않는다.
- upstream의 `Retry-After`는 0 이상 18446744073709551615(`u64` 최댓값) 이하의 10진 정수(초)일 때만 돌려준다.
- `Set-Cookie`는 `/session/finish`·`/session/logout`의 2xx 응답에서 위 세션 쿠키만 돌려준다. 그 외 경로와
  비 2xx 응답의 `Set-Cookie`는 모두 버린다.
- `POST`와 `PUT`은 `Origin`이 `CONSOLE_ALLOWED_ORIGIN`과 정확히 일치해야 하고, 세션이 없는 단계인
  `/session/start`·`/session/finish`·`/bootstrap/start`·`/bootstrap/finish`를 제외하면 비어 있지 않은
  `X-CSRF-Token`이 필요하다. `/bootstrap/*`에는 세션 쿠키도 전달하지 않는다.
- `RUSTSSO_ADMIN_INTERNAL_URL`이 없거나 경로를 포함하면, 또는 `CONSOLE_ALLOWED_ORIGIN`이 없으면 `503`이다.
- 요청 본문 256 KiB(`413`), upstream 응답 1 MiB(`502`), 헤더와 본문을 합친 upstream 제한 15초(`504`).
  오류를 포함한 모든 응답이 `Cache-Control: no-store`다.
- Cloudflare Access 검증(`src/lib/cf-access.ts`)은 기본 OFF다. 켜면 설정 누락, JWT 누락, `exp` 없는
  JWT, 검증 실패 시 `403`으로 닫힌다.
- 정적 보안 헤더(`nosniff`, `X-Frame-Options`, `Referrer-Policy`, HSTS, COOP·CORP `same-origin`, `Permissions-Policy`)는
  `next.config.ts`가 모든 응답에 붙인다. `Permissions-Policy`는 Passkey만 같은 출처에 허용한다.
  정적 CSP는 `default-src 'none'`이고, 문서 응답에서는 `src/proxy.ts`의 요청별 nonce CSP가 이를 대신한다.
- 승인된 정책 요청의 적용(실행)과 break-glass는 콘솔에 없다. 콘솔은 검토하고 승인할 뿐이다. 적용은 서버에서 `RUSTSSO_ADMIN_POLICY_APPLY_ENABLED=true`(기본 꺼짐)일 때
  admin API의 `POST .../policy-requests/{id}/apply`로 하고, 꺼져 있으면 SQL로 반영한다. CLI에는 적용 명령이 없다. break-glass는 정책 적용이 아니라
  계정을 다시 활성화하고 세션을 무효화하는 오프라인 CLI 절차다. Passkey는 되돌리지 않는다.
  realm 하나나 클라이언트 하나를 바로 쓰는 [직접 설정](#직접-설정과-가이드-setup)은 이와 다른 기능이고 서버에서 기본 꺼짐이다.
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

## 직접 설정과 가이드 (`/setup`)

`ecosystem` realm과 그 OIDC 클라이언트를 만들고 고친다(1.5). 서버의 규칙과 트랜잭션은
[`docs/architecture.md`](../../docs/architecture.md#직접-설정-15)에 있다. BFF 허용 경로는 아래 9개이고 모두 쿼리를 받지 않는다(있으면 `404`).

- `GET /setup`, `POST /setup/preview`
- `POST /realms`, `GET`·`PUT /realms/{realm}/config`
- `POST /realms/{realm}/clients`, `GET`·`PUT /realms/{realm}/clients/{client}/config`
- `GET /realms/{realm}/clients/{client}/readiness`

화면 쪽 불변식(`src/components/{setup,guide}.tsx`):

- **판정은 서버가 한다.** 저장 전에 `preview`로 정책 위반과 YAML을 받아 보여 주고, 바뀌는 필드를 확인받는다. 정책 위반은 `200`의
  `valid: false`로, 값·필드·realm의 거부는 `422`·`403`·`409`로 온다. 어느 쪽이든 이유를 텍스트로 표시하고 이전 미리보기와 저장 버튼은 치운다.
- **YAML을 만들지 않는다.** 서버가 준 `content`를 글자 그대로 보여 주고, 복사하고, 내려받는다.
- 서버의 `RUSTSSO_ADMIN_DIRECT_SETUP_ENABLED`가 꺼져 있으면 저장 버튼 대신 YAML 내보내기와 AI 프롬프트를 준다. `/setup`이 `404`인
  이전 버전의 서버에서는 안내만 표시한다.
- `workforce_admin` realm에는 폼을 그리지 않는다. 승인된 변경만 바꿀 수 있는 필드는 비활성으로 보이고, 저장된 값을 그대로 보낸다.
- `new`는 생성 화면의 경로라 새 realm과 클라이언트의 ID로 쓸 수 없다. 입력란이 먼저 막고 서버도 `422 invalid_config`로 거부한다.
- `served: false`인 realm은 "Not served yet"과 활성화 절차를 보여 주고, discovery 주소를 동작하는 것처럼 표시하지 않는다.
- `403 step_up_required`면 다시 로그인하는 링크를 준다. 입력값은 어디에도 저장하지 않으므로 다시 입력해야 한다.

**Integration kit**은 issuer, discovery URL, client ID, 환경 변수(`OIDC_ISSUER`, `OIDC_CLIENT_ID`, `OIDC_REDIRECT_URI`), PKCE 코드,
YAML, AI 프롬프트를 각각 복사 버튼과 함께 보여 준다. 클라이언트 시크릿은 없다. AI 프롬프트(`src/lib/onboarding.ts`)의 문장은 고정이고
클라이언트의 값만 들어간다. 운영자의 `sub`, 세션, CSRF 토큰은 넣지 않는다.

**Setup guide**는 다섯 단계(경로, realm, 클라이언트, 연동 정보, 로그인 확인)의 패널이다. 대화상자가 아니라 화면을 막지 않는다.

- 첫 화면에서 기록이 없을 때 한 번 열린다. 헤더와 첫 화면의 `Setup guide` 버튼은 늘 있고 1단계부터 다시 연다.
- 진행 상태만 `localStorage`의 `rustsso.console.guide.v1:<sub>`에 둔다. 값은 상태, 단계, 경로, 앱 종류, realm id, client id뿐이다.
  형식이 틀리면 없는 것으로 보고, 저장소를 쓸 수 없으면 메모리로 동작한다. "Reset progress"는 이 키만 지운다.
- 완료는 서버의 `readiness`가 `login_verified: true`일 때, 곧 최근 24시간에 이 클라이언트로 토큰이 발급됐을 때만 표시한다.
  다른 realm이나 클라이언트를 고르거나 미리 보면 완료는 취소되고 새 대상으로 다시 확인한다.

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

`/security`는 로그인한 운영자 본인의 Passkey와 인증 앱(TOTP)을 다룬다. 콘솔에는 `workforce_admin` realm의 운영자만 로그인하고, 이 realm은 복구 코드를 발급하지도 받지도
않는다(SEC-12). 그래서 복구 코드 자리에는 버튼 없이 그 제한과 대안(두 번째 Passkey, TOTP), Passkey를 모두 잃었을 때의 연락 대상만 안내한다. BFF 허용 경로는 아래 9개이고
모두 쿼리를 받지 않는다(있으면 `404`). 변경 요청(`POST`·`DELETE`)은 `Origin` 일치와 `X-CSRF-Token`이 필요하며,
`/me/*` 응답의 `Set-Cookie`는 상태 코드와 무관하게 전달하지 않는다.

- `GET /me/security`
- `POST /me/passkeys/register/start`, `POST /me/passkeys/register/finish`
- `DELETE /me/passkeys/{credential_id}`: id는 `^[A-Za-z0-9_-]{8,256}$`만 통과하고, 요청 본문은 읽지도 전달하지도 않는다.
- `POST /me/recovery-codes/regenerate`: 화면에서는 부르지 않는다. 운영자 realm에서는 성공하지 않는다. 세션·`Origin`·CSRF, 최근 사용자 검증(`403 step_up_required`),
  요청 본문(`400 invalid_request`) 검사를 모두 통과한 요청도 SEC-12에 따라 `403 admin_self_recovery_forbidden`으로 거부된다.
- `POST /me/totp/enroll/start`, `/me/totp/enroll/confirm`, `/me/totp/verify`, `/me/totp/disable`

화면 쪽 불변식(`src/components/security.tsx`):

- TOTP QR은 `src/lib/qr-svg.ts`(의존성 없는 ISO/IEC 18004 인코더, 바이트 모드·오류 정정 M·버전 1~40)가
  브라우저 메모리에서 인라인 `<svg>` 경로로 그린다. 외부 QR 서비스나 이미지 요청이 없어 CSP를 바꾸지 않는다.
  `test/qr-svg.test.ts`가 버전 1~40 전체를 독립 디코더(`jsqr`, 개발 의존성)로 되읽어 검증한다.
- `otpauth_uri`·`secret_base32`는 React state에만 있고, 확인·취소·닫기 시 즉시 비운다.
  `localStorage`·`sessionStorage`에 쓰지 않는다. 클립보드 복사는 사용자가 버튼을 누를 때만 한다.
- Passkey가 1개 이하면 삭제 버튼을 비활성화하고 이유를 표시한다. 서버의 `409 last_passkey_forbidden`도 그대로 안내한다.
- `invalid_totp_code`는 `401`이어도 로그인 화면으로 보내지 않는다. `403 step_up_required`만 Passkey 재인증 안내와
  `/login` 링크를 보여준다. 그 외 `403`은 권한 오류로 표시한다.

요청 본문은 M2 브랜치의 `crates/sso-cli/src/serve/admin/me.rs`와 대조했다: `register/start`는 `{ label? }`,
`register/finish`는 `{ challenge_id, label?, credential }`(라벨은 finish에서 저장되고, 비어 있으면 필드를 뺀다),
`enroll/confirm`·`verify`는 `{ code }`, 나머지 `POST`는 `{}`.

## 화면 언어 (`src/lib/i18n`)

영어(`en`, 기본)와 한국어(`ko`)를 지원한다. 외부 의존성은 없다. 헤더와 `/login`, `/bootstrap`의 언어 선택 상자에서 바꾸면 새로고침 없이 바로 적용된다.

- 서버(`src/app/layout.tsx`)가 요청마다 언어를 정한다. 쿠키 `rustsso_console_locale`, `Accept-Language`, `en` 순서다. 첫 HTML과
  `<html lang dir>`이 이미 그 언어라서 hydration 불일치나 언어가 바뀌는 깜박임이 없다.
- 값은 허용 목록(`SUPPORTED_LOCALES`)과 정확히 같을 때만 쓴다. 그 외의 쿠키와 저장소 값은 무시하고 화면에 넣지 않는다.
  `Accept-Language`는 앞 256자 안에서 끝나는 항목만 읽고(중간에 잘린 항목은 버린다) `q` 가중치를 따른다.
- 직접 고른 언어만 저장한다. 쿠키(`SameSite=Lax`, `Path=/`, 1년, HTTPS에서는 `Secure`)와 `localStorage`의 `rustsso.console.locale.v1`에 둔다.
  쿠키만 지워졌으면 `localStorage`의 값으로 되살리는데, 이때 한 번은 화면이 뜬 뒤에 언어가 바뀐다. 둘 다 막힌 브라우저에서는 새로고침 전까지만 유지된다.
- BFF는 세션 쿠키만 전달하므로 언어 쿠키는 admin API에 가지 않는다(`test/i18n.test.ts`).
- 번역하지 않는 것: 명령, 경로, 환경 변수, 설정값, 서버가 보낸 정책 위반 문구, 복사용 코드와 AI 프롬프트(`src/lib/onboarding.ts`).

컴포넌트는 `useI18n()`의 `t(key, params)`를 쓰고, 문장 안에 링크나 코드가 들어가면 `rich(key, nodes)`를 쓴다. 자리표시자는 텍스트나 React 노드로만
들어가며 HTML로 해석하지 않는다. 오류는 문장이 아니라 오류 객체로 state에 두고 그릴 때 번역한다. 입력 검증 메시지(`TextInput`)도 키로 둔다. 그래야 언어를 바꿀 때 함께 바뀐다.

언어를 추가하는 방법:

1. `src/lib/i18n/messages/<locale>.ts`를 만든다. `ko.ts`처럼 `as const satisfies Messages`로 끝내면 빠지거나 남는 키가 컴파일 오류가 된다.
   `{자리표시자}`의 이름은 `en.ts`와 같아야 한다.
2. `index.ts`의 `REGISTRY`에 항목 하나(이름, `htmlLang`, `dir`, 카탈로그)를 넣는다. 등록하는 곳은 여기뿐이다. `Locale` 타입, `SUPPORTED_LOCALES`,
   언어 선택 상자, `Accept-Language` 판정, 카탈로그 테스트가 모두 여기서 나온다.

## 개발과 검증

환경 변수는 `.env.example` 참고. `npm ci` 후 `npm test`, `npm run lint`, `npm run typecheck`,
`npm run build`. 이미지는 저장소 루트에서 `docker build --platform linux/arm64 -t rustsso-console apps/console`
(`uid 10001`, 3000번 포트, 256 MiB / 0.25 CPU 기준).

DTO(`src/lib/types.ts`)는 `crates/sso-cli/src/serve/admin`(C0 세션, C1ab 조회)의 응답 필드와 1:1로 맞췄다.
C2 변경 응답(`NhiRevoked`, `PolicyApproval`)은 C2가 `main`에 없던 시점의 작업 명세 기준이다.
`/me/*` DTO(M2)도 M2가 `main`에 없던 시점의 작업 명세 기준이다.
