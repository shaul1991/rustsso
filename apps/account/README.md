# rustsso account portal (`apps/account`)

최종 사용자용 호스티드 인증(`/login`, `/signup`, `/mfa`, `/consent`)과 셀프서비스 계정 포털(`/account/security`)이다.
Next.js 16 App Router standalone 빌드이며 `apps/console`과 코드·쿠키·환경 변수를 공유하지 않는다. 브라우저는 같은 출처의
BFF(`/api/bff/*`)만 호출하고, BFF는 허용 목록의 21개 경로만 `RUSTSSO_PORTAL_INTERNAL_URL` + `/auth/v1/...` 또는
`/account/v1/...`로 전달한다.

## 보안 불변식

- 허용 목록(`src/lib/bff.ts`의 `ROUTES`) 밖의 경로, `..`, 디코딩된 `%2f`, 형식이 틀린 realm slug(최대 63자)·consent id(1~128자)·
  credential id(1~256자)·UUID는 `404`, 허용되지 않은 메서드는 `405`, 쿼리 파라미터가 있거나 `DELETE`에 본문이 있으면 `400`이다.
- `RUSTSSO_PORTAL_INTERNAL_URL`이 없거나 경로·쿼리·fragment·userinfo·http(s) 외 스킴을 포함하면 `503`으로 닫힌다.
- upstream으로 보내는 쿠키는 `rustsso_user` 하나뿐이고, 공개 경로(`/auth/v1/realms/*`)에는 그것도 보내지 않는다. `Set-Cookie`는
  `/signup/finish`, `/login/passkey/finish`, `/mfa/verify`, `/logout`의 2xx 응답에서 `rustsso_user`만 돌려준다. 앞의 세 경로에만 정제한
  `User-Agent`(출력 가능 ASCII, 256자)를 전달한다.
- `POST`·`DELETE`는 `Sec-Fetch-Site`가 있으면 `same-origin`이어야 하고, `POST`는 `application/json`만 받는다. upstream에는 항상 `Origin`을
  보낸다: `ACCOUNT_ALLOWED_ORIGIN`이 있으면 정확 일치를 요구해 그 값을, 없으면 요청의 `Origin`이 요청 `Host`와 같은 호스트일 때 그 값을 쓴다.
  CSRF 토큰은 메모리에만 두고 `X-CSRF-Token`으로 보낸다.
- 요청 본문 64 KiB(`413`, API와 같은 한도), upstream 응답 1 MiB(`502`), upstream 제한 10초(`504`). 오류를 포함한 모든 BFF 응답과 문서 응답이
  `Cache-Control: no-store`다.
- 클라이언트 주소는 기본으로 upstream에 보내지 않는다. `ACCOUNT_FORWARD_CLIENT_IP`가 정확히 `true`이고 받은 `X-Forwarded-For`가 1,024자
  이하이며 쉼표로 나눈 모든 항목이 IPv4나 IPv6 주소일 때만 전달한다. 빈 항목, 포트, 이름, zone이 하나라도 있으면 헤더 전체를 버린다.
  `[IPv6]`는 대괄호를 벗기고 항목 사이를 `, `로 맞춰 보낸다. 앞단 프록시가 `X-Forwarded-For`를 덮어쓰거나 덧붙이고, 앱에 그 프록시로만
  닿을 수 있을 때만 켠다. 그렇지 않으면 클라이언트가 주소를 위조할 수 있다. API의 `trusted_proxies`에는 BFF의 주소를 넣는다. 꺼져 있거나
  형식이 틀리면 API의 요청 제한은 BFF 주소로 센다. `Forwarded`, `CF-Connecting-IP`, `X-Real-IP`는 어느 경우에도 전달하지 않는다.
- upstream의 `Retry-After`는 0 이상 18446744073709551615(`u64` 최댓값) 이하의 10진 정수(초)일 때만 돌려준다.
- 정적 보안 헤더(`nosniff`, `X-Frame-Options`, `Referrer-Policy`, HSTS, COOP·CORP `same-origin`, `Permissions-Policy`)는
  `next.config.ts`가 모든 응답에 붙인다. `Permissions-Policy`는 Passkey만 같은 출처에 허용한다.
  정적 CSP는 `default-src 'none'`이고, 문서 응답에서는 `src/proxy.ts`의 요청별 nonce CSP(`default-src 'self'`, 외부 출처 없음)가 이를 대신한다.
- COOP 때문에 다른 origin이 팝업으로 연 로그인은 이 포털 화면을 거치면 `window.opener`가 끊긴다. 로그인은 전체 페이지 이동으로 연다.
- TOTP QR은 `qrcode`(MIT)로 행렬만 계산해 인라인 `<svg>`로 그린다(`src/lib/qr-svg.ts`). TOTP 비밀값과 복구 코드는 다이얼로그가
  열려 있는 동안의 React state에만 있고, URL·이미지 요청·`localStorage`/`sessionStorage`에 실리지 않는다.
- `next` 파라미터는 같은 출처 경로만 따른다(`safeNext`). 외부 URL, `//host`, 역슬래시, 제어 문자는 `/account/security`로 대체한다.

## 개발과 검증

환경 변수는 `.env.example` 참고. `npm ci` 후 `npm test`, `npm run lint`, `npm run typecheck`, `npm run build`.
이미지는 `docker build --platform linux/arm64 -t rustsso-account apps/account`(`uid 10001`, 3000번 포트).

## API 계약

경로·요청 본문·응답 필드·오류 코드는 V1-E-api(`crates/sso-cli/src/portal/{mod,auth,session,account}.rs`, PR #39 `f6929ab8` 기준)와
1:1로 맞췄다. DTO는 `src/lib/types.ts`, 오류 코드 표는 `src/lib/api.ts`의 `MESSAGES`다.

- `/mfa`와 `/consent`는 전체 페이지 이동 뒤에 열리므로 CSRF 토큰을 다시 받는다. `/mfa`는 `GET /account/v1/session`의
  `403 {error: "mfa_required", csrf_token, available_mfa}`에서, `/consent`는 `GET /auth/v1/consent/{id}` 응답의 `csrf_token`에서 얻는다.
- `external_idps[]`는 `{slug, display_name, protocol, start_url}`다. `start_url`이 `null`이거나 같은 출처 경로·https URL이 아닌 IdP는
  버튼을 만들지 않는다.
- 파라미터 없는 `POST`는 항상 `{}`를 보내고 `DELETE`는 본문을 보내지 않는다(API는 그 외를 `400 invalid_request`로 거절한다).
- API에 아직 없어 선택 필드로만 읽는 것: `passkeys[].backup_eligible`·`backup_state`, `external_accounts[].email`·`display_name`.
