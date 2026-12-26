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
- CSP는 `default-src 'self'`이고 외부 이미지·연결 출처가 없다. 문서 응답은 `src/proxy.ts`의 요청별 nonce CSP를 받는다.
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
