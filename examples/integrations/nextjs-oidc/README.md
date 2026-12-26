# Next.js: rustsso OIDC 로그인(인가 코드 + PKCE)

Next.js App Router 앱을 rustsso의 public 클라이언트로 붙이는 안내다.

> **먼저 알아야 할 한계.** 커밋 `97f768e`의 `rustsso serve`는 `/oauth2/authorize`에 로그인한 사용자를 넘겨 줄 호스트 계층을 싣지 않는다. 그 계층이 없으면 인가 요청은 `login_required` 오류로 돌아온다. 아래의 프로토콜 계약은 `crates/sso-oidc`의 코드와 적합성 테스트(`tests/conformance`, 합성 세션을 주입하는 호스트 사용)에서 가져온 것이고, **예제 코드는 실제 로그인 화면이 있는 서버를 상대로 실행해 보지 않았다.** 호스트 계층을 직접 붙인 배포에서 쓰는 출발점으로 읽기 바란다.

## rustsso가 요구하는 것

| 항목 | 값 |
| --- | --- |
| 클라이언트 종류 | public. 클라이언트 시크릿이 없다(`token_endpoint_auth_methods_supported`의 `none`) |
| 등급 | `tier: first_party`만 `authorize`를 통과한다 |
| 흐름 | `response_type=code`만. implicit·hybrid 없음 |
| PKCE | 필수, `S256`만. `plain`이나 누락은 거부 |
| `redirect_uri` | 등록값과 정확히 일치. `https://`(루프백만 `http://`), 와일드카드 불가 |
| `scope` | 비어 있지 않고 앱의 `allowed_scopes` 이내 |
| 응답 | `code`, `state`, `iss`(RFC 9207) 쿼리 파라미터 |
| ID 토큰 서명 | `EdDSA` 또는 `ES256`. `at_hash`·`c_hash` 없음 |
| refresh token | 회전한다. 옛 토큰을 다시 쓰면 패밀리 전체가 회수된다 |
| access token | 최대 900초, `aud`는 앱의 `oidc.audience` 하나 |

앱 등록은 설정 번들의 `apps/<id>.yaml`이다. 아래는 `oidc` 블록만 보인 것이다. `region_policy`, `auth_methods` 등 나머지 필드는 `examples/config/apps/miniapp-commerce.yaml`과 `rustsso schema`의 출력을 따르고 `rustsso check`로 확인한다.

```yaml
app_id: web-portal
realm: ecosystem
tier: first_party
oidc:
  pkce_required: true
  pkce_method: S256
  audience: "api:web-portal"
  access_token_ttl_sec: 300
  refresh_token_rotation: true
  redirect_uris: ["https://portal.example.com/auth/callback"]
  allowed_scopes: ["openid", "portal:profile:read"]
```

## 환경 변수

```sh
RUSTSSO_ISSUER=https://auth.example.com/realms/ecosystem
RUSTSSO_CLIENT_ID=web-portal
APP_ORIGIN=https://portal.example.com
```

## 로그인 시작: `app/auth/login/route.ts`

```ts
import { cookies } from "next/headers";
import { NextResponse } from "next/server";

const b64url = (bytes: Uint8Array) => Buffer.from(bytes).toString("base64url");
const random = () => b64url(crypto.getRandomValues(new Uint8Array(32)));

export async function GET() {
  const issuer = process.env.RUSTSSO_ISSUER!;
  const verifier = random(), state = random(), nonce = random();
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier));

  const url = new URL(`${issuer}/oauth2/authorize`);
  url.search = new URLSearchParams({
    response_type: "code",
    client_id: process.env.RUSTSSO_CLIENT_ID!,
    redirect_uri: `${process.env.APP_ORIGIN}/auth/callback`,
    scope: "openid portal:profile:read",
    code_challenge: b64url(new Uint8Array(digest)),
    code_challenge_method: "S256",
    state,
    nonce,
  }).toString();

  // The verifier never reaches browser JavaScript: an HttpOnly cookie scoped to the callback.
  (await cookies()).set("oidc_tx", JSON.stringify({ verifier, state, nonce }), {
    httpOnly: true, secure: true, sameSite: "lax", path: "/auth/callback", maxAge: 600,
  });
  return NextResponse.redirect(url);
}
```

## 콜백: `app/auth/callback/route.ts`

```ts
import { createRemoteJWKSet, jwtVerify } from "jose";
import { cookies } from "next/headers";
import { NextResponse, type NextRequest } from "next/server";

const issuer = process.env.RUSTSSO_ISSUER!;
const jwks = createRemoteJWKSet(new URL(`${issuer}/.well-known/jwks.json`));

export async function GET(req: NextRequest) {
  const jar = await cookies();
  const tx = JSON.parse(jar.get("oidc_tx")?.value ?? "null");
  jar.delete("oidc_tx");
  const query = req.nextUrl.searchParams;
  // state binds the answer to this browser; iss to this provider (RFC 9207).
  if (!tx || query.get("state") !== tx.state || query.get("iss") !== issuer || !query.get("code")) {
    return new NextResponse("sign-in failed", { status: 400 });
  }

  const response = await fetch(`${issuer}/oauth2/token`, {
    method: "POST",
    body: new URLSearchParams({
      grant_type: "authorization_code",
      code: query.get("code")!,
      redirect_uri: `${process.env.APP_ORIGIN}/auth/callback`,
      code_verifier: tx.verifier,
      client_id: process.env.RUSTSSO_CLIENT_ID!,
    }),
    cache: "no-store",
  });
  if (!response.ok) return new NextResponse("sign-in failed", { status: 400 });
  const tokens = await response.json();

  const { payload } = await jwtVerify(tokens.id_token, jwks, {
    issuer,
    audience: process.env.RUSTSSO_CLIENT_ID,
    algorithms: ["EdDSA", "ES256"],
  });
  if (payload.nonce !== tx.nonce) return new NextResponse("sign-in failed", { status: 400 });

  // Create your own session here (payload.sub) and keep tokens.refresh_token server-side.
  return NextResponse.redirect(new URL("/", process.env.APP_ORIGIN));
}
```

## 그 뒤에 지킬 것

- **토큰은 서버에 둔다.** access·refresh token을 브라우저 JavaScript가 읽을 수 있는 곳(localStorage, 일반 쿠키)에 두지 않는다. 앱 세션은 `HttpOnly`·`Secure` 쿠키로 따로 만든다.
- **refresh는 직렬화한다.** `grant_type=refresh_token`에는 `refresh_token`과 `client_id`를 보낸다. 응답의 새 refresh token으로 반드시 교체한다. 같은 토큰으로 두 요청이 동시에 나가면 재사용으로 판정되어 세션 전체가 끊긴다.
- **로그아웃.** `POST /oauth2/revoke`(`token`, `client_id`)는 refresh token 패밀리와 그 access token을 끝낸다. 앱이 `backchannel_logout_uri`를 등록했다면 `typ: logout+jwt`인 Logout Token을 받아 ID 토큰과 같은 키로 검증하고(`nonce`가 없어야 한다) 해당 세션을 지운다.
- **API 호출.** access token의 `aud`는 이 앱의 audience 하나다. 다른 API를 부르려면 토큰 교환(RFC 8693)으로 그 API용 토큰을 받는다. 대상은 `oidc.token_exchange.allowed_target_audiences`에 있어야 한다.
- **API 쪽 검증**은 [`../fastapi-nhi`](../fastapi-nhi/README.md)의 조회 방식과 같다. 사람의 토큰에는 `nhi_kind`가 없다.
- **RS256을 가정한 라이브러리 설정**이 있으면 고친다. rustsso는 RS256·HS256을 발급하지 않는다.
