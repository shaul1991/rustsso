# 기여 안내

버그 수정, 테스트, 문서 개선을 환영한다. 보안 문제는 이슈가 아니라 [`SECURITY.md`](SECURITY.md)의 절차로 알린다.

## 준비물

| 도구 | 버전 | 용도 |
| --- | --- | --- |
| Rust | 1.99 이상(edition 2024), `rustfmt`·`clippy` 포함 | 워크스페이스 |
| C 빌드 도구 | `build-essential`, `cmake` 상당 | `aws-lc-sys` 컴파일 |
| PostgreSQL | 16 | 통합 테스트 |
| `cargo-deny` | 최신 | 라이선스·권고·출처 검사 |
| Node.js | 22 이상 | `apps/console`, `apps/account` |
| Docker | buildx 포함 | 이미지 빌드, 로컬 스택 |

## 테스트용 PostgreSQL 16

통합 테스트는 데이터베이스와 롤을 만들고 지운다. **일회용 서버만** 가리켜야 하며, 공유 서버나 운영 DB를 써서는 안 된다. CI와 같은 구성은 다음과 같다.

```sh
docker run -d --name rustsso-test-pg -p 127.0.0.1:5432:5432 \
    -e POSTGRES_USER=rustsso -e POSTGRES_PASSWORD=rustsso_test_pw -e POSTGRES_DB=rustsso_test \
    postgres:16
export DATABASE_URL=postgres://rustsso:rustsso_test_pw@127.0.0.1:5432/rustsso_test
```

## PR 전에 통과해야 하는 것

CI(`.github/workflows/ci.yml`)가 실행하는 명령 그대로다.

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --no-fail-fast
cargo deny check all
```

프로토콜이나 저장소 계층을 건드렸다면 릴리스 게이트도 실행한다([`tests/conformance/README.md`](tests/conformance/README.md)).

```sh
cargo test -p sso-cli --test release conformance::
cargo test -p sso-cli --test release adversarial::
cargo run -p sso-cli --bin rustsso -- verify --all --allow-ephemeral-ddl
```

`apps/console`이나 `apps/account`를 바꿨다면 바꾼 앱의 디렉터리에서 각각 실행한다. 두 앱의 스크립트 이름은 같다.

```sh
npm ci
npm test && npm run lint && npm run typecheck && npm run build
```

## 코드 규칙

- 린트는 루트 `Cargo.toml`의 `[workspace.lints]`에서만 정한다. 크레이트는 `[lints] workspace = true`만 둔다. 예외가 꼭 필요하면 기존 코드처럼 이유를 적은 `#[expect(..., reason = "...")]`를 쓴다.
- 외부 의존성 버전은 루트 `[workspace.dependencies]`에만 적는다. `chrono`는 `Cargo.lock`에 들어오면 안 되고(`time`을 쓴다), 암호 백엔드는 `aws-lc-rs` 하나다.
- `unsafe`는 금지다(`unsafe_code = "forbid"`).
- 오류 메시지·`Debug` 출력·로그에 토큰, 키, 접속 문자열, 요청 본문을 넣지 않는다.
- 새 기능은 꺼진 상태가 기본이어야 하고, 설정이 일부만 있으면 기동을 거부해야 한다.
- 테이블이나 권한을 더하는 마이그레이션은 `deploy/apply-migrations.sh`의 검증 쿼리도 함께 고친다. 마이그레이션은 전진만 하며 적용된 파일은 수정하지 않는다.
- 동작이 바뀌면 같은 PR에서 문서와 [`CHANGELOG.md`](CHANGELOG.md)를 고친다. 문서에 적는 명령·경로·환경 변수는 코드에 실제로 있는 것만 쓴다.

## 커밋과 PR

- 한 PR은 한 가지 변경만 담는다. 제목은 무엇이 바뀌는지 한 줄로 쓴다.
- 커밋에 비밀값, 개인 이메일, 로컬 절대 경로, 내부 호스트 이름을 넣지 않는다. 예시는 `auth.example.com` 같은 예약 도메인과 합성 데이터를 쓴다. 커밋 작성자 이메일은 GitHub `noreply` 주소를 권장한다.
- `.env`, `deploy/.env.auth`, 키 파일은 커밋하지 않는다(`.gitignore`에 있다).
- PR 설명에는 무엇을 왜 바꿨는지, 어떻게 검증했는지(실행한 명령과 결과), 남은 한계를 적는다.
- 기여한 코드는 저장소와 같은 [Apache-2.0](LICENSE)으로 배포된다.
