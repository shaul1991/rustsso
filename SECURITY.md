# 보안 정책

## 취약점 신고

공개 이슈나 PR로 알리지 말고 **GitHub Private Vulnerability Reporting**을 사용한다.

- 신고: <https://github.com/shaul1991/rustsso/security/advisories/new> (저장소의 Security 탭 → Report a vulnerability)
- 넣어 주면 좋은 것: 영향받는 커밋이나 버전, 재현 절차, 영향 범위, 가능하면 최소 재현 코드
- 넣지 말 것: 실제 운영 환경의 토큰·키·개인정보. 재현에는 합성 데이터를 쓴다.

신고는 접수 확인 → 재현과 영향 평가 → 수정과 advisory 공개 순서로 처리한다. 유지보수 인력이 적어 응답 기한을 약속하지는 않는다. 수정이 배포되기 전에는 내용을 공개하지 않기를 부탁한다.

## 지원 버전

| 버전 | 보안 수정 |
| --- | --- |
| `main`, `v1.0.0-rc.*` | 지원 |
| 그 이전 커밋 | 지원하지 않음 |

`v1.0.0` 정식 릴리스 전까지는 수정이 `main`에만 들어간다.

## 보안 모델 요약

근거가 되는 코드와 자세한 설명은 [`docs/architecture.md`](docs/architecture.md)에 있다.

- **강제 RLS**: realm·테넌트 범위 테이블은 `FORCE ROW LEVEL SECURITY`다. 요청은 `sso-storage`가 연 트랜잭션에서 `app.realm_id`를 지정해야만 행을 보고, 지정하지 않으면 0행이다. 서버는 슈퍼유저나 `BYPASSRLS` 롤로 접속하면 기동하지 않고, `/readyz`가 호출마다 같은 것을 확인한다.
- **WORM 감사 로그**: `audit_events`의 UPDATE·DELETE·TRUNCATE는 소유자와 슈퍼유저를 포함한 모든 롤에서 트리거로 거부된다. 애플리케이션 롤은 9개 컬럼에만 INSERT할 수 있어 `event_id`와 `occurred_at`을 고를 수 없다.
- **사람만 승인(`SEC-24`)**: MCP 도구는 읽기와 "제안"만 한다. 승인과 실행은 도구 표면에서 닿을 수 없고, 승인은 변경의 `diff_sha256`에 묶인다. NHI이기도 한 주체의 승인은 403이며, 제안자 본인의 승인도 거부된다.
- **Fail-closed 기본값**: 머신 신원(`RUSTSSO_NHI_KEYS_DIR`), 토큰 조회(`RUSTSSO_RESOURCE_SERVERS_DIR`), admin API(`RUSTSSO_ADMIN_*` 3개)는 설정하지 않으면 꺼져 있고, 일부만 설정하면 서버가 기동하지 않는다. 인증된 호출자가 없는 경로는 401이며 추측하지 않는다.
- **키 취급**: 키와 등록 파일은 소유자만 읽을 수 있는 일반 파일(`0600`/`0400`)이어야 하고, 경로 어디에도 심볼릭 링크가 없어야 한다. 이미지에는 키·설정·접속 문자열이 없다. admin 세션 토큰은 DB에, 자원 서버 비밀값은 등록 파일에 SHA-256으로만 남는다.
- **암호 프로파일**: 서명은 EdDSA·ES256만, 백엔드는 `aws-lc-rs` 하나다. PKCE는 `S256`만 받는다. `unsafe_code`는 워크스페이스 전체에서 `forbid`다.
- **컨테이너**: uid `10001`, 읽기 전용 루트 파일시스템, 모든 capability 제거, 호스트 포트 없음. 외부에는 리버스 프록시의 경로 허용 목록만 연다([`deploy/Caddyfile.auth.example`](deploy/Caddyfile.auth.example)).

## 범위와 한계

- 리스너는 평문 HTTP다. TLS는 앞단 프록시가 끝낸다.
- 자원 서버 비밀값의 다이제스트는 솔트가 없다. 비밀값은 반드시 무작위(`openssl rand -base64 32`)여야 한다.
- RLS의 realm·테넌트 설정은 접속한 롤이 스스로 고른다. 애플리케이션 버그는 막지만, 그 롤로 임의 SQL을 실행할 수 있는 공격자는 막지 못한다. 전 테넌트 범위만 롤 멤버십에 묶여 있다.
- 외부 보안 감사를 받지 않았다.
