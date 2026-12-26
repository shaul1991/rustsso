"""Resource-server side: accept a rustsso access token only if introspection says it is live.

The core (`introspect`, `verify`) needs the standard library only. `require_scope` is the
FastAPI dependency built on it; FastAPI is imported only when that is used.

Environment:
    RUSTSSO_INTROSPECTION_URL   https://auth.example.com/realms/ecosystem/oauth2/introspect
    RUSTSSO_RESOURCE_SECRET     the secret whose SHA-256 is in resource-servers.json
    RUSTSSO_EXPECTED_ISSUER     https://auth.example.com/realms/ecosystem
    RUSTSSO_EXPECTED_AUDIENCE   api:orders

Why introspection and not only a local JWT check: revocation of a machine identity, its
expiry and its owner going inactive take effect at once in the introspection answer, while a
signature stays valid until `exp`. The answer is not cached here for the same reason.

    python3 verify.py <access-token>     # prints the verified claims, or exits 1
"""

import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field

# Longest token sent upstream. rustsso access tokens are compact JWTs well below this.
MAX_TOKEN_CHARS = 4096


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Refuses every 3xx. urllib would otherwise repeat the request, `Authorization` header
    and all, at whatever `Location` names: the resource secret would go to another host."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None  # urllib then raises HTTPError for the 3xx itself


# No redirects, and no proxy taken from the environment: the secret goes to the
# configured introspection endpoint and nowhere else.
_OPENER = urllib.request.build_opener(_NoRedirect, urllib.request.ProxyHandler({}))


class Rejected(Exception):
    """The token must not be accepted. The message is safe to log; it holds no token."""


class Unavailable(Exception):
    """The answer could not be obtained. Fail closed: treat the request as unauthorized."""


@dataclass(frozen=True)
class Caller:
    sub: str
    client_id: str
    scopes: frozenset[str]
    nhi_kind: str | None  # m2m_client, workload_oidc or ai_agent; None for a person's token
    act: dict | None  # RFC 8693 actor chain, current actor outermost
    read_only: bool  # imp_ro: an operator's read-only impersonation
    claims: dict = field(repr=False, default_factory=dict)

    @property
    def delegated(self) -> bool:
        return self.act is not None or self.read_only


def introspect(token: str) -> dict:
    """RFC 7662 request, authenticated with `Authorization: Bearer <resource secret>`."""
    request = urllib.request.Request(
        os.environ["RUSTSSO_INTROSPECTION_URL"],
        data=urllib.parse.urlencode({"token": token}).encode(),
        headers={"Authorization": f"Bearer {os.environ['RUSTSSO_RESOURCE_SECRET']}"},
    )
    try:
        with _OPENER.open(request, timeout=5) as response:
            answer = json.load(response)
    except (urllib.error.URLError, TimeoutError, ValueError) as error:
        # Includes 401 (this resource server's own secret is wrong or not registered) and
        # any 3xx, which is never followed.
        raise Unavailable(type(error).__name__) from None
    if not isinstance(answer, dict):
        raise Unavailable("unexpected introspection answer")
    return answer


def verify(token: str, required_scope: str | None = None, *, write: bool = False) -> Caller:
    """The caller behind `token`, or `Rejected`.

    `write=True` refuses delegated tokens (`act`, `imp_ro`): rustsso marks them so that a
    resource server can keep agents acting for a user, and impersonating operators, away
    from changes. Relax that per route only where a delegated write is intended.
    """
    if not token or len(token) > MAX_TOKEN_CHARS:
        raise Rejected("malformed token")
    answer = introspect(token)
    # rustsso answers {"active": false} for every token this resource server does not own:
    # expired, revoked, of another audience or realm, or simply unknown.
    if answer.get("active") is not True:
        raise Rejected("inactive token")
    if answer.get("token_type") != "Bearer":
        raise Rejected("not an access token")
    if answer.get("iss") != os.environ["RUSTSSO_EXPECTED_ISSUER"]:
        raise Rejected("unexpected issuer")
    if answer.get("aud") != os.environ["RUSTSSO_EXPECTED_AUDIENCE"]:
        raise Rejected("unexpected audience")
    scopes = frozenset(str(answer.get("scope", "")).split())
    if required_scope is not None and required_scope not in scopes:
        raise Rejected("missing scope")
    caller = Caller(
        sub=str(answer["sub"]),
        client_id=str(answer["client_id"]),
        scopes=scopes,
        nhi_kind=answer.get("nhi_kind"),
        act=answer.get("act"),
        read_only=answer.get("imp_ro") is True,
        claims=answer,
    )
    if write and caller.delegated:
        raise Rejected("delegated tokens are read-only here")
    return caller


def require_scope(scope: str, *, write: bool = False):
    """FastAPI dependency: `caller: Caller = Depends(require_scope("orders:read"))`."""
    from fastapi import Header, HTTPException

    def dependency(authorization: str = Header(default="")) -> Caller:
        scheme, _, token = authorization.partition(" ")
        challenge = {"WWW-Authenticate": "Bearer"}
        if scheme.lower() != "bearer":
            raise HTTPException(401, "bearer token required", headers=challenge)
        try:
            return verify(token.strip(), scope, write=write)
        except Rejected as reason:
            status = 403 if str(reason) in ("missing scope", "delegated tokens are read-only here") else 401
            raise HTTPException(status, str(reason), headers=challenge) from None
        except Unavailable:
            raise HTTPException(503, "authorization is unavailable") from None

    return dependency


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: verify.py <access-token>")
    try:
        print(json.dumps(verify(sys.argv[1]).claims, indent=2))
    except (Rejected, Unavailable) as reason:
        sys.exit(f"rejected: {reason}")
