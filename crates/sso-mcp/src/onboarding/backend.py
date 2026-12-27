"""Accept an access token only if introspection says it is live. Standard library only."""

import json
import os
import urllib.parse
import urllib.request

ISSUER = os.environ["OIDC_ISSUER"]
AUDIENCE = __AUDIENCE__


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect would carry the resource server credential to another host."""

    def redirect_request(self, *args):
        return None


_OPENER = urllib.request.build_opener(_NoRedirect, urllib.request.ProxyHandler({}))


def verify(token: str, required_scope: str) -> dict:
    """The claims of the caller. Any exception means: refuse the request."""
    # The credential a person registered for this API in resource-servers.json. It is not an
    # OAuth client secret, and it comes from your secret store.
    credential = os.environ["RUSTSSO_RESOURCE_SECRET"]
    request = urllib.request.Request(
        f"{ISSUER}/oauth2/introspect",
        data=urllib.parse.urlencode({"token": token}).encode(),
        headers={"Authorization": f"Bearer {credential}"},
    )
    with _OPENER.open(request, timeout=5) as response:
        claims = json.load(response)
    if (
        claims.get("active") is not True
        or claims.get("token_type") != "Bearer"
        or claims.get("iss") != ISSUER
        or claims.get("aud") != AUDIENCE
    ):
        raise PermissionError("invalid token")
    if required_scope not in claims.get("scope", "").split():
        raise PermissionError("missing scope")
    # `act` or `imp_ro`: somebody else acts for the subject. Decide per route if that may write.
    return claims
