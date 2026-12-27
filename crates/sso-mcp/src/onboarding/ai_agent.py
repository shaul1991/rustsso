"""Sign a person in on this machine and get a token to act for them.

pip install "pyjwt[crypto]"
"""

import base64
import hashlib
import http.server
import json
import os
import secrets
import socket
import urllib.parse
import urllib.request
import webbrowser

import jwt

ISSUER = os.environ["OIDC_ISSUER"]
CLIENT_ID = os.environ["OIDC_CLIENT_ID"]
REDIRECT_URI = os.environ["OIDC_REDIRECT_URI"]  # must equal the registered URI, port included
SCOPE = __SCOPE__


def wait_for_callback() -> dict:
    target = urllib.parse.urlsplit(REDIRECT_URI)
    answer = {}

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            url = urllib.parse.urlsplit(self.path)
            found = url.path == (target.path or "/")
            if found:
                answer.update(urllib.parse.parse_qsl(url.query))
            self.send_response(200 if found else 404)
            self.end_headers()
            self.wfile.write(b"You can close this window." if found else b"")

        def log_message(self, *args):
            pass  # the request line holds the code

    class Server(http.server.HTTPServer):
        address_family = socket.AF_INET6 if ":" in target.hostname else socket.AF_INET

    with Server((target.hostname, target.port or 80), Handler) as server:
        while not answer:
            server.handle_request()
    return answer


def sign_in() -> dict:
    verifier, state, nonce = (secrets.token_urlsafe(32) for _ in range(3))
    digest = hashlib.sha256(verifier.encode()).digest()
    query = urllib.parse.urlencode({
        "response_type": "code",
        "client_id": CLIENT_ID,
        "redirect_uri": REDIRECT_URI,
        "scope": SCOPE,
        "code_challenge": base64.urlsafe_b64encode(digest).rstrip(b"=").decode(),
        "code_challenge_method": "S256",
        "state": state,
        "nonce": nonce,
    })
    webbrowser.open(f"{ISSUER}/oauth2/authorize?{query}")
    answer = wait_for_callback()
    if answer.get("state") != state or answer.get("iss") != ISSUER or "code" not in answer:
        raise PermissionError("sign-in failed")
    form = urllib.parse.urlencode({
        "grant_type": "authorization_code",
        "code": answer["code"],
        "redirect_uri": REDIRECT_URI,
        "code_verifier": verifier,
        "client_id": CLIENT_ID,
    })
    with urllib.request.urlopen(f"{ISSUER}/oauth2/token", form.encode(), timeout=10) as response:
        tokens = json.load(response)
    keys = jwt.PyJWKClient(f"{ISSUER}/.well-known/jwks.json")
    claims = jwt.decode(
        tokens["id_token"],
        keys.get_signing_key_from_jwt(tokens["id_token"]).key,
        algorithms=["EdDSA", "ES256"],
        audience=CLIENT_ID,
        issuer=ISSUER,
    )
    if claims.get("nonce") != nonce:
        raise PermissionError("sign-in failed")
    # Hold the tokens in the tool runtime. Never put them in a prompt or a log.
    return tokens
