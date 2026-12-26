#!/usr/bin/env python3
"""Agent side: trade a private_key_jwt client assertion for a rustsso access token.

    pip install cryptography
    NHI_ID=<uuid> NHI_KID=agent-1 NHI_KEY_FILE=agent.pem \
    RUSTSSO_ISSUER=https://auth.example.com/realms/ecosystem \
    NHI_AUDIENCE=api:orders NHI_SCOPE=orders:read python3 nhi_token.py

Prints the access token. The assertion follows crates/sso-oidc/src/nhi.rs: EdDSA,
`iss` = `sub` = the nhi_id, `aud` = the realm's token endpoint and nothing else, a fresh
`jti`, and an `exp` at most five minutes away. Every assertion is accepted once.

RUSTSSO_TOKEN_URL overrides where the request is sent (e.g. http://rustsso-api:8080/... on
a private network); the assertion's `aud` is always derived from RUSTSSO_ISSUER.
"""

import base64
import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import load_pem_private_key

ASSERTION_TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def client_assertion(key: Ed25519PrivateKey, kid: str, nhi_id: str, token_endpoint: str) -> str:
    now = int(time.time())
    header = {"alg": "EdDSA", "typ": "JWT", "kid": kid}
    claims = {
        "iss": nhi_id,
        "sub": nhi_id,
        "aud": token_endpoint,
        "iat": now,
        "exp": now + 60,
        "jti": str(uuid.uuid4()),
    }
    signing_input = ".".join(
        b64url(json.dumps(part, separators=(",", ":")).encode()) for part in (header, claims)
    )
    return f"{signing_input}.{b64url(key.sign(signing_input.encode()))}"


def fetch_token() -> dict:
    issuer = os.environ["RUSTSSO_ISSUER"].rstrip("/")
    token_endpoint = f"{issuer}/oauth2/token"
    with open(os.environ["NHI_KEY_FILE"], "rb") as file:
        key = load_pem_private_key(file.read(), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise SystemExit("NHI_KEY_FILE must hold an Ed25519 private key")
    form = {
        "grant_type": "client_credentials",
        "audience": os.environ["NHI_AUDIENCE"],
        "client_assertion_type": ASSERTION_TYPE,
        "client_assertion": client_assertion(
            key, os.environ["NHI_KID"], os.environ["NHI_ID"], token_endpoint
        ),
    }
    if os.environ.get("NHI_SCOPE"):
        form["scope"] = os.environ["NHI_SCOPE"]
    request = urllib.request.Request(
        os.environ.get("RUSTSSO_TOKEN_URL", token_endpoint),
        data=urllib.parse.urlencode(form).encode(),
    )
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            return json.load(response)
    except urllib.error.HTTPError as error:
        # The body is an OAuth error document; it never contains the assertion.
        raise SystemExit(f"token request refused: {error.code} {error.read().decode()}") from None


if __name__ == "__main__":
    print(fetch_token()["access_token"])
