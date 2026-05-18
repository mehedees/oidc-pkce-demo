import base64
import hashlib
import secrets
import time
from typing import Any

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa

from app.config import settings


PRIVATE_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
KEY_ID = secrets.token_urlsafe(8)


def base64url_uint(value: int) -> str:
    byte_length = (value.bit_length() + 7) // 8
    raw = value.to_bytes(byte_length, "big")
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def base64url_no_padding(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def sha256_base64url(value: str) -> str:
    return base64url_no_padding(hashlib.sha256(value.encode("ascii")).digest())


def jwks() -> dict[str, list[dict[str, str]]]:
    public_numbers = PRIVATE_KEY.public_key().public_numbers()
    return {
        "keys": [
            {
                "kty": "RSA",
                "use": "sig",
                "kid": KEY_ID,
                "alg": "RS256",
                "n": base64url_uint(public_numbers.n),
                "e": base64url_uint(public_numbers.e),
            }
        ]
    }


def create_id_token(user: dict[str, str], nonce: str) -> str:
    now = int(time.time())
    claims: dict[str, Any] = {
        "iss": settings.issuer,
        "sub": user["sub"],
        "aud": settings.client_id,
        "exp": now + 3600,
        "iat": now,
        "nonce": nonce,
        "tid": settings.mock_tenant_id,
        "name": user["name"],
        "preferred_username": user["email"],
        "email": user["email"],
    }
    return jwt.encode(claims, PRIVATE_KEY, algorithm="RS256", headers={"kid": KEY_ID})
