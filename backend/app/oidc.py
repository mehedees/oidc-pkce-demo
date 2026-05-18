import base64
import hashlib
import json
import secrets
from typing import Any
from urllib.parse import urlencode

import httpx
import jwt

from .config import settings


def base64url_no_padding(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def generate_code_verifier() -> str:
    # code_verifier is a high-entropy secret kept only by the backend per login attempt.
    return base64url_no_padding(secrets.token_bytes(32))


def generate_code_challenge(code_verifier: str) -> str:
    # code_challenge is sent in the authorize request; the verifier is sent only to the token endpoint.
    digest = hashlib.sha256(code_verifier.encode("ascii")).digest()
    return base64url_no_padding(digest)


def build_authorize_url(state: str, nonce: str, code_challenge: str) -> str:
    query = urlencode(
        {
            "client_id": settings.microsoft_client_id,
            "response_type": "code",
            "redirect_uri": settings.redirect_uri,
            "response_mode": "query",
            "scope": "openid profile email",
            "state": state,
            "nonce": nonce,
            "code_challenge": code_challenge,
            "code_challenge_method": "S256",
        }
    )
    return f"{settings.mock_entra_public_base_url}/oauth2/v2.0/authorize?{query}"


def _internalize_provider_url(url: str) -> str:
    return url.replace(settings.mock_entra_public_base_url, settings.mock_entra_internal_base_url, 1)


async def fetch_metadata() -> dict[str, Any]:
    async with httpx.AsyncClient(timeout=10) as client:
        response = await client.get(f"{settings.mock_entra_internal_base_url}/.well-known/openid-configuration")
        response.raise_for_status()
        return response.json()


async def exchange_code_for_tokens(code: str, code_verifier: str, metadata: dict[str, Any]) -> dict[str, Any]:
    token_endpoint = _internalize_provider_url(metadata["token_endpoint"])
    async with httpx.AsyncClient(timeout=10) as client:
        response = await client.post(
            token_endpoint,
            data={
                "client_id": settings.microsoft_client_id,
                "client_secret": settings.microsoft_client_secret,
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": settings.redirect_uri,
                "code_verifier": code_verifier,
            },
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        response.raise_for_status()
        return response.json()


async def validate_id_token(id_token: str, nonce: str, metadata: dict[str, Any]) -> dict[str, Any]:
    jwks_uri = _internalize_provider_url(metadata["jwks_uri"])
    async with httpx.AsyncClient(timeout=10) as client:
        jwks_response = await client.get(jwks_uri)
        jwks_response.raise_for_status()
        jwks = jwks_response.json()

    token_header = jwt.get_unverified_header(id_token)
    jwk = next((key for key in jwks["keys"] if key["kid"] == token_header["kid"]), None)
    if jwk is None:
        raise ValueError("signing_key_not_found")
    signing_key = jwt.algorithms.RSAAlgorithm.from_jwk(json.dumps(jwk))

    # The backend validates the ID token before trusting identity claims.
    claims = jwt.decode(
        id_token,
        signing_key,
        algorithms=["RS256"],
        audience=settings.microsoft_client_id,
        issuer=settings.issuer,
        options={"require": ["exp", "iat", "iss", "aud", "sub", "nonce"]},
    )

    # nonce binds this ID token to the original browser login attempt and prevents replay.
    if claims.get("nonce") != nonce:
        raise ValueError("invalid_nonce")
    if claims.get("tid") != settings.microsoft_tenant_id:
        raise ValueError("invalid_tenant")
    return claims
