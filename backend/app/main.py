import secrets
from urllib.parse import quote, urlencode

from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import RedirectResponse

from .config import settings
from .oidc import (
    build_authorize_url,
    exchange_code_for_tokens,
    fetch_metadata,
    generate_code_challenge,
    generate_code_verifier,
    validate_id_token,
)
from .session_store import app_sessions, login_transactions
from .user_store import users

app = FastAPI(title="OIDC PKCE Demo Backend")

app.add_middleware(
    CORSMiddleware,
    allow_origins=[settings.frontend_base_url],
    allow_credentials=True,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["*"],
)


def failed_redirect(reason: str) -> RedirectResponse:
    safe_reason = quote(reason, safe="")
    return RedirectResponse(f"{settings.frontend_base_url}/login-failed?reason={safe_reason}", status_code=302)


@app.get("/health")
async def health() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/auth/microsoft/login")
async def microsoft_login(return_url: str | None = None) -> RedirectResponse:
    nonce = secrets.token_urlsafe(24)
    code_verifier = generate_code_verifier()
    code_challenge = generate_code_challenge(code_verifier)
    transaction = login_transactions.create(
        nonce=nonce,
        code_verifier=code_verifier,
        return_url=return_url or f"{settings.frontend_base_url}/profile",
    )
    authorize_url = build_authorize_url(transaction.state, nonce, code_challenge)
    return RedirectResponse(authorize_url, status_code=302)


@app.get("/auth/microsoft/callback")
async def microsoft_callback(code: str | None = None, state: str | None = None, error: str | None = None) -> Response:
    if error:
        return failed_redirect(error)
    if not code or not state:
        return failed_redirect("missing_code_or_state")

    transaction = login_transactions.pop_valid(state)
    if transaction is None:
        return failed_redirect("invalid_or_expired_state")

    try:
        metadata = await fetch_metadata()
        tokens = await exchange_code_for_tokens(code, transaction.code_verifier, metadata)
        claims = await validate_id_token(tokens["id_token"], transaction.nonce, metadata)
        local_user = users.get_or_create_from_microsoft_claims(claims)
        session_id = app_sessions.create(local_user)
    except Exception:
        return failed_redirect("token_validation_failed")

    response = RedirectResponse(transaction.return_url, status_code=302)
    response.set_cookie(
        settings.app_session_cookie_name,
        session_id,
        httponly=True,
        secure=False,
        samesite="lax",
        path="/",
    )
    return response


@app.get("/me")
async def me(request: Request) -> dict[str, object]:
    session_id = request.cookies.get(settings.app_session_cookie_name)
    user = app_sessions.get(session_id)
    if not user:
        raise HTTPException(status_code=401, detail="not_authenticated")
    return {
        "id": user["id"],
        "name": user["name"],
        "email": user["email"],
        "roles": user["roles"],
    }


@app.post("/auth/logout")
async def logout(request: Request, response: Response) -> dict[str, str]:
    session_id = request.cookies.get(settings.app_session_cookie_name)
    app_sessions.delete(session_id)
    response.delete_cookie(settings.app_session_cookie_name, path="/")
    logout_query = urlencode({"post_logout_redirect_uri": f"{settings.frontend_base_url}/login"})
    return {"logout_url": f"{settings.mock_entra_public_base_url}/oauth2/v2.0/logout?{logout_query}"}
