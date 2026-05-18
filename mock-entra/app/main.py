import time
from urllib.parse import urlencode

from fastapi import Cookie, FastAPI, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates

from app.config import settings
from app.crypto import create_id_token, jwks, sha256_base64url
from app.stores import DEMO_USER, auth_codes, idp_sessions

app = FastAPI(title="Mock Microsoft Entra ID")
templates = Jinja2Templates(directory="app/templates")


def metadata() -> dict[str, object]:
    return {
        "issuer": settings.issuer,
        "authorization_endpoint": f"{settings.mock_entra_public_base_url}/oauth2/v2.0/authorize",
        "token_endpoint": f"{settings.mock_entra_public_base_url}/oauth2/v2.0/token",
        "jwks_uri": f"{settings.mock_entra_public_base_url}/discovery/v2.0/keys",
        "end_session_endpoint": f"{settings.mock_entra_public_base_url}/oauth2/v2.0/logout",
        "response_types_supported": ["code"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["RS256"],
        "scopes_supported": ["openid", "profile", "email"],
        "token_endpoint_auth_methods_supported": ["client_secret_post"],
    }


def validate_authorize_params(params: dict[str, str]) -> str | None:
    required = ["client_id", "response_type", "redirect_uri", "scope", "state", "nonce", "code_challenge", "code_challenge_method"]
    for name in required:
        if not params.get(name):
            return f"missing_{name}"
    if params["client_id"] != settings.client_id:
        return "invalid_client_id"
    if params["response_type"] != "code":
        return "unsupported_response_type"
    if params["redirect_uri"] != settings.redirect_uri:
        return "invalid_redirect_uri"
    if "openid" not in params["scope"].split():
        return "missing_openid_scope"
    if params["code_challenge_method"] != "S256":
        return "unsupported_code_challenge_method"
    return None


@app.get("/.well-known/openid-configuration")
async def openid_configuration() -> dict[str, object]:
    return metadata()


@app.get("/discovery/v2.0/keys")
async def keys() -> dict[str, object]:
    return jwks()


@app.get("/oauth2/v2.0/authorize")
async def authorize(request: Request, mock_idp_session: str | None = Cookie(default=None)) -> RedirectResponse:
    params = {key: value for key, value in request.query_params.items()}
    error = validate_authorize_params(params)
    if error:
        redirect_uri = params.get("redirect_uri", settings.redirect_uri)
        query = urlencode({"error": error, "state": params.get("state", "")})
        return RedirectResponse(f"{redirect_uri}?{query}", status_code=302)

    user = idp_sessions.get(mock_idp_session)
    if not user:
        login_query = urlencode({"return_to": str(request.url)})
        return RedirectResponse(f"{settings.mock_entra_public_base_url}/login?{login_query}", status_code=302)

    auth_code = auth_codes.create(params, user)
    callback_query = urlencode({"code": auth_code.code, "state": params["state"]})
    return RedirectResponse(f"{params['redirect_uri']}?{callback_query}", status_code=302)


@app.get("/login", response_class=HTMLResponse)
async def login_form(request: Request, return_to: str | None = None) -> HTMLResponse:
    return templates.TemplateResponse(
        "login.html",
        {"request": request, "return_to": return_to or f"{settings.mock_entra_public_base_url}/oauth2/v2.0/authorize", "error": None},
    )


@app.post("/login", response_class=HTMLResponse)
async def login(
    request: Request,
    username: str = Form(...),
    password: str = Form(...),
    return_to: str = Form(...),
):
    if username != "alice@example.com" or password != "password123":
        return templates.TemplateResponse(
            "login.html",
            {"request": request, "return_to": return_to, "error": "Invalid username or password."},
            status_code=401,
        )

    session_id = idp_sessions.create(DEMO_USER)
    response = RedirectResponse(return_to, status_code=302)
    response.set_cookie("mock_idp_session", session_id, httponly=True, secure=False, samesite="lax", path="/")
    return response


@app.post("/oauth2/v2.0/token")
async def token(
    client_id: str = Form(...),
    client_secret: str = Form(...),
    grant_type: str = Form(...),
    code: str = Form(...),
    redirect_uri: str = Form(...),
    code_verifier: str = Form(...),
) -> dict[str, object]:
    if client_id != settings.client_id or client_secret != settings.client_secret:
        raise HTTPException(status_code=401, detail="invalid_client")
    if grant_type != "authorization_code":
        raise HTTPException(status_code=400, detail="unsupported_grant_type")

    auth_code = auth_codes.get(code)
    if not auth_code:
        raise HTTPException(status_code=400, detail="invalid_grant")
    if auth_code.used:
        raise HTTPException(status_code=400, detail="code_already_used")
    if auth_code.expires_at < time.time():
        raise HTTPException(status_code=400, detail="code_expired")
    if auth_code.client_id != client_id or auth_code.redirect_uri != redirect_uri:
        raise HTTPException(status_code=400, detail="invalid_grant_binding")
    if auth_code.code_challenge_method != "S256":
        raise HTTPException(status_code=400, detail="unsupported_code_challenge_method")

    # PKCE prevents an intercepted authorization code from being useful without the verifier.
    if sha256_base64url(code_verifier) != auth_code.code_challenge:
        raise HTTPException(status_code=400, detail="invalid_code_verifier")

    auth_code.used = True
    id_token = create_id_token(auth_code.user, auth_code.nonce)
    return {
        "token_type": "Bearer",
        "scope": auth_code.scope,
        "expires_in": 3600,
        "access_token": "mock-access-token",
        "id_token": id_token,
        "refresh_token": "mock-refresh-token",
    }


@app.get("/oauth2/v2.0/logout")
async def logout(post_logout_redirect_uri: str | None = None, mock_idp_session: str | None = Cookie(default=None)) -> RedirectResponse:
    idp_sessions.delete(mock_idp_session)
    redirect_to = post_logout_redirect_uri or f"{settings.mock_entra_public_base_url}/login"
    response = RedirectResponse(redirect_to, status_code=302)
    response.delete_cookie("mock_idp_session", path="/")
    return response
