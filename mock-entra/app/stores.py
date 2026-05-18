import secrets
import time
from dataclasses import dataclass
from typing import Any


DEMO_USER = {
    "sub": "mock-user-001",
    "name": "Alice Example",
    "email": "alice@example.com",
}


@dataclass
class AuthCode:
    code: str
    client_id: str
    redirect_uri: str
    scope: str
    nonce: str
    code_challenge: str
    code_challenge_method: str
    user: dict[str, str]
    expires_at: float
    used: bool = False


class IdpSessionStore:
    def __init__(self) -> None:
        self._sessions: dict[str, dict[str, str]] = {}

    def create(self, user: dict[str, str]) -> str:
        session_id = secrets.token_urlsafe(32)
        self._sessions[session_id] = user
        return session_id

    def get(self, session_id: str | None) -> dict[str, str] | None:
        if not session_id:
            return None
        return self._sessions.get(session_id)

    def delete(self, session_id: str | None) -> None:
        if session_id:
            self._sessions.pop(session_id, None)


class AuthCodeStore:
    def __init__(self) -> None:
        self._codes: dict[str, AuthCode] = {}

    def create(self, data: dict[str, Any], user: dict[str, str]) -> AuthCode:
        code = secrets.token_urlsafe(32)
        item = AuthCode(
            code=code,
            client_id=data["client_id"],
            redirect_uri=data["redirect_uri"],
            scope=data["scope"],
            nonce=data["nonce"],
            code_challenge=data["code_challenge"],
            code_challenge_method=data["code_challenge_method"],
            user=user,
            expires_at=time.time() + 300,
        )
        self._codes[code] = item
        return item

    def get(self, code: str) -> AuthCode | None:
        return self._codes.get(code)


idp_sessions = IdpSessionStore()
auth_codes = AuthCodeStore()
