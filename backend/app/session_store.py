import secrets
import time
from dataclasses import dataclass
from typing import Any


@dataclass
class LoginTransaction:
    state: str
    nonce: str
    code_verifier: str
    return_url: str
    expires_at: float


class LoginTransactionStore:
    def __init__(self) -> None:
        self._items: dict[str, LoginTransaction] = {}

    def create(self, nonce: str, code_verifier: str, return_url: str) -> LoginTransaction:
        # state protects the redirect callback from CSRF.
        state = secrets.token_urlsafe(32)
        item = LoginTransaction(
            state=state,
            nonce=nonce,
            code_verifier=code_verifier,
            return_url=return_url,
            expires_at=time.time() + 300,
        )
        self._items[state] = item
        return item

    def pop_valid(self, state: str) -> LoginTransaction | None:
        item = self._items.pop(state, None)
        if item is None or item.expires_at < time.time():
            return None
        return item


class AppSessionStore:
    def __init__(self) -> None:
        self._sessions: dict[str, dict[str, Any]] = {}

    def create(self, user: dict[str, Any]) -> str:
        session_id = secrets.token_urlsafe(32)
        # The app creates its own local session after Microsoft authentication.
        # The ID token is validated, then discarded as a session mechanism.
        self._sessions[session_id] = user
        return session_id

    def get(self, session_id: str | None) -> dict[str, Any] | None:
        if not session_id:
            return None
        return self._sessions.get(session_id)

    def delete(self, session_id: str | None) -> None:
        if session_id:
            self._sessions.pop(session_id, None)


login_transactions = LoginTransactionStore()
app_sessions = AppSessionStore()
