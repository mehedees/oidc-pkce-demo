from typing import Any


class UserStore:
    def __init__(self) -> None:
        self._users_by_provider_subject: dict[str, dict[str, Any]] = {}

    def get_or_create_from_microsoft_claims(self, claims: dict[str, Any]) -> dict[str, Any]:
        provider_subject = claims["sub"]
        existing = self._users_by_provider_subject.get(provider_subject)
        if existing:
            return existing

        user = {
            "id": "local-user-001",
            "provider": "microsoft",
            "provider_subject": provider_subject,
            "tenant_id": claims.get("tid"),
            "email": claims.get("email") or claims.get("preferred_username"),
            "name": claims.get("name", "Unknown User"),
            "roles": ["user"],
        }
        self._users_by_provider_subject[provider_subject] = user
        return user


users = UserStore()
