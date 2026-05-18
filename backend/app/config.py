from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    frontend_base_url: str = "http://localhost:3000"
    backend_base_url: str = "http://localhost:8000"
    mock_entra_public_base_url: str = "http://localhost:9000"
    mock_entra_internal_base_url: str = "http://mock-entra:9000"
    microsoft_client_id: str = "demo-client"
    microsoft_client_secret: str = "demo-secret"
    microsoft_tenant_id: str = "mock-tenant-id"
    app_session_cookie_name: str = "app_session"

    @property
    def redirect_uri(self) -> str:
        return f"{self.backend_base_url}/auth/microsoft/callback"

    @property
    def issuer(self) -> str:
        return f"{self.mock_entra_public_base_url}/{self.microsoft_tenant_id}/v2.0"


settings = Settings()
