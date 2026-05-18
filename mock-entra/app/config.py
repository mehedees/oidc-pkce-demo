from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    mock_entra_public_base_url: str = "http://localhost:9000"
    mock_tenant_id: str = "mock-tenant-id"
    client_id: str = "demo-client"
    client_secret: str = "demo-secret"
    redirect_uri: str = "http://localhost:8000/auth/microsoft/callback"

    @property
    def issuer(self) -> str:
        return f"{self.mock_entra_public_base_url}/{self.mock_tenant_id}/v2.0"


settings = Settings()
