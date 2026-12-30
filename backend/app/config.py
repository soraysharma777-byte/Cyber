from functools import lru_cache
from ipaddress import ip_address
from urllib.parse import urlparse

from pydantic import model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    app_name: str = "FROGÉ Cyber"
    environment: str = "development"
    database_url: str = "sqlite:///./froge.db"
    jwt_secret: str = "change-me-in-local-development-only"
    jwt_algorithm: str = "HS256"
    access_token_minutes: int = 480
    response_mode: str = "simulation"
    cors_origins: str = "http://localhost:3000"
    ollama_url: str = "http://localhost:11434"
    ollama_model: str | None = None
    ollama_timeout_seconds: float = 60.0
    ollama_allow_remote: bool = False

    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    @model_validator(mode="after")
    def validate_production_secret(self):
        if self.environment != "development" and (
            self.jwt_secret in {
                "change-me-in-local-development-only",
                "local-development-secret-change-me",
            }
            or len(self.jwt_secret) < 32
        ):
            raise ValueError("JWT_SECRET must be set to at least 32 characters outside development")
        if self.environment == "production":
            raise ValueError(
                "Production mode is disabled: database migrations, enterprise identity, "
                "distributed rate limits, operational controls, and independent security "
                "review are not complete."
            )
        endpoint = urlparse(self.ollama_url)
        if (
            endpoint.scheme not in {"http", "https"}
            or not endpoint.hostname
            or endpoint.username
            or endpoint.password
        ):
            raise ValueError("OLLAMA_URL must be an HTTP(S) endpoint without embedded credentials")
        hostname = endpoint.hostname.lower()
        local_host = hostname in {"localhost", "host.docker.internal"} or hostname.endswith(
            (".localhost", ".local")
        )
        try:
            local_host = local_host or ip_address(hostname).is_loopback or ip_address(hostname).is_private
        except ValueError:
            pass
        if not local_host and not self.ollama_allow_remote:
            raise ValueError("OLLAMA_URL must be local/private unless OLLAMA_ALLOW_REMOTE is explicitly enabled")
        if not local_host and endpoint.scheme != "https":
            raise ValueError("Trusted remote OLLAMA_URL endpoints must use HTTPS")
        return self


@lru_cache
def get_settings() -> Settings:
    return Settings()
