from functools import lru_cache

from pydantic import model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    app_name: str = "FROGÉ Sentinel"
    environment: str = "development"
    database_url: str = "sqlite:///./froge.db"
    jwt_secret: str = "change-me-in-local-development-only"
    jwt_algorithm: str = "HS256"
    access_token_minutes: int = 480
    response_mode: str = "simulation"
    cors_origins: str = "http://localhost:3000"
    ollama_url: str = "http://localhost:11434"

    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    @model_validator(mode="after")
    def validate_production_secret(self):
        if self.environment != "development" and (
            self.jwt_secret == "change-me-in-local-development-only" or len(self.jwt_secret) < 32
        ):
            raise ValueError("JWT_SECRET must be set to at least 32 characters outside development")
        return self


@lru_cache
def get_settings() -> Settings:
    return Settings()
