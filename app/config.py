from typing import Literal

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    database_url: str
    redis_url: str = "redis://127.0.0.1:6379/0"

    session_cookie_name: str = "session_id"
    session_ttl_seconds: int = 1800            # idle timeout: 30 min
    session_absolute_ttl_seconds: int = 43200  # hard cap: 12 h

    cookie_secure: bool = False                # set True behind HTTPS
    cookie_samesite: Literal["lax", "strict", "none"] = "lax"

    # No defaults on purpose: the app refuses to start without real secrets.
    jwt_secret: str = Field(min_length=32)
    csrf_secret: str = Field(min_length=32)
    access_ttl_seconds: int = 900              # 15 min
    refresh_ttl_seconds: int = 604800          # 7 days
    allowed_origins: list[str] = [
        f"http://{h}:{p}" for h in ("localhost", "127.0.0.1") for p in (8000, 8001, 8002)
    ]

    google_client_id: str = ""
    google_client_secret: str = ""
    base_url: str = "http://localhost:8000"   # must match the URIs registered at Google

    model_config = SettingsConfigDict(env_file=".env")


settings = Settings()
