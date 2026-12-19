"""Environment-backed configuration for MEMORYSHIELD X."""
import os
from dataclasses import dataclass
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
try:
    from dotenv import load_dotenv
    load_dotenv(BASE_DIR / ".env", override=False)
except ImportError:
    pass

def _env_bool(name: str, default: bool = False) -> bool:
    value = os.getenv(name)
    return default if value is None else value.strip().lower() in {"1", "true", "yes", "on"}

@dataclass(frozen=True)
class Settings:
    database_url: str = os.getenv("DATABASE_URL", f"sqlite:///{BASE_DIR / 'memoryshield.db'}")
    session_ttl_minutes: int = int(os.getenv("SESSION_TTL_MINUTES", "60"))
    hindsight_base_url: str = os.getenv("HINDSIGHT_BASE_URL", "http://localhost:8888")
    hindsight_api_key: str = os.getenv("HINDSIGHT_API_KEY", "")
    hindsight_bank_id: str = os.getenv("HINDSIGHT_BANK_ID", "")
    hindsight_api_prefix: str = os.getenv("HINDSIGHT_API_PREFIX", "/v1/default")
    hindsight_timeout_seconds: float = float(os.getenv("HINDSIGHT_TIMEOUT_SECONDS", "8"))
    hindsight_enabled: bool = _env_bool("HINDSIGHT_ENABLED", False)
    hindsight_auth_required: bool = _env_bool("HINDSIGHT_AUTH_REQUIRED", True)
    max_memory_chars: int = int(os.getenv("MAX_MEMORY_CHARS", "12000"))

settings = Settings()
