"""Settings, read only from the environment (and a local .env file)."""
import os
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlparse

from dotenv import load_dotenv

API_DIR = Path(__file__).resolve().parent
PROVIDER_URLS = {"anthropic": "https://api.anthropic.com/v1",
                 "openai": "https://api.openai.com/v1"}


def _flag(name: str, default: bool) -> bool:
    value = os.getenv(name, "").strip().lower()
    if not value:
        return default
    if value not in {"true", "false"}:
        raise ValueError(f"{name} must be 'true' or 'false'")
    return value == "true"


@dataclass(frozen=True)
class Settings:
    layer2_enabled: bool = True
    provider: str = "anthropic"
    model: str = ""
    api_key: str = field(default="", repr=False)  # never printed or logged
    base_url: str = PROVIDER_URLS["anthropic"]
    timeout: float = 20.0
    api_token: str = field(default="", repr=False)
    public_scan_log: bool = False
    db_path: str = str(API_DIR / "scans.db")
    model_dir: str = ""  # fine-tuned model folder; empty = not used

    @property
    def classifier_ready(self) -> bool:
        return bool(self.api_key and self.model)


def load_settings() -> Settings:
    load_dotenv(API_DIR / ".env")  # real environment variables take priority
    provider = os.getenv("LLM_PROVIDER", "anthropic").strip().lower()
    if provider not in PROVIDER_URLS:
        raise ValueError("LLM_PROVIDER must be 'anthropic' or 'openai'")
    base_url = (os.getenv("LLM_BASE_URL", "").strip() or PROVIDER_URLS[provider]).rstrip("/")
    url = urlparse(base_url)
    # The API key and PR text must not cross a network unencrypted.
    if url.scheme != "https" and url.hostname not in {"localhost", "127.0.0.1"}:
        raise ValueError("LLM_BASE_URL must use https (http is allowed for localhost only)")
    return Settings(
        layer2_enabled=_flag("LAYER2_ENABLED", True),
        provider=provider,
        model=os.getenv("LLM_MODEL", "").strip(),
        api_key=os.getenv("LLM_API_KEY", "").strip(),
        base_url=base_url,
        timeout=float(os.getenv("LLM_TIMEOUT_SECONDS", "20")),
        api_token=os.getenv("FIREWALL_API_TOKEN", "").strip(),
        public_scan_log=_flag("PUBLIC_SCAN_LOG", False),
        db_path=os.getenv("SCAN_DB_PATH", "").strip() or str(API_DIR / "scans.db"),
        model_dir=os.getenv("INJECTION_MODEL_DIR", "").strip() or str(API_DIR / "injection-model"),
    )
