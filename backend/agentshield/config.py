"""Runtime configuration (environment variables, see .env.example)."""
from functools import lru_cache
from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict

BACKEND_DIR = Path(__file__).resolve().parent.parent


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=(BACKEND_DIR / ".env", BACKEND_DIR.parent / ".env"),
                                      env_prefix="AGENTSHIELD_", extra="ignore")

    # Owner/superuser connection. The API switches to the restricted role
    # `agentshield_app` on every connection (see db/session.py), so RLS and the
    # audit-table grants are enforced at runtime.
    database_url: str = "postgresql+psycopg://agentshield:agentshield@localhost:5432/agentshield"
    jwt_secret: str = "change-me-in-.env"
    jwt_ttl_minutes: int = 480

    # LLM: "scripted" (offline, deterministic), "ollama", "gemini"
    llm_provider: str = "scripted"
    ollama_model: str = "qwen3:8b"
    ollama_base_url: str = "http://localhost:11434"
    gemini_model: str = "gemini-3.5-flash-lite"
    google_api_key: str | None = None

    # Embeddings: "hash" (offline, built in) or "fastembed" (BAAI/bge-small-en-v1.5)
    embedder: str = "hash"
    embedding_dim: int = 384

    # Detectors
    ml_classifier: str = "auto"  # auto | off | on  (ProtectAI DeBERTa v2 ONNX)
    ml_model_dir: str = str(BACKEND_DIR / "models" / "deberta-v3-base-prompt-injection-v2")
    llm_judge: bool = False
    presidio: bool = True

    approval_timeout_minutes: int = 30
    max_tool_calls_per_turn: int = 8
    config_dir: Path = BACKEND_DIR / "config"
    scenarios_dir: Path = BACKEND_DIR / "scenarios"
    results_dir: Path = BACKEND_DIR.parent / "results"
    cors_origins: list[str] = ["http://localhost:5173", "http://127.0.0.1:5173", "http://localhost:8080"]


@lru_cache
def get_settings() -> Settings:
    return Settings()
