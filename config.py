"""Configuration settings for Smart Queue and Crowd Management System (SQCMS)."""

from datetime import timedelta
import os
from pathlib import Path
import secrets


BASE_DIR = Path(__file__).resolve().parent
INSTANCE_DIR = BASE_DIR / "instance"


def _load_or_create_secret_key() -> str:
    """Return secret key from environment or a local non-committed instance file."""
    env_key = os.environ.get("SQCMS_SECRET_KEY")
    if env_key:
        return env_key

    INSTANCE_DIR.mkdir(parents=True, exist_ok=True)
    secret_file = INSTANCE_DIR / ".secret_key"
    if secret_file.exists():
        stored = secret_file.read_text(encoding="utf-8").strip()
        if stored:
            return stored

    generated = secrets.token_hex(32)
    try:
        secret_file.write_text(generated, encoding="utf-8")
    except OSError:
        return generated
    return generated


class Config:
    """Default application configuration."""

    SECRET_KEY = _load_or_create_secret_key()
    DATABASE_PATH = str(INSTANCE_DIR / "sqcms.db")
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    PERMANENT_SESSION_LIFETIME = timedelta(hours=8)
    CSRF_ENABLED = True
    POLL_INTERVAL_MS = 5000

    PROJECT_NAME = "Smart Queue and Crowd Management System"
    PROJECT_SHORT_NAME = "SQCMS"
    INSTITUTION_NAME = "Medi-Caps University, Indore"
    TEAM_MEMBERS = ["Akarsh Chouhan", "Akshat Lodhi"]

    DEFAULT_CROWD_THRESHOLDS = {
        "low_max": 5,
        "moderate_max": 15,
        "high_max": 30,
    }


class TestConfig(Config):
    """Configuration overrides for automated tests."""

    TESTING = True
    SECRET_KEY = "test-only-ephemeral-secret-key"
    CSRF_ENABLED = True
