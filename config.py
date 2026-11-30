"""Configuration settings for Login Defender — Suspicious Login Activity Detection System."""

import os
from dotenv import load_dotenv

BASE_DIR = os.path.abspath(os.path.dirname(__file__))
load_dotenv(os.path.join(BASE_DIR, ".env"))


def _env_bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on")


class Config:
    """Application, security lockout, detection, and SMTP configuration."""

    SECRET_KEY = os.environ.get("SECRET_KEY", "dev-secret-key-change-in-production-securemind")
    DATABASE_PATH = os.environ.get(
        "DATABASE_PATH", os.path.join(BASE_DIR, "instance", "security_monitor.db")
    )

    # Environment mode & simulated IP override guard (disabled in production)
    IS_PRODUCTION = os.environ.get("FLASK_ENV", "").strip().lower() == "production"
    ALLOW_CONTEXT_OVERRIDE = (not IS_PRODUCTION) and _env_bool("ALLOW_CONTEXT_OVERRIDE", True)

    # Strict login attempt & lockout policy
    MAX_FAILED_ATTEMPTS = 5
    LOCKOUT_DURATION_MINUTES = 15

    # Rule-based detection thresholds
    FAILED_ATTEMPT_WINDOW_MINUTES = 15
    REPEATED_FAILURE_THRESHOLD = 3
    UNUSUAL_HOURS_START = 0
    UNUSUAL_HOURS_END = 6

    # Risk scoring weights (capped at 100)
    SCORE_SINGLE_FAILED_PASSWORD = 15
    SCORE_SECOND_FAILED_PASSWORD = 25
    SCORE_REPEATED_FAILED_ATTEMPTS = 60
    SCORE_UNKNOWN_IP = 35
    SCORE_UNKNOWN_DEVICE = 35
    SCORE_UNUSUAL_HOUR = 30
    SCORE_MULTI_SIGNAL_BONUS = 10

    # Risk level cutoffs
    MEDIUM_RISK_THRESHOLD = 30
    HIGH_RISK_THRESHOLD = 60

    # Admin SMTP email configuration (loaded from environment variables)
    ADMIN_EMAIL = os.environ.get("ADMIN_EMAIL", "deepikaje24ad006@gmail.com").strip()
    SMTP_HOST = os.environ.get("SMTP_HOST", "smtp.gmail.com").strip()
    SMTP_PORT = int(os.environ.get("SMTP_PORT", "587") or 587)
    SMTP_USE_TLS = _env_bool("SMTP_USE_TLS", True)
    SMTP_USE_SSL = _env_bool("SMTP_USE_SSL", False)
    SMTP_USERNAME = os.environ.get("SMTP_USERNAME", "").strip()
    SMTP_PASSWORD = os.environ.get("SMTP_PASSWORD", "")
    SMTP_SENDER_EMAIL = os.environ.get("SMTP_SENDER_EMAIL", "").strip() or SMTP_USERNAME
    SMTP_TIMEOUT_SECONDS = int(os.environ.get("SMTP_TIMEOUT_SECONDS", "10") or 10)
