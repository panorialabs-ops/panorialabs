from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path


def _env_bool(name: str, default: bool) -> bool:
    value = os.environ.get(name)
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _env_int(name: str, default: int) -> int:
    value = os.environ.get(name)
    if value is None:
        return default
    try:
        return int(value.strip())
    except ValueError:
        return default


def _default_trusted_proxy_hops() -> int:
    railway_markers = (
        "RAILWAY_ENVIRONMENT",
        "RAILWAY_PROJECT_ID",
        "RAILWAY_SERVICE_ID",
        "RAILWAY_PUBLIC_DOMAIN",
        "RAILWAY_STATIC_URL",
    )
    return 1 if any(os.environ.get(name) for name in railway_markers) else 0


@dataclass(slots=True)
class Settings:
    base_dir: Path = field(default_factory=lambda: Path(__file__).resolve().parent.parent)
    instance_dir: Path = field(init=False)
    db_path: Path = field(init=False)
    secret_key_file: Path = field(init=False)
    signing_private_key_file: Path = field(init=False)
    legacy_db_file: Path = field(init=False)

    admin_user: str = field(default_factory=lambda: os.environ.get("ADMIN_USER", "admin"))
    admin_pass_hash: str = field(default_factory=lambda: os.environ.get("ADMIN_PASS_HASH", "CHANGE_ME"))
    api_hmac_secret: str = field(default_factory=lambda: os.environ.get("API_HMAC_SECRET", "CHANGE_ME_API_SECRET"))
    signing_private_key_pem: str = field(default_factory=lambda: os.environ.get("LICENSE_SIGNING_PRIVATE_KEY_PEM", ""))
    port: int = field(default_factory=lambda: int(os.environ.get("PORT", "5000")))
    session_hours: int = field(default_factory=lambda: int(os.environ.get("SESSION_HOURS", "6")))
    session_cookie_secure: bool = field(default_factory=lambda: _env_bool("SESSION_COOKIE_SECURE", False))
    monthly_lease_duration_minutes: int = field(
        default_factory=lambda: int(os.environ.get("MONTHLY_LEASE_DURATION_MINUTES", str(31 * 24 * 60)))
    )
    demo_lease_duration_minutes: int = field(
        default_factory=lambda: int(os.environ.get("DEMO_LEASE_DURATION_MINUTES", str(7 * 24 * 60)))
    )
    monthly_offline_grace_minutes: int = field(
        default_factory=lambda: int(os.environ.get("MONTHLY_OFFLINE_GRACE_MINUTES", "0"))
    )
    expiring_warning_days: int = field(default_factory=lambda: int(os.environ.get("EXPIRING_WARNING_DAYS", "5")))
    clock_rollback_tolerance_minutes: int = field(
        default_factory=lambda: int(os.environ.get("CLOCK_ROLLBACK_TOLERANCE_MINUTES", "10"))
    )
    api_rate_limit: int = field(default_factory=lambda: int(os.environ.get("API_RATE_LIMIT", "30")))
    api_rate_window_seconds: int = field(default_factory=lambda: int(os.environ.get("API_RATE_WINDOW_SECONDS", "60")))
    admin_rate_limit: int = field(default_factory=lambda: int(os.environ.get("ADMIN_RATE_LIMIT", "20")))
    admin_rate_window_seconds: int = field(default_factory=lambda: int(os.environ.get("ADMIN_RATE_WINDOW_SECONDS", "60")))
    max_login_attempts: int = field(default_factory=lambda: int(os.environ.get("MAX_LOGIN_ATTEMPTS", "5")))
    login_lockout_minutes: int = field(default_factory=lambda: int(os.environ.get("LOGIN_LOCKOUT_MINUTES", "30")))
    request_max_bytes: int = field(default_factory=lambda: int(os.environ.get("REQUEST_MAX_BYTES", "262144")))
    trusted_proxy_hops: int = field(
        default_factory=lambda: max(0, _env_int("TRUSTED_PROXY_HOPS", _default_trusted_proxy_hops()))
    )
    trusted_proxies_raw: str = field(
        default_factory=lambda: os.environ.get(
            "TRUSTED_PROXIES",
            "127.0.0.1,::1,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,fc00::/7",
        )
    )

    def __post_init__(self) -> None:
        self.instance_dir = Path(os.environ.get("INSTANCE_DIR", str(self.base_dir / "instance")))
        self.db_path = Path(os.environ.get("DB_PATH", str(self.instance_dir / "panoria_server.db")))
        self.secret_key_file = Path(os.environ.get("SECRET_KEY_FILE", str(self.instance_dir / ".flask_secret")))
        self.signing_private_key_file = Path(
            os.environ.get("LICENSE_SIGNING_PRIVATE_KEY_FILE", str(self.instance_dir / "license_signing_key.pem"))
        )
        self.legacy_db_file = Path(os.environ.get("LEGACY_DB_FILE", str(self.base_dir / "licenses_db.json")))
        self.instance_dir.mkdir(parents=True, exist_ok=True)

    @property
    def trusted_proxies(self) -> set[str]:
        return {item.strip() for item in self.trusted_proxies_raw.split(",") if item.strip()}
