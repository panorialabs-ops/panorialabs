from __future__ import annotations

import hashlib
import hmac
import ipaddress
import sqlite3
import secrets
import time
from collections import defaultdict
from dataclasses import dataclass
from datetime import timedelta
from functools import wraps

from flask import abort, current_app, g, redirect, request, session, url_for

from .db import get_db


_api_requests: dict[str, list[float]] = defaultdict(list)
_admin_requests: dict[str, list[float]] = defaultdict(list)
_login_attempts: dict[str, dict[str, float]] = defaultdict(lambda: {"attempts": 0, "locked_until": 0.0})
_rate_limit_cleanup = {"last": 0.0}


@dataclass(slots=True)
class RateLimitSnapshot:
    allowed: bool
    limit: int
    remaining: int
    retry_after: int
    reset_after: int


def get_or_create_secret_key(settings) -> str:
    if settings.secret_key_file.exists():
        value = settings.secret_key_file.read_text(encoding="utf-8").strip()
        if len(value) >= 64:
            return value
    value = secrets.token_hex(64)
    settings.secret_key_file.write_text(value, encoding="utf-8")
    return value


def _parse_forwarded_chain() -> list[str]:
    raw = request.headers.get("X-Forwarded-For", "")
    chain: list[str] = []
    for item in raw.split(","):
        candidate = item.strip()
        if not candidate:
            continue
        try:
            chain.append(str(ipaddress.ip_address(candidate)))
        except ValueError:
            continue
    return chain


def _is_trusted_proxy(candidate: str, settings) -> bool:
    raw_rules = [item.strip() for item in settings.trusted_proxies_raw.split(",") if item.strip()]
    if not raw_rules:
        return False

    try:
        ip_candidate = ipaddress.ip_address(candidate)
    except ValueError:
        return False

    for rule in raw_rules:
        if rule == "*":
            return True
        try:
            if "/" in rule:
                if ip_candidate in ipaddress.ip_network(rule, strict=False):
                    return True
            elif ip_candidate == ipaddress.ip_address(rule):
                return True
        except ValueError:
            continue
    return False


def get_request_ip() -> str:
    settings = current_app.config["PANORIA_SETTINGS"]
    remote = request.remote_addr or "0.0.0.0"

    try:
        remote = str(ipaddress.ip_address(remote))
    except ValueError:
        return remote

    forwarded_chain = _parse_forwarded_chain()
    if not forwarded_chain:
        return remote

    if settings.trusted_proxy_hops > 0 and len(forwarded_chain) >= settings.trusted_proxy_hops:
        return forwarded_chain[-settings.trusted_proxy_hops]

    if not _is_trusted_proxy(remote, settings):
        return remote

    route = forwarded_chain + [remote]
    for candidate in reversed(route[:-1]):
        if not _is_trusted_proxy(candidate, settings):
            return candidate
    return forwarded_chain[0]


def _check_rate_memory(
    store: dict[str, list[float]],
    ip: str,
    limit: int,
    window_seconds: int,
) -> RateLimitSnapshot:
    now = time.time()
    timestamps = store[ip]
    timestamps[:] = [item for item in timestamps if item > now - window_seconds]
    if len(timestamps) >= limit:
        retry_after = max(1, int(timestamps[0] + window_seconds - now))
        return RateLimitSnapshot(
            allowed=False,
            limit=limit,
            remaining=0,
            retry_after=retry_after,
            reset_after=retry_after,
        )
    timestamps.append(now)
    remaining = max(0, limit - len(timestamps))
    reset_after = max(1, int((timestamps[0] + window_seconds) - now))
    return RateLimitSnapshot(
        allowed=True,
        limit=limit,
        remaining=remaining,
        retry_after=0,
        reset_after=reset_after,
    )


def _cleanup_rate_limit_hits(db, now: int, window_seconds: int) -> None:
    cleanup_every = max(10, min(window_seconds, 60))
    if (now - _rate_limit_cleanup["last"]) < cleanup_every:
        return

    retention_seconds = max(window_seconds * 4, 3600)
    db.execute("DELETE FROM rate_limit_hits WHERE created_at <= ?", (now - retention_seconds,))
    _rate_limit_cleanup["last"] = now


def _check_rate(scope: str, store: dict[str, list[float]], ip: str, limit: int, window_seconds: int) -> RateLimitSnapshot:
    db = get_db()
    now = int(time.time())
    threshold = now - window_seconds

    try:
        db.execute("BEGIN IMMEDIATE")
        _cleanup_rate_limit_hits(db, now, window_seconds)
        row = db.execute(
            """
            SELECT COUNT(*) AS total, MIN(created_at) AS oldest
            FROM rate_limit_hits
            WHERE scope = ? AND client_key = ? AND created_at > ?
            """,
            (scope, ip, threshold),
        ).fetchone()

        total = int(row["total"] or 0)
        oldest = int(row["oldest"]) if row["oldest"] is not None else None
        if total >= limit:
            retry_after = max(1, int((oldest or now) + window_seconds - now))
            db.commit()
            return RateLimitSnapshot(
                allowed=False,
                limit=limit,
                remaining=0,
                retry_after=retry_after,
                reset_after=retry_after,
            )

        db.execute(
            "INSERT INTO rate_limit_hits (scope, client_key, created_at) VALUES (?, ?, ?)",
            (scope, ip, now),
        )
        db.commit()

        total += 1
        oldest = oldest or now
        remaining = max(0, limit - total)
        reset_after = max(1, int(oldest + window_seconds - now))
        return RateLimitSnapshot(
            allowed=True,
            limit=limit,
            remaining=remaining,
            retry_after=0,
            reset_after=reset_after,
        )
    except sqlite3.Error:
        db.rollback()
        current_app.logger.exception(
            "Rate limiter DB fallback activated for scope=%s client_key=%s",
            scope,
            ip,
        )
        return _check_rate_memory(store, ip, limit, window_seconds)


def verify_password(candidate: str) -> bool:
    settings = current_app.config["PANORIA_SETTINGS"]
    if get_admin_auth_mode(settings) != "hash":
        return False

    try:
        salt_hex, hash_hex = settings.admin_pass_hash.split(":")
        salt = bytes.fromhex(salt_hex)
        expected = bytes.fromhex(hash_hex)
    except ValueError:
        return False

    computed = hashlib.pbkdf2_hmac("sha256", candidate.encode("utf-8"), salt, 260000)
    return hmac.compare_digest(computed, expected)


def get_admin_auth_mode(settings=None) -> str:
    settings = settings or current_app.config["PANORIA_SETTINGS"]
    hash_value = (settings.admin_pass_hash or "").strip()

    if not hash_value or hash_value == "CHANGE_ME":
        return "unset"

    try:
        salt_hex, hash_hex = hash_value.split(":")
        bytes.fromhex(salt_hex)
        bytes.fromhex(hash_hex)
        return "hash"
    except ValueError:
        return "invalid"


def check_public_rate() -> bool:
    settings = current_app.config["PANORIA_SETTINGS"]
    snapshot = _check_rate(
        "public",
        _api_requests,
        get_request_ip(),
        settings.api_rate_limit,
        settings.api_rate_window_seconds,
    )
    g.public_rate_limit = snapshot
    return snapshot.allowed


def check_admin_rate() -> bool:
    settings = current_app.config["PANORIA_SETTINGS"]
    snapshot = _check_rate(
        "admin",
        _admin_requests,
        get_request_ip(),
        settings.admin_rate_limit,
        settings.admin_rate_window_seconds,
    )
    g.admin_rate_limit = snapshot
    return snapshot.allowed


def get_public_rate_headers() -> dict[str, str]:
    snapshot = getattr(g, "public_rate_limit", None)
    if not snapshot:
        return {}
    headers = {
        "X-RateLimit-Limit": str(snapshot.limit),
        "X-RateLimit-Remaining": str(snapshot.remaining),
        "X-RateLimit-Reset": str(snapshot.reset_after),
    }
    if snapshot.retry_after:
        headers["Retry-After"] = str(snapshot.retry_after)
    return headers


def is_login_locked(ip: str) -> bool:
    data = _login_attempts[ip]
    if data["locked_until"] > time.time():
        return True
    if data["locked_until"] and data["locked_until"] <= time.time():
        data["attempts"] = 0
        data["locked_until"] = 0.0
    return False


def register_failed_login(ip: str) -> None:
    settings = current_app.config["PANORIA_SETTINGS"]
    data = _login_attempts[ip]
    data["attempts"] += 1
    if data["attempts"] >= settings.max_login_attempts:
        data["locked_until"] = time.time() + (settings.login_lockout_minutes * 60)
        data["attempts"] = 0


def reset_login_lock(ip: str) -> None:
    _login_attempts[ip] = {"attempts": 0, "locked_until": 0.0}


def generate_csrf_token() -> str:
    token = session.get("csrf_token")
    if token:
        return token
    token = secrets.token_hex(32)
    session["csrf_token"] = token
    return token


def validate_csrf_token() -> bool:
    submitted = request.form.get("_csrf") or request.headers.get("X-CSRF-Token", "")
    stored = session.get("csrf_token", "")
    return bool(submitted and stored and hmac.compare_digest(submitted, stored))


def require_login(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not session.get("admin_logged_in"):
            return redirect(url_for("admin.login"))
        session.permanent = True
        return view(*args, **kwargs)

    return wrapped


def require_csrf(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if request.method == "POST" and not validate_csrf_token():
            abort(403)
        return view(*args, **kwargs)

    return wrapped


def require_admin_rate(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not check_admin_rate():
            abort(429)
        return view(*args, **kwargs)

    return wrapped


def init_security(app) -> None:
    settings = app.config["PANORIA_SETTINGS"]
    app.config.update(
        MAX_CONTENT_LENGTH=settings.request_max_bytes,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Strict",
        SESSION_COOKIE_SECURE=settings.session_cookie_secure,
        PERMANENT_SESSION_LIFETIME=timedelta(hours=settings.session_hours),
    )

    @app.before_request
    def attach_nonce():
        request.csp_nonce = secrets.token_urlsafe(16)

    @app.after_request
    def apply_headers(response):
        nonce = getattr(request, "csp_nonce", "")
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            f"script-src 'self' 'nonce-{nonce}'; "
            "style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data:; "
            "font-src 'self'; "
            "frame-ancestors 'none'; "
            "base-uri 'self';"
        )
        response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate"
        response.headers["Pragma"] = "no-cache"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
        response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
        response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
        response.headers["Server"] = "Panoria"
        return response
