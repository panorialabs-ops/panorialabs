from __future__ import annotations

import hashlib
import hmac
import json
import time

from flask import Blueprint, current_app, jsonify, request

from ..licenses import activate_license, legacy_validate, refresh_license
from ..security import check_public_rate, get_public_rate_headers, get_request_ip


bp = Blueprint("api", __name__, url_prefix="/api")
PADDING = "x" * 64
PUBLIC_ACTIVATION_DENIED_CODES = {"not_found", "machine_mismatch", "blocked", "archived"}
PUBLIC_ACTIVATION_DENIED_MESSAGE = "No se pudo validar la licencia."


def _json_body() -> dict | None:
    if not request.is_json:
        return None
    body = request.get_json(silent=True)
    return body if isinstance(body, dict) else None


def _api_actor_label() -> str:
    return request.headers.get("User-Agent", "panoria-client")[:180]


def _json_response(payload: dict, status: int = 200):
    response = jsonify(payload)
    response.headers.update(get_public_rate_headers())
    return response, status


def _invalid_request(message: str):
    return _json_response({"ok": False, "code": "invalid_request", "message": message}, 400)


def _rate_limited_response():
    return _json_response({"ok": False, "code": "rate_limit", "message": "Demasiados intentos."}, 429)


def _public_license_response(payload: dict):
    response = dict(payload)
    status = 200 if response.get("ok") else 400
    if response.get("code") in PUBLIC_ACTIVATION_DENIED_CODES:
        response["code"] = "activation_denied"
        response["message"] = PUBLIC_ACTIVATION_DENIED_MESSAGE
        response["license"] = None
        status = 400
    return _json_response(response, status)


def _legacy_hmac_is_configured(settings) -> bool:
    secret = str(settings.api_hmac_secret or "").strip()
    return bool(secret and secret != "CHANGE_ME_API_SECRET" and len(secret) >= 32)


@bp.get("/health")
def health():
    return jsonify({"ok": True, "service": "panoria-license-server"})


@bp.post("/v1/licenses/activate")
def activate():
    if not check_public_rate():
        return _rate_limited_response()
    body = _json_body()
    if body is None:
        return _invalid_request("Se esperaba un JSON valido.")
    response = activate_license(
        body.get("licenseKey", ""),
        body.get("machineId", ""),
        body.get("machineName", ""),
        get_request_ip(),
        _api_actor_label(),
    )
    return _public_license_response(response)


@bp.post("/v1/licenses/refresh")
def refresh():
    if not check_public_rate():
        return _rate_limited_response()
    body = _json_body()
    if body is None:
        return _invalid_request("Se esperaba un JSON valido.")
    response = refresh_license(
        body.get("licenseKey", ""),
        body.get("machineId", ""),
        body.get("machineName", ""),
        get_request_ip(),
        _api_actor_label(),
    )
    return _public_license_response(response)


@bp.post("/validate")
def legacy_validate_route():
    raw_body = request.get_data() or b""
    settings = current_app.config["PANORIA_SETTINGS"]
    signature = request.headers.get("X-Panoria-Sig", "")

    if not _legacy_hmac_is_configured(settings):
        time.sleep(0.05)
        return _json_response({"valid": False, "reason": "server_misconfigured", "_p": PADDING}, 503)

    expected = hmac.new(settings.api_hmac_secret.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()
    if not signature or not hmac.compare_digest(expected, signature):
        time.sleep(0.05)
        return _json_response({"valid": False, "reason": "forbidden", "_p": PADDING}, 403)

    if not check_public_rate():
        time.sleep(0.05)
        return _json_response({"valid": False, "reason": "rate_limit", "_p": PADDING}, 429)

    try:
        body = json.loads(raw_body.decode("utf-8")) if raw_body else {}
    except Exception:
        body = {}

    response = legacy_validate(
        body.get("license_key", ""),
        body.get("machine_id", ""),
        get_request_ip(),
        _api_actor_label(),
    )
    time.sleep(0.05)
    return _json_response({**response, "_p": PADDING})
