from __future__ import annotations

from flask import Flask, request
from werkzeug.exceptions import RequestEntityTooLarge

from .config import Settings
from .db import ensure_database, init_app as init_db_app
from .licenses import migrate_legacy_json
from .routes.admin import bp as admin_bp
from .routes.api import bp as api_bp
from .security import generate_csrf_token, get_admin_auth_mode, get_or_create_secret_key, init_security
from .signing import init_signing


def create_app() -> Flask:
    settings = Settings()
    app = Flask(__name__, instance_path=str(settings.instance_dir), instance_relative_config=True)
    app.config["PANORIA_SETTINGS"] = settings
    app.secret_key = get_or_create_secret_key(settings)

    init_db_app(app)
    init_signing(app)
    init_security(app)

    @app.context_processor
    def inject_globals():
        return {
            "csrf_token": generate_csrf_token,
            "settings": settings,
        }

    with app.app_context():
        ensure_database()
        migrate_legacy_json()

    auth_mode = get_admin_auth_mode(settings)
    app.logger.info(
        "Panoria server ready. admin_user=%s admin_auth_mode=%s db_path=%s instance_dir=%s",
        settings.admin_user,
        auth_mode,
        settings.db_path,
        settings.instance_dir,
    )
    if auth_mode == "unset":
        app.logger.warning(
            "ADMIN_PASS_HASH is not configured. Admin login stays disabled until a PBKDF2 hash is provided."
        )
    if auth_mode == "invalid":
        app.logger.warning(
            "ADMIN_PASS_HASH is invalid. Expected format salt_hex:hash_hex. Admin login will fail."
        )
    if not settings.api_hmac_secret or settings.api_hmac_secret == "CHANGE_ME_API_SECRET":
        app.logger.warning(
            "API_HMAC_SECRET is not configured. /api/validate will reject requests until a strong secret is provided."
        )

    app.register_blueprint(api_bp)
    app.register_blueprint(admin_bp)

    @app.errorhandler(RequestEntityTooLarge)
    def handle_request_too_large(error):
        if getattr(error, "description", None):
            message = str(error.description)
        else:
            message = "El request supera el tamano maximo permitido."
        if request.path.startswith("/api/"):
            return {"ok": False, "code": "request_too_large", "message": message}, 413
        return message, 413

    return app
