from __future__ import annotations

import csv
import io
from datetime import datetime, timezone

from flask import Blueprint, Response, current_app, flash, redirect, render_template, request, session, url_for

from ..licenses import (
    create_license,
    delete_license,
    fetch_license_by_id,
    import_license_history_csv,
    list_bound_machines,
    list_license_history_rows,
    list_licenses,
    list_recent_events,
    purge_license,
    update_license_details,
    update_admin_state,
)
from ..security import (
    check_admin_rate,
    generate_csrf_token,
    get_admin_auth_mode,
    get_request_ip,
    is_login_locked,
    register_failed_login,
    require_admin_rate,
    require_csrf,
    require_login,
    reset_login_lock,
    validate_csrf_token,
    verify_password,
)


bp = Blueprint("admin", __name__, url_prefix="/admin")


@bp.route("/", methods=["GET"])
def index():
    if session.get("admin_logged_in"):
        return redirect(url_for("admin.dashboard"))
    return redirect(url_for("admin.login"))


@bp.route("/login", methods=["GET", "POST"])
def login():
    ip_address = get_request_ip()
    auth_mode = get_admin_auth_mode()
    lock_message = None

    if auth_mode != "hash":
        lock_message = "Configura ADMIN_PASS_HASH con un hash PBKDF2 valido."

    if request.method == "POST":
        if auth_mode != "hash":
            current_app.logger.error("Admin login blocked because ADMIN_PASS_HASH is %s", auth_mode)
            generate_csrf_token()
            return render_template("login.html", lock_message=lock_message), 503
        if not validate_csrf_token():
            return render_template("login.html", lock_message="Token CSRF invalido."), 403
        if not check_admin_rate():
            return render_template("login.html", lock_message="Demasiados intentos. Espera un momento."), 429
        if is_login_locked(ip_address):
            return render_template("login.html", lock_message="Acceso temporalmente bloqueado para esta IP."), 429

        username = (request.form.get("username") or "").strip()
        password = request.form.get("password") or ""
        if username == current_app.config["PANORIA_SETTINGS"].admin_user and verify_password(password):
            session.clear()
            session["admin_logged_in"] = True
            session["admin_user"] = username
            reset_login_lock(ip_address)
            generate_csrf_token()
            return redirect(url_for("admin.dashboard"))

        current_app.logger.warning(
            "Admin login failed. username=%s username_match=%s ip=%s auth_mode=%s",
            username[:80],
            username == current_app.config["PANORIA_SETTINGS"].admin_user,
            ip_address,
            auth_mode,
        )
        register_failed_login(ip_address)
        flash("Usuario o contrasena incorrectos.", "error")

    generate_csrf_token()
    return render_template("login.html", lock_message=lock_message)


@bp.get("/logout")
def logout():
    session.clear()
    return redirect(url_for("admin.login"))


@bp.route("/dashboard", methods=["GET"])
@require_login
@require_admin_rate
def dashboard():
    licenses = list_licenses()
    counts = {
        "total": len(licenses),
        "unused": sum(1 for item in licenses if item["status"] == "unused"),
        "active": sum(1 for item in licenses if item["status"] == "active"),
        "expired": sum(1 for item in licenses if item["status"] == "expired"),
        "blocked": sum(1 for item in licenses if item["status"] == "blocked"),
        "archived": sum(1 for item in licenses if item["status"] == "archived"),
        "lifetime": sum(1 for item in licenses if item["license_type"] == "lifetime"),
        "monthly": sum(1 for item in licenses if item["license_type"] == "monthly"),
        "demo": sum(1 for item in licenses if item["license_type"] == "demo"),
    }
    return render_template("dashboard.html", counts=counts, licenses=licenses[:8], events=list_recent_events(20))


@bp.route("/licenses", methods=["GET", "POST"])
@require_login
@require_csrf
@require_admin_rate
def licenses():
    if request.method == "POST":
        action = request.form.get("action", "")
        ip_address = get_request_ip()
        actor_label = session.get("admin_user", "admin")
        license_id = request.form.get("license_id", "")
        redirect_target = url_for("admin.licenses")

        if action == "create":
            _, error = create_license(
                request.form.get("customer_name", ""),
                request.form.get("customer_phone", ""),
                request.form.get("license_type", ""),
                request.form.get("custom_key", ""),
                request.form.get("payment_status", ""),
                request.form.get("notes", ""),
                actor_label,
                ip_address,
            )
            flash(error or "Licencia creada correctamente.", "error" if error else "success")
        elif action == "import_csv":
            upload = request.files.get("history_csv")
            csv_bytes = upload.read() if upload else b""
            result, error = import_license_history_csv(csv_bytes, actor_label, ip_address)
            if error:
                flash(error, "error")
            else:
                flash(
                    f"CSV importado. {result['imported']} filas procesadas, {result['created']} creadas, {result['updated']} actualizadas.",
                    "success",
                )
        elif action == "update_details":
            _, error = update_license_details(
                license_id,
                request.form.get("customer_name", ""),
                request.form.get("customer_phone", ""),
                request.form.get("notes", ""),
                actor_label,
                ip_address,
            )
            redirect_target = url_for("admin.licenses", edit=license_id) if license_id else redirect_target
            flash(error or "Datos de la licencia actualizados.", "error" if error else "success")
        elif action == "delete_permanently":
            ok = purge_license(license_id, actor_label, ip_address)
            flash(
                "Licencia eliminada definitivamente." if ok else "No se pudo eliminar la licencia.",
                "success" if ok else "error",
            )
        elif action in {"archive", "delete"}:
            ok = delete_license(license_id, actor_label, ip_address)
            flash("Licencia archivada." if ok else "No se pudo archivar la licencia.", "success" if ok else "error")
        else:
            _, error = update_admin_state(license_id, action, actor_label, ip_address)
            flash(error or "Licencia actualizada.", "error" if error else "success")

        return redirect(redirect_target)

    edit_id = (request.args.get("edit") or "").strip()
    editing_license = fetch_license_by_id(edit_id) if edit_id else None
    if edit_id and not editing_license:
        flash("Licencia no encontrada.", "error")
    return render_template("licenses.html", licenses=list_licenses(), editing_license=editing_license)


@bp.route("/licenses/export", methods=["GET"])
@require_login
@require_admin_rate
def export_licenses():
    rows = list_license_history_rows()
    buffer = io.StringIO(newline="")
    writer = csv.writer(buffer)
    writer.writerow(
        [
            "Nombre",
            "Telefono",
            "Licencia",
            "Tipo",
            "Estado de licencia",
            "Equipos",
            "Ultima validacion",
        ]
    )
    for row in rows:
        writer.writerow(
            [
                row["customer_name"],
                row["customer_phone"],
                row["license_key"],
                row["license_type"],
                row["license_status"],
                row["machines"],
                row["last_validated_at"],
            ]
        )

    timestamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    headers = {"Content-Disposition": f'attachment; filename="panoria-licencias-{timestamp}.csv"'}
    return Response(buffer.getvalue().encode("utf-8-sig"), mimetype="text/csv; charset=utf-8", headers=headers)


@bp.route("/machines", methods=["GET"])
@require_login
@require_admin_rate
def machines():
    return render_template("machines.html", machines=list_bound_machines())


@bp.route("/audit", methods=["GET"])
@require_login
@require_admin_rate
def audit():
    return render_template("audit.html", events=list_recent_events(200))
