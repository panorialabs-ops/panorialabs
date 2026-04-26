from __future__ import annotations

import csv
import io
import json
import re
import secrets
from datetime import datetime, timedelta, timezone
from uuid import uuid4

from flask import current_app

from .db import get_db
from .signing import sign_payload


LICENSE_KEY_RE = re.compile(r"[^A-Z0-9\-]")
MACHINE_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{16,128}$")
CONTROL_CHAR_RE = re.compile(r"[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]")
PHONE_CHAR_RE = re.compile(r"[^0-9+().\-\s]")
MACHINE_SUMMARY_RE = re.compile(r"^(?P<name>.+?) \((?P<id>[A-Za-z0-9._:-]{16,128})\)$")
HISTORY_CSV_COLUMNS = (
    "Nombre",
    "Telefono",
    "Licencia",
    "Tipo",
    "Estado de licencia",
    "Equipos",
    "Ultima validacion",
)


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def now_iso() -> str:
    return utc_now().replace(microsecond=0).isoformat().replace("+00:00", "Z")


def parse_iso(value: str | None) -> datetime | None:
    raw = (value or "").strip()
    if not raw:
        return None
    try:
        return datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        return None


def to_iso(value: datetime) -> str:
    return value.astimezone(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def sanitize_license_key(value: str) -> str:
    cleaned = LICENSE_KEY_RE.sub("", (value or "").strip().upper())
    return cleaned[:48]


def sanitize_machine_id(value: str) -> str:
    machine_id = (value or "").strip()
    return machine_id if MACHINE_ID_RE.fullmatch(machine_id) else ""


def sanitize_machine_name(value: str) -> str:
    return sanitize_text(value, 120)


def sanitize_text(value: str, max_length: int, *, allow_newlines: bool = False) -> str:
    raw = (value or "").replace("\r\n", "\n").replace("\r", "\n")
    if allow_newlines:
        cleaned = "\n".join(CONTROL_CHAR_RE.sub("", line).rstrip() for line in raw.split("\n")).strip()
    else:
        cleaned = CONTROL_CHAR_RE.sub(" ", raw)
        cleaned = re.sub(r"\s+", " ", cleaned).strip()
    return cleaned[:max_length]


def sanitize_customer_name(value: str) -> str:
    return sanitize_text(value, 120) or "Sin nombre"


def sanitize_customer_phone(value: str) -> str:
    cleaned = PHONE_CHAR_RE.sub("", value or "")
    return sanitize_text(cleaned, 40)


def sanitize_notes(value: str) -> str:
    return sanitize_text(value, 1000, allow_newlines=True)


def sanitize_actor_label(value: str) -> str:
    return sanitize_text(value, 180) or "panoria"


def generate_license_key() -> str:
    return "-".join(secrets.token_hex(2).upper() for _ in range(4))


def mask_license_key(key: str | None) -> str:
    if not key:
        return ""
    if len(key) <= 8:
        return key
    return f"{key[:4]}-****-{key[-4:]}"


def _is_timed_license(license_type: str) -> bool:
    return license_type in {"monthly", "demo"}


def _lease_duration_minutes(license_type: str) -> int:
    settings = current_app.config["PANORIA_SETTINGS"]
    if license_type == "demo":
        return settings.demo_lease_duration_minutes
    return settings.monthly_lease_duration_minutes


def _timed_period_end(license_row: dict) -> datetime | None:
    return parse_iso(license_row.get("last_lease_expires_at"))


def _is_timed_entitlement_expired(license_row: dict) -> bool:
    period_end = _timed_period_end(license_row)
    return bool(period_end and utc_now() > period_end)


def _grant_timed_period(license_row: dict, *, extend_existing: bool) -> dict:
    now = utc_now()
    current_end = _timed_period_end(license_row)
    base = current_end if extend_existing and current_end and current_end > now else now
    license_row["last_lease_expires_at"] = to_iso(
        base + timedelta(minutes=_lease_duration_minutes(license_row["license_type"]))
    )
    return license_row


def row_to_dict(row) -> dict | None:
    if row is None:
        return None
    data = dict(row)
    data["status"] = _computed_status(data)
    return data


def fetch_license_by_key(key: str) -> dict | None:
    row = get_db().execute("SELECT * FROM licenses WHERE license_key = ?", (key,)).fetchone()
    return row_to_dict(row)


def fetch_license_by_id(license_id: str) -> dict | None:
    row = get_db().execute("SELECT * FROM licenses WHERE id = ?", (license_id,)).fetchone()
    return row_to_dict(row)


def list_licenses() -> list[dict]:
    rows = get_db().execute("SELECT * FROM licenses ORDER BY created_at DESC").fetchall()
    return [row_to_dict(row) for row in rows]


def list_recent_events(limit: int = 150) -> list[dict]:
    rows = get_db().execute(
        "SELECT * FROM license_events ORDER BY created_at DESC, id DESC LIMIT ?",
        (limit,),
    ).fetchall()
    return [dict(row) for row in rows]


def list_bound_machines() -> list[dict]:
    rows = get_db().execute(
        """
        SELECT id, license_key, customer_name, customer_phone, license_type, status, payment_status,
               machine_id, machine_name, activated_at, last_validated_at, last_lease_expires_at, archived_at
        FROM licenses
        WHERE machine_id IS NOT NULL AND machine_id != '' AND (archived_at IS NULL OR archived_at = '')
        ORDER BY last_validated_at DESC, updated_at DESC
        """
    ).fetchall()
    return [row_to_dict(row) for row in rows]


def record_event(
    license_id: str | None,
    event_type: str,
    actor_type: str,
    actor_label: str,
    ip_address: str | None,
    details: dict | None = None,
) -> None:
    actor_label = sanitize_actor_label(actor_label)
    get_db().execute(
        """
        INSERT INTO license_events (license_id, event_type, actor_type, actor_label, ip_address, details_json, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (
            license_id,
            event_type,
            actor_type,
            actor_label,
            ip_address,
            json.dumps(details or {}, ensure_ascii=False),
            now_iso(),
        ),
    )
    get_db().commit()


def _computed_status(license_row: dict) -> str:
    if license_row.get("archived_at"):
        return "archived"
    return _stored_status(license_row)


def _stored_status(license_row: dict) -> str:
    if license_row.get("archived_at"):
        return "blocked"
    if license_row["status"] == "blocked":
        return "blocked"
    if license_row["license_type"] == "monthly" and license_row["payment_status"] != "paid":
        return "expired"
    if _is_timed_license(license_row["license_type"]) and _is_timed_entitlement_expired(license_row):
        return "expired"
    if not license_row.get("machine_id") or not license_row.get("activated_at"):
        return "unused"
    return "active"


def _persist_license(license_row: dict) -> dict:
    license_row = {**license_row}
    license_row["status"] = _stored_status(license_row)
    license_row["updated_at"] = now_iso()
    get_db().execute(
        """
        UPDATE licenses
        SET customer_name = ?, customer_phone = ?, license_type = ?, status = ?, payment_status = ?, machine_id = ?, machine_name = ?,
            activated_at = ?, last_validated_at = ?, last_lease_issued_at = ?, last_lease_expires_at = ?,
            archived_at = ?, blocked_reason = ?, notes = ?, updated_at = ?
        WHERE id = ?
        """,
        (
            license_row["customer_name"],
            license_row.get("customer_phone", ""),
            license_row["license_type"],
            license_row["status"],
            license_row["payment_status"],
            license_row.get("machine_id"),
            license_row.get("machine_name"),
            license_row.get("activated_at"),
            license_row.get("last_validated_at"),
            license_row.get("last_lease_issued_at"),
            license_row.get("last_lease_expires_at"),
            license_row.get("archived_at"),
            license_row.get("blocked_reason"),
            license_row.get("notes", ""),
            license_row["updated_at"],
            license_row["id"],
        ),
    )
    get_db().commit()
    return fetch_license_by_id(license_row["id"])


def create_license(
    customer_name: str,
    customer_phone: str,
    license_type: str,
    custom_key: str,
    payment_status: str,
    notes: str,
    actor_label: str,
    ip_address: str | None,
) -> tuple[dict | None, str | None]:
    db = get_db()
    license_key = sanitize_license_key(custom_key) if custom_key else generate_license_key()
    if not license_key:
        return None, "La key no puede quedar vacía."
    if fetch_license_by_key(license_key):
        return None, f"La key '{license_key}' ya existe."

    if license_type not in {"lifetime", "monthly", "demo"}:
        return None, "Tipo de licencia inválido."

    normalized_payment = "paid" if license_type == "monthly" and payment_status == "paid" else (
        "unpaid" if license_type == "monthly" else "not_applicable"
    )
    created_at = now_iso()
    lease_expires_at = None
    if _is_timed_license(license_type) and (license_type == "demo" or normalized_payment == "paid"):
        lease_expires_at = to_iso(utc_now() + timedelta(minutes=_lease_duration_minutes(license_type)))
    license_id = str(uuid4())
    db.execute(
        """
        INSERT INTO licenses (
            id, license_key, customer_name, customer_phone, license_type, status, payment_status,
            machine_id, machine_name, activated_at, last_validated_at, last_lease_issued_at,
            last_lease_expires_at, archived_at, blocked_reason, notes, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, NULL, NULL, NULL, NULL, NULL, ?, NULL, NULL, ?, ?, ?)
        """,
        (
            license_id,
            license_key,
            sanitize_customer_name(customer_name),
            sanitize_customer_phone(customer_phone),
            license_type,
            "unused",
            normalized_payment,
            lease_expires_at,
            sanitize_notes(notes),
            created_at,
            created_at,
        ),
    )
    db.commit()
    record_event(license_id, "license.created", "admin", actor_label, ip_address, {"licenseKey": license_key, "licenseType": license_type})
    return fetch_license_by_id(license_id), None


def delete_license(license_id: str, actor_label: str, ip_address: str | None) -> bool:
    row = fetch_license_by_id(license_id)
    if not row or row.get("archived_at"):
        return False
    row["archived_at"] = now_iso()
    row["blocked_reason"] = "Archivada manualmente desde el panel."
    _persist_license(row)
    record_event(license_id, "license.archived", "admin", actor_label, ip_address, {"licenseKey": row["license_key"]})
    return True


def update_license_details(
    license_id: str,
    customer_name: str,
    customer_phone: str,
    notes: str,
    actor_label: str,
    ip_address: str | None,
) -> tuple[dict | None, str | None]:
    row = fetch_license_by_id(license_id)
    if not row:
        return None, "Licencia no encontrada."

    previous = {
        "customerName": row["customer_name"],
        "customerPhone": row.get("customer_phone", ""),
        "notes": row.get("notes", ""),
    }
    row["customer_name"] = sanitize_customer_name(customer_name)
    row["customer_phone"] = sanitize_customer_phone(customer_phone)
    row["notes"] = sanitize_notes(notes)
    row = _persist_license(row)
    record_event(
        license_id,
        "license.details_updated",
        "admin",
        actor_label,
        ip_address,
        {
            "licenseKey": row["license_key"],
            "before": previous,
            "after": {
                "customerName": row["customer_name"],
                "customerPhone": row.get("customer_phone", ""),
                "notes": row.get("notes", ""),
            },
        },
    )
    return row, None


def purge_license(license_id: str, actor_label: str, ip_address: str | None) -> bool:
    row = fetch_license_by_id(license_id)
    if not row:
        return False

    get_db().execute("DELETE FROM licenses WHERE id = ?", (license_id,))
    get_db().commit()
    record_event(
        None,
        "license.deleted",
        "admin",
        actor_label,
        ip_address,
        {
            "licenseId": row["id"],
            "licenseKey": row["license_key"],
            "customerName": row["customer_name"],
            "customerPhone": row.get("customer_phone", ""),
            "licenseType": row["license_type"],
        },
    )
    return True


def update_admin_state(license_id: str, action: str, actor_label: str, ip_address: str | None) -> tuple[dict | None, str | None]:
    row = fetch_license_by_id(license_id)
    if not row:
        return None, "Licencia no encontrada."
    if row.get("archived_at"):
        return None, "La licencia archivada no se puede modificar."

    if action == "mark_paid" and row["license_type"] == "monthly":
        row["payment_status"] = "paid"
        row["blocked_reason"] = None
        row = _grant_timed_period(row, extend_existing=True)
        row = _persist_license(row)
        record_event(license_id, "license.marked_paid", "admin", actor_label, ip_address, {})
        return row, None

    if action == "mark_unpaid" and row["license_type"] == "monthly":
        row["payment_status"] = "unpaid"
        row["blocked_reason"] = None
        row = _persist_license(row)
        record_event(license_id, "license.marked_unpaid", "admin", actor_label, ip_address, {})
        return row, None

    if action == "block":
        row["status"] = "blocked"
        row["blocked_reason"] = "Bloqueada manualmente desde el panel."
        row = _persist_license(row)
        record_event(license_id, "license.blocked", "admin", actor_label, ip_address, {})
        return row, None

    if action == "unblock":
        row["status"] = "active"
        row["blocked_reason"] = None
        row = _persist_license(row)
        record_event(license_id, "license.unblocked", "admin", actor_label, ip_address, {})
        return row, None

    if action == "reset_machine":
        row["machine_id"] = None
        row["machine_name"] = None
        row["activated_at"] = None
        row["last_validated_at"] = None
        row["last_lease_issued_at"] = None
        if not _is_timed_license(row["license_type"]):
            row["last_lease_expires_at"] = None
        row["blocked_reason"] = None
        row = _persist_license(row)
        record_event(license_id, "license.machine_reset", "admin", actor_label, ip_address, {})
        return row, None

    return None, "Acción inválida."


def serialize_license(license_row: dict) -> dict:
    effective_status = _computed_status(license_row)
    return {
        "id": license_row["id"],
        "key": license_row["license_key"],
        "maskedKey": mask_license_key(license_row["license_key"]),
        "customerName": license_row["customer_name"],
        "customerPhone": license_row.get("customer_phone", ""),
        "type": license_row["license_type"],
        "state": effective_status,
        "paymentStatus": license_row["payment_status"],
        "machineId": license_row.get("machine_id"),
        "machineName": license_row.get("machine_name"),
        "activatedAt": license_row.get("activated_at"),
        "lastValidatedAt": license_row.get("last_validated_at"),
        "lastLeaseExpiresAt": license_row.get("last_lease_expires_at"),
        "archivedAt": license_row.get("archived_at"),
        "blockedReason": license_row.get("blocked_reason"),
        "notes": license_row.get("notes", ""),
        "createdAt": license_row["created_at"],
        "updatedAt": license_row["updated_at"],
    }


def _issue_signed_lease(license_row: dict) -> dict:
    settings = current_app.config["PANORIA_SETTINGS"]
    issued_at = now_iso()
    payload = {
        "schemaVersion": 1,
        "licenseId": license_row["id"],
        "licenseKey": license_row["license_key"],
        "licenseType": license_row["license_type"],
        "licenseState": _computed_status(license_row),
        "customerName": license_row["customer_name"],
        "machineId": license_row["machine_id"],
        "machineName": license_row.get("machine_name"),
        "issuedAt": issued_at,
        "activatedAt": license_row.get("activated_at"),
        "warningThresholdDays": settings.expiring_warning_days,
        "clockRollbackToleranceMinutes": settings.clock_rollback_tolerance_minutes,
    }

    if _is_timed_license(license_row["license_type"]):
        valid_until = _timed_period_end(license_row)
        if valid_until is None:
            license_row = _grant_timed_period(license_row, extend_existing=False)
            valid_until = _timed_period_end(license_row)
        assert valid_until is not None
        payload.update(
            {
                "validUntil": to_iso(valid_until),
                "nextCheckAt": to_iso(valid_until),
                "offlineGraceUntil": None,
                "leaseDurationMinutes": _lease_duration_minutes(license_row["license_type"]),
                "offlineGraceMinutes": 0,
            }
        )
    else:
        payload.update(
            {
                "validUntil": None,
                "nextCheckAt": None,
                "offlineGraceUntil": None,
                "leaseDurationMinutes": None,
                "offlineGraceMinutes": None,
            }
        )
        license_row["last_lease_expires_at"] = None

    license_row["last_validated_at"] = issued_at
    license_row["last_lease_issued_at"] = issued_at
    updated_row = _persist_license(license_row)
    return {
        "lease": sign_payload(payload),
        "license": serialize_license(updated_row),
        "serverTime": issued_at,
    }


def _failure(code: str, message: str, license_row: dict | None = None) -> dict:
    return {
        "ok": False,
        "code": code,
        "message": message,
        "serverTime": now_iso(),
        "license": serialize_license(license_row) if license_row else None,
    }


def activate_license(license_key: str, machine_id: str, machine_name: str, ip_address: str | None, actor_label: str) -> dict:
    license_key = sanitize_license_key(license_key)
    machine_id = sanitize_machine_id(machine_id)
    machine_name = sanitize_machine_name(machine_name)

    if not license_key:
        return _failure("empty_key", "Ingresá una key válida.")
    if not machine_id:
        return _failure("invalid_machine_id", "El identificador de máquina no es válido.")

    row = fetch_license_by_key(license_key)
    if not row:
        return _failure("not_found", "La key no existe.")
    if row["status"] == "archived":
        return _failure("archived", "La licencia esta archivada y no se puede usar.", row)
    if row["status"] == "blocked":
        return _failure("blocked", row.get("blocked_reason") or "La licencia está bloqueada.", row)

    if row.get("machine_id") and row["machine_id"] != machine_id:
        record_event(row["id"], "license.machine_mismatch", "api", actor_label, ip_address, {"machineId": machine_id})
        return _failure("machine_mismatch", "La licencia ya está asociada a otro equipo.", row)

    if row["license_type"] == "monthly" and row["payment_status"] != "paid":
        row = _persist_license(row)
        record_event(row["id"], "license.refresh_denied_unpaid", "api", actor_label, ip_address, {})
        return _failure("expired", "La licencia mensual está vencida o pendiente de pago.", row)

    if _is_timed_license(row["license_type"]) and _timed_period_end(row) is None:
        row = _grant_timed_period(row, extend_existing=False)

    if _is_timed_license(row["license_type"]) and _is_timed_entitlement_expired(row):
        row = _persist_license(row)
        record_event(row["id"], "license.refresh_denied_expired", "api", actor_label, ip_address, {})
        return _failure("expired", "La licencia temporal vencida y necesita renovación.", row)

    if not row.get("machine_id"):
        row["machine_id"] = machine_id
        row["machine_name"] = machine_name or "Equipo principal"
        row["activated_at"] = row.get("activated_at") or now_iso()
        record_event(
            row["id"],
            "license.activated",
            "api",
            actor_label,
            ip_address,
            {"machineId": machine_id, "machineName": row["machine_name"]},
        )

    if row["license_type"] == "monthly" and row["payment_status"] != "paid":
        row = _persist_license(row)
        record_event(row["id"], "license.refresh_denied_unpaid", "api", actor_label, ip_address, {})
        return _failure("expired", "La licencia mensual está vencida o pendiente de pago.", row)

    if _is_timed_license(row["license_type"]) and _timed_period_end(row) is None:
        row = _grant_timed_period(row, extend_existing=False)

    if _is_timed_license(row["license_type"]) and _is_timed_entitlement_expired(row):
        row = _persist_license(row)
        record_event(row["id"], "license.refresh_denied_expired", "api", actor_label, ip_address, {})
        return _failure("expired", "La licencia temporal vencida y necesita renovación.", row)

    row["blocked_reason"] = None
    row = _persist_license(row)
    lease_bundle = _issue_signed_lease(row)
    record_event(row["id"], "license.lease_issued", "api", actor_label, ip_address, {"licenseType": row["license_type"]})
    return {
        "ok": True,
        "code": "active",
        "message": "Licencia validada correctamente.",
        **lease_bundle,
    }


def refresh_license(license_key: str, machine_id: str, machine_name: str, ip_address: str | None, actor_label: str) -> dict:
    return activate_license(license_key, machine_id, machine_name, ip_address, actor_label)


def legacy_validate(license_key: str, machine_id: str, ip_address: str | None, actor_label: str) -> dict:
    license_key = sanitize_license_key(license_key)
    machine_id = sanitize_machine_id(machine_id)
    row = fetch_license_by_key(license_key)
    if not row:
        return {"valid": False, "reason": "not_found"}
    if row["status"] == "archived":
        return {"valid": False, "reason": "archived"}
    if row["status"] == "blocked":
        return {"valid": False, "reason": "blocked"}
    if row["license_type"] == "monthly":
        return {"valid": False, "reason": "upgrade_required"}
    if row.get("machine_id") and machine_id and row["machine_id"] != machine_id:
        record_event(row["id"], "legacy.machine_mismatch", "api", actor_label, ip_address, {"machineId": machine_id})
        return {"valid": False, "reason": "machine_mismatch"}
    if not row.get("machine_id") and machine_id:
        row["machine_id"] = machine_id
        row["machine_name"] = "Legacy client"
        row["activated_at"] = row.get("activated_at") or now_iso()
        row = _persist_license(row)
    record_event(row["id"], "legacy.validated", "api", actor_label, ip_address, {})
    return {"valid": True, "reason": "ok"}


def _parse_event_details(details_json: str | None) -> dict:
    raw = (details_json or "").strip()
    if not raw:
        return {}
    try:
        payload = json.loads(raw)
    except (TypeError, ValueError):
        return {}
    return payload if isinstance(payload, dict) else {}


def _machine_summary(machine_id: str | None, machine_name: str | None) -> str:
    safe_id = sanitize_text(machine_id or "", 128)
    safe_name = sanitize_machine_name(machine_name or "")
    if safe_name and safe_id:
        return f"{safe_name} ({safe_id})"
    return safe_name or safe_id


def _append_machine_summary(items: list[str], seen: set[str], machine_id: str | None, machine_name: str | None) -> None:
    summary = _machine_summary(machine_id, machine_name)
    if summary and summary not in seen:
        seen.add(summary)
        items.append(summary)


def _append_machine_summary_text(items: list[str], seen: set[str], summary: str | None) -> None:
    cleaned = sanitize_text(summary or "", 180)
    if cleaned and cleaned not in seen:
        seen.add(cleaned)
        items.append(cleaned)


def _append_machine_history_from_details(items: list[str], seen: set[str], details: dict) -> None:
    _append_machine_summary(items, seen, details.get("machineId"), details.get("machineName"))

    summaries = details.get("machineSummaries")
    if isinstance(summaries, list):
        for summary in summaries:
            _append_machine_summary_text(items, seen, str(summary))

    if isinstance(details.get("importedEquipment"), str):
        for chunk in details["importedEquipment"].split("|"):
            _append_machine_summary_text(items, seen, chunk)


def _normalize_history_license_type(value: str) -> str | None:
    raw = sanitize_text(value, 40).lower()
    mapping = {
        "lifetime": "lifetime",
        "de por vida": "lifetime",
        "deporvida": "lifetime",
        "deporvida": "lifetime",
        "demo": "demo",
        "por mes": "monthly",
        "monthly": "monthly",
        "mensual": "monthly",
    }
    return mapping.get(raw)


def _normalize_history_status(value: str) -> str | None:
    raw = sanitize_text(value, 40).lower()
    mapping = {
        "unused": "unused",
        "sin activar": "unused",
        "active": "active",
        "activa": "active",
        "expired": "expired",
        "vencida": "expired",
        "blocked": "blocked",
        "bloqueada": "blocked",
        "archived": "archived",
        "archivada": "archived",
    }
    return mapping.get(raw)


def _split_machine_summaries(value: str) -> list[str]:
    items: list[str] = []
    seen: set[str] = set()
    for chunk in (value or "").split("|"):
        _append_machine_summary_text(items, seen, chunk)
    return items


def _parse_primary_machine_summary(summary: str | None) -> tuple[str | None, str | None]:
    raw = sanitize_text(summary or "", 180)
    if not raw:
        return None, None

    match = MACHINE_SUMMARY_RE.fullmatch(raw)
    if match:
        machine_id = sanitize_machine_id(match.group("id"))
        machine_name = sanitize_machine_name(match.group("name"))
        return machine_id or None, machine_name or None

    machine_id = sanitize_machine_id(raw)
    if machine_id:
        return machine_id, None

    return None, sanitize_machine_name(raw) or None


def _normalize_history_timestamp(value: str) -> str | None:
    parsed = parse_iso(value)
    return to_iso(parsed) if parsed else None


def _build_imported_license_row(row_data: dict, existing: dict | None) -> dict:
    settings = current_app.config["PANORIA_SETTINGS"]
    now = now_iso()
    license_type = row_data["license_type"]
    status = row_data["license_status"]
    last_validated_at = row_data["last_validated_at"]
    machine_summaries = row_data["machine_summaries"]
    machine_id, machine_name = _parse_primary_machine_summary(machine_summaries[0] if machine_summaries else "")

    if existing:
        license_row = {**existing}
    else:
        license_row = {
            "id": str(uuid4()),
            "license_key": row_data["license_key"],
            "customer_name": row_data["customer_name"],
            "customer_phone": row_data["customer_phone"],
            "license_type": license_type,
            "status": "unused",
            "payment_status": "paid" if license_type == "monthly" else "not_applicable",
            "machine_id": None,
            "machine_name": None,
            "activated_at": None,
            "last_validated_at": None,
            "last_lease_issued_at": None,
            "last_lease_expires_at": None,
            "archived_at": None,
            "blocked_reason": None,
            "notes": "",
            "created_at": now,
            "updated_at": now,
        }

    license_row["customer_name"] = row_data["customer_name"]
    license_row["customer_phone"] = row_data["customer_phone"]
    license_row["license_key"] = row_data["license_key"]
    license_row["license_type"] = license_type
    license_row["archived_at"] = now if status == "archived" else None

    if license_type == "monthly":
        if status == "expired":
            license_row["payment_status"] = "unpaid"
        else:
            license_row["payment_status"] = "paid"
        if last_validated_at:
            validated_dt = parse_iso(last_validated_at)
            if validated_dt is not None:
                lease_end = validated_dt + timedelta(minutes=settings.monthly_lease_duration_minutes)
                if status in {"active", "blocked", "archived"} and lease_end <= utc_now():
                    lease_end = utc_now() + timedelta(minutes=settings.monthly_lease_duration_minutes)
                license_row["last_lease_expires_at"] = to_iso(lease_end)
                license_row["last_lease_issued_at"] = last_validated_at
            else:
                license_row["last_lease_expires_at"] = license_row.get("last_lease_expires_at")
        elif status in {"active", "blocked", "archived"}:
            license_row["last_lease_expires_at"] = to_iso(
                utc_now() + timedelta(minutes=settings.monthly_lease_duration_minutes)
            )
            license_row["last_lease_issued_at"] = now
        elif status == "unused":
            license_row["last_lease_expires_at"] = None
            license_row["last_lease_issued_at"] = None
    elif license_type == "demo":
        license_row["payment_status"] = "not_applicable"
        if last_validated_at:
            validated_dt = parse_iso(last_validated_at)
            if validated_dt is not None:
                lease_end = validated_dt + timedelta(minutes=settings.demo_lease_duration_minutes)
                if status in {"active", "blocked", "archived"} and lease_end <= utc_now():
                    lease_end = utc_now() + timedelta(minutes=settings.demo_lease_duration_minutes)
                license_row["last_lease_expires_at"] = to_iso(lease_end)
                license_row["last_lease_issued_at"] = last_validated_at
            else:
                license_row["last_lease_expires_at"] = license_row.get("last_lease_expires_at")
        elif status in {"active", "blocked", "archived"}:
            license_row["last_lease_expires_at"] = to_iso(
                utc_now() + timedelta(minutes=settings.demo_lease_duration_minutes)
            )
            license_row["last_lease_issued_at"] = now
        elif status == "unused":
            license_row["last_lease_expires_at"] = None
            license_row["last_lease_issued_at"] = None
    else:
        license_row["payment_status"] = "not_applicable"
        license_row["last_lease_expires_at"] = None
        license_row["last_lease_issued_at"] = last_validated_at

    if status == "unused":
        license_row["machine_id"] = None
        license_row["machine_name"] = None
        license_row["activated_at"] = None
    elif machine_id:
        license_row["machine_id"] = machine_id
        license_row["machine_name"] = machine_name or license_row.get("machine_name") or "Importado desde CSV"
        license_row["activated_at"] = license_row.get("activated_at") or last_validated_at or now
    elif not existing:
        license_row["machine_id"] = None
        license_row["machine_name"] = None
        license_row["activated_at"] = None

    license_row["last_validated_at"] = last_validated_at

    if status == "blocked":
        license_row["blocked_reason"] = "Bloqueada importada desde CSV."
    elif status == "archived":
        license_row["blocked_reason"] = "Archivada importada desde CSV."
    else:
        license_row["blocked_reason"] = None

    return license_row


def _insert_license_row(license_row: dict) -> dict:
    get_db().execute(
        """
        INSERT INTO licenses (
            id, license_key, customer_name, customer_phone, license_type, status, payment_status,
            machine_id, machine_name, activated_at, last_validated_at, last_lease_issued_at,
            last_lease_expires_at, archived_at, blocked_reason, notes, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            license_row["id"],
            license_row["license_key"],
            license_row["customer_name"],
            license_row.get("customer_phone", ""),
            license_row["license_type"],
            _stored_status(license_row),
            license_row["payment_status"],
            license_row.get("machine_id"),
            license_row.get("machine_name"),
            license_row.get("activated_at"),
            license_row.get("last_validated_at"),
            license_row.get("last_lease_issued_at"),
            license_row.get("last_lease_expires_at"),
            license_row.get("archived_at"),
            license_row.get("blocked_reason"),
            license_row.get("notes", ""),
            license_row["created_at"],
            license_row["updated_at"],
        ),
    )
    get_db().commit()
    return fetch_license_by_id(license_row["id"])


def import_license_history_csv(csv_bytes: bytes, actor_label: str, ip_address: str | None) -> tuple[dict | None, str | None]:
    if not csv_bytes:
        return None, "Selecciona un archivo CSV para importar."

    try:
        decoded = csv_bytes.decode("utf-8-sig")
    except UnicodeDecodeError:
        return None, "El archivo debe estar en UTF-8."

    reader = csv.DictReader(io.StringIO(decoded, newline=""))
    headers = tuple(reader.fieldnames or ())
    if not headers:
        return None, "El CSV no tiene encabezados."

    missing = [column for column in HISTORY_CSV_COLUMNS if column not in headers]
    if missing:
        return None, f"Faltan columnas requeridas: {', '.join(missing)}."

    imported = 0
    created = 0
    updated = 0

    for row_number, raw_row in enumerate(reader, start=2):
        if not any((value or "").strip() for value in raw_row.values()):
            continue

        license_key = sanitize_license_key(raw_row.get("Licencia", ""))
        if not license_key:
            return None, f"Fila {row_number}: la columna Licencia es obligatoria."
        existing = fetch_license_by_key(license_key)

        license_type = _normalize_history_license_type(raw_row.get("Tipo", ""))
        if not license_type:
            return None, f"Fila {row_number}: el tipo de licencia no es valido."

        license_status = _normalize_history_status(raw_row.get("Estado de licencia", ""))
        if not license_status:
            return None, f"Fila {row_number}: el estado de licencia no es valido."

        machine_summaries = _split_machine_summaries(raw_row.get("Equipos", ""))
        row_data = {
            "customer_name": sanitize_customer_name(raw_row.get("Nombre", "")),
            "customer_phone": sanitize_customer_phone(raw_row.get("Telefono", "")),
            "license_key": license_key,
            "license_type": license_type,
            "license_status": license_status,
            "machine_summaries": machine_summaries,
            "imported_equipment": sanitize_text(raw_row.get("Equipos", ""), 1000),
            "last_validated_at": _normalize_history_timestamp(raw_row.get("Ultima validacion", "")),
        }

        license_row = _build_imported_license_row(row_data, existing)

        if existing:
            license_row = _persist_license(license_row)
            event_type = "license.imported_updated"
            updated += 1
        else:
            license_row = _insert_license_row(license_row)
            event_type = "license.imported_created"
            created += 1

        imported += 1
        record_event(
            license_row["id"],
            event_type,
            "admin",
            actor_label,
            ip_address,
            {
                "licenseKey": license_key,
                "licenseType": license_type,
                "licenseStatus": license_status,
                "machineSummaries": machine_summaries,
                "importedEquipment": row_data["imported_equipment"],
                "lastValidatedAt": row_data["last_validated_at"],
            },
        )

    if imported == 0:
        return None, "El CSV no contiene filas para importar."

    return {"imported": imported, "created": created, "updated": updated}, None


def _license_type_label(license_type: str) -> str:
    if license_type == "lifetime":
        return "De por vida"
    if license_type == "demo":
        return "Demo"
    return "Por mes"


def _license_status_label(status: str) -> str:
    labels = {
        "unused": "Sin activar",
        "active": "Activa",
        "expired": "Vencida",
        "blocked": "Bloqueada",
        "archived": "Archivada",
    }
    return labels.get(status, status)


def list_license_history_rows() -> list[dict]:
    licenses = list_licenses()
    machine_history: dict[str, list[str]] = {}
    machine_seen: dict[str, set[str]] = {}

    for row in licenses:
        machine_history[row["id"]] = []
        machine_seen[row["id"]] = set()
        _append_machine_summary(
            machine_history[row["id"]],
            machine_seen[row["id"]],
            row.get("machine_id"),
            row.get("machine_name"),
        )

    events = get_db().execute(
        """
        SELECT license_id, details_json
        FROM license_events
        WHERE license_id IS NOT NULL
        ORDER BY created_at ASC, id ASC
        """
    ).fetchall()

    for event in events:
        license_id = event["license_id"]
        if license_id not in machine_history:
            continue
        details = _parse_event_details(event["details_json"])
        _append_machine_history_from_details(machine_history[license_id], machine_seen[license_id], details)

    rows: list[dict] = []
    for row in licenses:
        status = _computed_status(row)
        rows.append(
            {
                "customer_name": row["customer_name"],
                "customer_phone": row.get("customer_phone", ""),
                "license_key": row["license_key"],
                "license_type": _license_type_label(row["license_type"]),
                "license_status": _license_status_label(status),
                "machines": " | ".join(machine_history[row["id"]]) or "Sin asociar",
                "last_validated_at": row.get("last_validated_at") or "",
            }
        )
    return rows


def migrate_legacy_json() -> None:
    settings = current_app.config["PANORIA_SETTINGS"]
    db = get_db()
    existing = db.execute("SELECT COUNT(*) AS total FROM licenses").fetchone()["total"]
    if existing or not settings.legacy_db_file.exists():
        return

    try:
        payload = json.loads(settings.legacy_db_file.read_text(encoding="utf-8"))
    except Exception:
        return

    licenses_payload = payload.get("licenses", {})
    if not isinstance(licenses_payload, dict):
        return

    for key, legacy in licenses_payload.items():
        license_key = sanitize_license_key(key)
        if not license_key:
            continue
        machines = legacy.get("machines", {}) if isinstance(legacy.get("machines", {}), dict) else {}
        machine_id = None
        machine_name = None
        activated_at = None
        last_validated_at = None
        if machines:
            sorted_machines = sorted(
                machines.items(),
                key=lambda item: item[1].get("last_seen") or item[1].get("first_seen") or "",
                reverse=True,
            )
            machine_id = sorted_machines[0][0]
            machine_name = "Importado desde sistema anterior"
            activated_at = sorted_machines[-1][1].get("first_seen") or legacy.get("created_at") or now_iso()
            last_validated_at = sorted_machines[0][1].get("last_seen") or activated_at

        status = "blocked" if not legacy.get("active", False) else ("active" if machine_id else "unused")
        created_at = legacy.get("created_at") or now_iso()
        db.execute(
            """
            INSERT INTO licenses (
                id, license_key, customer_name, customer_phone, license_type, status, payment_status,
                machine_id, machine_name, activated_at, last_validated_at, last_lease_issued_at,
                last_lease_expires_at, archived_at, blocked_reason, notes, created_at, updated_at
            ) VALUES (?, ?, ?, '', 'lifetime', ?, 'not_applicable', ?, ?, ?, ?, NULL, NULL, NULL, ?, ?, ?, ?)
            """,
            (
                str(uuid4()),
                license_key,
                (legacy.get("label") or "Migrada")[:120],
                status,
                machine_id,
                machine_name,
                activated_at,
                last_validated_at,
                "Migrada desde licenses_db.json" if status == "blocked" else None,
                "Migrada automáticamente desde el backend legacy.",
                created_at,
                now_iso(),
            ),
        )

    db.commit()
