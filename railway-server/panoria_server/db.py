from __future__ import annotations

import sqlite3
from pathlib import Path

from flask import current_app, g


def get_db() -> sqlite3.Connection:
    if "db" not in g:
        settings = current_app.config["PANORIA_SETTINGS"]
        connection = sqlite3.connect(settings.db_path, timeout=5)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("PRAGMA busy_timeout = 5000")
        g.db = connection
    return g.db


def close_db(_: object | None = None) -> None:
    connection = g.pop("db", None)
    if connection is not None:
        connection.close()


def init_app(app) -> None:
    app.teardown_appcontext(close_db)


def _ensure_column(db: sqlite3.Connection, table_name: str, column_name: str, column_sql: str) -> None:
    columns = {row["name"] for row in db.execute(f"PRAGMA table_info({table_name})").fetchall()}
    if column_name not in columns:
        db.execute(f"ALTER TABLE {table_name} ADD COLUMN {column_name} {column_sql}")


def _rebuild_licenses_table_for_demo(db: sqlite3.Connection) -> None:
    create_sql_row = db.execute(
        "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'licenses'"
    ).fetchone()
    create_sql = (create_sql_row["sql"] if create_sql_row else "") or ""
    if "'demo'" in create_sql:
        return

    db.executescript(
        """
        PRAGMA foreign_keys = OFF;

        CREATE TABLE licenses_new (
            id TEXT PRIMARY KEY,
            license_key TEXT NOT NULL UNIQUE,
            customer_name TEXT NOT NULL DEFAULT '',
            customer_phone TEXT NOT NULL DEFAULT '',
            license_type TEXT NOT NULL CHECK (license_type IN ('lifetime', 'monthly', 'demo')),
            status TEXT NOT NULL CHECK (status IN ('unused', 'active', 'expired', 'blocked')),
            payment_status TEXT NOT NULL CHECK (payment_status IN ('not_applicable', 'paid', 'unpaid')),
            machine_id TEXT,
            machine_name TEXT,
            activated_at TEXT,
            last_validated_at TEXT,
            last_lease_issued_at TEXT,
            last_lease_expires_at TEXT,
            archived_at TEXT,
            blocked_reason TEXT,
            notes TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );

        INSERT INTO licenses_new (
            id, license_key, customer_name, customer_phone, license_type, status, payment_status,
            machine_id, machine_name, activated_at, last_validated_at, last_lease_issued_at,
            last_lease_expires_at, archived_at, blocked_reason, notes, created_at, updated_at
        )
        SELECT
            id, license_key, customer_name, customer_phone, license_type, status, payment_status,
            machine_id, machine_name, activated_at, last_validated_at, last_lease_issued_at,
            last_lease_expires_at, archived_at, blocked_reason, notes, created_at, updated_at
        FROM licenses;

        DROP TABLE licenses;
        ALTER TABLE licenses_new RENAME TO licenses;

        CREATE INDEX IF NOT EXISTS idx_licenses_status ON licenses(status);
        CREATE INDEX IF NOT EXISTS idx_licenses_type ON licenses(license_type);
        CREATE INDEX IF NOT EXISTS idx_licenses_machine ON licenses(machine_id);
        PRAGMA foreign_keys = ON;
        """
    )


def ensure_database() -> None:
    schema_path = Path(current_app.root_path) / "schema.sql"
    db = get_db()
    db.executescript(schema_path.read_text(encoding="utf-8"))
    _ensure_column(db, "licenses", "customer_phone", "TEXT NOT NULL DEFAULT ''")
    _ensure_column(db, "licenses", "archived_at", "TEXT")
    _rebuild_licenses_table_for_demo(db)
    db.commit()
