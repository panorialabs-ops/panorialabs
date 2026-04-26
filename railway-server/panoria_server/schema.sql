CREATE TABLE IF NOT EXISTS licenses (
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

CREATE INDEX IF NOT EXISTS idx_licenses_status ON licenses(status);
CREATE INDEX IF NOT EXISTS idx_licenses_type ON licenses(license_type);
CREATE INDEX IF NOT EXISTS idx_licenses_machine ON licenses(machine_id);

CREATE TABLE IF NOT EXISTS license_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    license_id TEXT,
    event_type TEXT NOT NULL,
    actor_type TEXT NOT NULL,
    actor_label TEXT NOT NULL,
    ip_address TEXT,
    details_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    FOREIGN KEY (license_id) REFERENCES licenses(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_license_events_license ON license_events(license_id);
CREATE INDEX IF NOT EXISTS idx_license_events_created ON license_events(created_at DESC);

CREATE TABLE IF NOT EXISTS rate_limit_hits (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scope TEXT NOT NULL,
    client_key TEXT NOT NULL,
    created_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_rate_limit_hits_lookup
ON rate_limit_hits(scope, client_key, created_at);
