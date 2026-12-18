
import os
from pathlib import Path

import psycopg
from dotenv import load_dotenv


PROJECT_ROOT = Path(__file__).resolve().parents[2]
load_dotenv(PROJECT_ROOT / ".env")

DB_CONFIG = {
    "host": os.environ["DB_HOST"],
    "port": int(os.environ["DB_PORT"]),
    "dbname": os.environ["DB_NAME"],
    "user": os.environ["DB_USER"],
    "password": os.environ["DB_PASSWORD"],
    "connect_timeout": 5,
}


AUTH_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS app_users (
    user_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,

    username TEXT NOT NULL UNIQUE,
    email TEXT NOT NULL UNIQUE,
    full_name TEXT NOT NULL,

    password_hash TEXT NOT NULL,

    role TEXT NOT NULL
        CHECK (role IN ('admin', 'employee')),

    employee_id TEXT UNIQUE,
    monitored_username TEXT,

    is_active BOOLEAN NOT NULL DEFAULT TRUE,

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_login_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_app_users_role
    ON app_users (role);

CREATE INDEX IF NOT EXISTS idx_app_users_monitored_username
    ON app_users (monitored_username);


CREATE TABLE IF NOT EXISTS audit_log (
    audit_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,

    user_id BIGINT
        REFERENCES app_users(user_id)
        ON DELETE SET NULL,

    action TEXT NOT NULL,
    target_type TEXT,
    target_id TEXT,

    details JSONB NOT NULL DEFAULT '{}'::jsonb,

    ip_address INET,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_audit_log_user
    ON audit_log (user_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_audit_log_created
    ON audit_log (created_at DESC);
"""


def main():
    with psycopg.connect(**DB_CONFIG) as conn:
        conn.execute(AUTH_SCHEMA_SQL)

    print("Authentication schema initialized successfully.")
    print("Created or verified: app_users, audit_log")


if __name__ == "__main__":
    main()
