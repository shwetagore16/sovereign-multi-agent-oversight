"""
PRUTL identity — Postgres connection/session handling (FR-8/FR-9, issue #12).

Two connection modes:
  bootstrap — superuser (POSTGRES_USER/PASSWORD), used exactly once at startup
              to apply schema DDL, create the prutl_app role, and GRANT it the
              minimum required privileges.
  runtime   — prutl_app (PRUTL_APP_USER/PASSWORD), used for all application
              work after the one-time bootstrap. If either app-role variable is
              missing, get_dsn()/connect() RAISE a clear configuration error —
              they never silently fall back to the superuser credentials.

Driver: psycopg v3 (pip package psycopg[binary]).
"""

import os
import re
from pathlib import Path

import psycopg
from psycopg import sql

_DEFAULTS = {
    "POSTGRES_USER": "sovereign",
    "POSTGRES_PASSWORD": "changeme",
    "POSTGRES_DB": "oversight",
    "POSTGRES_HOST": "postgres",
    "POSTGRES_PORT": "5432",
}

_SCHEMA_FILES = sorted(Path(__file__).parents[1].glob("*/schema.sql"))

_APP_USER_ENV = "PRUTL_APP_USER"
_APP_PASSWORD_ENV = "PRUTL_APP_PASSWORD"

_IDENTIFIER_RE = re.compile(r"^[a-zA-Z_][a-zA-Z0-9_]*$")


def _safe_identifier(name: str) -> str:
    """Reject identifiers that could be used for SQL injection."""
    if not _IDENTIFIER_RE.match(name):
        raise ValueError(f"unsafe Postgres identifier: {name!r}")
    return name


def _env(key: str, default: str | None = None) -> str:
    val = os.getenv(key, default)
    if val is None:
        raise ValueError(f"required environment variable {key} is not set")
    return val


def get_dsn(*, bootstrap: bool = False) -> str:
    """
    Builds a libpq DSN from environment variables.

    bootstrap=True  — uses POSTGRES_USER/PASSWORD (superuser for DDL).
    bootstrap=False — uses PRUTL_APP_USER/PASSWORD. If either is missing or
                      empty, raises immediately: a runtime connection must
                      NEVER silently fall back to the superuser role (a
                      privilege-escalation hazard, e.g. an app that quietly
                      connects with DDL rights).
    """
    db = os.getenv("POSTGRES_DB", _DEFAULTS["POSTGRES_DB"])
    host = os.getenv("POSTGRES_HOST", _DEFAULTS["POSTGRES_HOST"])
    port = os.getenv("POSTGRES_PORT", _DEFAULTS["POSTGRES_PORT"])

    if bootstrap:
        user = os.getenv("POSTGRES_USER", _DEFAULTS["POSTGRES_USER"])
        password = os.getenv("POSTGRES_PASSWORD", _DEFAULTS["POSTGRES_PASSWORD"])
        return f"postgres://{user}:{password}@{host}:{port}/{db}"

    app_user = os.getenv(_APP_USER_ENV, "")
    app_password = os.getenv(_APP_PASSWORD_ENV, "")
    if not app_user or not app_password:
        raise ValueError(
            f"{_APP_USER_ENV} and {_APP_PASSWORD_ENV} are required for runtime "
            "connections; refusing to fall back to the superuser role. Set both "
            "for the application role (e.g. in prutl/.env)."
        )
    return f"postgres://{app_user}:{app_password}@{host}:{port}/{db}"


def connect() -> psycopg.Connection:
    """
    Runtime connection — always uses the prutl_app role
    (PRUTL_APP_USER/PRUTL_APP_PASSWORD). If those are not configured,
    raises a clear configuration error instead of silently connecting as the
    superuser.
    The caller is responsible for closing the connection.
    """
    return psycopg.connect(get_dsn(bootstrap=False))


def bootstrap_connect() -> psycopg.Connection:
    """
    One-shot superuser connection for DDL + role creation at startup.
    """
    return psycopg.connect(get_dsn(bootstrap=True))


def _ensure_app_role(conn: psycopg.Connection) -> None:
    """
    Idempotently create prutl_app (non-superuser, LOGIN) and GRANT it the
    minimum privileges needed to run the gateway.  Skipped silently when
    PRUTL_APP_USER / PRUTL_APP_PASSWORD are not set.
    """
    app_user = os.getenv(_APP_USER_ENV, "")
    app_password = os.getenv(_APP_PASSWORD_ENV, "")
    if not app_user or not app_password:
        return

    safe_user = _safe_identifier(app_user)

    exists = conn.execute(
        "SELECT 1 FROM pg_roles WHERE rolname = %s", (app_user,)
    ).fetchone()
    if not exists:
        conn.execute(
            sql.SQL("CREATE ROLE {} LOGIN PASSWORD {}").format(
                sql.Identifier(safe_user),
                sql.Literal(app_password),
            )
        )

    conn.execute(
        sql.SQL("GRANT USAGE ON SCHEMA public TO {}").format(sql.Identifier(safe_user))
    )
    for table in ("agent_registry", "pending_challenges", "auth_challenges"):
        conn.execute(
            sql.SQL("GRANT SELECT, INSERT, UPDATE ON {} TO {}").format(
                sql.Identifier(table), sql.Identifier(safe_user)
            )
        )

    conn.execute(
        sql.SQL("GRANT SELECT, INSERT ON {} TO {}").format(
            sql.Identifier("audit_logs"), sql.Identifier(safe_user)
        )
    )

    conn.execute(
        sql.SQL("GRANT SELECT, INSERT, UPDATE ON {} TO {}").format(
            sql.Identifier("agent_rate_limits"), sql.Identifier(safe_user)
        )
    )


def init_schema(conn: psycopg.Connection | None = None) -> None:
    """
    Applies every package's schema.sql under src/ (identity, audit, ...),
    then creates prutl_app (if configured) with minimal privileges.
    Uses the superuser (bootstrap) connection for all DDL.
    Idempotent — safe to re-run at every startup.
    """
    owns_conn = conn is None
    if owns_conn:
        conn = bootstrap_connect()
    try:
        for schema_file in _SCHEMA_FILES:
            conn.execute(schema_file.read_text())
        _ensure_app_role(conn)
        conn.commit()
    finally:
        if owns_conn:
            conn.close()
