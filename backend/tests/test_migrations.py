"""Alembic migration verification against a throwaway SQLite database."""

from __future__ import annotations

from pathlib import Path

from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, inspect

from app.core.config import settings

BACKEND_ROOT = Path(__file__).resolve().parents[1]
EXPECTED_TABLES = {
    "users",
    "activity_logs",
    "email_artifacts",
    "investigations",
    "analysis_jobs",
    "analysis_results",
    "attachments",
    "analyst_notes",
    "findings",
    "indicators",
    "investigation_indicators",
    "threat_intelligence_results",
    "integrations",
    "campaigns",
    "campaign_investigations",
    "reports",
    "system_settings",
}


def test_alembic_upgrade_head_and_downgrade_base(tmp_path: Path, monkeypatch) -> None:
    database_file = tmp_path / "migration-test.db"
    monkeypatch.setattr(settings, "database_url", f"sqlite:///{database_file.as_posix()}")

    config = Config(str(BACKEND_ROOT / "alembic.ini"))
    config.set_main_option("script_location", str(BACKEND_ROOT / "migrations"))
    # Avoid environment-config interference: point alembic.ini resolution at the backend.
    config.set_main_option("prepend_sys_path", str(BACKEND_ROOT))

    command.upgrade(config, "head")

    engine = create_engine(settings.database_url)
    try:
        tables = set(inspect(engine).get_table_names())
        assert EXPECTED_TABLES <= tables, EXPECTED_TABLES - tables
        assert "alembic_version" in tables
        user_columns = {column["name"] for column in inspect(engine).get_columns("users")}
        assert {"id", "username", "email", "password_hash", "role", "is_active"} <= user_columns
        investigation_columns = {column["name"] for column in inspect(engine).get_columns("investigations")}
        assert {"id", "investigation_number", "risk_score", "severity", "analysis_status"} <= investigation_columns
    finally:
        engine.dispose()

    # The migration defines a single head revision; downgrading removes all app tables.
    from alembic.script import ScriptDirectory

    script = ScriptDirectory.from_config(config)
    assert len(script.get_heads()) == 1
    assert script.get_heads()[0] == "0001_initial"

    command.downgrade(config, "base")
    engine = create_engine(settings.database_url)
    try:
        remaining = set(inspect(engine).get_table_names())
        assert not (EXPECTED_TABLES & remaining), EXPECTED_TABLES & remaining
    finally:
        engine.dispose()
