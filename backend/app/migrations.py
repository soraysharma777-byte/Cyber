from sqlalchemy import Engine, inspect, text


MIGRATIONS = (
    (
        "0001_security_event_envelope",
        "security_events",
        {
            "severity": "VARCHAR(16) NOT NULL DEFAULT 'medium'",
            "correlation_id": "VARCHAR(128)",
            "processing_status": "VARCHAR(32) NOT NULL DEFAULT 'processed'",
        },
    ),
    (
        "0002_detection_rule_tenant",
        "detection_rules",
        {
            "organization_id": "VARCHAR(64) NOT NULL DEFAULT 'demo-org'",
        },
    ),
    (
        "0003_alert_workflow_fields",
        "alerts",
        {
            "assigned_analyst_id": "VARCHAR(64)",
            "resolution_notes": "TEXT NOT NULL DEFAULT ''",
        },
    ),
)


def migrate_schema(engine: Engine) -> None:
    """Apply small additive compatibility migrations for existing local schemas."""
    with engine.begin() as connection:
        connection.execute(text(
            "CREATE TABLE IF NOT EXISTS schema_migrations "
            "(version VARCHAR(64) PRIMARY KEY, applied_at TIMESTAMP NOT NULL)"
        ))
        applied_versions = set(connection.execute(
            text("SELECT version FROM schema_migrations")
        ).scalars())

        for version, table_name, columns_to_add in MIGRATIONS:
            if version in applied_versions:
                continue
            if not inspect(connection).has_table(table_name):
                continue
            existing_columns = {
                column["name"] for column in inspect(connection).get_columns(table_name)
            }
            for column_name, column_definition in columns_to_add.items():
                if column_name not in existing_columns:
                    connection.execute(text(
                        f"ALTER TABLE {table_name} ADD COLUMN {column_name} {column_definition}"
                    ))
            connection.execute(
                text("INSERT INTO schema_migrations (version, applied_at) VALUES (:version, CURRENT_TIMESTAMP)"),
                {"version": version},
            )
