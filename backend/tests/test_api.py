from datetime import datetime, timezone

import pytest
from fastapi.testclient import TestClient

from app import ai
from app.database import Base, engine, SessionLocal
from app.migrations import migrate_schema
from app import main as main_module
from app.main import app, event_rate_limiter, login_rate_limiter, startup
from app.models import Alert, SecurityEvent, Severity, User, uuid_text
from app.security import create_access_token, hash_password

client = TestClient(app)


@pytest.fixture(autouse=True)
def reset_database():
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    login_rate_limiter.reset()
    event_rate_limiter.reset()
    startup()
    yield


def login(email="analyst@froge.local", password="demo-analyst"):
    response = client.post("/api/v1/auth/login", json={"email": email, "password": password})
    assert response.status_code == 200
    return response.json()["access_token"]


def test_health_is_healthy():
    response = client.get("/api/v1/health")
    assert response.status_code == 200
    assert response.json()["response_mode"] == "simulation"


def test_login_is_throttled_after_repeated_failures():
    for _ in range(10):
        response = client.post(
            "/api/v1/auth/login",
            json={"email": "analyst@froge.local", "password": "wrong-password"},
        )
        assert response.status_code == 401
    limited = client.post(
        "/api/v1/auth/login",
        json={"email": "analyst@froge.local", "password": "wrong-password"},
    )
    assert limited.status_code == 429


def test_login_and_org_assets():
    token = login()
    response = client.get("/api/v1/assets", headers={"Authorization": f"Bearer {token}"})
    assert response.status_code == 200


def test_approval_cannot_be_executed_when_pending():
    analyst = login()
    analyst_headers = {"Authorization": f"Bearer {analyst}"}
    assets = client.get("/api/v1/assets", headers=analyst_headers).json()
    authorized = next(a for a in assets if a["authorized_for_response"])
    event = client.post("/api/v1/events", headers=analyst_headers, json={
        "source": "synthetic-idp",
        "event_type": "authentication.failed",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "user_identity": "synthetic-user",
        "payload": {"result": "failure"},
    }).json()
    incident = client.post("/api/v1/incidents", headers=analyst_headers, json={
        "title": "Synthetic incident",
        "summary": "Synthetic test",
        "severity": "high",
    }).json()
    proposal = client.post("/api/v1/approvals", headers=analyst_headers, json={
        "incident_id": incident["id"],
        "asset_id": authorized["id"],
        "action": "isolate_test_endpoint",
        "explanation": "Contain synthetic test endpoint",
        "evidence_event_ids": [event["event_id"]],
        "risk_level": "high",
        "expires_minutes": 30,
    })
    assert proposal.status_code == 201
    execute = client.post(
        f"/api/v1/approvals/{proposal.json()['id']}/execute",
        headers={"Authorization": f"Bearer {login('admin@froge.local', 'demo-admin')}"},
    )
    assert execute.status_code == 409
    approved = client.post(
        f"/api/v1/approvals/{proposal.json()['id']}/approve",
        headers={"Authorization": f"Bearer {login('approver@froge.local', 'demo-approver')}"},
        json={"reason": "Synthetic test approval"},
    )
    assert approved.status_code == 200
    assert approved.json()["status"] == "approved"
    approver_execute = client.post(
        f"/api/v1/approvals/{proposal.json()['id']}/execute",
        headers={"Authorization": f"Bearer {login('approver@froge.local', 'demo-approver')}"},
    )
    assert approver_execute.status_code == 403
    executed = client.post(
        f"/api/v1/approvals/{proposal.json()['id']}/execute",
        headers={"Authorization": f"Bearer {login('admin@froge.local', 'demo-admin')}"},
    )
    assert executed.status_code == 200
    assert executed.json()["status"] == "executed"
    assert executed.json()["execution_result"]["verified"] is False
    assert executed.json()["execution_result"]["rollback_supported"] is False
    repeated = client.post(
        f"/api/v1/approvals/{proposal.json()['id']}/execute",
        headers={"Authorization": f"Bearer {login('admin@froge.local', 'demo-admin')}"},
    )
    assert repeated.status_code == 409


def test_incident_lifecycle_timeline_and_risk_are_tenant_scoped():
    token = login()
    headers = {"Authorization": f"Bearer {token}"}
    incident = client.post("/api/v1/incidents", headers=headers, json={
        "title": "Synthetic incident",
        "summary": "Incident lifecycle test",
        "severity": "high",
    }).json()
    note = client.post(
        f"/api/v1/incidents/{incident['id']}/notes",
        headers=headers,
        json={"text": "Analyst is reviewing the synthetic evidence."},
    )
    assert note.status_code == 201
    update = client.patch(
        f"/api/v1/incidents/{incident['id']}",
        headers=headers,
        json={"status": "contained"},
    )
    assert update.status_code == 200
    assert update.json()["status"] == "contained"
    timeline = client.get(f"/api/v1/incidents/{incident['id']}/timeline", headers=headers)
    assert timeline.status_code == 200
    assert [entry["action"] for entry in timeline.json()] == ["created", "analyst_note", "updated"]
    risk = client.get(f"/api/v1/incidents/{incident['id']}/risk", headers=headers)
    assert risk.status_code == 200
    assert risk.json()["score"] == 65
    assert "not a calibrated probability" in risk.json()["methodology"]
    null_title = client.patch(
        f"/api/v1/incidents/{incident['id']}",
        headers=headers,
        json={"title": None},
    )
    assert null_title.status_code == 422


def test_response_proposal_cannot_reference_another_organizations_event():
    db = SessionLocal()
    try:
        event = SecurityEvent(
            id=uuid_text(),
            organization_id="another-org",
            source="synthetic-idp",
            event_type="authentication.failed",
            timestamp=datetime.now(timezone.utc).replace(tzinfo=None),
            payload={"result": "failure"},
            dedupe_key="foreign-proposal-evidence",
        )
        db.add(event)
        db.commit()
        event_id = event.id
    finally:
        db.close()

    headers = {"Authorization": f"Bearer {login()}"}
    assets = client.get("/api/v1/assets", headers=headers).json()
    authorized = next(asset for asset in assets if asset["authorized_for_response"])
    incident = client.post("/api/v1/incidents", headers=headers, json={
        "title": "Synthetic incident",
        "summary": "Cross-tenant proposal test",
        "severity": "high",
    }).json()
    response = client.post("/api/v1/approvals", headers=headers, json={
        "incident_id": incident["id"],
        "asset_id": authorized["id"],
        "action": "isolate_test_endpoint",
        "explanation": "Review synthetic evidence",
        "evidence_event_ids": [event_id],
    })
    assert response.status_code == 404


def test_ai_analysis_endpoint_returns_labelled_fallback_and_audit(monkeypatch):
    async def fallback(request):
        return ai.deterministic_fallback(request)

    monkeypatch.setattr(main_module, "analyze_with_ollama", fallback)
    token = login()
    headers = {"Authorization": f"Bearer {token}"}
    response = client.post("/api/v1/ai/analyse", headers=headers, json={
        "prompt": "Analyze only this event",
        "evidence": [{"id": "event-1", "type": "authentication.failed"}],
    })
    assert response.status_code == 200
    assert response.json()["analysis_mode"] == "deterministic_fallback"
    assert "no AI analysis was performed" in response.json()["summary"]
    audit = client.get("/api/v1/audit", headers=headers).json()
    assert any(entry["action"] == "analyse" for entry in audit)


def test_ai_analysis_redacts_sensitive_evidence_before_provider(monkeypatch):
    received = {}

    async def capture(request):
        received["request"] = request
        return ai.deterministic_fallback(request)

    monkeypatch.setattr(main_module, "analyze_with_ollama", capture)
    headers = {"Authorization": f"Bearer {login()}"}
    response = client.post("/api/v1/ai/analyse", headers=headers, json={
        "prompt": "Review contact analyst@example.test",
        "evidence": [{
            "id": "event-safe-id",
            "type": "application.log",
            "details": {
                "message": (
                    "api_key=super-secret-value; Authorization: Bearer another-secret; "
                    "contact analyst@example.test"
                ),
                "nested": ["Account 1234567890123456"],
            },
        }],
    })
    assert response.status_code == 200
    sent = received["request"].model_dump(mode="json")
    serialized = str(sent)
    assert "super-secret-value" not in serialized
    assert "another-secret" not in serialized
    assert "analyst@example.test" not in serialized
    assert "1234567890123456" not in serialized
    assert "event-safe-id" in serialized
    assert "[REDACTED]" in serialized
    audit = client.get("/api/v1/audit", headers=headers).json()
    analysis_audit = next(entry for entry in audit if entry["action"] == "analyse")
    assert analysis_audit["details"]["redaction_counts"] == {
        "credential": 2,
        "email": 2,
        "financial_identifier": 1,
    }


def test_privacy_redaction_preview_masks_secrets_and_audits_counts():
    headers = {"Authorization": f"Bearer {login()}"}
    response = client.post("/api/v1/privacy/redact", headers=headers, json={
        "text": "password=hunter2 user analyst@example.test phone +1 415-555-2671",
    })
    assert response.status_code == 200
    assert "hunter2" not in response.json()["redacted_text"]
    assert "analyst@example.test" not in response.json()["redacted_text"]
    assert "415-555-2671" not in response.json()["redacted_text"]
    assert response.json()["redaction_counts"] == {
        "credential": 1,
        "email": 1,
        "phone": 1,
    }
    audit = client.get("/api/v1/audit", headers=headers).json()
    redaction_audit = next(entry for entry in audit if entry["action"] == "preview_redaction")
    assert "hunter2" not in str(redaction_audit)


def test_event_deduplication_is_organization_scoped():
    db = SessionLocal()
    try:
        other_user = User(
            organization_id="another-org",
            email="other@froge.local",
            password_hash=hash_password("another-test-password"),
            name="Other Organization",
            role="analyst",
        )
        db.add(other_user)
        db.commit()
        other_token = create_access_token(other_user)
    finally:
        db.close()

    event = {
        "source": "synthetic-test",
        "event_type": "authentication.failed",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "user_identity": "test-user",
        "payload": {"result": "failure"},
    }
    first = client.post(
        "/api/v1/events",
        headers={"Authorization": f"Bearer {login()}"},
        json=event,
    )
    second = client.post(
        "/api/v1/events",
        headers={"Authorization": f"Bearer {other_token}"},
        json=event,
    )
    assert first.status_code == second.status_code == 201
    assert first.json()["event_id"] != second.json()["event_id"]


def test_event_rejects_timezone_naive_timestamp_and_oversized_payload():
    headers = {"Authorization": f"Bearer {login()}"}
    naive = client.post("/api/v1/events", headers=headers, json={
        "source": "test",
        "event_type": "authentication.failed",
        "timestamp": "2026-12-29T07:00:00",
        "payload": {},
    })
    assert naive.status_code == 422
    oversized = client.post("/api/v1/events", headers=headers, json={
        "source": "test",
        "event_type": "authentication.failed",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "payload": {"large": "x" * 65537},
    })
    assert oversized.status_code == 422
    unknown_field = client.post("/api/v1/events", headers=headers, json={
        "source": "test",
        "event_type": "authentication.failed",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "organization_id": "attacker-selected-tenant",
        "payload": {},
    })
    assert unknown_field.status_code == 422


def test_incident_cannot_attach_another_organizations_alert():
    db = SessionLocal()
    try:
        alert = Alert(
            organization_id="another-org",
            title="Private alert",
            description="Belongs to another organization",
            severity=Severity.high,
            confidence=0.9,
            evidence={},
        )
        db.add(alert)
        db.commit()
        alert_id = alert.id
    finally:
        db.close()

    response = client.post(
        "/api/v1/incidents",
        headers={"Authorization": f"Bearer {login()}"},
        json={
            "title": "Synthetic incident",
            "summary": "Attempt to reference foreign evidence",
            "severity": "high",
            "alert_ids": [alert_id],
        },
    )
    assert response.status_code == 404


def test_repeated_failed_login_detection_explains_threshold_and_references_events():
    token = login()
    headers = {"Authorization": f"Bearer {token}"}
    event_ids = []
    for index in range(5):
        response = client.post("/api/v1/events", headers=headers, json={
            "source": "synthetic-idp",
            "event_type": "authentication.failed",
            "timestamp": datetime(2026, 12, 29, 7, 0, index, tzinfo=timezone.utc).isoformat(),
            "user_identity": "synthetic-threshold-user",
            "payload": {"result": "failure", "sequence": index},
        })
        assert response.status_code == 201
        event_ids.append(response.json()["event_id"])
    alerts = client.get("/api/v1/alerts", headers=headers).json()
    assert len(alerts) == 1
    assert alerts[0]["evidence"]["event_ids"] == event_ids
    assert alerts[0]["evidence"]["threshold"] == 5
    assert "5 authentication.failed events" in alerts[0]["evidence"]["reason"]
    sixth = client.post("/api/v1/events", headers=headers, json={
        "source": "synthetic-idp",
        "event_type": "authentication.failed",
        "timestamp": datetime(2026, 12, 29, 7, 0, 6, tzinfo=timezone.utc).isoformat(),
        "user_identity": "synthetic-threshold-user",
        "payload": {"result": "failure", "sequence": 6},
    })
    assert sixth.status_code == 201
    assert len(client.get("/api/v1/alerts", headers=headers).json()) == 1


def test_event_ingestion_rate_limit_is_applied_by_organization_user(monkeypatch):
    monkeypatch.setattr(event_rate_limiter, "attempts", 1)
    token = login()
    headers = {"Authorization": f"Bearer {token}"}
    event = {
        "source": "synthetic-idp",
        "event_type": "authentication.succeeded",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "payload": {"result": "success"},
    }
    first = client.post("/api/v1/events", headers=headers, json=event)
    second = client.post("/api/v1/events", headers=headers, json=event)
    assert first.status_code == 201
    assert second.status_code == 429


def test_event_contract_persists_severity_correlation_and_processing_state():
    token = login()
    response = client.post("/api/v1/events", headers={"Authorization": f"Bearer {token}"}, json={
        "source": "synthetic-idp",
        "event_type": "authentication.succeeded",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "severity": "low",
        "correlation_id": "test-correlation-1",
        "payload": {"result": "success"},
    })
    assert response.status_code == 201
    stored = client.get("/api/v1/events", headers={"Authorization": f"Bearer {token}"}).json()[0]
    assert stored["severity"] == "low"
    assert stored["correlation_id"] == "test-correlation-1"
    assert stored["processing_status"] == "processed"


def test_schema_migration_adds_event_envelope_columns_to_existing_sqlite(tmp_path):
    from sqlalchemy import create_engine, inspect, text

    legacy_engine = create_engine(f"sqlite:///{tmp_path / 'legacy.db'}")
    try:
        with legacy_engine.begin() as connection:
            connection.execute(text("CREATE TABLE security_events (id VARCHAR PRIMARY KEY)"))
            connection.execute(text("INSERT INTO security_events (id) VALUES ('legacy-event')"))
        migrate_schema(legacy_engine)
        columns = {column["name"] for column in inspect(legacy_engine).get_columns("security_events")}
        assert {"severity", "correlation_id", "processing_status"} <= columns
        with legacy_engine.connect() as connection:
            row = connection.execute(text(
                "SELECT severity, processing_status FROM security_events WHERE id='legacy-event'"
            )).one()
        assert row == ("medium", "processed")
        migrate_schema(legacy_engine)
    finally:
        legacy_engine.dispose()


def test_detection_rule_management_is_tenant_scoped():
    admin_headers = {"Authorization": f"Bearer {login('admin@froge.local', 'demo-admin')}"}
    created = client.post("/api/v1/detections", headers=admin_headers, json={
        "name": "Synthetic API Abuse",
        "description": "Detect repeated unusual API usage.",
        "rule_type": "correlation",
        "severity": "high",
        "enabled": True,
        "config": {"threshold": 20, "window_minutes": 5},
    })
    assert created.status_code == 201
    rule = created.json()
    updated = client.patch(
        f"/api/v1/detections/{rule['id']}",
        headers=admin_headers,
        json={"enabled": False, "severity": "medium"},
    )
    assert updated.status_code == 200
    assert updated.json()["enabled"] is False
    assert updated.json()["severity"] == "medium"


def test_integration_configuration_does_not_claim_live_connection():
    admin_headers = {"Authorization": f"Bearer {login('admin@froge.local', 'demo-admin')}"}
    created = client.post("/api/v1/integrations", headers=admin_headers, json={
        "provider": "sentinel",
        "enabled": True,
        "credential_ref": "approved-secret-vault-reference",
        "capabilities": ["alerts", "incidents"],
        "config": {"tenant": "synthetic"},
    })
    assert created.status_code == 201
    assert created.json()["status"] == "configured"
    tested = client.post(
        f"/api/v1/integrations/{created.json()['id']}/test",
        headers=admin_headers,
    )
    assert tested.status_code == 200
    assert tested.json()["status"] == "configured"
    assert "no provider connectivity test" in tested.json()["detail"]


def test_policy_vulnerability_team_and_report_endpoints_use_tenant_records():
    admin_headers = {"Authorization": f"Bearer {login('admin@froge.local', 'demo-admin')}"}
    policy = client.post("/api/v1/policies", headers=admin_headers, json={
        "name": "Human approval policy",
        "description": "External response actions require approval.",
        "status": "active",
        "config": {"approval_required": True},
    })
    assert policy.status_code == 201
    policy_update = client.patch(
        f"/api/v1/policies/{policy.json()['id']}",
        headers=admin_headers,
        json={"status": "draft"},
    )
    assert policy_update.status_code == 200
    assert policy_update.json()["version"] == 2

    assets = client.get("/api/v1/assets", headers=admin_headers).json()
    vulnerability = client.post("/api/v1/vulnerabilities", headers=admin_headers, json={
        "identifier": "SYNTH-CVE-2026-0001",
        "title": "Synthetic test finding",
        "severity": "high",
        "source": "synthetic-scanner",
        "asset_id": assets[0]["id"],
        "evidence": {"finding": "synthetic"},
        "remediation_notes": "Validated in test environment only.",
    })
    assert vulnerability.status_code == 201

    team = client.get("/api/v1/team", headers=admin_headers)
    assert team.status_code == 200
    assert any(member["email"] == "admin@froge.local" for member in team.json())

    report = client.get("/api/v1/reports/summary", headers=admin_headers)
    assert report.status_code == 200
    assert report.json()["generated_from"] == "stored_records"
    csv_report = client.get("/api/v1/reports/assets.csv", headers=admin_headers)
    assert csv_report.status_code == 200
    assert "text/csv" in csv_report.headers["content-type"]
