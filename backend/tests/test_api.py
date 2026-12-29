from datetime import datetime, timezone

import pytest
from fastapi.testclient import TestClient

from app.database import Base, engine, SessionLocal
from app.main import app, startup
from app.models import Alert, Severity, User
from app.security import create_access_token, hash_password

client = TestClient(app)


@pytest.fixture(autouse=True)
def reset_database():
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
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


def test_login_and_org_assets():
    token = login()
    response = client.get("/api/v1/assets", headers={"Authorization": f"Bearer {token}"})
    assert response.status_code == 200


def test_approval_cannot_be_executed_when_pending():
    analyst = login()
    analyst_headers = {"Authorization": f"Bearer {analyst}"}
    assets = client.get("/api/v1/assets", headers=analyst_headers).json()
    authorized = next(a for a in assets if a["authorized_for_response"])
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
    executed = client.post(
        f"/api/v1/approvals/{proposal.json()['id']}/execute",
        headers={"Authorization": f"Bearer {login('admin@froge.local', 'demo-admin')}"},
    )
    assert executed.status_code == 200
    assert executed.json()["status"] == "executed"
    repeated = client.post(
        f"/api/v1/approvals/{proposal.json()['id']}/execute",
        headers={"Authorization": f"Bearer {login('admin@froge.local', 'demo-admin')}"},
    )
    assert repeated.status_code == 409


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
