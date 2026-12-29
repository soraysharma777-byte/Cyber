import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import sessionmaker

from app.database import Base, engine
from app.main import app, startup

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
