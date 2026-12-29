from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field


class LoginRequest(BaseModel):
    email: str
    password: str


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"


class UserResponse(BaseModel):
    id: str
    name: str
    email: str
    role: str
    organization_id: str


class AssetCreate(BaseModel):
    name: str
    asset_type: str
    criticality: str = "medium"
    authorized_for_response: bool = False
    metadata: dict[str, Any] = Field(default_factory=dict)


class AssetResponse(BaseModel):
    id: str
    name: str
    asset_type: str
    criticality: str
    authorized_for_response: bool
    state: str


class EventCreate(BaseModel):
    source: str
    event_type: str
    timestamp: datetime
    asset_id: str | None = None
    user_identity: str | None = None
    payload: dict[str, Any]


class AlertResponse(BaseModel):
    id: str
    title: str
    description: str
    severity: str
    confidence: float
    status: str
    asset_id: str | None
    evidence: dict[str, Any]
    created_at: datetime


class IncidentCreate(BaseModel):
    title: str
    summary: str
    severity: str = "medium"
    alert_ids: list[str] = Field(default_factory=list)


class ProposalCreate(BaseModel):
    incident_id: str
    asset_id: str
    action: str
    explanation: str
    evidence: dict[str, Any] = Field(default_factory=dict)
    risk_level: str = "medium"
    expires_minutes: int = Field(default=30, ge=5, le=1440)


class ProposalDecision(BaseModel):
    reason: str = ""
