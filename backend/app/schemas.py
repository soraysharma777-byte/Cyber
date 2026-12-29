import json
from datetime import datetime, timezone
from typing import Any

from pydantic import BaseModel, Field, field_validator, model_validator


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
    source: str = Field(min_length=1, max_length=128)
    event_type: str = Field(min_length=1, max_length=128)
    timestamp: datetime
    asset_id: str | None = Field(default=None, max_length=64)
    user_identity: str | None = Field(default=None, max_length=256)
    payload: dict[str, Any]

    @field_validator("timestamp")
    @classmethod
    def require_timezone_aware_timestamp(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("timestamp must include a timezone")
        return value.astimezone(timezone.utc).replace(tzinfo=None)

    @model_validator(mode="after")
    def limit_payload_size(self):
        if len(json.dumps(self.payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")) > 65536:
            raise ValueError("payload must be 64 KiB or smaller")
        return self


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
