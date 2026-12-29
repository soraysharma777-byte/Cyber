from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import httpx

from .config import get_settings


AGENTS = [
    {"id": "security-event-analyst", "name": "Security Event Analyst", "status": "available"},
    {"id": "threat-intelligence", "name": "Threat Intelligence Analyst", "status": "available"},
    {"id": "network-analyst", "name": "Network Analyst", "status": "available"},
    {"id": "endpoint-analyst", "name": "Endpoint Analyst", "status": "available"},
    {"id": "identity-analyst", "name": "Identity Analyst", "status": "available"},
    {"id": "application-analyst", "name": "Application Security Analyst", "status": "available"},
    {"id": "cloud-analyst", "name": "Cloud Security Analyst", "status": "available"},
    {"id": "fraud-analyst", "name": "Fraud Analyst", "status": "available"},
    {"id": "vulnerability-analyst", "name": "Vulnerability Analyst", "status": "available"},
    {"id": "incident-commander", "name": "Incident Commander", "status": "available"},
    {"id": "response-planner", "name": "Response Planner", "status": "available"},
    {"id": "compliance-analyst", "name": "Compliance Analyst", "status": "available"},
    {"id": "model-evaluator", "name": "Model Evaluation Agent", "status": "available"},
    {"id": "quality-reviewer", "name": "Security Quality Reviewer", "status": "available"},
]


@dataclass
class LocalModelStatus:
    configured_provider: str
    available: bool
    detail: str
    endpoint: str


async def get_ollama_status() -> LocalModelStatus:
    endpoint = get_settings().ollama_url
    try:
        async with httpx.AsyncClient(timeout=2.0) as client:
            response = await client.get(f"{endpoint}/api/tags")
            response.raise_for_status()
            data = response.json()
            count = len(data.get("models", []))
            return LocalModelStatus("ollama", True, f"{count} local model(s) registered", endpoint)
    except Exception as exc:
        return LocalModelStatus("ollama", False, f"local provider unavailable: {type(exc).__name__}", endpoint)


async def analyze_with_ollama(prompt: str, evidence: dict[str, Any]) -> dict[str, Any]:
    status = await get_ollama_status()
    if not status.available:
        return {
            "summary": "Deterministic evidence summary only. No local model is currently available.",
            "uncertainty": "high",
            "evidence_references": evidence,
            "recommendations": ["Continue using deterministic detections", "Register and start a local Ollama model"],
            "execution_allowed": False,
        }
    raise RuntimeError("Model inference adapter registered but model selection and structured generation are not yet implemented")
