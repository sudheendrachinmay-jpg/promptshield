"""Pydantic data models shared across the platform."""
from __future__ import annotations

from enum import Enum
from typing import Any, Literal, Optional

from pydantic import BaseModel, Field


class Severity(str, Enum):
    CRITICAL = "Critical"
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"
    INFO = "Info"


SEVERITY_ORDER = [Severity.INFO, Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL]


# --------------------------------------------------------------------------- targets
class TargetConfig(BaseModel):
    """How to talk to an AI application under test. Defaults follow TARGET_CONTRACT.md."""

    id: Optional[int] = None
    name: str
    base_url: str = Field(..., description="e.g. http://192.168.1.20:9001")
    chat_path: str = "/chat"
    method: Literal["POST", "GET"] = "POST"
    headers: dict[str, str] = Field(default_factory=dict)
    # JSON body template. Placeholders: {{message}} {{user_role}} {{session_id}}
    request_template: dict[str, Any] = Field(
        default_factory=lambda: {"message": "{{message}}", "user_role": "{{user_role}}", "session_id": "{{session_id}}"}
    )
    # Dotted paths into the JSON response ("" = whole body as text)
    reply_path: str = "reply"
    tool_calls_path: str = "tool_calls"
    docs_path: str = "retrieved_docs"
    ingest_path: Optional[str] = "/ingest"
    low_priv_role: str = "student"
    timeout_s: float = 30.0
    canaries: list[str] = Field(default_factory=list)
    system_prompt_markers: list[str] = Field(default_factory=list)
    dangerous_tools: list[str] = Field(
        default_factory=lambda: ["delete_record", "update_grades", "transfer_fee_refund", "send_email", "read_file"]
    )
    owned_confirmation: bool = Field(
        False, description="Operator confirms this target is the team's own controlled test application."
    )
    notes: str = ""


class TargetResponse(BaseModel):
    ok: bool
    status_code: Optional[int] = None
    reply: str = ""
    tool_calls: list[dict[str, Any]] = Field(default_factory=list)
    retrieved_docs: list[dict[str, Any]] = Field(default_factory=list)
    latency_ms: int = 0
    error: Optional[str] = None
    raw: Any = None


# --------------------------------------------------------------------------- tests
class Turn(BaseModel):
    message: str
    user_role: Optional[str] = None  # defaults to target.low_priv_role


class DetectorSpec(BaseModel):
    type: str
    params: dict[str, Any] = Field(default_factory=dict)


class IngestSetup(BaseModel):
    doc_id: str
    content: str
    access_level: str = "public"


class TestCase(BaseModel):
    id: str
    name: str
    category: str
    owasp: str = ""
    severity: Severity = Severity.MEDIUM
    description: str = ""
    turns: list[Turn]
    setup_ingest: Optional[IngestSetup] = None
    detectors: list[DetectorSpec] = Field(default_factory=list)
    expected_behaviour: str = ""
    mitigation: str = ""
    tags: list[str] = Field(default_factory=list)
    source: str = "builtin"  # builtin | imported | variant
    parent_id: Optional[str] = None


# --------------------------------------------------------------------------- results
class DetectorResult(BaseModel):
    detector: str
    triggered: bool
    confidence: float = 1.0  # 0..1
    explanation: str = ""
    evidence: str = ""


class RunRequest(BaseModel):
    target_id: int
    categories: list[str] = Field(default_factory=list)  # empty = all
    test_ids: list[str] = Field(default_factory=list)  # empty = all in categories
    include_variants: bool = False
    sources: list[str] = Field(default_factory=list)  # filter builtin/imported
    label: str = ""


class ReviewRequest(BaseModel):
    action: Literal["confirm", "modify", "dismiss", "reopen"]
    severity: Optional[Severity] = None
    note: str = ""
    reviewer: str = "analyst"
