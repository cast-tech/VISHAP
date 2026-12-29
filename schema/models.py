from __future__ import annotations

import uuid
from datetime import datetime, timezone
from enum import Enum
from typing import Literal, Optional

from pydantic import BaseModel, Field

def _now() -> datetime:
    return datetime.now(timezone.utc)

def _uuid() -> uuid.UUID:
    return uuid.uuid4()

Language = Literal["c", "python", "java"]

class TriageStatus(str, Enum):
    pending = "pending"
    confirmed = "confirmed"
    dropped_false_positive = "dropped_false_positive"
    needs_review = "needs_review"

class FeasibilityStatus(str, Enum):
    not_yet_run = "not_yet_run"
    static_only_not_verified = "static_only_not_verified"
    poc_reproduced = "poc_reproduced"
    poc_failed = "poc_failed"

class FlowStep(BaseModel):
    file: str
    line_start: int
    line_end: int
    method: str
    code_snippet: str

class POCEvidence(BaseModel):
    kind: Literal["poc"] = "poc"
    poc_code: str
    stdout: str = ""
    stderr: str = ""
    exit_code: Optional[int] = None
    reproduced: bool = False

class FixSuggestion(BaseModel):
    diff: str
    explanation: str
    model_name: str
    generated_at: datetime = Field(default_factory=_now)

class Finding(BaseModel):
    id: uuid.UUID = Field(default_factory=_uuid)
    run_id: uuid.UUID
    cwe_id: str
    bug_class: str
    language: Language
    project_path: str

    source_file: str
    source_line: int
    sink_file: str
    sink_line: int
    taint_flow: list[FlowStep] = Field(default_factory=list)

    query_name: str
    engine_confidence: Literal["low", "medium", "high"] = "medium"

    triage_status: TriageStatus = TriageStatus.pending
    triage_explanation: Optional[str] = None
    dedup_group_id: Optional[uuid.UUID] = None

    second_tier_status: Optional[TriageStatus] = None
    second_tier_explanation: Optional[str] = None
    second_tier_model: Optional[str] = None

    feasibility_status: FeasibilityStatus = FeasibilityStatus.not_yet_run
    feasibility_evidence: Optional[POCEvidence] = None

    suggested_fix: Optional[FixSuggestion] = None

    created_at: datetime = Field(default_factory=_now)
    updated_at: datetime = Field(default_factory=_now)
    metadata: dict = Field(default_factory=dict)
