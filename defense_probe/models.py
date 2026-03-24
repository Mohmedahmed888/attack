"""Structured data types for scan results and evidence."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class RiskLevel(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


@dataclass
class FormInput:
    name: str
    input_type: str
    value: str | None


@dataclass
class DiscoveredForm:
    """A single HTML form discovered during crawling."""

    page_url: str
    action: str
    method: str
    inputs: list[FormInput]
    has_csrf_candidate: bool
    csrf_field_names: list[str] = field(default_factory=list)


@dataclass
class RedirectHop:
    status_code: int
    url: str


@dataclass
class RequestRecord:
    """One HTTP exchange (evidence)."""

    url: str
    method: str
    payload_summary: dict[str, Any] | None
    status_code: int | None
    response_length: int
    elapsed_ms: float
    redirect_chain: list[RedirectHop]
    final_url: str
    content_type: str | None
    error: str | None = None


@dataclass
class Anomaly:
    """Detected deviation from expected baseline or policy (defensive)."""

    kind: str
    description: str
    risk: RiskLevel
    related_url: str
    evidence: dict[str, Any] = field(default_factory=dict)


@dataclass
class ScanResult:
    start_url: str
    endpoints_tested: list[str]
    forms_discovered: list[DiscoveredForm]
    request_records: list[RequestRecord]
    anomalies: list[Anomaly]
    metadata: dict[str, Any] = field(default_factory=dict)
