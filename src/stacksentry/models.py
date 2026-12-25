from __future__ import annotations

from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field, HttpUrl


class Confidence(StrEnum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"


class ExposureStatus(StrEnum):
    CONFIRMED = "CONFIRMED"
    PROBABLE = "PROBABLE"
    NEEDS_VERSION = "NEEDS_VERSION"
    INFORMATIONAL = "INFORMATIONAL"


class Evidence(BaseModel):
    source: str
    key: str
    value: str
    pattern: str
    weight: int = Field(ge=1, le=100)


class Detection(BaseModel):
    technology: str
    category: str
    version: str | None = None
    confidence: Confidence
    score: int = Field(ge=0, le=100)
    evidence: list[Evidence]


class Exposure(BaseModel):
    identifier: str
    technology: str
    severity: str
    status: ExposureStatus
    summary: str
    reasoning: str
    reference: str | None = None


class PostureFinding(BaseModel):
    level: str
    control: str
    detail: str
    evidence: str | None = None


class HttpObservation(BaseModel):
    requested_url: HttpUrl
    final_url: HttpUrl
    status_code: int
    elapsed_ms: int
    tls_version: str | None = None
    redirects: list[str] = []


class ScanResult(BaseModel):
    schema_version: str = "1.0"
    observation: HttpObservation
    detections: list[Detection] = []
    exposures: list[Exposure] = []
    facts: dict[str, list[str]] = {}
    posture: list[PostureFinding] = []
    errors: list[str] = []
    metadata: dict[str, Any] = {}

