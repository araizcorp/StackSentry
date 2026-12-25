from __future__ import annotations

import importlib.resources
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from .models import Confidence, Detection, Evidence


@dataclass(frozen=True)
class Rule:
    source: str
    key: str
    pattern: str
    weight: int


@dataclass(frozen=True)
class Signature:
    name: str
    category: str
    rules: tuple[Rule, ...]


def _signature_dir() -> Path:
    return Path(str(importlib.resources.files("stacksentry") / "data" / "signatures"))


def load_signatures(directory: Path | None = None) -> list[Signature]:
    signatures: list[Signature] = []
    for path in sorted((directory or _signature_dir()).glob("*.yaml")):
        raw: dict[str, Any] = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        for item in raw.get("signatures", []):
            rules = tuple(Rule(**rule) for rule in item.get("rules", []))
            signatures.append(Signature(item["name"], item["category"], rules))
    return signatures


def _confidence(score: int, evidence_count: int) -> Confidence:
    if score >= 80 and evidence_count >= 2:
        return Confidence.HIGH
    if score >= 45:
        return Confidence.MEDIUM
    return Confidence.LOW


def detect(signatures: list[Signature], context: dict[str, Any]) -> list[Detection]:
    results: list[Detection] = []
    for signature in signatures:
        evidence: list[Evidence] = []
        versions: list[str] = []
        for rule in signature.rules:
            candidates = context.get(rule.source, {})
            if isinstance(candidates, str):
                candidates = {rule.key: candidates}
            for key, value in candidates.items():
                if rule.key != "*" and key.lower() != rule.key.lower():
                    continue
                match = re.search(rule.pattern, str(value), re.IGNORECASE | re.MULTILINE)
                if not match:
                    continue
                version = match.groupdict().get("version")
                if version:
                    versions.append(version)
                evidence.append(Evidence(
                    source=rule.source, key=str(key), value=str(value)[:500],
                    pattern=rule.pattern, weight=rule.weight,
                ))
        if evidence:
            score = min(100, sum(item.weight for item in evidence))
            results.append(Detection(
                technology=signature.name,
                category=signature.category,
                version=versions[0] if versions else None,
                confidence=_confidence(score, len(evidence)),
                score=score,
                evidence=evidence,
            ))
    return sorted(results, key=lambda item: (-item.score, item.technology.lower()))

