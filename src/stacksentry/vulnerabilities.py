from __future__ import annotations

from packaging.specifiers import SpecifierSet
from packaging.version import InvalidVersion, Version

from .cve_db import active_rules
from .models import Detection, Exposure, ExposureStatus


def correlate(detections: list[Detection]) -> list[Exposure]:
    """Correlate detections with the local vulnerability database.

    Only evidence-backed claims are reported as exposures:

    - observed version inside the affected range -> CONFIRMED
    - observed version that cannot be normalized  -> PROBABLE
    - no observed version -> a single INFORMATIONAL note per technology
      (never one row per CVE: an unverifiable CVE is noise, not a finding)
    - rules without an affected range are never listed row by row
    """
    rules, origin = active_rules()
    exposures: list[Exposure] = []
    for detection in detections:
        matched = [r for r in rules if r["technology"].lower() == detection.technology.lower()]
        if not matched:
            continue
        if not detection.version:
            exposures.append(Exposure(
                identifier="INFO",
                technology=detection.technology,
                severity="INFORMATIONAL",
                status=ExposureStatus.INFORMATIONAL,
                summary=f"{len(matched)} known CVEs reference this technology in the local database.",
                reasoning=(
                    "No version was observed, so none of them could be verified against "
                    f"this target. Update or widen collection first (source: {origin})."
                ),
                reference=None,
            ))
            continue
        for rule in matched:
            if not rule.get("affected"):
                continue  # no affected range -> nothing verifiable -> not a finding
            try:
                affected = Version(detection.version) in SpecifierSet(rule["affected"])
            except InvalidVersion:
                exposures.append(Exposure(
                    identifier=rule["identifier"], technology=detection.technology,
                    severity=rule["severity"], status=ExposureStatus.PROBABLE,
                    summary=rule["summary"],
                    reasoning="A version string was observed but could not be normalized reliably.",
                    reference=rule.get("reference"),
                ))
                continue
            if not affected:
                continue
            reasoning = f"Observed version {detection.version} satisfies {rule['affected']}."
            summary = rule["summary"]
            if rule.get("kev"):
                reasoning += " Listed in CISA KEV (actively exploited)."
                summary = f"[KEV] {summary}"
            exposures.append(Exposure(
                identifier=rule["identifier"], technology=detection.technology,
                severity=rule["severity"], status=ExposureStatus.CONFIRMED,
                summary=summary, reasoning=reasoning, reference=rule.get("reference"),
            ))
    return exposures
