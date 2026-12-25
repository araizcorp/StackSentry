from stacksentry import cve_db
from stacksentry.models import Confidence, Detection
from stacksentry.vulnerabilities import correlate


def _sample_rules():
    return [
        {
            "identifier": "CVE-2099-0001",
            "technology": "jQuery",
            "affected": ">=1.0,<3.5.0",
            "severity": "MEDIUM",
            "summary": "Test range rule.",
            "reference": "https://nvd.nist.gov/vuln/detail/CVE-2099-0001",
            "kev": False,
            "source": "test",
        },
        {
            "identifier": "CVE-2099-0002",
            "technology": "jQuery",
            "affected": "",
            "severity": "HIGH",
            "summary": "Test no-range rule.",
            "reference": "https://nvd.nist.gov/vuln/detail/CVE-2099-0002",
            "kev": True,
            "source": "test",
        },
    ]


def _store_sample(tmp_path, monkeypatch):
    monkeypatch.setenv("STACKSENTRY_CACHE", str(tmp_path / "vulns.sqlite3"))
    conn = cve_db._connect()
    try:
        cve_db._store(conn, _sample_rules())
    finally:
        conn.close()


def _detection(version=None):
    return Detection(
        technology="jQuery", category="Frontend", version=version,
        confidence=Confidence.HIGH, score=100, evidence=[],
    )


def test_cache_roundtrip(tmp_path, monkeypatch):
    monkeypatch.setenv("STACKSENTRY_CACHE", str(tmp_path / "vulns.sqlite3"))
    assert cve_db.rules_from_cache() == []
    conn = cve_db._connect()
    try:
        assert cve_db._store(conn, _sample_rules()) == 2
    finally:
        conn.close()
    rules = cve_db.rules_from_cache()
    assert {r["identifier"] for r in rules} == {"CVE-2099-0001", "CVE-2099-0002"}
    kev_rule = next(r for r in rules if r["identifier"] == "CVE-2099-0002")
    assert kev_rule["kev"] is True
    assert cve_db.last_update() is not None


def test_confirmed_only_with_version_in_range(tmp_path, monkeypatch):
    _store_sample(tmp_path, monkeypatch)
    exposures = correlate([_detection("1.10.2")])
    assert [e.identifier for e in exposures] == ["CVE-2099-0001"]
    assert exposures[0].status == "CONFIRMED"
    assert "satisfies" in exposures[0].reasoning


def test_version_outside_range_yields_nothing(tmp_path, monkeypatch):
    _store_sample(tmp_path, monkeypatch)
    assert correlate([_detection("3.7.1")]) == []


def test_no_version_yields_single_informational_note(tmp_path, monkeypatch):
    _store_sample(tmp_path, monkeypatch)
    exposures = correlate([_detection(None)])
    assert len(exposures) == 1
    assert exposures[0].status == "INFORMATIONAL"
    assert exposures[0].identifier == "INFO"
    assert "2 known CVEs" in exposures[0].summary


def test_rules_without_range_are_never_listed(tmp_path, monkeypatch):
    _store_sample(tmp_path, monkeypatch)
    # CVE-2099-0002 has no affected range: it must never appear as its own row
    for version in (None, "1.10.2", "3.7.1"):
        ids = {e.identifier for e in correlate([_detection(version)])}
        assert "CVE-2099-0002" not in ids


def test_correlate_falls_back_to_bundled_json(tmp_path, monkeypatch):
    monkeypatch.setenv("STACKSENTRY_CACHE", str(tmp_path / "missing.sqlite3"))
    rules, origin = cve_db.active_rules()
    assert origin == "bundled-json"
    assert any(r["identifier"] == "CVE-2020-11022" for r in rules)
