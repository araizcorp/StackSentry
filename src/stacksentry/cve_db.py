"""SQLite cache of vulnerability rules.

Offline-first design: the scanner never talks to the network. The only command that
does is ``stacksentry update-cves``, which normalizes NVD, CISA KEV and OSV data into
a local SQLite database that :mod:`stacksentry.vulnerabilities` reads during scans.
"""
from __future__ import annotations

import json
import os
import sqlite3
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

import httpx

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
OSV_URL = "https://api.osv.dev/v1/query"

# Technology name (as written in signatures) -> OSV package name / NVD keyword.
_PACKAGE_HINTS = {
    "jquery": "jquery",
    "bootstrap": "bootstrap",
    "react": "react",
    "vue.js": "vue",
    "angularjs": "angular.js",
    "wordpress": "wordpress",
    "drupal": "drupal",
    "joomla": "joomla",
    "magento": "magento",
    "django": "django",
    "laravel": "laravel",
    "ghost": "ghost",
    "gitlab": "gitlab",
    "jenkins": "jenkins",
    "grafana": "grafana",
    "kibana": "kibana",
    "prometheus": "prometheus",
    "apache http server": "apache http server",
    "nginx": "nginx",
    "php": "php",
    "node.js": "node.js",
    "express": "express",
    "ruby on rails": "rails",
}

_SCHEMA = """
CREATE TABLE IF NOT EXISTS cves (
    identifier   TEXT PRIMARY KEY,
    technology   TEXT NOT NULL,
    affected     TEXT NOT NULL DEFAULT '',
    severity     TEXT NOT NULL DEFAULT 'UNKNOWN',
    summary      TEXT NOT NULL DEFAULT '',
    reference    TEXT,
    kev          INTEGER NOT NULL DEFAULT 0,
    source       TEXT NOT NULL,
    fetched_at   TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_cves_technology ON cves (technology);
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
"""


def cache_path() -> Path:
    override = os.environ.get("STACKSENTRY_CACHE")
    if override:
        return Path(override)
    if sys.platform == "win32":
        base = Path(os.environ.get("APPDATA", Path.home() / "AppData" / "Roaming"))
    else:
        base = Path(os.environ.get("XDG_DATA_HOME", Path.home() / ".local" / "share"))
    return base / "stacksentry" / "vulns.sqlite3"


def _connect(path: Path | None = None) -> sqlite3.Connection:
    target = path or cache_path()
    target.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(target)
    conn.executescript(_SCHEMA)
    return conn


def rules_from_cache(path: Path | None = None) -> list[dict[str, str]]:
    """Return cached rules, or an empty list when the cache does not exist yet."""
    target = path or cache_path()
    if not target.exists():
        return []
    conn = _connect(target)
    try:
        rows = conn.execute(
            "SELECT identifier, technology, affected, severity, summary, reference, kev "
            "FROM cves"
        ).fetchall()
    finally:
        conn.close()
    return [
        {
            "identifier": row[0],
            "technology": row[1],
            "affected": row[2],
            "severity": row[3],
            "summary": row[4],
            "reference": row[5],
            "kev": bool(row[6]),
        }
        for row in rows
    ]


def _store(conn: sqlite3.Connection, rules: Iterable[dict[str, Any]]) -> int:
    now = datetime.now(timezone.utc).isoformat()
    count = 0
    for rule in rules:
        conn.execute(
            "INSERT OR REPLACE INTO cves VALUES (?,?,?,?,?,?,?,?,?)",
            (
                rule["identifier"],
                rule["technology"],
                rule.get("affected", ""),
                rule.get("severity", "UNKNOWN"),
                rule.get("summary", "")[:500],
                rule.get("reference"),
                1 if rule.get("kev") else 0,
                rule.get("source", "unknown"),
                now,
            ),
        )
        count += 1
    conn.execute(
        "INSERT OR REPLACE INTO meta VALUES (?, ?)", ("last_update", now)
    )
    conn.commit()
    return count


def _package_name(technology: str) -> str:
    return _PACKAGE_HINTS.get(technology.lower(), technology.lower())


def _severity_from_cvss(metrics: list[dict[str, Any]]) -> str:
    for metric in metrics:
        if metric.get("type", "").startswith("CVSS"):
            return str(metric.get("cvssData", {}).get("baseSeverity", "UNKNOWN"))
    return "UNKNOWN"


def _fetch_kev(client: httpx.Client) -> dict[str, dict[str, Any]]:
    data = client.get(KEV_URL, timeout=60).json()
    out: dict[str, dict[str, Any]] = {}
    for item in data.get("vulnerabilities", []):
        cve = item.get("cveID", "")
        if cve:
            out[cve] = item
    return out


def _fetch_osv_ranges(client: httpx.Client, technology: str) -> list[dict[str, Any]]:
    """Query OSV once per technology; build PEP 440 ranges from affected events."""
    payload = {"package": {"name": _package_name(technology)}}
    try:
        resp = client.post(OSV_URL, json=payload, timeout=30)
    except httpx.HTTPError:
        return []
    if resp.status_code != 200:
        return []
    rules: list[dict[str, Any]] = []
    for vuln in resp.json().get("vulns", []):
        identifier = ""
        for ref in vuln.get("references", []):
            if "nvd.nist.gov" in ref.get("url", ""):
                identifier = ref["url"].rstrip("/").split("/")[-1]
                break
        if not identifier:
            continue
        introduced, fixed = "0", None
        for entry in vuln.get("affected", []):
            for event in entry.get("ranges", [{}])[0].get("events", []):
                if "introduced" in event:
                    introduced = event["introduced"] or "0"
                if "fixed" in event:
                    fixed = event["fixed"]
        if fixed:
            affected = f">={introduced},<{fixed}"
        else:
            affected = f">={introduced}"
        severity = "UNKNOWN"
        if vuln.get("severity"):
            severity = str(vuln["severity"][0].get("score", "UNKNOWN")).split("/")[0][:20]
        rules.append({
            "identifier": identifier,
            "technology": technology,
            "affected": affected,
            "severity": severity,
            "summary": (vuln.get("summary") or "")[:500],
            "reference": vuln.get("id"),
            "source": "osv",
        })
    return rules


def _fetch_nvd(
    client: httpx.Client, technology: str, api_key: str | None
) -> list[dict[str, Any]]:
    """NVD keyword coverage; affected ranges stay empty (marked NEEDS_VERSION)."""
    headers = {"apiKey": api_key} if api_key else {}
    delay = 0.6 if api_key else 1.8  # respect public rate limits
    rules: list[dict[str, Any]] = []
    start = 0
    while True:
        params = {"keywordSearch": technology, "resultsPerPage": 2000, "startIndex": start}
        try:
            resp = client.get(NVD_URL, params=params, headers=headers, timeout=60)
        except httpx.HTTPError:
            break
        if resp.status_code != 200:
            break
        data = resp.json()
        for item in data.get("vulnerabilities", []):
            cve = item.get("cve", {})
            cve_id = cve.get("id", "")
            if not cve_id:
                continue
            description = next(
                (d["value"] for d in cve.get("descriptions", [])
                 if d.get("lang") == "en"), ""
            )
            rules.append({
                "identifier": cve_id,
                "technology": technology,
                "affected": "",  # NVD CPE ranges are not normalized here; stay conservative
                "severity": _severity_from_cvss(cve.get("metrics", {}).get("cvssMetricV31", [])),
                "summary": description[:500],
                "reference": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
                "source": "nvd",
            })
        total = data.get("totalResults", 0)
        start += len(data.get("vulnerabilities", []))
        if start >= total:
            break
        time.sleep(delay)
    return rules


def update(
    technologies: list[str],
    *,
    path: Path | None = None,
    nvd_api_key: str | None = None,
    use_nvd: bool = True,
    use_osv: bool = True,
    use_kev: bool = True,
    on_progress: Any = None,
) -> dict[str, int]:
    """Fetch rules from the configured sources and store them in the SQLite cache."""
    stats = {"kev": 0, "nvd": 0, "osv": 0}
    conn = _connect(path)
    try:
        kev_index: dict[str, dict[str, Any]] = {}
        client = httpx.Client(follow_redirects=True)
        try:
            if use_kev:
                if on_progress:
                    on_progress("Fetching CISA KEV catalog ...")
                kev_index = _fetch_kev(client)
                for cve, item in kev_index.items():
                    _store(conn, [{
                        "identifier": cve,
                        "technology": item.get("product", "KEV"),
                        "affected": "",
                        "severity": item.get("severity", "UNKNOWN"),
                        "summary": "Listed in CISA Known Exploited Vulnerabilities catalog.",
                        "reference": f"https://nvd.nist.gov/vuln/detail/{cve}",
                        "kev": True,
                        "source": "kev",
                    }])
                stats["kev"] = len(kev_index)

            for technology in technologies:
                if use_osv:
                    if on_progress:
                        on_progress(f"OSV: querying {_package_name(technology)} ...")
                    osv_rules = _fetch_osv_ranges(client, technology)
                    for rule in osv_rules:
                        rule["kev"] = rule["identifier"] in kev_index
                    stats["osv"] += _store(conn, osv_rules)
                    time.sleep(0.3)
                if use_nvd:
                    if on_progress:
                        on_progress(f"NVD: querying {technology} ...")
                    nvd_rules = _fetch_nvd(client, technology, nvd_api_key)
                    for rule in nvd_rules:
                        rule["kev"] = rule["identifier"] in kev_index
                    stats["nvd"] += _store(conn, nvd_rules)
        finally:
            client.close()
    finally:
        conn.close()
    stats["total"] = sum(stats.values())
    return stats


def last_update(path: Path | None = None) -> str | None:
    target = path or cache_path()
    if not target.exists():
        return None
    conn = _connect(target)
    try:
        row = conn.execute("SELECT value FROM meta WHERE key='last_update'").fetchone()
    finally:
        conn.close()
    return row[0] if row else None


def _load_local_rules() -> list[dict[str, str]]:
    import importlib.resources

    data = importlib.resources.files("stacksentry") / "data" / "vulnerabilities.json"
    return json.loads(data.read_text(encoding="utf-8"))


def active_rules() -> tuple[list[dict[str, str]], str]:
    """Rules used by correlate(): cache when available, bundled JSON otherwise.

    Returns (rules, origin) where origin is "sqlite-cache" or "bundled-json".
    """
    cached = rules_from_cache()
    if cached:
        return cached, "sqlite-cache"
    return _load_local_rules(), "bundled-json"
