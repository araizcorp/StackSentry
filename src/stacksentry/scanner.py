from __future__ import annotations

import asyncio
import re
import ssl
import time
from urllib.parse import urlparse

import httpx

from .models import HttpObservation, PostureFinding, ScanResult
from .signatures import detect, load_signatures
from .vulnerabilities import correlate


USER_AGENT = "StackSentry/0.1 (+authorized-security-assessment)"


def _tls_version(response: httpx.Response) -> str | None:
    stream = response.extensions.get("network_stream")
    if not stream:
        return None
    ssl_object = stream.get_extra_info("ssl_object")
    return ssl_object.version() if isinstance(ssl_object, ssl.SSLObject) else None


def _context(response: httpx.Response) -> dict[str, object]:
    headers = dict(response.headers)
    cookies = {key: value for key, value in response.cookies.items()}
    html = response.text[:2_000_000]
    scripts = {str(index): src for index, src in enumerate(
        re.findall(r"<script[^>]+src=[\"']([^\"']+)", html, re.IGNORECASE)
    )}
    return {
        "headers": headers,
        "cookies": cookies,
        "html": html,
        "scripts": scripts,
        "url": str(response.url),
    }


def _facts(response: httpx.Response) -> dict[str, list[str]]:
    html = response.text[:2_000_000]
    facts: dict[str, list[str]] = {}
    title = re.search(r"<title[^>]*>\s*(.*?)\s*</title>", html, re.IGNORECASE | re.DOTALL)
    if title:
        facts["Title"] = [re.sub(r"\s+", " ", title.group(1)).strip()[:200]]
    author = re.search(
        r"<meta[^>]+name=[\"']author[\"'][^>]+content=[\"']([^\"']+)",
        html, re.IGNORECASE,
    )
    if not author:
        author = re.search(
            r"<meta[^>]+content=[\"']([^\"']+)[\"'][^>]+name=[\"']author[\"']",
            html, re.IGNORECASE,
        )
    if author:
        facts["Author"] = [author.group(1)[:200]]
    emails = sorted(set(re.findall(
        r"[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}", html, re.IGNORECASE,
    )))
    if emails:
        facts["Emails"] = emails[:20]
    facts["IP"] = [response.url.host] if response.url.host else []
    return facts


def _posture(response: httpx.Response) -> list[PostureFinding]:
    """Report observable controls without treating missing headers as vulnerabilities."""
    findings: list[PostureFinding] = []
    headers = response.headers
    checks = {
        "content-security-policy": (
            "Content Security Policy", "Restricts browser content sources and can reduce XSS impact."
        ),
        "x-content-type-options": (
            "MIME sniffing protection", "Expected value: nosniff."
        ),
        "referrer-policy": (
            "Referrer Policy", "Limits information disclosed through the Referer header."
        ),
        "permissions-policy": (
            "Permissions Policy", "Restricts access to browser capabilities."
        ),
    }
    for header, (control, detail) in checks.items():
        value = headers.get(header)
        findings.append(PostureFinding(
            level="PRESENT" if value else "ABSENT",
            control=control,
            detail=detail if not value else "Control observed in the HTTP response.",
            evidence=f"{header}: {value}" if value else f"{header}: not observed",
        ))
    if response.url.scheme == "https":
        hsts = headers.get("strict-transport-security")
        findings.append(PostureFinding(
            level="PRESENT" if hsts else "ABSENT", control="HTTP Strict Transport Security",
            detail="Instructs compatible browsers to use HTTPS for future connections.",
            evidence=f"strict-transport-security: {hsts or 'not observed'}",
        ))
    server = headers.get("server")
    if server and re.search(r"\d+\.\d+", server):
        findings.append(PostureFinding(
            level="DISCLOSURE", control="Detailed server banner",
            detail="A precise server version helps attackers prioritize version-specific research.",
            evidence=f"server: {server}",
        ))
    for cookie in response.headers.get_list("set-cookie"):
        name = cookie.split("=", 1)[0].strip() or "cookie"
        missing = [flag for flag in ("Secure", "HttpOnly", "SameSite") if flag.lower() not in cookie.lower()]
        if missing:
            findings.append(PostureFinding(
                level="REVIEW", control=f"Cookie attributes: {name}",
                detail=f"Attributes not observed: {', '.join(missing)}.", evidence=cookie[:300],
            ))
    return findings


async def scan_url(url: str, *, timeout: float = 10.0, passive: bool = True) -> ScanResult:
    if "://" not in url:
        url = f"https://{url}"
    started = time.perf_counter()
    async with httpx.AsyncClient(
        headers={"User-Agent": USER_AGENT}, follow_redirects=True,
        timeout=httpx.Timeout(timeout), max_redirects=10, verify=True,
    ) as client:
        response = await client.get(url)
    elapsed = round((time.perf_counter() - started) * 1000)
    observation = HttpObservation(
        requested_url=url,
        final_url=str(response.url),
        status_code=response.status_code,
        elapsed_ms=elapsed,
        tls_version=_tls_version(response),
        redirects=[str(item.url) for item in response.history],
    )
    detections = detect(load_signatures(), _context(response))
    return ScanResult(
        observation=observation,
        detections=detections,
        exposures=correlate(detections),
        facts=_facts(response),
        posture=_posture(response),
        metadata={"mode": "passive" if passive else "active", "host": urlparse(url).hostname},
    )


async def scan_many(urls: list[str], concurrency: int = 5, **kwargs: object) -> list[ScanResult]:
    semaphore = asyncio.Semaphore(concurrency)

    async def limited(url: str) -> ScanResult:
        async with semaphore:
            return await scan_url(url, **kwargs)

    return await asyncio.gather(*(limited(url) for url in urls))

