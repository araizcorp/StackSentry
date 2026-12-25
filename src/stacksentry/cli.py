from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from .reporting import write_html, write_json
from .scanner import scan_many
from .signatures import load_signatures

app = typer.Typer(help="Evidence-first web technology reconnaissance.", no_args_is_help=True)
console = Console()

BANNER_ART = r"""
     _              _      _____                 S T A C K S E N T R Y
    / \   _ __ __ _(_)____/ ____|___  _ __ _ __
   / _ \ | '__/ _` | |_  / |   / _ \| '__| '_ \
  / ___ \| | | (_| | |/ /| |__| (_) | |  | |_) |
 /_/   \_\_|  \__,_|_/___|\_____\___/|_|  | .__/
                                          |_|
""".strip("\n")

_CONFIDENCE_COLOR = {"HIGH": "green", "MEDIUM": "yellow", "LOW": "dim"}
_SEVERITY_COLOR = {"CRITICAL": "bold red", "HIGH": "red", "MEDIUM": "yellow", "LOW": "dim",
                  "INFORMATIONAL": "dim"}


def _print_banner() -> None:
    console.print(Text(BANNER_ART, style="bold red"))
    console.print("[dim]        Evidence-driven reconnaissance · AraizCorp Security Research[/dim]")
    console.print("[dim]        Part of RedHarpoon (private) · https://github.com/araizcorp[/dim]")


def _targets(value: str) -> list[str]:
    path = Path(value)
    if path.is_file():
        return [line.strip() for line in path.read_text(encoding="utf-8").splitlines()
                if line.strip() and not line.lstrip().startswith("#")]
    return [value]


@app.command()
def scan(
    target: Annotated[str, typer.Argument(help="URL or text file containing URLs")],
    passive: Annotated[bool, typer.Option("--passive", help="Only request the supplied URL")] = True,
    active: Annotated[bool, typer.Option("--active", help="Enable safe supplemental probes")] = False,
    concurrency: Annotated[int, typer.Option(min=1, max=50)] = 5,
    timeout: Annotated[float, typer.Option(min=1, max=60)] = 10.0,
    json_output: Annotated[Path | None, typer.Option("--json")] = None,
    html_output: Annotated[Path | None, typer.Option("--html")] = None,
    no_banner: Annotated[bool, typer.Option("--no-banner", help="Suppress startup banner")] = False,
    evidence: Annotated[bool, typer.Option("--evidence", help="Show exact detection evidence")] = False,
) -> None:
    """Scan one target or a file of targets."""
    if not no_banner:
        _print_banner()
    try:
        results = asyncio.run(scan_many(
            _targets(target), concurrency=concurrency, timeout=timeout, passive=not active,
        ))
    except Exception as exc:
        console.print(f"[red]Scan failed:[/red] {exc}")
        raise typer.Exit(1) from exc
    for result in results:
        obs = result.observation
        status_color = ("green" if obs.status_code < 300 else
                        "cyan" if obs.status_code < 400 else
                        "yellow" if obs.status_code < 500 else "red")
        tls = f"[green]{obs.tls_version}[/green]" if obs.tls_version else "[dim]TLS n/a[/dim]"
        console.print(Panel(
            f"[bold]{obs.final_url}[/bold]\n"
            f"[{status_color}]{obs.status_code}[/{status_color}] · {tls} · {obs.elapsed_ms} ms",
            title="[bold red]STACKSENTRY[/bold red]", border_style="cyan",
        ))
        table = Table("Technology", "Version", "Confidence", "Evidence")
        for detection in result.detections:
            cname = getattr(detection.confidence, "value", str(detection.confidence))
            ccolor = _CONFIDENCE_COLOR.get(cname, "white")
            version = (f"[bold cyan]{detection.version}[/bold cyan]"
                       if detection.version else "[dim]unknown[/dim]")
            table.add_row(detection.technology, version,
                          f"[{ccolor}]{cname}[/{ccolor}]",
                          f"[dim]{len(detection.evidence)}[/dim]")
        console.print(table)
        console.print(
            f"[dim]{len(result.detections)} technologies · "
            f"{sum(len(d.evidence) for d in result.detections)} evidence items[/dim]"
        )
        if evidence and result.detections:
            evidence_table = Table("Technology", "Source", "Key", "Weight", "Observed")
            for detection in result.detections:
                for item in detection.evidence:
                    observed = item.value.replace("\n", " ")
                    evidence_table.add_row(
                        detection.technology, item.source, item.key,
                        f"[dim]{item.weight}[/dim]",
                        observed[:140] + ("…" if len(observed) > 140 else ""),
                    )
            console.print("\n[bold cyan]Evidence trail[/bold cyan]")
            console.print(evidence_table)
        if result.facts:
            facts = Table("Site observation", "Value", show_header=True)
            for key, values in result.facts.items():
                if values:
                    facts.add_row(key, ", ".join(values))
            console.print(facts)
        if result.posture:
            posture = Table("Signal", "Control", "Interpretation")
            colors = {"PRESENT": "green", "ABSENT": "yellow", "DISCLOSURE": "dark_orange", "REVIEW": "yellow"}
            for finding in result.posture:
                color = colors.get(finding.level, "blue")
                posture.add_row(
                    f"[{color}]{finding.level}[/{color}]", finding.control, finding.detail,
                )
            console.print("\n[bold]Observable security posture[/bold]")
            console.print(posture)
            console.print("[dim]Absent headers are hardening signals, not confirmed vulnerabilities.[/dim]")
        if result.exposures:
            informative = [e for e in result.exposures if e.status == "INFORMATIONAL"]
            findings = [e for e in result.exposures if e.status != "INFORMATIONAL"]
            for note in informative:
                console.print(
                    f"[dim]· {note.technology}: {note.summary} {note.reasoning}[/dim]"
                )
            exposure_table = Table("Risk", "Severity", "CVE", "Technology", "Why")
            order = {"CONFIRMED": 0, "PROBABLE": 1, "NEEDS_VERSION": 2, "INFORMATIONAL": 3}
            for exposure in sorted(findings, key=lambda item: order.get(item.status, 3)):
                color = {"CONFIRMED": "red", "PROBABLE": "dark_orange", "NEEDS_VERSION": "yellow"}.get(exposure.status, "blue")
                sev_color = _SEVERITY_COLOR.get(exposure.severity, "white")
                exposure_table.add_row(
                    f"[{color}]{exposure.status}[/{color}]",
                    f"[{sev_color}]{exposure.severity}[/{sev_color}]",
                    f"[cyan]{exposure.identifier}[/cyan]",
                    exposure.technology, exposure.reasoning,
                )
            if findings:
                console.print("\n[bold]Potential exposures[/bold]")
                console.print(exposure_table)
            else:
                console.print("[green]No CVE could be verified against the observed versions.[/green]")
            confirmed = sum(item.status == "CONFIRMED" for item in findings)
            probable = sum(item.status == "PROBABLE" for item in findings)
            console.print(
                f"[red]{confirmed} version-confirmed[/red] · "
                f"[dark_orange]{probable} probable[/dark_orange] · "
                "[dim]Detection does not prove exploitability.[/dim]"
            )
        else:
            console.print("[green]No vulnerability rules matched the observed versions.[/green]")
    if json_output:
        write_json(results, json_output)
    if html_output:
        write_html(results, html_output)


@app.command()
def update_cves(
    nvd_api_key: Annotated[str | None, typer.Option("--nvd-api-key", help="NVD API key (or env NVD_API_KEY)")] = None,
    skip_nvd: Annotated[bool, typer.Option("--skip-nvd", help="Do not query NVD")] = False,
    skip_osv: Annotated[bool, typer.Option("--skip-osv", help="Do not query OSV")] = False,
    skip_kev: Annotated[bool, typer.Option("--skip-kev", help="Do not fetch the CISA KEV catalog")] = False,
) -> None:
    """Refresh the local vulnerability database (NVD, OSV, CISA KEV) into a SQLite cache.

    The scan itself never uses the network; this is the only command that does.
    """
    import os

    from .cve_db import cache_path, last_update, update

    api_key = nvd_api_key or os.environ.get("NVD_API_KEY")
    technologies = sorted({s.name for s in load_signatures()})

    def progress(msg: str) -> None:
        console.print(f"[dim]    {msg}[/dim]")

    console.print("[bold]Updating vulnerability database[/bold]")
    console.print(f"[dim]    {len(technologies)} technologies · cache: {cache_path()}[/dim]")
    with console.status("[cyan]Querying vulnerability sources ...[/cyan]"):
        stats = update(
            technologies,
            nvd_api_key=api_key,
            use_nvd=not skip_nvd,
            use_osv=not skip_osv,
            use_kev=not skip_kev,
            on_progress=progress,
        )
    console.print(
        f"[green]Done.[/green] {stats['total']} rules stored "
        f"(NVD: {stats['nvd']} · OSV: {stats['osv']} · KEV: {stats['kev']}) · "
        f"last update: {last_update()}"
    )
    console.print("[dim]Scans now correlate against the SQLite cache, fully offline.[/dim]")


@app.command()
def signatures() -> None:
    """List installed technology signatures."""
    for signature in load_signatures():
        console.print(f"[cyan]{signature.name}[/cyan] · {signature.category} · {len(signature.rules)} rules")


if __name__ == "__main__":
    app()

