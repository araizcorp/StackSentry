from __future__ import annotations

import json
from pathlib import Path

from jinja2 import Environment, PackageLoader, select_autoescape

from .models import ScanResult


def write_json(results: list[ScanResult], path: Path) -> None:
    path.write_text(json.dumps([r.model_dump(mode="json") for r in results], indent=2), encoding="utf-8")


def write_html(results: list[ScanResult], path: Path) -> None:
    env = Environment(loader=PackageLoader("stacksentry", "templates"), autoescape=select_autoescape())
    path.write_text(env.get_template("report.html.j2").render(results=results), encoding="utf-8")

