"""JSON and human-readable reports from ScanResult."""

from __future__ import annotations

import json
from dataclasses import asdict
from pathlib import Path
from typing import Any

from defense_probe.models import ScanResult


def _serialize(obj: Any) -> Any:
    if hasattr(obj, "value"):  # Enum
        return obj.value
    if isinstance(obj, dict):
        return {k: _serialize(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_serialize(x) for x in obj]
    return obj


def to_dict(result: ScanResult) -> dict[str, Any]:
    """Convert ScanResult to JSON-serializable dict."""
    return {
        "start_url": result.start_url,
        "endpoints_tested": result.endpoints_tested,
        "forms_discovered": [_serialize(asdict(f)) for f in result.forms_discovered],
        "request_records": [_serialize(asdict(r)) for r in result.request_records],
        "anomalies": [_serialize(asdict(a)) for a in result.anomalies],
        "metadata": result.metadata,
    }


def write_json(result: ScanResult, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as f:
        json.dump(to_dict(result), f, indent=2, ensure_ascii=False)


def format_text_report(result: ScanResult) -> str:
    lines: list[str] = []
    lines.append("=" * 72)
    lines.append("Defense Probe — Summary (authorized use only)")
    lines.append("=" * 72)
    lines.append(f"Start URL: {result.start_url}")
    lines.append(f"Endpoints tested: {len(result.endpoints_tested)}")
    lines.append(f"Forms discovered: {len(result.forms_discovered)}")
    lines.append(f"HTTP observations: {len(result.request_records)}")
    lines.append(f"Anomalies: {len(result.anomalies)}")
    lines.append("")

    if result.forms_discovered:
        lines.append("--- Forms (CSRF heuristic) ---")
        for fm in result.forms_discovered:
            csrf = "yes" if fm.has_csrf_candidate else "no"
            lines.append(
                f"  [{fm.method}] {fm.action}  (csrf-like field: {csrf})"
            )
        lines.append("")

    by_risk: dict[str, list[str]] = {"high": [], "medium": [], "low": []}
    for a in result.anomalies:
        by_risk.setdefault(a.risk.value, []).append(
            f"[{a.kind}] {a.description} @ {a.related_url}"
        )
    lines.append("--- Anomalies by risk ---")
    for level in ("high", "medium", "low"):
        items = by_risk.get(level, [])
        lines.append(f"  {level.upper()} ({len(items)}):")
        for t in items[:50]:
            lines.append(f"    - {t}")
        if len(items) > 50:
            lines.append(f"    ... and {len(items) - 50} more")
    lines.append("")
    lines.append("Review JSON for full request/response evidence.")
    lines.append("=" * 72)
    return "\n".join(lines)
