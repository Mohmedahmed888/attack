"""Compare responses and flag anomalies without keyword-based 'success' guessing."""

from __future__ import annotations

from urllib.parse import urlparse

from defense_probe.models import Anomaly, RequestRecord, RiskLevel


def _length_delta_ratio(a: int, b: int) -> float:
    if a == 0 and b == 0:
        return 0.0
    denom = max(a, b, 1)
    return abs(a - b) / float(denom)


def analyze_repeat_get_stability(
    first: RequestRecord,
    second: RequestRecord,
) -> list[Anomaly]:
    """
    Two GETs to the same URL should usually yield similar status and length.
    Large drift may indicate caching issues, errors, or unstable content (informational).
    """
    out: list[Anomaly] = []
    if first.error or second.error:
        return out
    if first.status_code != second.status_code:
        out.append(
            Anomaly(
                kind="status_code_inconsistency",
                description=(
                    f"Same URL returned different status codes: "
                    f"{first.status_code} vs {second.status_code}"
                ),
                risk=RiskLevel.MEDIUM,
                related_url=first.url,
                evidence={
                    "first_status": first.status_code,
                    "second_status": second.status_code,
                },
            )
        )
    ratio = _length_delta_ratio(first.response_length, second.response_length)
    if ratio > 0.25 and first.response_length > 100:
        out.append(
            Anomaly(
                kind="response_length_drift",
                description=(
                    f"Response length varied by {ratio:.1%} between two identical GETs"
                ),
                risk=RiskLevel.LOW,
                related_url=first.url,
                evidence={
                    "len1": first.response_length,
                    "len2": second.response_length,
                    "ratio": round(ratio, 4),
                },
            )
        )
    return out


def analyze_server_errors(rec: RequestRecord) -> list[Anomaly]:
    out: list[Anomaly] = []
    if rec.error:
        out.append(
            Anomaly(
                kind="transport_error",
                description=f"Request failed: {rec.error}",
                risk=RiskLevel.MEDIUM,
                related_url=rec.url,
                evidence={},
            )
        )
        return out
    code = rec.status_code or 0
    if code >= 500:
        out.append(
            Anomaly(
                kind="server_error",
                description=f"HTTP {code} returned (server-side error)",
                risk=RiskLevel.HIGH,
                related_url=rec.url,
                evidence={"status_code": code},
            )
        )
    elif code == 429:
        out.append(
            Anomaly(
                kind="rate_limited",
                description="HTTP 429 — rate limiting or throttling engaged",
                risk=RiskLevel.LOW,
                related_url=rec.url,
                evidence={"status_code": code},
            )
        )
    return out


def analyze_redirect_cross_origin(rec: RequestRecord, original_host: str) -> list[Anomaly]:
    """Flag redirects that leave the starting host (may be intentional; review manually)."""
    out: list[Anomaly] = []
    if not rec.redirect_chain:
        return out
    final_host = urlparse(rec.final_url).netloc
    if final_host and final_host != original_host:
        out.append(
            Anomaly(
                kind="cross_host_redirect",
                description=(
                    f"Redirect chain ends on different host: {final_host} "
                    f"(started from {original_host})"
                ),
                risk=RiskLevel.MEDIUM,
                related_url=rec.url,
                evidence={
                    "final_url": rec.final_url,
                    "hops": [h.url for h in rec.redirect_chain],
                },
            )
        )
    return out


def analyze_timing_outlier(
    rec: RequestRecord,
    baseline_ms: float,
    factor: float = 3.0,
) -> list[Anomaly]:
    """Slow responses relative to a baseline (possible backend strain; not definitive)."""
    if rec.error or rec.elapsed_ms <= 0:
        return []
    if baseline_ms <= 0:
        return []
    if rec.elapsed_ms > baseline_ms * factor:
        return [
            Anomaly(
                kind="slow_response",
                description=(
                    f"Response time {rec.elapsed_ms:.0f}ms exceeds "
                    f"{factor}x baseline ({baseline_ms:.0f}ms)"
                ),
                risk=RiskLevel.LOW,
                related_url=rec.url,
                evidence={"elapsed_ms": rec.elapsed_ms, "baseline_ms": baseline_ms},
            )
        ]
    return []
