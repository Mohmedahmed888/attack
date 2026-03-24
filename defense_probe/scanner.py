"""
Orchestrates crawl → probe → analyze → aggregate.

Only performs repeated GET probes and static form analysis by default.
No injection, no authentication bypass, no credential stuffing.
"""

from __future__ import annotations

import statistics
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import urlparse

from defense_probe.crawler import Crawler
from defense_probe.csrf import extract_meta_csrf_tokens, merge_payload_with_csrf
from defense_probe.models import Anomaly, RequestRecord, RiskLevel, ScanResult
from defense_probe.request_engine import RequestEngine
from defense_probe.response_analyzer import (
    analyze_redirect_cross_origin,
    analyze_repeat_get_stability,
    analyze_server_errors,
    analyze_timing_outlier,
)
from defense_probe.session_manager import SessionManager


def _median_safe(values: list[float]) -> float:
    if not values:
        return 0.0
    return float(statistics.median(values))


def run_scan(
    start_url: str,
    max_urls: int = 40,
    same_host_only: bool = True,
    rate_limit_per_second: float = 2.0,
    timeout: float = 30.0,
    max_workers: int = 4,
) -> ScanResult:
    """
    Fetch the start URL, discover forms/links, probe URLs with duplicate GETs,
    and aggregate anomalies (defensive signals only).
    """
    meta: dict = {
        "legal_notice": (
            "Use only on systems you own or have explicit permission to test."
        ),
        "probe_mode": "duplicate_get_stability_and_static_form_csrf_heuristic",
    }

    sm = SessionManager(timeout=timeout)
    session = sm.create()
    engine = RequestEngine(
        session, timeout=timeout, rate_limit_per_second=rate_limit_per_second
    )
    crawler = Crawler(same_host_only=same_host_only)

    first, html = engine.get_with_text(start_url)
    records: list[RequestRecord] = [first]
    anomalies: list[Anomaly] = []
    anomalies.extend(analyze_server_errors(first))
    start_host = urlparse(start_url).netloc
    anomalies.extend(analyze_redirect_cross_origin(first, start_host))

    if first.error or first.status_code is None or first.status_code >= 400:
        return ScanResult(
            start_url=start_url,
            endpoints_tested=[start_url],
            forms_discovered=[],
            request_records=records,
            anomalies=anomalies,
            metadata=meta,
        )

    meta_tokens = extract_meta_csrf_tokens(html)
    meta["meta_csrf_tokens_found"] = list(meta_tokens.keys())

    forms = crawler.parse_forms(start_url, html)
    # Show which form keys would receive meta CSRF tokens (keys only; no secret values in report)
    merge_preview: dict[str, list[str]] = {}
    for form in forms:
        base = {
            inp.name: (inp.value or "")
            for inp in form.inputs
            if (inp.input_type or "").lower() not in ("submit", "button")
        }
        merged = merge_payload_with_csrf(
            base, meta_tokens, [i.name for i in form.inputs]
        )
        merge_preview[form.action] = sorted(merged.keys())
    meta["form_payload_keys_after_csrf_merge_preview"] = merge_preview
    links = crawler.extract_links(start_url, html)

    for form in forms:
        if form.method == "POST" and not form.has_csrf_candidate:
            anomalies.append(
                Anomaly(
                    kind="post_form_missing_csrf_token_heuristic",
                    description=(
                        "POST form has no input fields matching common CSRF name patterns "
                        "(heuristic only — false positives possible)."
                    ),
                    risk=RiskLevel.MEDIUM,
                    related_url=form.action,
                    evidence={
                        "page_url": form.page_url,
                        "input_names": [i.name for i in form.inputs],
                    },
                )
            )

    # Build probe list (same host, bounded)
    candidates = [start_url] + sorted(links)
    seen: set[str] = set()
    urls: list[str] = []
    for u in candidates:
        if u not in seen:
            seen.add(u)
            urls.append(u)
        if len(urls) >= max_urls:
            break

    # Second GET on start_url pairs with first (from get_with_text) for stability
    pair_records: list[tuple[RequestRecord, RequestRecord]] = []
    if urls and urls[0] == start_url:
        r_second = engine.get(start_url)
        records.append(r_second)
        pair_records.append((first, r_second))

    # Remaining URLs: duplicate GET each (concurrent across URLs; rate limiter is shared)
    rest = [u for u in urls if u != start_url]

    def _probe_pair(u: str) -> tuple[RequestRecord, RequestRecord]:
        return engine.get(u), engine.get(u)

    if rest:
        with ThreadPoolExecutor(max_workers=max_workers) as pool:
            futures = {pool.submit(_probe_pair, u): u for u in rest}
            for fut in as_completed(futures):
                r1, r2 = fut.result()
                records.extend([r1, r2])
                pair_records.append((r1, r2))
        for r in (r1, r2):
            anomalies.extend(analyze_server_errors(r))
            anomalies.extend(analyze_redirect_cross_origin(r, start_host))

    for r1, r2 in pair_records:
        anomalies.extend(analyze_repeat_get_stability(r1, r2))

    # Timing outliers vs median successful GET
    ok_times = [
        r.elapsed_ms
        for r in records
        if not r.error and r.status_code and r.status_code < 500
    ]
    baseline = _median_safe(ok_times)
    meta["median_response_time_ms"] = round(baseline, 2)
    for r in records:
        anomalies.extend(analyze_timing_outlier(r, baseline))

    return ScanResult(
        start_url=start_url,
        endpoints_tested=urls,
        forms_discovered=forms,
        request_records=records,
        anomalies=anomalies,
        metadata=meta,
    )
