"""HTTP execution with timeouts, rate limiting, concurrency, and evidence capture."""

from __future__ import annotations

import threading
import time
from typing import Any

import requests

from defense_probe.models import RedirectHop, RequestRecord


class RateLimiter:
    """Simple thread-safe spacing between requests (requests per second cap)."""

    def __init__(self, requests_per_second: float) -> None:
        if requests_per_second <= 0:
            self._interval = 0.0
        else:
            self._interval = 1.0 / float(requests_per_second)
        self._lock = threading.Lock()
        self._last = 0.0

    def acquire(self) -> None:
        if self._interval <= 0:
            return
        with self._lock:
            now = time.monotonic()
            wait = self._last + self._interval - now
            if wait > 0:
                time.sleep(wait)
            self._last = time.monotonic()


def _redirect_chain(resp: requests.Response) -> list[RedirectHop]:
    hops: list[RedirectHop] = []
    for h in resp.history:
        hops.append(RedirectHop(status_code=h.status_code, url=h.url))
    hops.append(RedirectHop(status_code=resp.status_code, url=resp.url))
    return hops


class RequestEngine:
    """
    Executes GET/POST with timing and payload logging. No attack payloads —
    callers pass explicit benign data for form smoke tests if enabled.
    """

    def __init__(
        self,
        session: requests.Session,
        timeout: float = 30.0,
        rate_limit_per_second: float = 2.0,
    ) -> None:
        self.session = session
        self.timeout = timeout
        self._limiter = RateLimiter(rate_limit_per_second)
        # requests.Session is not thread-safe; serialize access when using a thread pool
        self._session_lock = threading.Lock()

    def _record(
        self,
        method: str,
        url: str,
        resp: requests.Response | None,
        elapsed_ms: float,
        payload_summary: dict[str, Any] | None,
        error: str | None = None,
    ) -> RequestRecord:
        if resp is None:
            return RequestRecord(
                url=url,
                method=method,
                payload_summary=payload_summary,
                status_code=None,
                response_length=0,
                elapsed_ms=elapsed_ms,
                redirect_chain=[],
                final_url=url,
                content_type=None,
                error=error,
            )
        body = resp.content or b""
        ct = resp.headers.get("Content-Type")
        return RequestRecord(
            url=url,
            method=method,
            payload_summary=payload_summary,
            status_code=resp.status_code,
            response_length=len(body),
            elapsed_ms=elapsed_ms,
            redirect_chain=_redirect_chain(resp),
            final_url=resp.url,
            content_type=ct.split(";")[0].strip() if ct else None,
            error=error,
        )

    def get(self, url: str) -> RequestRecord:
        self._limiter.acquire()
        start = time.perf_counter()
        try:
            with self._session_lock:
                r = self.session.get(url, timeout=self.timeout, allow_redirects=True)
            elapsed = (time.perf_counter() - start) * 1000.0
            return self._record("GET", url, r, elapsed, None)
        except requests.RequestException as e:
            elapsed = (time.perf_counter() - start) * 1000.0
            return self._record("GET", url, None, elapsed, None, error=str(e))

    def get_with_text(self, url: str) -> tuple[RequestRecord, str]:
        """Single GET returning body text for HTML parsing (one round-trip)."""
        self._limiter.acquire()
        start = time.perf_counter()
        try:
            with self._session_lock:
                r = self.session.get(url, timeout=self.timeout, allow_redirects=True)
            elapsed = (time.perf_counter() - start) * 1000.0
            rec = self._record("GET", url, r, elapsed, None)
            return rec, r.text
        except requests.RequestException as e:
            elapsed = (time.perf_counter() - start) * 1000.0
            rec = self._record("GET", url, None, elapsed, None, error=str(e))
            return rec, ""

    def post(
        self,
        url: str,
        data: dict[str, str],
        headers: dict[str, str] | None = None,
    ) -> RequestRecord:
        self._limiter.acquire()
        start = time.perf_counter()
        summary = {"form_keys": sorted(data.keys())}
        try:
            with self._session_lock:
                r = self.session.post(
                    url,
                    data=data,
                    timeout=self.timeout,
                    allow_redirects=True,
                    headers=headers or {},
                )
            elapsed = (time.perf_counter() - start) * 1000.0
            return self._record("POST", url, r, elapsed, summary)
        except requests.RequestException as e:
            elapsed = (time.perf_counter() - start) * 1000.0
            return self._record("POST", url, None, elapsed, summary, error=str(e))
