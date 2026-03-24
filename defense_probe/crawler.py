"""Discover forms, inputs, and same-origin links from HTML responses."""

from __future__ import annotations

from urllib.parse import urljoin, urlparse

from bs4 import BeautifulSoup

from defense_probe.csrf import find_csrf_input_fields
from defense_probe.models import DiscoveredForm, FormInput


class Crawler:
    def __init__(self, same_host_only: bool = True) -> None:
        self.same_host_only = same_host_only

    def parse_forms(self, page_url: str, html: str) -> list[DiscoveredForm]:
        soup = BeautifulSoup(html, "html.parser")
        base = page_url
        forms: list[DiscoveredForm] = []

        for form in soup.find_all("form"):
            raw_action = form.get("action") or ""
            action = urljoin(base, raw_action) if raw_action else page_url
            method = (form.get("method") or "get").upper()
            if method not in ("GET", "POST"):
                method = "GET"

            inputs: list[FormInput] = []
            for inp in form.find_all(["input", "textarea", "select"]):
                name = inp.get("name")
                if not name:
                    continue
                itype = (inp.get("type") or "text").lower()
                val = inp.get("value")
                inputs.append(FormInput(name=name, input_type=itype, value=val))

            has_csrf, csrf_names = find_csrf_input_fields(form)
            forms.append(
                DiscoveredForm(
                    page_url=page_url,
                    action=action,
                    method=method,
                    inputs=inputs,
                    has_csrf_candidate=has_csrf,
                    csrf_field_names=csrf_names,
                )
            )
        return forms

    def extract_links(self, page_url: str, html: str) -> set[str]:
        soup = BeautifulSoup(html, "html.parser")
        base_host = urlparse(page_url).netloc
        out: set[str] = set()
        for a in soup.find_all("a", href=True):
            href = a["href"].strip()
            if href.startswith(("#", "javascript:", "mailto:", "tel:")):
                continue
            absolute = urljoin(page_url, href)
            parsed = urlparse(absolute)
            if parsed.scheme not in ("http", "https"):
                continue
            if self.same_host_only and parsed.netloc != base_host:
                continue
            out.add(absolute.split("#")[0])
        return out
