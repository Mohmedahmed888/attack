"""Detect and extract CSRF-related tokens from HTML (defensive analysis only)."""

from __future__ import annotations

import re
from typing import Any

from bs4 import BeautifulSoup

# Common CSRF token field names and meta names (heuristic, not exhaustive)
CSRF_NAME_HINTS = re.compile(
    r"(csrf|xsrf|token|_token|authenticity|nonce|synchronizer)",
    re.I,
)


def extract_meta_csrf_tokens(html: str) -> dict[str, str]:
    """Parse <meta name="csrf-*" content="..."> style tags."""
    soup = BeautifulSoup(html, "html.parser")
    out: dict[str, str] = {}
    for meta in soup.find_all("meta"):
        name = (meta.get("name") or meta.get("property") or "") or ""
        content = meta.get("content")
        if not content or not name:
            continue
        if CSRF_NAME_HINTS.search(name):
            out[name] = content.strip()
    return out


def find_csrf_input_fields(form_soup: Any) -> tuple[bool, list[str]]:
    """
    Returns (has_candidate, field_names) for inputs that look like anti-CSRF fields.
    """
    names: list[str] = []
    for inp in form_soup.find_all(["input", "textarea"]):
        name = inp.get("name") or ""
        if not name:
            continue
        if CSRF_NAME_HINTS.search(name):
            names.append(name)
    seen: set[str] = set()
    uniq: list[str] = []
    for n in names:
        if n not in seen:
            seen.add(n)
            uniq.append(n)
    return (len(uniq) > 0, uniq)


def merge_payload_with_csrf(
    base: dict[str, str],
    tokens: dict[str, str],
    form_field_names: list[str],
) -> dict[str, str]:
    """
    Inject known tokens into POST body keys that match discovered form fields.
    Does not fabricate secrets; only maps known token keys to form fields.
    """
    merged = dict(base)
    for key, val in tokens.items():
        for fn in form_field_names:
            if fn.lower() == key.lower() or key.lower() in fn.lower():
                merged[fn] = val
                break
    return merged
