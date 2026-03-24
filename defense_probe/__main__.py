"""CLI entry: python -m defense_probe ..."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from defense_probe.report_generator import format_text_report, write_json
from defense_probe.scanner import run_scan


def _banner() -> None:
    sys.stderr.write(
        "\n"
        "+----------------------------------------------------------------------+\n"
        "|  Defense Probe — authorized defensive assessment only               |\n"
        "|  Use ONLY on systems you own or have explicit written consent to    |\n"
        "|  test. Unauthorized scanning may be illegal.                        |\n"
        "+----------------------------------------------------------------------+\n\n"
    )


def main() -> int:
    _banner()
    p = argparse.ArgumentParser(
        description="Defensive HTTP surface mapper and anomaly reporter (no exploitation)."
    )
    p.add_argument(
        "--url",
        required=True,
        help="Starting HTTPS/HTTP URL (e.g. https://example.com/)",
    )
    p.add_argument(
        "--i-am-authorized",
        action="store_true",
        help="Required acknowledgement: you may test this target.",
    )
    p.add_argument(
        "--max-urls",
        type=int,
        default=40,
        help="Max distinct URLs to probe (default 40)",
    )
    p.add_argument(
        "--rate",
        type=float,
        default=2.0,
        help="Max requests per second (default 2)",
    )
    p.add_argument(
        "--timeout",
        type=float,
        default=30.0,
        help="Per-request timeout seconds (default 30)",
    )
    p.add_argument(
        "--workers",
        type=int,
        default=4,
        help="Concurrent workers for distinct URLs (default 4)",
    )
    p.add_argument(
        "--allow-external-links",
        action="store_true",
        help="Follow links to other hosts (default: same host only)",
    )
    p.add_argument(
        "-o",
        "--output",
        type=Path,
        default=None,
        help="Write full JSON evidence to this path",
    )
    args = p.parse_args()

    if not args.i_am_authorized:
        sys.stderr.write(
            "Error: you must pass --i-am-authorized to confirm permission to test this URL.\n"
        )
        return 2

    result = run_scan(
        start_url=args.url.strip(),
        max_urls=args.max_urls,
        same_host_only=not args.allow_external_links,
        rate_limit_per_second=args.rate,
        timeout=args.timeout,
        max_workers=args.workers,
    )

    print(format_text_report(result))
    if args.output:
        write_json(result, args.output)
        print(f"\nJSON evidence written to: {args.output}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
