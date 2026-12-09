"""Command-line entry point: domaincheck example.com or domaincheck --config domains.toml"""

from __future__ import annotations

import argparse
import datetime as dt
import os
import re
import sys
import tomllib
from concurrent.futures import ThreadPoolExecutor

from . import notify
from .checks import FAIL, SEVERITY, WARN, check_domain
from .report import render_csv, render_json, render_markdown, render_text


_HOSTNAME = re.compile(r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$")


def normalize_domain(value: str) -> str:
    """Lowercase, drop a trailing dot, convert IDNs to punycode, and reject anything that
    isn't a plain hostname (no URLs, paths, ports, spaces or wildcards)."""
    name = str(value).strip().lower().rstrip(".")
    try:
        name = name.encode("idna").decode("ascii")
    except UnicodeError:
        # Not convertible to punycode (e.g. empty label); the hostname check below rejects it.
        name = name
    if not _HOSTNAME.match(name):
        raise ValueError(f"not a valid domain name: {value!r}")
    return name


def load_config(path: str) -> list[dict]:
    """Read domains from a TOML file. See domains.example.toml for the format."""
    with open(path, "rb") as f:
        config = tomllib.load(f)
    defaults = config.get("defaults", {})
    domains = []
    for entry in config.get("domain", []):
        domains.append({
            "domain": normalize_domain(entry["name"]),
            "dkim_selectors": entry.get("dkim_selectors", defaults.get("dkim_selectors")),
            "https_host": normalize_domain(entry["https_host"]) if entry.get("https_host") else None,
        })
    return domains


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="domaincheck",
        description="Check MX, SPF, DKIM, DMARC, MTA-STS, BIMI, SSL and registration expiry for your domains.",
    )
    parser.add_argument("domains", nargs="*", help="domains to check (or use --config)")
    parser.add_argument("-c", "--config", help="TOML file listing domains and DKIM selectors")
    parser.add_argument("-f", "--format", choices=["text", "markdown", "json", "csv"], default="text")
    parser.add_argument(
        "--fail-on", choices=["fail", "warn", "never"], default="fail",
        help="exit non-zero when any check reaches this level (default: fail)",
    )
    parser.add_argument(
        "--notify", choices=["fail", "warn"],
        help="post an alert to Teams or Slack when any check reaches this level; the webhook URL is "
             "read from the DOMAINCHECK_WEBHOOK_URL environment variable",
    )
    parser.add_argument(
        "--notify-kind", choices=["auto", "teams", "slack"], default="auto",
        help="webhook type (default: auto, which detects Slack URLs and otherwise assumes Teams)",
    )
    args = parser.parse_args(argv)

    try:
        targets = [{"domain": normalize_domain(d)} for d in args.domains]
        if args.config:
            targets += load_config(args.config)
    except (ValueError, KeyError) as e:
        parser.error(f"{e}" if isinstance(e, ValueError) else f"config entry is missing {e}")
    if not targets:
        parser.error("give at least one domain or --config")

    now = dt.datetime.now(dt.timezone.utc)
    with ThreadPoolExecutor(max_workers=8) as pool:
        reports = list(pool.map(lambda t: check_domain(now=now, **t), targets))

    generated = now.strftime("%Y-%m-%d %H:%M UTC")
    if args.format == "markdown":
        print(render_markdown(reports, generated))
    elif args.format == "json":
        print(render_json(reports, generated))
    elif args.format == "csv":
        print(render_csv(reports), end="")
    else:
        print(render_text(reports))

    if args.notify:
        url = os.environ.get("DOMAINCHECK_WEBHOOK_URL", "").strip()
        if url:
            message = notify.send(reports, url, args.notify, args.notify_kind,
                                  os.environ.get("DOMAINCHECK_REPORT_URL") or None)
        else:
            message = "notification skipped: DOMAINCHECK_WEBHOOK_URL is not set"
        print(message, file=sys.stderr)

    if args.fail_on == "never":
        return 0
    threshold = SEVERITY[FAIL if args.fail_on == "fail" else WARN]
    return 1 if any(SEVERITY[r.worst] >= threshold for r in reports) else 0


if __name__ == "__main__":
    sys.exit(main())
