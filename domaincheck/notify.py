"""Post a short alert to Microsoft Teams or Slack when checks fail.

The webhook URL is a secret (anyone who has it can post to the channel), so it is
read from the DOMAINCHECK_WEBHOOK_URL environment variable and never printed.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request
from typing import Callable

from .checks import FAIL, SEVERITY, WARN, DomainReport

MAX_LINES = 20  # keep the message readable in a chat channel

# (url, body bytes) -> HTTP status
Poster = Callable[[str, bytes], int]


def problems(reports: list[DomainReport], level: str = FAIL) -> list[tuple[str, str, str, str]]:
    """(domain, check, status, detail) for every result at or above level ("fail" or "warn"),
    worst first."""
    threshold = SEVERITY[FAIL if level == "fail" else WARN]
    rows = [(r.domain, res.check, res.status, res.detail)
            for r in reports for res in r.results if SEVERITY[res.status] >= threshold]
    return sorted(rows, key=lambda row: (-SEVERITY[row[2]], row[0], row[1]))


def _headline(rows: list[tuple[str, str, str, str]], total_domains: int) -> str:
    fails = sum(row[2] == FAIL for row in rows)
    warns = len(rows) - fails
    affected = len({row[0] for row in rows})
    parts = []
    if fails:
        parts.append(f"{fails} failing check(s)")
    if warns:
        parts.append(f"{warns} warning(s)")
    return f"Domain security check: {' and '.join(parts)} on {affected} of {total_domains} domain(s)"


def _lines(rows: list[tuple[str, str, str, str]]) -> list[str]:
    lines = [f"{status} · {domain} · {check}: {detail}" for domain, check, status, detail in rows[:MAX_LINES]]
    if len(rows) > MAX_LINES:
        lines.append(f"…and {len(rows) - MAX_LINES} more")
    return lines


def _slack_escape(text: str) -> str:
    """Slack treats <...> as links and mentions, so escape text that comes from DNS records."""
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def slack_payload(rows, total_domains: int, report_url: str | None = None) -> dict:
    text = f"*{_slack_escape(_headline(rows, total_domains))}*\n" + "\n".join(
        f"• {_slack_escape(line)}" for line in _lines(rows))
    if report_url:
        text += f"\n<{report_url}|Full report>"
    return {"text": text}


def teams_payload(rows, total_domains: int, report_url: str | None = None) -> dict:
    """An Adaptive Card, the format Teams Workflows ("Post to a channel when a webhook request is
    received") expects."""
    body = [{"type": "TextBlock", "text": _headline(rows, total_domains), "weight": "Bolder", "wrap": True,
             "color": "Attention" if any(row[2] == FAIL for row in rows) else "Warning"}]
    body += [{"type": "TextBlock", "text": f"- {line}", "wrap": True, "spacing": "None"} for line in _lines(rows)]
    card = {"$schema": "http://adaptivecards.io/schemas/adaptive-card.json", "type": "AdaptiveCard",
            "version": "1.4", "body": body}
    if report_url:
        card["actions"] = [{"type": "Action.OpenUrl", "title": "Full report", "url": report_url}]
    return {"type": "message",
            "attachments": [{"contentType": "application/vnd.microsoft.card.adaptive", "content": card}]}


def detect_kind(url: str) -> str:
    """Slack when the URL's host is exactly hooks.slack.com, otherwise Teams."""
    host = (urllib.parse.urlsplit(url).hostname or "").lower()
    return "slack" if host == "hooks.slack.com" else "teams"


def urllib_post(url: str, body: bytes) -> int:
    request = urllib.request.Request(url, data=body, method="POST",
                                     headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(request, timeout=20) as response:
            return response.status
    except urllib.error.HTTPError as e:
        return e.code


def send(reports: list[DomainReport], url: str, level: str = "fail", kind: str = "auto",
         report_url: str | None = None, post: Poster | None = None) -> str:
    """Post an alert if any check reached level. Returns a short status message that never
    contains the webhook URL."""
    rows = problems(reports, level)
    if not rows:
        return "notification skipped: nothing at or above the notify level"
    kind = detect_kind(url) if kind == "auto" else kind
    build = slack_payload if kind == "slack" else teams_payload
    payload = build(rows, len(reports), report_url)
    try:
        status = (post or urllib_post)(url, json.dumps(payload).encode())
    except (urllib.error.URLError, OSError) as e:
        return f"notification failed: {type(e).__name__}"
    if status >= 400:
        return f"notification failed: {kind} webhook returned HTTP {status}"
    return f"notification sent to {kind} ({len(rows)} problem(s))"
