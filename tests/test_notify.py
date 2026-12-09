import json

from domaincheck import checks, notify
from domaincheck.checks import FAIL, INFO, PASS, WARN
from domaincheck.cli import main

TEAMS_URL = "https://prod-00.westus.logic.azure.test/workflows/abc/triggers/manual/paths/invoke?sig=SECRET"
SLACK_URL = "https://hooks.slack.com/services/T000/B000/SECRET"


def reports():
    a = checks.DomainReport("demoauto.test")
    a.results = [checks.Result("SPF", PASS, "ok"), checks.Result("DMARC", FAIL, "missing"),
                 checks.Result("SSL", WARN, "expires in 12 days")]
    b = checks.DomainReport("harborpointkia.test")
    b.results = [checks.Result("MX", PASS, "ok"), checks.Result("BIMI", INFO, "none")]
    return [a, b]


class Recorder:
    def __init__(self, status=200):
        self.status, self.calls = status, []

    def __call__(self, url, body):
        self.calls.append((url, json.loads(body)))
        return self.status


def test_problems_by_level_worst_first():
    assert [r[1] for r in notify.problems(reports(), "fail")] == ["DMARC"]
    assert [r[1] for r in notify.problems(reports(), "warn")] == ["DMARC", "SSL"]


def test_nothing_to_report_sends_nothing():
    post = Recorder()
    ok = checks.DomainReport("ok.test")
    ok.results = [checks.Result("SPF", PASS, "ok")]
    assert "skipped" in notify.send([ok], TEAMS_URL, post=post)
    assert post.calls == []


def test_teams_adaptive_card():
    post = Recorder()
    msg = notify.send(reports(), TEAMS_URL, "warn", report_url="https://github.test/run/1", post=post)
    assert msg == "notification sent to teams (2 problem(s))"
    card = post.calls[0][1]["attachments"][0]["content"]
    assert card["type"] == "AdaptiveCard"
    assert card["body"][0]["text"] == "Domain security check: 1 failing check(s) and 1 warning(s) on 1 of 2 domain(s)"
    assert card["body"][1]["text"] == "- FAIL · demoauto.test · DMARC: missing"
    assert card["actions"][0]["url"] == "https://github.test/run/1"


def test_slack_detected_from_url():
    post = Recorder()
    notify.send(reports(), SLACK_URL, post=post)
    text = post.calls[0][1]["text"]
    assert text.startswith("*Domain security check: 1 failing check(s) on 1 of 2 domain(s)*")
    assert "• FAIL · demoauto.test · DMARC: missing" in text


def test_long_lists_are_trimmed():
    many = checks.DomainReport("big.test")
    many.results = [checks.Result(f"C{i:02d}", FAIL, "x") for i in range(25)]
    payload = notify.slack_payload(notify.problems([many]), 1)
    assert payload["text"].endswith("…and 5 more")


def test_failures_never_leak_the_url():
    msg = notify.send(reports(), TEAMS_URL, post=Recorder(status=403))
    assert msg == "notification failed: teams webhook returned HTTP 403"

    def boom(url, body):
        raise OSError(f"cannot reach {url}")
    msg = notify.send(reports(), TEAMS_URL, post=boom)
    assert msg == "notification failed: OSError" and "SECRET" not in msg


def test_cli_notify_reads_url_from_environment(monkeypatch, capsys):
    sent = []
    monkeypatch.setattr("domaincheck.cli.check_domain", lambda domain, now, **_: reports()[0])
    monkeypatch.setattr("domaincheck.notify.urllib_post", lambda url, body: sent.append(url) or 200)
    monkeypatch.setenv("DOMAINCHECK_WEBHOOK_URL", SLACK_URL)
    assert main(["demoauto.test", "--notify", "fail", "--fail-on", "never"]) == 0
    err = capsys.readouterr().err
    assert sent == [SLACK_URL]
    assert err.strip() == "notification sent to slack (1 problem(s))"


def test_cli_notify_without_url_is_skipped(monkeypatch, capsys):
    monkeypatch.setattr("domaincheck.cli.check_domain", lambda domain, now, **_: reports()[0])
    monkeypatch.delenv("DOMAINCHECK_WEBHOOK_URL", raising=False)
    main(["demoauto.test", "--notify", "fail", "--fail-on", "never"])
    assert "DOMAINCHECK_WEBHOOK_URL is not set" in capsys.readouterr().err


def test_detect_kind_checks_the_host_not_a_substring():
    assert notify.detect_kind(SLACK_URL) == "slack"
    assert notify.detect_kind("https://HOOKS.SLACK.COM/services/x") == "slack"
    assert notify.detect_kind("https://evil.test/?u=hooks.slack.com") == "teams"
    assert notify.detect_kind("https://hooks.slack.com.evil.test/x") == "teams"


def test_slack_text_escapes_angle_brackets_and_ampersands():
    rows = [("example.com", "BIMI", WARN, "Logo <!channel> & <https://evil.test|click>")]
    text = notify.slack_payload(rows, 1, report_url="https://github.com/x/y/actions/runs/1")["text"]
    assert "<!channel>" not in text and "<https://evil.test" not in text
    assert "&lt;!channel&gt; &amp; &lt;https://evil.test|click&gt;" in text
    assert text.endswith("<https://github.com/x/y/actions/runs/1|Full report>")
