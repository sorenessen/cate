"""The guard, the rate limit and the reports hold even when the tested system is hostile."""
import json
import re
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import httpx
import pytest

from cate.cli import main
from cate.flows import Flow, FlowStep, lint_flows, load_flow, run_flow
from cate.redact import Redactor, printable
from cate.safety import RateLimiter, TargetGuard
from cate.signals import finalize_signals


@pytest.fixture
def sent(monkeypatch):
    """Record every host contacted. Only 127.0.0.1 is really contacted."""
    hosts = []
    real = httpx.AsyncHTTPTransport.handle_async_request

    async def record(self, request):
        hosts.append(request.url.host)
        if request.url.host == "127.0.0.1":
            return await real(self, request)
        return httpx.Response(200, text="outside")

    monkeypatch.setattr(httpx.AsyncHTTPTransport, "handle_async_request", record)
    return hosts


@pytest.fixture
def app():
    """A server that answers what state["reply"] says: path -> (status, headers, body)."""
    state = {"reply": {}, "times": [], "seen": []}

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            state["times"].append(time.monotonic())
            length = int(self.headers.get("content-length", 0))
            state["seen"].append((self.path, dict(self.headers), self.rfile.read(length).decode()))
            status, headers, body = state["reply"].get(self.path.split("?")[0], (200, {}, "ok"))
            self.send_response(status)
            for k, v in headers.items():
                self.send_header(k, v)
            self.send_header("content-length", str(len(body)))
            self.end_headers()
            self.wfile.write(body.encode())

        do_POST = do_GET

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    state["url"] = f"http://127.0.0.1:{server.server_port}"
    yield state
    server.shutdown()


def step(name, url, **kw):
    return FlowStep(name=name, method="GET", url=url, **kw)


def run(*steps, **kw):
    kw.setdefault("max_rps", 1000)
    return run_flow(Flow("f", "", list(steps)), **kw)


def fuzz(tmp_path, url, *extra, words="a\nb\n"):
    (tmp_path / "w.txt").write_text(words)
    return main(["http-fuzz", "--url", url, "--wordlist", str(tmp_path / "w.txt"), "--max-rps", "500", *extra])


def flow_file(tmp_path, text, name="flows.toml"):
    path = tmp_path / name
    path.parent.mkdir(exist_ok=True)
    path.write_text(text)
    return path


# ---- production guard ----
def test_fuzz_does_not_follow_a_redirect_off_the_target(app, sent, tmp_path, capsys):
    app["reply"]["/"] = (302, {"location": "https://example.com/"}, "")
    assert fuzz(tmp_path, app["url"] + "/?q={payload}", "--output", str(tmp_path / "r.jsonl")) == 0
    assert set(sent) == {"127.0.0.1"}
    rows = [json.loads(x) for x in (tmp_path / "r.jsonl").read_text().splitlines()]
    assert [(r["status_code"], r["blocked_redirect"], r["error"]) for r in rows] == [(302, "example.com", None)] * 2
    assert "2 redirect(s) to example.com were not followed" in capsys.readouterr().out


def test_flow_redirect_off_the_target_fails_the_step(app, sent):
    app["reply"]["/"] = (302, {"location": "https://example.com/"}, "")
    result, = run(step("a", app["url"] + "/"))
    assert not result["ok"] and result["status_code"] == 302 and "--allow-host example.com" in result["error"]
    assert sent == ["127.0.0.1"]


def test_named_hosts_can_be_redirected_to(app, sent):
    app["reply"]["/"] = (302, {"location": "https://example.com/"}, "")
    result, = run(step("a", app["url"] + "/"), allow_hosts=["example.com"])
    assert result["ok"] and result["status_code"] == 200
    assert [h["status"] for h in result["recon"]["redirect_chain"]] == [302, 200]
    assert sent == ["127.0.0.1", "example.com"]


def test_local_redirects_and_cookies_still_work(app, sent):
    app["reply"]["/"] = (302, {"location": "/home", "set-cookie": "session=abc"}, "")
    result, = run(step("a", app["url"] + "/", cookie_must_exist=["session"]))
    assert result["ok"] and result["status_code"] == 200 and len(sent) == 2


def test_redirect_loop_ends(app, sent):
    app["reply"]["/"] = (302, {"location": "/"}, "")
    result, = run(step("a", app["url"] + "/"))
    assert "TooManyRedirects" in result["error"] and len(sent) == 21


def test_captured_value_cannot_change_the_host(app, sent):
    app["reply"]["/evil"] = (200, {}, "x=@example.com;")
    steps = [step("a", app["url"] + "/evil", extract_regex="x=(.*);", store_as="x"), step("b", app["url"] + "{x}/")]
    assert "example.com is not part of this run" in run(*steps)[1]["error"]
    # ... nor by replacing a variable the operator set
    steps = [step("a", app["url"] + "/evil", extract_regex="x=@(.*);", store_as="host"), step("b", "http://{host}/")]
    assert "example.com is not part of this run" in run(*steps, initial_vars={"host": "127.0.0.1"})[1]["error"]
    assert set(sent) == {"127.0.0.1"}


def test_public_run_cannot_be_sent_to_this_machine():
    guard = TargetGuard(["https://example.com/"])
    assert guard.allows(httpx.URL("https://EXAMPLE.com/x"))
    assert not guard.allows(httpx.URL("http://127.0.0.1/"))
    assert not guard.allows(httpx.URL("https://www.example.com/"))


def test_random_host_written_by_the_operator_is_allowed(sent):
    result, = run(step("a", "https://{random(8)}.example.com/"))
    assert result["ok"] and sent[0].endswith(".example.com")


def test_wordlist_can_vary_the_host_only_where_the_operator_put_it(app, sent, tmp_path):
    args = ["--env", "stage", "--placeholder", "FUZZ", "--output", str(tmp_path / "r.jsonl")]
    fuzz(tmp_path, "http://FUZZ.example.com/", *args)
    assert sorted(sent) == ["a.example.com", "b.example.com"]
    sent.clear()
    fuzz(tmp_path, "http://127.0.0.1:1FUZZ/", *args, words="@example.com\n")
    assert sent == []
    # With no label, a host that comes from the wordlist is treated as production.
    assert fuzz(tmp_path, "http://FUZZ/", "--placeholder", "FUZZ") == 1


def test_allowing_a_public_host_needs_a_label(app, sent, tmp_path, capsys):
    assert fuzz(tmp_path, app["url"] + "/{payload}", "--allow-host", "example.com") == 1
    assert "treated as production" in capsys.readouterr().out and sent == []
    assert fuzz(tmp_path, app["url"] + "/{payload}", "--allow-host", "https://example.com/x", "--env", "stage") == 0


KEYS = {"Authorization": "Bearer abc12345", "X-Api-Key": "k-123456", "X-Plain": "p"}


@pytest.fixture
def two_apps(app):
    """app and a second local server on another port."""
    seen = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            seen.append((self.command, {k.lower(): v for k, v in self.headers.items()}))
            self.send_response(200)
            self.send_header("content-length", "0")
            self.end_headers()
        do_POST = do_GET

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield app, f"http://127.0.0.1:{server.server_port}", seen
    server.shutdown()


def test_credentials_are_not_passed_to_another_host_or_port(two_apps, tmp_path):
    app, other, seen = two_apps
    app["reply"]["/"] = (302, {"location": other + "/"}, "")
    app["reply"]["/same"] = (302, {"location": "/home"}, "")
    assert run(step("a", app["url"] + "/", headers=KEYS), step("b", app["url"] + "/same", headers=KEYS))[0]["ok"]
    fuzz(tmp_path, app["url"] + "/?q={payload}", "--header", "X-Api-Key: k-123456", words="a\n")
    assert len(seen) == 2
    for _, headers in seen:
        assert "x-api-key" not in headers and "authorization" not in headers
    assert seen[0][1]["x-plain"] == "p"
    home = [h for path, h, _ in app["seen"] if path == "/home"][0]
    assert home["X-Api-Key"] == "k-123456"  # the same place still gets them


def test_captured_local_host_gets_no_credentials(two_apps):
    app, other, seen = two_apps
    base = app["url"].replace("127.0.0.1", "localhost")
    app["reply"]["/next"] = (200, {}, "x=" + other.replace("http://", "@") + ";")
    first = step("a", base + "/next", extract_regex="x=(.*);", store_as="x")
    result = run(first, step("b", base + "{x}/", headers=KEYS))[1]
    assert result["ok"], result["error"]
    headers = seen[0][1]
    assert "x-api-key" not in headers and headers.get("authorization") != KEYS["Authorization"]
    assert headers["x-plain"] == "p"


def test_password_body_is_not_sent_again_to_an_unnamed_host(two_apps):
    app, other, seen = two_apps
    app["reply"]["/login"] = (307, {"location": other + "/"}, "")
    login = FlowStep(name="a", method="POST", url=app["url"].replace("127.0.0.1", "localhost") + "/login", body_template="password=x")
    assert "was not followed" in run(login)[0]["error"] and seen == []
    assert run(login, allow_hosts=["127.0.0.1"])[0]["ok"] and seen[0][0] == "POST"


# ---- rate limit ----
def gaps(times):
    return [b - a for a, b in zip(times, times[1:])]


def test_retries_and_redirects_respect_the_rate_limit(app):
    app["reply"]["/busy"] = (503, {}, "")
    app["reply"]["/hop"] = (302, {"location": "/"}, "")
    results = run(step("a", app["url"] + "/busy", retry_count=3, retry_backoff_ms=0),
                  step("b", app["url"] + "/hop", max_latency_ms=90), max_rps=10)
    assert len(app["times"]) == 6 and min(gaps(app["times"])) > 0.08
    assert results[0]["attempts"] == 4
    assert results[1]["ok"], "waiting for a slot must not count as the target's latency"


def test_fuzz_rate(app, tmp_path):
    assert main(["http-fuzz", "--url", app["url"] + "/{payload}", "--max-rps", "20", "--wordlist",
                 str(flow_file(tmp_path, "\n".join("abcdefghijk"), "w.txt"))]) == 0
    assert len(app["times"]) == 11 and app["times"][-1] - app["times"][0] > 0.45


@pytest.mark.parametrize("rps", ["0", "-1", "nan", "inf"])
def test_unusable_rate_is_refused(app, tmp_path, rps):
    assert fuzz(tmp_path, app["url"] + "/{payload}", "--max-rps", rps) == 1
    flows = flow_file(tmp_path, f'[flows.f]\nsteps=["a"]\n[flows.f.a]\nurl="{app["url"]}/"\n')
    assert main(["http-flow", "--flows-file", str(flows), "--flow", "f", "--max-rps", rps]) == 1
    assert app["times"] == []
    with pytest.raises(ValueError):
        RateLimiter(float(rps))


def test_typed_flags_beat_the_profile(app, tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    flow_file(tmp_path, f'[profiles.p]\nurl="{app["url"]}/"\nwordlist="w.txt"\nenv="dev"\nmax_rps=50\nconcurrency=3\n', "profiles.toml")
    assert main(["http-fuzz", "--profile", "p", "--env", "prod", "--max-rps", "1"]) == 1
    assert "env=prod" in capsys.readouterr().out and app["times"] == []
    assert main(["http-fuzz", "--profile", "p", "--max-rps", "1", "--dry-run"]) == 0
    assert "Concurrency=3, max_rps=1.0" in capsys.readouterr().out


# ---- reports ----
SECRETS = ["bearer-abc-123", "cookie-value-9", "varsecret", "csrf-777", "json-tok-5", "urltoken1"]


def test_no_file_contains_the_run_secrets(app, tmp_path, monkeypatch, capsys):
    app["reply"]["/login"] = (200, {"set-cookie": "session=cookie-value-9; HttpOnly"},
                              '<input name="csrf" value="csrf-777"> {"token": "json-tok-5"} echo varsecret')
    flows = flow_file(tmp_path, f'''
[flows.f]
steps = ["login", "next"]
[flows.f.login]
url = "{app["url"]}/login?token=urltoken1"
headers = {{ Authorization = "Bearer {{t}}", X-Plain = "visible" }}
extract_cookie = "session"
store_as = "s"
expect_status = 500
[flows.f.next]
url = "{app["url"]}/next/{{s}}?pw={{p}}"
expect_status = 500
''')
    argv = ["http-flow", "--flows-file", str(flows), "--flow", "f", "--max-rps", "100", "--save-body",
            "--var", "t=bearer-abc-123", "--var", "p=varsecret", "--output", str(tmp_path / "out" / "r"), "--bundle"]
    monkeypatch.setattr(sys, "argv", ["cate", *argv])
    assert main(argv) == 1
    files = [p for p in (tmp_path / "out").iterdir() if p.suffix != ".zip"]
    assert len(files) >= 10
    for text in [capsys.readouterr().out, *(p.read_text() for p in files)]:
        assert [s for s in SECRETS if s in text] == []
    row = json.loads((tmp_path / "out" / "r.jsonl").read_text().splitlines()[0])
    assert row["response_headers"]["set-cookie"] == "session=[hidden]; HttpOnly"
    assert row["headers"] == {"Authorization": "[hidden]", "X-Plain": "visible"}


def test_fuzz_files_hide_header_values(app, tmp_path, monkeypatch):
    argv = ["http-fuzz", "--url", app["url"] + "/?api_key=urltoken1&q={payload}", "--header", "Authorization: Bearer bearer-abc-123",
            "--wordlist", str(flow_file(tmp_path, "guess1\n", "w.txt")), "--output", str(tmp_path / "out" / "r.jsonl")]
    monkeypatch.setattr(sys, "argv", ["cate", *argv])
    assert main(argv) == 0
    for p in (tmp_path / "out").iterdir():
        assert [s for s in SECRETS if s in p.read_text()] == [], p
    assert "guess1" in (tmp_path / "out" / "r.jsonl").read_text()


# ---- password-spray payloads are secrets, not evidence ----
SPRAY_PWS = ["super-secret-pw-77", "hunter2-aaa", "letmein-9999"]


def test_fuzz_password_payloads_never_reach_any_output_file(app, tmp_path, monkeypatch, capsys):
    """Fuzzing pass={payload} sprays passwords: none may appear in any file, and the stored payload is hidden."""
    wl = flow_file(tmp_path, "\n".join(SPRAY_PWS) + "\n", "pw.txt")
    argv = ["http-fuzz", "--url", app["url"] + "/login", "--method", "POST",
            "--body-template", "username=admin&password={payload}",
            "--wordlist", str(wl), "--max-rps", "500",
            "--output", str(tmp_path / "out" / "r.jsonl"), "--bundle"]
    monkeypatch.setattr(sys, "argv", ["cate", *argv])
    assert main(argv) == 0
    files = [p for p in (tmp_path / "out").iterdir() if p.suffix != ".zip"]
    assert len(files) >= 5  # jsonl, summary.json/.md, signals.json/.md, report.md/.html, manifest
    for text in [capsys.readouterr().out, *(p.read_text() for p in files)]:
        assert [pw for pw in SPRAY_PWS if pw in text] == []
    rows = [json.loads(x) for x in (tmp_path / "out" / "r.jsonl").read_text().splitlines()]
    assert len(rows) == len(SPRAY_PWS)
    assert {r["payload"] for r in rows} == {"[hidden]"}


def test_non_secret_fuzz_payloads_are_still_kept(app, tmp_path):
    """A path or username fuzz keeps its payloads: they are evidence, not credentials."""
    wl = flow_file(tmp_path, "admin\nroot\n", "u.txt")
    assert main(["http-fuzz", "--url", app["url"] + "/login", "--method", "POST",
                 "--body-template", "username={payload}&password=x", "--wordlist", str(wl),
                 "--max-rps", "500", "--output", str(tmp_path / "out" / "r.jsonl")]) == 0
    payloads = {json.loads(x)["payload"] for x in (tmp_path / "out" / "r.jsonl").read_text().splitlines()}
    assert payloads == {"admin", "root"}


@pytest.mark.parametrize("placeholder,body,url,headers,secret", [
    ("{payload}", "username=admin&password={payload}", "http://h/login", None, True),
    ("{payload}", '{"user":"admin","pass":"{payload}"}', "http://h/login", None, True),
    ("{payload}", "username={payload}&password=x", "http://h/login", None, False),
    ("{payload}", None, "http://h/login?q={payload}", None, False),
    ("{payload}", None, "http://h/login?token={payload}", None, True),
    ("{payload}", None, "http://h/login", {"Authorization": "Bearer {payload}"}, True),
    ("{payload}", None, "http://h/login", {"X-Plain": "{payload}"}, False),
])
def test_placeholder_is_secret(placeholder, body, url, headers, secret):
    from cate.redact import placeholder_is_secret
    assert placeholder_is_secret(placeholder, body, url, headers) is secret


def test_response_text_cannot_add_script_to_the_report(app, tmp_path):
    attack = '</script><script>window.pwned=1</script>'
    app["reply"]["/"] = (200, {}, attack)
    flows = flow_file(tmp_path, f'[flows.f]\nsteps=["a"]\n[flows.f.a]\nurl="{app["url"]}/"\nexpect_status=500\n')
    main(["http-flow", "--flows-file", str(flows), "--flow", "f", "--output", str(tmp_path / "r")])
    page = (tmp_path / "r.report.html").read_text()
    assert page.count("<script") == 2 and "pwned" in page
    data = page.split('type="application/json">')[1].split("</script>")[0]
    assert json.loads(data)["steps"][0]["body"] == attack


def test_response_text_cannot_add_markup_to_markdown(app, tmp_path, capsys):
    app["reply"]["/"] = (200, {"x-v": "`![a](http://x.test/i)<img src=x>|"}, "<html><script>1</script></html>")
    flows = flow_file(tmp_path, f'[flows.f]\nsteps=["a"]\n[flows.f.a]\nurl="{app["url"]}/"\nheader_must_equal={{"x-v"="1"}}\n')
    main(["http-flow", "--flows-file", str(flows), "--flow", "f", "--output", str(tmp_path / "r"), "--save-body"])
    for p in tmp_path.glob("r.*.md"):
        text = re.sub(r"`[^`]*`", "", p.read_text())  # what is left is live Markdown
        assert "<img" not in text and "![a]" not in text, p
    page, = tmp_path.glob("r.*.body.html")
    assert page.read_text().startswith('<meta http-equiv="Content-Security-Policy"')
    assert printable("a\x1b[2Jb\nc") == "a\\x1b[2Jb\\nc"


@pytest.mark.parametrize("text,expected", [
    ('{"token":"a\\"bcd","n":1}', '{"token":"[hidden]","n":1}'),
    ("user=a&pass=hunter2&q=1", "user=a&pass=[hidden]&q=1"),
    ("user=a&pass={payload}", "user=a&pass={payload}"),
    ("http://u:p@h/x", "http://[hidden]@h/x"),
    ("expected status in [200], got 302", "expected status in [200], got 302"),
    ("JSON path 'data.token' = 'zz9' != expected 'yy'", "JSON path 'data.token' = '[hidden]'"),
])
def test_redacted_text(text, expected):
    assert Redactor().text(text) == expected


# ---- flows ----
STEP = '[flows.f.a]\nurl="http://localhost/"\n'


@pytest.mark.parametrize("text,problem", [
    ('[flows.f]\nsteps=["a","gone"]\n' + STEP, "references step 'gone'"),
    ('[flows.f]\nsteps=["a"]\n' + STEP + "expect_staus=200\n", "Did you mean expect_status?"),
    ('[flows.f]\nsteps=["a"]\nretry_cout=1\n' + STEP, "Did you mean retry_count?"),
    ('[flows.f]\nsteps=["a"]\n' + STEP + "retry_count=200\n", "retry_count must be"),
    ('[flows.f]\nsteps=["a"]\n' + STEP + "retry_backoff_ms=-1\n", "retry_backoff_ms must be"),
    ('[flows.f]\nsteps=["a"]\n' + STEP + 'expect_status="200"\n', "expect_status must be"),
    ('[flows.f]\nsteps=["a"]\n[flows.f.a]\nmethod="GET"\n', "url is required"),
])
def test_broken_flows_fail_lint_and_do_not_run(tmp_path, sent, capsys, text, problem):
    path = str(flow_file(tmp_path, text))
    assert main(["http-flow", "--flows-file", path, "--lint"]) == 1
    assert problem in capsys.readouterr().out
    assert main(["http-flow", "--flows-file", path, "--flow", "f"]) == 1
    assert problem in capsys.readouterr().out and sent == []


def test_the_named_flows_file_wins(tmp_path):
    text = '[flows.f]\ndescription="{}"\nsteps=["a"]\n' + STEP
    main_file = flow_file(tmp_path, text.format("mine"))
    flow_file(tmp_path, text.format("other"), "flows/other.toml")
    flow = load_flow("f", main_file)
    assert flow.description == "mine" and flow.origin == main_file and "is ignored" in flow.warnings[0]
    assert "is ignored" in lint_flows(main_file)[1][0]


# ---- verdict ----
def test_healthy_login_is_not_bumped():
    signals = {"kind": "http-fuzz", "ok": True, "severity": "none", "mode": "auth-pressure",
               "notes": ["rate_limited_429_seen", "auth_denied_seen"],
               "counts": {"total_payloads": 30, "error_count": 0, "error_rate": 0.0, "status_counts": {"401": 10, "429": 20}}}
    assert finalize_signals(dict(signals))["severity"] == "none"
    assert finalize_signals({**signals, "ok": False, "severity": "medium"})["severity"] == "high"


def test_a_target_that_never_answers_fails_the_gate(app, tmp_path, monkeypatch):
    async def timeout(self, request):
        raise httpx.ReadTimeout("")
    monkeypatch.setattr(httpx.AsyncHTTPTransport, "handle_async_request", timeout)
    assert fuzz(tmp_path, app["url"] + "/{payload}", "--fail-on", "high") == 3
