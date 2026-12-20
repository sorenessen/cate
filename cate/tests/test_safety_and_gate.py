import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from cate.cli import main
from cate.safety import is_local_target, resolve_env


@pytest.mark.parametrize("url", [
    "http://localhost:8080/x", "http://127.0.0.1", "http://[::1]:9/", "http://10.1.2.3/", "http://192.168.1.4/",
    "http://app:8080/login", "https://shop.test/", "http://127.0.0.1:1/?q={payload}",
])
def test_local_targets(url):
    assert is_local_target(url)


@pytest.mark.parametrize("url", [
    "https://example.com/login", "http://8.8.8.8/", "http://localhost.example.com/", "http://127.0.0.1@example.com/",
    "http://{payload}/", "http://{host}.test/", "http://134744072/", "", "not a url", "http://[bad/", "http://[::ffff:8.8.8.8]/",
])
def test_everything_else_is_not_local(url):
    assert not is_local_target(url)


def test_environment_rules():
    public, local = "https://example.com/", "http://localhost/"
    assert resolve_env([local], None, False) == ("dev", None)
    assert resolve_env([public], "stage", False) == ("stage", None)
    assert resolve_env([public], None, True) == ("prod", None)
    assert resolve_env([local], "prod", False)[1]
    # One public step is enough to stop a flow.
    env, why = resolve_env([local, public], None, False)
    assert env == "prod" and "example.com" in why


@pytest.fixture
def login():
    """A login that refuses every password, with an optional limit."""
    state = {"hits": 0, "limit": None}

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            state["hits"] += 1
            self.rfile.read(int(self.headers.get("content-length", 0)))
            over = state["limit"] is not None and state["hits"] > state["limit"]
            self.send_response(429 if over else 401)
            self.send_header("content-length", "0")
            self.end_headers()

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    state["url"] = f"http://127.0.0.1:{server.server_port}/login"
    yield state
    server.shutdown()


def fuzz(login, tmp_path, *extra, count=25, output=True):
    words = tmp_path / "w.txt"
    words.write_text("\n".join(f"pw{i}" for i in range(count)))
    args = ["http-fuzz", "--url", login["url"], "--method", "POST", "--body-template", "p={payload}",
            "--wordlist", str(words), "--max-rps", "500", "--mode", "auth-pressure", *extra]
    return main(args + (["--output", str(tmp_path / "run.jsonl")] if output else []))


@pytest.mark.parametrize("output", [True, False])
def test_unprotected_login_fails_the_gate(login, tmp_path, output):
    assert fuzz(login, tmp_path, "--fail-on", "high", output=output) == 3
    if output:
        assert "never slowed the caller down" in (tmp_path / "run.report.md").read_text()
        assert "Passed" not in (tmp_path / "run.summary.md").read_text()


def test_protected_login_passes_the_gate(login, tmp_path):
    login["limit"] = 10
    assert fuzz(login, tmp_path, "--fail-on", "high") == 0


def test_too_few_attempts_is_not_a_finding(login, tmp_path):
    assert fuzz(login, tmp_path, "--fail-on", "high", count=19) == 0


def test_without_the_gate_the_exit_code_is_unchanged(login, tmp_path):
    assert fuzz(login, tmp_path) == 0


def test_gate_fails_when_nothing_was_tested(login, tmp_path):
    assert fuzz(login, tmp_path, "--fail-on", "high", count=0) == 3


def test_public_target_without_a_label_sends_nothing(login, tmp_path, capsys):
    login["url"] = "https://example.com/login"
    assert fuzz(login, tmp_path) == 1
    assert "treated as production" in capsys.readouterr().out
