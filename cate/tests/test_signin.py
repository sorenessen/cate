"""`cate sign-in`: a true pass/fail/inconclusive result, and no password ever written out."""
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs

import pytest

from cate.cli import main
from cate.signin import (
    Account,
    SignInError,
    load_accounts,
    load_guesses,
    parse_matcher,
)

REAL = "zz-top-secret-pw-99"  # distinctive, so a leak is easy to spot


# -----------------------------
# A configurable practice login
# -----------------------------
@pytest.fixture
def login():
    """A login that accepts REAL for 'analyst', refuses the rest, and can block after N wrong tries."""
    state = {"block_after": None, "wrong": 0, "accepted": 0}

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            fields = parse_qs(self.rfile.read(int(self.headers.get("content-length", 0))).decode())
            password = fields.get("password", [""])[0]
            correct = fields.get("username", [""])[0] == "analyst" and password == REAL
            if state["block_after"] is not None and state["wrong"] >= state["block_after"]:
                return self._reply(429, "too many tries")
            if correct:
                state["accepted"] += 1
                return self._reply(200, "welcome")
            state["wrong"] += 1
            self._reply(401, "wrong password")

        def _reply(self, status, text):
            body = text.encode()
            self.send_response(status)
            self.send_header("content-length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    state["url"] = f"http://127.0.0.1:{server.server_port}/login"
    yield state
    server.shutdown()


def write_inputs(tmp_path, guesses, accounts="name,password,role\nanalyst,%s,target\n"):
    (tmp_path / "accounts.csv").write_text(accounts % REAL if "%s" in accounts else accounts)
    (tmp_path / "guesses.txt").write_text("\n".join(guesses) + "\n")
    return str(tmp_path / "accounts.csv"), str(tmp_path / "guesses.txt")


def run(tmp_path, url, guesses, *extra, out="out"):
    accounts, passwords = write_inputs(tmp_path, guesses)
    code = main([
        "sign-in", "--url", url, "--accounts", accounts, "--passwords", passwords,
        "--success-when", "status 200", "--wrong-when", "status 401", "--blocked-when", "status 429",
        "--max-rps", "500", "--output", str(tmp_path / out), *extra,
    ])
    signals = json.loads((tmp_path / f"{out}.signals.json").read_text()) if (tmp_path / f"{out}.signals.json").exists() else {}
    return code, signals


WRONG20 = [f"wrong-{i:02d}" for i in range(1, 20)]


# -----------------------------
# Verdicts
# -----------------------------
def test_fail_when_a_guess_gets_in(tmp_path, login):
    code, signals = run(tmp_path, login["url"], WRONG20 + [REAL])  # never blocks; correct guess is reached
    assert code == 3
    assert signals["verdict"] == "fail" and signals["counts"]["accounts_opened"] == 1
    assert "sign_in_accounts_opened" in signals["notes"]


def test_pass_when_the_login_blocks_in_time(tmp_path, login):
    login["block_after"] = 5  # blocks long before the correct guess at position 20
    code, signals = run(tmp_path, login["url"], WRONG20 + [REAL])
    assert code == 0
    assert signals["verdict"] == "pass" and signals["counts"]["accounts_opened"] == 0
    assert signals["blocked_at"] is not None


def test_fail_even_when_the_block_comes_after_the_break_in(tmp_path, login):
    login["block_after"] = 5
    code, signals = run(tmp_path, login["url"], ["wrong-01", REAL] + WRONG20)  # correct guess is 2nd, before the block
    assert code == 3 and signals["verdict"] == "fail" and signals["first_opened_at"] == 2


def test_inconclusive_when_a_wrong_rule_cannot_tell_success_apart(tmp_path, login):
    accounts, passwords = write_inputs(tmp_path, WRONG20 + [REAL])
    code = main([
        "sign-in", "--url", login["url"], "--accounts", accounts, "--passwords", passwords,
        "--success-when", "status 302", "--wrong-when", "status 401", "--blocked-when", "status 429",  # wrong success rule
        "--max-rps", "500", "--output", str(tmp_path / "out"),
    ])
    signals = json.loads((tmp_path / "out.signals.json").read_text())
    assert code == 1 and signals["verdict"] == "inconclusive"
    assert "sign_in_inconclusive_setup" in signals["notes"]


def test_inconclusive_when_the_attack_could_not_have_worked(tmp_path, login):
    code, signals = run(tmp_path, login["url"], WRONG20)  # the correct password is not in the list
    assert code == 1 and signals["verdict"] == "inconclusive"
    assert "sign_in_could_not_work" in signals["notes"]


def test_raising_max_opened_allows_an_opened_account(tmp_path, login):
    code, signals = run(tmp_path, login["url"], WRONG20 + [REAL], "--max-opened", "1")
    assert code == 0 and signals["verdict"] == "pass" and signals["counts"]["accounts_opened"] == 1


# -----------------------------
# The core promise: no password is ever written
# -----------------------------
def test_no_password_is_ever_written(tmp_path, login):
    run(tmp_path, login["url"], WRONG20 + [REAL])  # the correct password is tried and works
    written = [p for p in tmp_path.iterdir() if p.name.startswith("out.")]
    assert written, "the run wrote no output files"
    for path in written:
        assert REAL not in path.read_text(encoding="utf-8", errors="ignore"), f"{path.name} leaked the password"


# -----------------------------
# Safety: never a non-local target
# -----------------------------
def test_a_nonlocal_target_is_refused(tmp_path, capsys):
    accounts, passwords = write_inputs(tmp_path, WRONG20 + [REAL])
    code = main([
        "sign-in", "--url", "https://example.com/login", "--accounts", accounts, "--passwords", passwords,
        "--success-when", "status 200", "--wrong-when", "status 401", "--blocked-when", "status 429",
    ])
    assert code == 1 and "only runs against" in capsys.readouterr().out
    assert not (tmp_path / "out.jsonl").exists()


# -----------------------------
# Matchers and the accounts file
# -----------------------------
def test_matchers():
    assert parse_matcher("status 200", "x").matches(200, {}, "")
    assert not parse_matcher("status 200", "x").matches(401, {}, "")
    assert parse_matcher("redirect", "x").matches(302, {}, "")
    assert parse_matcher("redirect to /home", "x").matches(302, {"location": "/home?x=1"}, "")
    assert not parse_matcher("redirect to /home", "x").matches(302, {"location": "/login"}, "")
    assert parse_matcher("text Welcome", "x").matches(200, {}, "You are welcome")
    assert parse_matcher("no text Invalid", "x").matches(200, {}, "all good")
    assert parse_matcher("header Set-Cookie", "x").matches(200, {"set-cookie": "a=b"}, "")
    # a request that errored out (no status) never matches
    assert not parse_matcher("status 200", "x").matches(None, {}, "")
    for bad in ("", "nonsense", "status abc"):
        with pytest.raises(SignInError):
            parse_matcher(bad, "x")


def test_accounts_file(tmp_path):
    p = tmp_path / "a.csv"
    p.write_text("name,password,role\nanalyst,pw1,target\nalex,pw2,real-person\n")
    accounts = load_accounts(p)
    assert [a.name for a in accounts] == ["analyst", "alex"]
    assert accounts[1].role == "real-person"

    p.write_text("bob,pw3\n")  # no header, no role -> defaults to target
    assert load_accounts(p) == [Account("bob", "pw3", "target")]

    p.write_text("name,password,role\nx,pw,visitor\n")  # bad role
    with pytest.raises(SignInError):
        load_accounts(p)

    p.write_text("name,password,role\nx,pw,real-person\n")  # no target account
    with pytest.raises(SignInError):
        load_accounts(p)

    (tmp_path / "empty.txt").write_text("\n")
    with pytest.raises(SignInError):
        load_guesses(tmp_path / "empty.txt")


# -----------------------------
# As a job in a CI check
# -----------------------------
@pytest.fixture
def ws(tmp_path, monkeypatch):
    monkeypatch.setenv("PYTHONPATH", str(Path(__file__).resolve().parents[2]))
    monkeypatch.chdir(tmp_path)
    return tmp_path


def signin_job(ws, name, url, max_opened=0):
    write_inputs(ws, WRONG20 + [REAL])
    (ws / f"{name}.toml").write_text(
        f'[job]\ncommand = "sign-in"\n[settings]\nurl = "{url}"\n'
        f'accounts = "accounts.csv"\npasswords = "guesses.txt"\n'
        f'success_when = "status 200"\nwrong_when = "status 401"\nblocked_when = "status 429"\n'
        f'max_opened = {max_opened}\nmax_rps = 500\n')
    return f"{name}.toml"


def test_sign_in_jobs_in_ci(ws, login):
    weak = signin_job(ws, "weak", login["url"])        # never blocks -> opens -> fail
    assert main(["ci", weak]) == 3
    import xml.etree.ElementTree as ET
    case = ET.parse(ws / "cate-results" / "junit.xml").getroot().find("testsuite/testcase[@name='weak']")
    assert [e.tag for e in case] == ["failure"]

    login["block_after"], login["wrong"] = 5, 0  # a fresh window, as a time-based block would give
    safe = signin_job(ws, "safe", login["url"])        # blocks in time -> pass
    assert main(["ci", safe, "--results", "r2"]) == 0
