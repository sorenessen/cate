"""`cate ci`: a pipeline check passes only when every job really ran and passed."""
import json
import threading
import xml.etree.ElementTree as ET
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from cate.ci import COMMENT_TOKEN, post_comment, summary_md
from cate.cli import main
from cate.tests.test_safety_limits import app  # noqa: F401  (local test server fixture)


@pytest.fixture
def ws(tmp_path, monkeypatch):
    # Runs are separate processes started in another folder, so tell them where this copy of CATE is.
    monkeypatch.setenv("PYTHONPATH", str(Path(__file__).resolve().parents[2]))
    for name in ("GITHUB_ACTIONS", "GITHUB_STEP_SUMMARY", "GITHUB_EVENT_PATH", COMMENT_TOKEN):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.chdir(tmp_path)
    (tmp_path / "w.txt").write_text("".join(f"p{i}\n" for i in range(25)))
    return tmp_path


def job(ws, name, url, extra=""):
    (ws / f"{name}.toml").write_text(
        f'[job]\ncommand = "http-fuzz"\n[settings]\nurl = "{url}"\nmethod = "POST"\nbody_template = "p={{payload}}"\n'
        f'wordlist = "w.txt"\nmax_rps = 500\nmode = "auth-pressure"\n{extra}')
    return f"{name}.toml"


def junit(ws, folder="cate-results"):
    suite = ET.parse(ws / folder / "junit.xml").getroot().find("testsuite")
    return suite, {c.get("name"): [e.tag for e in c] for c in suite}


def test_every_job_must_pass(ws, app, monkeypatch):  # noqa: F811
    app["reply"]["/weak"] = (401, {}, "no")
    app["reply"]["/safe"] = (429, {}, "slow down")
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(ws / "step.md"))
    safe = job(ws, "safe", app["url"] + "/safe")
    assert main(["ci", safe]) == 0
    assert "CATE: passed" in (ws / "step.md").read_text()
    weak = job(ws, "weak", app["url"] + "/weak")  # no fail_on of its own: the check supplies one
    assert main(["ci", safe, weak]) == 3
    suite, cases = junit(ws)
    assert (suite.get("tests"), suite.get("failures"), suite.get("errors")) == ("2", "1", "0")
    assert cases == {"safe": [], "weak": ["failure"]}
    text = (ws / "cate-results" / "summary.md").read_text()
    assert "1 of 2 jobs passed" in text and "The login never slowed down or blocked repeated failures" in text
    assert (ws / "cate-results" / "weak" / "weak.report.html").is_file()


def test_a_jobs_own_gate_is_kept(ws, app):  # noqa: F811
    app["reply"]["/x"] = (500, {}, "broken")
    assert main(["ci", job(ws, "own", app["url"] + "/x", 'fail_on = "low"\n'), "--fail-on", "high"]) == 3
    assert "| Low |" in (ws / "cate-results" / "summary.md").read_text()


def test_a_job_that_cannot_run_is_an_error(ws, app):  # noqa: F811
    prod = job(ws, "prod", "https://example.com/login", 'env = "prod"\n')
    (ws / "broken.toml").write_text("not toml [")
    assert main(["ci", prod, "broken.toml"]) == 1
    _suite, cases = junit(ws)
    assert cases == {"prod": ["error"], "broken": ["error"]}
    text = (ws / "cate-results" / "summary.md").read_text()
    assert "nothing was tested" in text and "Refusing to run" in text
    # A target that never answers is not a pass either.
    assert main(["ci", job(ws, "down", "http://127.0.0.1:1/login")]) == 3


def test_missing_jobs_never_pass(ws, capsys):
    assert main(["ci", "nope.toml"]) == 1
    assert main(["ci", "jobs/*.toml"]) == 1
    assert "No job files match" in capsys.readouterr().out


def test_patterns_and_repeat_runs(ws, app):  # noqa: F811
    for folder in ("a", "b"):
        (ws / folder).mkdir()
        (ws / folder / "w.txt").write_text("x\n")
        job(ws / folder, "same", app["url"] + "/ok")
    for _ in range(2):  # the second time replaces the first run's results
        assert main(["ci", "*/same.toml"]) == 0
    assert set(junit(ws)[1]) == {"same", "same-2"}


def test_other_folders_are_never_cleared(ws, app):  # noqa: F811
    (ws / "src").mkdir()
    (ws / "src" / "keep.txt").write_text("mine")
    assert main(["ci", job(ws, "src", app["url"] + "/ok"), "--results", "."]) == 1
    assert (ws / "src" / "keep.txt").read_text() == "mine" and app["seen"] == []


def test_flow_jobs(ws, app):  # noqa: F811
    app["reply"]["/b"] = (500, {}, "broken")
    (ws / "flows.toml").write_text('[flows.f]\nsteps = ["a", "b"]\n[flows.f.a]\nurl = "{base}/a"\nexpect_status = 200\n'
                                   '[flows.f.b]\nurl = "{base}/b"\nexpect_status = 200\n')
    (ws / "fl.toml").write_text(f'[job]\ncommand = "http-flow"\n[settings]\nflow = "f"\nflows_file = "flows.toml"\nvar = {{ base = "{app["url"]}" }}\n')
    assert main(["ci", "fl.toml"]) == 3
    app["reply"].clear()
    assert main(["ci", "fl.toml"]) == 0


def test_the_comment_token_never_reaches_a_job(ws, app, monkeypatch):  # noqa: F811
    monkeypatch.setenv(COMMENT_TOKEN, "token-for-comments")
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    name = job(ws, "leak", app["url"] + "/ok", f'header = ["X-Note: ${{{COMMENT_TOKEN}}}"]\n')
    assert main(["ci", name]) == 1 and app["seen"] == []


def test_the_summary_cannot_be_used_to_write_markdown():
    row = {"job": "j", "target": "http://x/|[a](http://y)<img src=x> @someone `c`", "outcome": "did not run", "severity": None,
           "gate": "high", "requests": None, "errors": None, "elapsed": 1, "findings": [], "output": "</pre><img src=x>\n\n# Hi"}
    text = summary_md([row])
    assert "<img" not in text and "@someone" not in text and "](http" not in text and text.count("</pre>") == 1
    assert len({line.count("|") for line in text.splitlines() if line.startswith("|")}) == 1


# -----------------------------
# Pull request comment
# -----------------------------
@pytest.fixture
def github(tmp_path):
    state = {"comments": [], "calls": [], "status": None}

    class Handler(BaseHTTPRequestHandler):
        def _any(self):
            body = json.loads(self.rfile.read(int(self.headers.get("content-length", 0))) or b"null")
            state["calls"].append((self.command, self.path.split("?")[0], self.headers.get("authorization"), body))
            status = state["status"] or 200
            data = json.dumps(state["comments"] if self.command == "GET" else {}).encode()
            self.send_response(status)
            self.send_header("content-length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        do_GET = do_POST = do_PATCH = _any

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    (tmp_path / "event.json").write_text('{"pull_request": {"number": 7}}')
    state["env"] = {"GITHUB_API_URL": f"http://127.0.0.1:{server.server_port}", "GITHUB_REPOSITORY": "o/r", COMMENT_TOKEN: "t",
                    "GITHUB_EVENT_PATH": str(tmp_path / "event.json"), "GITHUB_WORKFLOW": "w", "GITHUB_JOB": "j"}
    yield state
    server.shutdown()


def test_the_comment_is_added_then_updated(github):
    assert post_comment("hello", github["env"]).startswith("Added")
    method, path, auth, body = github["calls"][-1]
    assert (method, path, auth) == ("POST", "/repos/o/r/issues/7/comments", "Bearer t") and body["body"].endswith("hello")
    github["comments"] = [{"id": 1, "user": {"type": "User"}, "body": body["body"]},  # someone copied it
                          {"id": 2, "user": {"type": "Bot"}, "body": "another bot"},
                          {"id": 3, "user": {"type": "Bot"}, "body": body["body"]}]
    assert post_comment("again", github["env"]).startswith("Updated")
    assert github["calls"][-1][:2] == ("PATCH", "/repos/o/r/issues/comments/3")


@pytest.mark.parametrize("status", [403, 500])
def test_a_refused_comment_is_only_reported(github, status):
    github["status"] = status
    assert "The result is not affected" in post_comment("x", github["env"])


def test_no_comment_outside_a_pull_request(github, tmp_path):
    (tmp_path / "event.json").write_text('{"ref": "refs/heads/main"}')
    assert post_comment("x", github["env"]) == "No pull request to comment on." and github["calls"] == []
