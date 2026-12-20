"""Job files run exactly like the command line, and safety limits cannot be exceeded."""
import json
from pathlib import Path

import httpx
import pytest

from cate.ceilings import CeilingsError, ceiling_problem, load_ceilings
from cate.cli import build_parser, main
from cate.jobs import JobError, job_argv
from cate.safety import TargetGuard, set_host_ceiling
from cate.tests.test_safety_limits import app, flow_file, sent  # noqa: F401  (fixtures)

PARSER = build_parser()


def job(tmp_path, text, name="job.toml"):
    p = tmp_path / name
    p.write_text(text)
    return p


def argv_of(tmp_path, text, environ=None):
    return job_argv(PARSER, job(tmp_path, text), environ or {})


# -----------------------------
# Job files
# -----------------------------
def test_job_file_becomes_the_same_options(tmp_path):
    argv = argv_of(tmp_path, '''
[job]
command = "http-fuzz"
[settings]
url = "http://127.0.0.1:1/{payload}"
wordlist = "words.txt"
max_rps = 20
fail_on = "high"
urlencode_payload = true
allow_host = ["a.test", "b.test"]
''')
    assert argv == [
        "http-fuzz", "--url", "http://127.0.0.1:1/{payload}", "--wordlist", str(tmp_path / "words.txt"),
        "--max-rps", "20", "--fail-on", "high", "--urlencode-payload",
        "--allow-host", "a.test", "--allow-host", "b.test",
    ]


def test_flow_vars_can_be_a_table_and_secrets_come_from_the_environment(tmp_path):
    argv = argv_of(tmp_path, '''
[job]
command = "http-flow"
[settings]
flows-file = "flows.toml"
flow = "sign-in"
var = { base = "http://127.0.0.1:1", password = "${PW}" }
''', {"PW": "s3cret"})
    assert argv == ["http-flow", "--flows-file", str(tmp_path / "flows.toml"), "--flow", "sign-in",
                    "--var", "base=http://127.0.0.1:1", "--var", "password=s3cret"]


@pytest.mark.parametrize("settings, problem", [
    ('i_understand_prod = true', "cannot be saved in a job file"),
    ('dry_run = true', "cannot be saved in a job file"),
    ('no_such = 1', "is not an option of http-fuzz"),
    ('max_rps = true', "must be text or a number"),
    ('urlencode_payload = "yes"', "must be true or false"),
    ('header = [1, true]', "must be a list of text values"),
    ('url = "http://x/${MISSING}"', "MISSING is not set"),
])
def test_bad_job_settings_are_refused(tmp_path, settings, problem):
    with pytest.raises(JobError, match=problem):
        argv_of(tmp_path, f'[job]\ncommand = "http-fuzz"\n[settings]\n{settings}\n')


@pytest.mark.parametrize("text, problem", [
    ('[job]\ncommand = "run"\n', "command must be one of"),
    ('[settings]\nurl = "x"\n', "a \\[job\\] section with a command is required"),
    ('[job]\ncommand = "http-fuzz"\n[extra]\n', "unknown section"),
    ('[job]\ncommand = "http-fuzz"\nowner = "me"\n', "unknown setting"),
    ('not toml = = 1', "not valid TOML"),
])
def test_bad_job_files_are_refused(tmp_path, text, problem):
    with pytest.raises(JobError, match=problem):
        argv_of(tmp_path, text)


def test_saved_job_runs_the_same_command(app, tmp_path, monkeypatch, capsys):  # noqa: F811
    monkeypatch.chdir(tmp_path)
    (tmp_path / "w.txt").write_text("a\nb\n")
    typed = ["http-fuzz", "--url", app["url"] + "/?q={payload}", "--wordlist", "w.txt", "--max-rps", "500",
             "--header", "Authorization: Bearer abc123", "--header", "X-Env: dev", "--fail-on", "high",
             "--mode", "auth-pressure", "--output", "typed.jsonl"]
    assert main(typed + ["--save-job", "jobs/login.toml"]) == 0
    saved = (tmp_path / "jobs" / "login.toml").read_text()
    assert "abc123" not in saved and "Bearer ${CATE_HEADER_AUTHORIZATION}" in saved
    assert "CATE_HEADER_AUTHORIZATION" in capsys.readouterr().out

    monkeypatch.setenv("CATE_HEADER_AUTHORIZATION", "abc123")
    assert main(["run", "jobs/login.toml", "--output", "job.jsonl"]) == 0
    sent_typed, sent_job = app["seen"][:2], app["seen"][2:]
    assert [(p, h.get("Authorization"), h.get("X-Env")) for p, h, _ in sent_typed] == \
           [(p, h.get("Authorization"), h.get("X-Env")) for p, h, _ in sent_job]
    assert sent_job[0][1]["Authorization"] == "Bearer abc123"


def test_typed_options_win_over_the_job(app, tmp_path, monkeypatch, capsys):  # noqa: F811
    monkeypatch.chdir(tmp_path)
    (tmp_path / "w.txt").write_text("a\n")
    job(tmp_path, f'[job]\ncommand = "http-fuzz"\n[settings]\nurl = "{app["url"]}/{{payload}}"\nwordlist = "w.txt"\nmax_rps = 9\n')
    assert main(["run", "job.toml", "--max-rps", "4", "--dry-run"]) == 0
    assert "max_rps=4.0" in capsys.readouterr().out
    assert app["seen"] == []


def test_job_cannot_skip_the_production_check(tmp_path, sent, capsys):  # noqa: F811
    (tmp_path / "w.txt").write_text("a\n")
    job(tmp_path, '[job]\ncommand = "http-fuzz"\n[settings]\nurl = "https://example.com/{payload}"\nwordlist = "w.txt"\n')
    assert main(["run", str(tmp_path / "job.toml")]) == 1
    assert "treated as production" in capsys.readouterr().out
    assert sent == []


@pytest.mark.parametrize("flag, value", [
    ("--url", "http://127.0.0.1:1/?token=abc123def456"),
    ("--body-template", "user=admin&password=hunter2&x={payload}"),
])
def test_secrets_typed_in_other_settings_stop_the_save(tmp_path, monkeypatch, capsys, flag, value):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "w.txt").write_text("a\n")
    args = ["http-fuzz", "--url", "http://127.0.0.1:1/{payload}", "--wordlist", "w.txt", flag, value,
            "--dry-run", "--save-job", "j.toml"]
    assert main(args) == 1
    assert "Job not saved" in capsys.readouterr().out
    assert not (tmp_path / "j.toml").exists()


def test_secret_flow_vars_are_saved_as_references(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    flow_file(tmp_path, '[flows.f]\nsteps = ["a"]\n[flows.f.a]\nurl = "{base}/"\n')
    assert main(["http-flow", "--flow", "f", "--var", "base=http://127.0.0.1:1", "--var", "password=hunter2",
          "--dry-run", "--save-job", "j.toml"]) == 0
    saved = (tmp_path / "j.toml").read_text()
    assert "hunter2" not in saved and "password=${CATE_VAR_PASSWORD}" in saved
    assert job_argv(PARSER, tmp_path / "j.toml", {"CATE_VAR_PASSWORD": "hunter2"})[-1] == "password=hunter2"


# -----------------------------
# Safety limits
# -----------------------------
def limits(tmp_path, *texts):
    paths = []
    for i, text in enumerate(texts):
        p = tmp_path / f"limits{i}.toml"
        p.write_text(text)
        paths.append((p, False))
    return load_ceilings(paths)


def test_strictest_limit_wins(tmp_path):
    c = limits(tmp_path, 'max_rps = 20\nmax_concurrency = 4\nallowed_envs = ["dev", "stage"]',
               'max_rps = 5\nmax_concurrency = 8\nallowed_envs = ["stage", "prod"]')
    assert (c.max_rps, c.max_concurrency, c.allowed_envs) == (5, 4, frozenset({"stage"}))
    assert "above the limit of 5" in ceiling_problem(c, "stage", 6, 1, ["http://127.0.0.1/"])
    assert "--concurrency 5 is above" in ceiling_problem(c, "stage", 1, 5, ["http://127.0.0.1/"])
    assert "env=dev is not allowed" in ceiling_problem(c, "dev", 1, 1, ["http://127.0.0.1/"])
    assert ceiling_problem(c, "stage", 5, 4, ["http://127.0.0.1/"]) is None


def test_a_host_must_be_allowed_by_every_list(tmp_path):
    c = limits(tmp_path, 'allowed_hosts = ["127.0.0.1", "*.staging.test"]', 'allowed_hosts = ["*.staging.test"]')
    assert ceiling_problem(c, "dev", 1, 1, ["http://app.staging.test/"]) is None
    assert "127.0.0.1 is not in the allowed hosts" in ceiling_problem(c, "dev", 1, 1, ["http://127.0.0.1/"])
    assert "staging.test is not" in ceiling_problem(c, "dev", 1, 1, ["http://staging.test/"])
    assert "other.test is not" in ceiling_problem(c, "dev", 1, 1, ["http://app.staging.test/"], ["other.test"])
    assert "cannot be checked" in ceiling_problem(c, "dev", 1, 1, ["http://{host}/"])


@pytest.mark.parametrize("text, problem", [
    ("max_rps = 0", "above 0"),
    ('max_rps = "fast"', "must be a number"),
    ("max_concurrency = 2.5", "whole number"),
    ('allowed_envs = ["qa"]', "may only contain"),
    ("allowed_hosts = []", None),
    ("speed = 1", "unknown setting"),
    ("max_rps = = 1", "Cannot read"),
])
def test_broken_limits_files_are_refused(tmp_path, text, problem):
    if problem is None:
        c = limits(tmp_path, text)
        assert "is not in the allowed hosts" in ceiling_problem(c, "dev", 1, 1, ["http://127.0.0.1/"])
        return
    with pytest.raises(CeilingsError, match=problem):
        limits(tmp_path, text)


def test_missing_named_limits_file_stops_the_run(tmp_path, monkeypatch, sent, capsys):  # noqa: F811
    monkeypatch.setenv("CATE_LIMITS", str(tmp_path / "nope.toml"))
    (tmp_path / "w.txt").write_text("a\n")
    assert main(["http-fuzz", "--url", "http://127.0.0.1:1/{payload}", "--wordlist", str(tmp_path / "w.txt")]) == 1
    assert "does not exist" in capsys.readouterr().out
    assert sent == []


def test_limits_apply_to_jobs_and_typed_commands(app, tmp_path, monkeypatch, capsys):  # noqa: F811
    monkeypatch.chdir(tmp_path)
    (tmp_path / "cate-limits.toml").write_text("max_rps = 10\n")
    (tmp_path / "w.txt").write_text("a\n")
    url = app["url"] + "/{payload}"
    assert main(["http-fuzz", "--url", url, "--wordlist", "w.txt", "--max-rps", "50"]) == 1
    job(tmp_path, f'[job]\ncommand = "http-fuzz"\n[settings]\nurl = "{url}"\nwordlist = "w.txt"\nmax_rps = 50\n')
    assert main(["run", "job.toml"]) == 1
    assert capsys.readouterr().out.count("above the limit of 10") == 2
    assert app["seen"] == []
    assert main(["run", "job.toml", "--max-rps", "10"]) == 0
    assert len(app["seen"]) == 1


def test_limits_hold_during_a_flow_including_redirects(app, tmp_path, monkeypatch, sent, capsys):  # noqa: F811
    monkeypatch.chdir(tmp_path)
    (tmp_path / "cate-limits.toml").write_text('allowed_hosts = ["127.0.0.1"]\n')
    # A local-only run may normally reach other local hosts; the limits file narrows that.
    app["reply"]["/"] = (302, {"location": "http://localhost:1/"}, "")
    flow_file(tmp_path, f'[flows.f]\nsteps = ["a"]\n[flows.f.a]\nurl = "{app["url"]}/"\n')
    assert main(["http-flow", "--flow", "f", "--max-rps", "100", "--output", "out"]) == 1
    row = json.loads((tmp_path / "out.jsonl").read_text().splitlines()[0])
    assert "localhost" in json.dumps(row) and "limits file" in json.dumps(row)
    assert sent == ["127.0.0.1"]


def test_guard_obeys_the_host_limit():
    guard = TargetGuard(["http://127.0.0.1/"], ["example.com"])
    try:
        set_host_ceiling(lambda h: h == "127.0.0.1")
        assert guard.allows(httpx.URL("http://127.0.0.1/"))
        assert not guard.allows(httpx.URL("http://example.com/"))
    finally:
        set_host_ceiling(None)
    assert guard.allows(httpx.URL("http://example.com/"))


def test_limits_command_shows_where_each_limit_comes_from(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    assert main(["limits"]) == 0
    assert "No limits file found" in capsys.readouterr().out
    (tmp_path / "cate-limits.toml").write_text('max_rps = 3\nallowed_hosts = ["127.0.0.1"]\n')
    assert main(["limits"]) == 0
    out = capsys.readouterr().out
    assert "max_rps = 3" in out and "allowed_hosts = 127.0.0.1" in out and "cate-limits.toml" in out
