"""The local app: only its own page may use it, it saves valid job files, and runs go through `cate run`."""
import threading
import time
import tomllib

import httpx
import pytest

from cate.app.server import make_server
from cate.tests.test_safety_limits import app  # noqa: F401  (local test server fixture)

JSON = {"Content-Type": "application/json"}


@pytest.fixture
def cate_app(tmp_path):
    server, application = make_server(tmp_path, 0)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{server.server_address[1]}"
    client = httpx.Client(base_url=base, timeout=30)
    yield client, application, tmp_path
    application.stop_all()
    server.shutdown()
    server.server_close()


def save(client, name, settings, command="http-fuzz", create=False, **extra):
    method = client.post if create else client.put
    return method(f"/api/jobs/{name}", json={"command": command, "settings": settings, **extra})


def wait_done(client, run_id, timeout=30):
    end = time.time() + timeout
    while time.time() < end:
        view = client.get(f"/api/runs/{run_id}").json()
        if view["done"]:
            return view
        time.sleep(0.1)
    raise AssertionError("run did not finish")


# -----------------------------
# Who may use it
# -----------------------------
def test_only_its_own_page_may_use_it(cate_app):
    client, _app, _ = cate_app
    page = client.get("/")
    assert page.status_code == 200 and "script-src 'self'" in page.headers["content-security-policy"]
    assert client.get("/api/jobs", headers={"origin": str(client.base_url)}).status_code == 200
    for headers in ({"origin": "https://site.test"}, {"origin": "null"}, {"sec-fetch-site": "cross-site"}, {"host": "site.test"}):
        assert client.get("/api/jobs", headers=headers).status_code == 403
        assert client.post("/api/jobs/x", json={"command": "http-fuzz"}, headers=headers).status_code == 403
    # A form from another site cannot send JSON without the browser asking first.
    assert client.post("/api/jobs/x", content=b"{}", headers={"Content-Type": "text/plain"}).status_code == 415


@pytest.mark.parametrize("path", ["/api/jobs/..%2Fx", "/api/jobs/.hidden", "/api/jobs/a%20b"])
def test_job_names_cannot_leave_the_jobs_folder(cate_app, path):
    client, _app, _ = cate_app
    assert client.get(path).status_code == 400


def test_page_has_no_outside_resources(cate_app):
    client, _app, _ = cate_app
    for path in ("/", "/static/app.js", "/static/app.css"):
        text = client.get(path).text
        assert "http://" not in text.replace("http://127.0.0.1", "") and "https://" not in text
    assert client.get("/static/../server.py").status_code == 404


# -----------------------------
# Jobs
# -----------------------------
def test_new_job_is_a_draft_and_saving_checks_it(cate_app):
    client, _app, ws = cate_app
    assert save(client, "login", {}, create=True).json()["saved"] is True
    assert save(client, "login", {}, create=True).status_code == 400  # already exists
    res = save(client, "login", {"url": "http://127.0.0.1:1/{payload}"}).json()
    assert res["saved"] is False and "Add a word list." in res["check"]["problems"]
    res = save(client, "login", {"url": "http://127.0.0.1:1/{payload}", "wordlist": "missing.txt"}).json()
    assert "missing.txt was not found in the app's folder." in res["check"]["problems"]
    res = save(client, "login", {"url": "http://127.0.0.1:1/{payload}", "wordlist": "../../etc/passwd"}).json()
    assert any("outside the app's folder" in p for p in res["check"]["problems"])
    res = save(client, "login", {"url": "x", "wordlist": "w.txt", "max_rps": "fast"})
    assert res.status_code == 400 and "--max-rps must be a number" in res.json()["error"]


def test_secrets_are_never_saved(cate_app):
    client, _app, ws = cate_app
    (ws / "w.txt").write_text("a\n")
    base = {"url": "http://127.0.0.1:1/{payload}", "wordlist": "w.txt"}
    res = save(client, "j", {**base, "header": ["Authorization: Bearer abc123"]}).json()
    assert res["saved"] is False and "Authorization header holds a secret" in res["check"]["problems"][0]
    res = save(client, "j", {**base, "header": ["Authorization: Bearer ${API_TOKEN}"]}).json()
    assert res["saved"] is True
    assert {"name": "API_TOKEN", "set": False} in res["check"]["needs_env"]
    assert "abc123" not in (ws / "jobs" / "j.toml").read_text()


def test_saved_job_is_a_normal_job_file(cate_app):
    client, _app, ws = cate_app
    (ws / "lists").mkdir()
    (ws / "lists" / "w.txt").write_text("a\n")
    settings = {"url": "http://127.0.0.1:1/{payload}", "wordlist": "lists/w.txt", "max_rps": "4",
                "header": ["X-Env: dev", ""], "fail_on": "high", "urlencode_payload": True, "concurrency": ""}
    assert save(client, "j", settings, description="Checks the search page").json()["saved"] is True
    data = tomllib.loads((ws / "jobs" / "j.toml").read_text())
    assert data["job"] == {"command": "http-fuzz", "description": "Checks the search page"}
    assert data["settings"] == {"url": "http://127.0.0.1:1/{payload}", "wordlist": "../lists/w.txt", "max_rps": 4.0,
                                "header": ["X-Env: dev"], "fail_on": "high", "urlencode_payload": True}
    loaded = client.get("/api/jobs/j").json()
    assert loaded["settings"]["wordlist"] == "lists/w.txt" and loaded["check"]["problems"] == []


def test_flow_jobs_list_flows_and_steps(cate_app):
    client, _app, ws = cate_app
    (ws / "flows.toml").write_text('[flows.f]\ndescription = "Two pages"\nsteps = ["a", "b"]\n'
                                   '[flows.f.a]\nurl = "{base}/"\n[flows.f.b]\nurl = "{base}/x"\nmethod = "POST"\n')
    check = client.post("/api/check", json={"command": "http-flow", "settings": {"flow": "f"}}).json()
    assert check["flow"]["flows"] == ["f"] and [s["name"] for s in check["flow"]["steps"]] == ["a", "b"]
    assert check["problems"] == []
    res = save(client, "fl", {"flow": "f", "var": {"base": "http://127.0.0.1:1", "": "ignored"}}, command="http-flow").json()
    assert res["saved"] is True
    assert tomllib.loads((ws / "jobs" / "fl.toml").read_text())["settings"]["var"] == {"base": "http://127.0.0.1:1"}
    check = client.post("/api/check", json={"command": "http-flow", "settings": {"flow": "nope"}}).json()
    assert "flows.toml has no flow named nope." in check["problems"]


def test_delete_keeps_a_copy_and_copy_makes_a_new_job(cate_app):
    client, _app, ws = cate_app
    save(client, "a", {}, create=True)
    assert client.post("/api/jobs/a/copy", json={"name": "b"}).json() == {"copied": True}
    assert client.post("/api/jobs/a/copy", json={"name": "b"}).status_code == 400
    assert client.delete("/api/jobs/a").json() == {"deleted": True}
    assert [j["name"] for j in client.get("/api/jobs").json()] == ["b"]
    assert len(list((ws / "jobs" / ".deleted").glob("a-*.toml"))) == 1


# -----------------------------
# Runs
# -----------------------------
def fuzz_job(client, ws, target, name="j", words=3, **settings):
    (ws / "w.txt").write_text("".join(f"w{i}\n" for i in range(words)))
    res = save(client, name, {"url": target + "/{payload}", "wordlist": "w.txt", "max_rps": 500, **settings}).json()
    assert res["saved"], res


def test_run_preview_and_report(cate_app, app):  # noqa: F811
    client, _app, ws = cate_app
    fuzz_job(client, ws, app["url"])
    preview = client.post("/api/jobs/j/preview", json={}).json()
    assert preview["ok"] and "DRY RUN" in preview["output"] and app["seen"] == []

    view = client.post("/api/jobs/j/run", json={}).json()
    done = wait_done(client, view["id"])
    assert done["outcome"] == "passed" and len(app["seen"]) == 3
    assert {"j.jsonl", "j.report.html", "job.toml"} <= set(done["files"])
    report = client.get(f"/api/runs/{view['id']}/files/j.report.html")
    assert report.status_code == 200 and report.headers["content-security-policy"].startswith("sandbox allow-scripts;")
    md = client.get(f"/api/runs/{view['id']}/files/j.summary.md")
    assert md.headers["content-security-policy"].startswith("sandbox;")
    assert client.get(f"/api/runs/{view['id']}/files/..%2F..%2Fjobs%2Fj.toml").status_code == 404
    assert (ws / "runs" / view["id"] / "run.json").is_file()


def test_failed_gate_is_shown(cate_app, app):  # noqa: F811
    client, _app, ws = cate_app
    app["reply"]["/login"] = (401, {}, "no")
    (ws / "w.txt").write_text("".join(f"p{i}\n" for i in range(25)))
    save(client, "login", {"url": app["url"] + "/login", "method": "POST", "body_template": "p={payload}",
                           "wordlist": "w.txt", "max_rps": 500, "mode": "auth-pressure", "fail_on": "high"})
    done = wait_done(client, client.post("/api/jobs/login/run", json={}).json()["id"])
    assert done["outcome"] == "failed the release gate" and done["returncode"] == 3


def test_limits_apply_to_app_runs(cate_app, app):  # noqa: F811
    client, _app, ws = cate_app
    (ws / "cate-limits.toml").write_text("max_rps = 5\n")
    assert "max_rps = 5" in client.get("/api/meta").json()["limits"]["lines"][0]
    fuzz_job(client, ws, app["url"])
    done = wait_done(client, client.post("/api/jobs/j/run", json={}).json()["id"])
    assert done["outcome"] == "did not run" and app["seen"] == []
    assert any("above the limit of 5" in line for line in done["lines"])


def test_one_run_at_a_time_and_stop(cate_app, app):  # noqa: F811
    client, _app, ws = cate_app
    fuzz_job(client, ws, app["url"], words=200, max_rps=2, concurrency=1)
    first = client.post("/api/jobs/j/run", json={}).json()
    second = client.post("/api/jobs/j/run", json={})
    assert second.status_code == 400 and "Another run is still going" in second.json()["error"]
    time.sleep(1)
    client.post(f"/api/runs/{first['id']}/stop", json={})
    done = wait_done(client, first["id"])
    assert done["outcome"] == "stopped" and len(app["seen"]) < 10
    assert done["elapsed"] < 4.5  # stopped cleanly, not killed after the wait


def test_production_needs_the_checkbox_each_run(cate_app, monkeypatch):
    client, _app, ws = cate_app
    (ws / "w.txt").write_text("a\n")
    save(client, "p", {"url": "https://example.com/{payload}", "wordlist": "w.txt", "env": "prod"})
    assert client.post("/api/jobs/p/preview", json={}).json()["ok"] is False
    assert client.post("/api/jobs/p/preview", json={"i_understand_prod": True}).json()["ok"] is True


@pytest.mark.parametrize("env", [None, "prod"])
def test_production_refusal_is_flagged_so_the_page_can_offer_the_checkbox(cate_app, env):
    client, _app, ws = cate_app
    (ws / "w.txt").write_text("a\n")
    settings = {"url": "https://example.com/{payload}", "wordlist": "w.txt", **({"env": env} if env else {})}
    save(client, "p", settings)
    assert client.post("/api/jobs/p/preview", json={}).json()["needs_prod_ok"] is True
    done = wait_done(client, client.post("/api/jobs/p/run", json={}).json()["id"])
    assert done["outcome"] == "did not run" and done["needs_prod_ok"] is True
    assert client.post("/api/jobs/p/preview", json={"i_understand_prod": True}).json()["needs_prod_ok"] is False
    save(client, "p", {**settings, "env": "stage"})
    res = client.post("/api/jobs/p/preview", json={}).json()
    assert res["ok"] is True and res["needs_prod_ok"] is False


# -----------------------------
# History
# -----------------------------
def restarted(ws):
    """A second copy of the app on the same folder, as after closing and starting it again."""
    server, _application = make_server(ws, 0)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, httpx.Client(base_url=f"http://127.0.0.1:{server.server_address[1]}", timeout=30)


def test_history_survives_a_restart(cate_app, app):  # noqa: F811
    client, _app, ws = cate_app
    fuzz_job(client, ws, app["url"], fail_on="high")
    run_id = wait_done(client, client.post("/api/jobs/j/run", json={}).json()["id"])["id"]
    server, later = restarted(ws)
    try:
        listed = later.get("/api/history").json()
        assert listed["total"] == 1
        run = listed["runs"][0]
        assert (run["id"], run["job"], run["outcome"], run["requests"], run["errors"]) == (run_id, "j", "passed", 3, 0)
        assert run["target"] == app["url"] + "/{payload}" and run["severity"] == "none"
        detail = later.get(f"/api/history/{run_id}").json()
        assert detail["status_counts"] == {"200": 3} and detail["same_test"] is True
        assert detail["settings"]["wordlist"] == "w.txt" and "[CATE]" in detail["output"]
        report = later.get(f"/api/runs/{run_id}/files/j.report.html")
        assert report.status_code == 200 and report.headers["content-security-policy"].startswith("sandbox allow-scripts;")
        assert later.get(f"/api/runs/{run_id}/files/..%2F..%2Fjobs%2Fj.toml").status_code == 404
        # The page says when "run again" would not repeat the same test, and when it cannot.
        fuzz_job(later, ws, app["url"], fail_on="low")
        assert later.get(f"/api/history/{run_id}").json()["same_test"] is False
        later.delete("/api/jobs/j")
        assert later.get(f"/api/history/{run_id}").json()["same_test"] is None
    finally:
        server.shutdown()
        server.server_close()


def test_history_explains_a_failed_gate_and_a_refused_run(cate_app, app):  # noqa: F811
    client, _app, ws = cate_app
    app["reply"]["/login"] = (401, {}, "no")
    (ws / "w.txt").write_text("".join(f"p{i}\n" for i in range(25)))
    save(client, "login", {"url": app["url"] + "/login", "method": "POST", "body_template": "p={payload}",
                           "wordlist": "w.txt", "max_rps": 500, "mode": "auth-pressure", "fail_on": "high"})
    gate = wait_done(client, client.post("/api/jobs/login/run", json={}).json()["id"])["id"]
    detail = client.get(f"/api/history/{gate}").json()
    assert detail["outcome"] == "failed the release gate" and detail["severity"] == "high"
    assert "The login never slowed down or blocked repeated failures." in detail["findings"]
    save(client, "p", {"url": "https://example.com/{payload}", "wordlist": "w.txt"})
    refused = wait_done(client, client.post("/api/jobs/p/run", json={}).json()["id"])["id"]
    detail = client.get(f"/api/history/{refused}").json()
    assert detail["outcome"] == "did not run" and "Refusing to run" in detail["output"]
    assert detail["severity"] is None and detail["requests"] is None


def test_history_shows_a_run_in_progress(cate_app, app):  # noqa: F811
    client, _app, ws = cate_app
    fuzz_job(client, ws, app["url"], words=200, max_rps=2, concurrency=1)
    run_id = client.post("/api/jobs/j/run", json={}).json()["id"]
    run = client.get("/api/history").json()["runs"][0]
    assert run["id"] == run_id and run["outcome"] == "running" and run["job"] == "j"
    client.post(f"/api/runs/{run_id}/stop", json={})
    wait_done(client, run_id)
    assert client.get(f"/api/history/{run_id}").json()["outcome"] == "stopped"


def test_flow_runs_are_listed_with_their_steps(cate_app, app):  # noqa: F811
    client, _app, ws = cate_app
    (ws / "flows.toml").write_text('[flows.f]\nsteps = ["a", "b"]\n[flows.f.a]\nurl = "{base}/a"\n[flows.f.b]\nurl = "{base}/b"\n')
    assert save(client, "fl", {"flow": "f", "var": {"base": app["url"]}}, command="http-flow").json()["saved"]
    wait_done(client, client.post("/api/jobs/fl/run", json={}).json()["id"])
    run = client.get("/api/history").json()["runs"][0]
    assert (run["command"], run["target"], run["requests"], run["errors"]) == ("http-flow", "f", 2, 0)


def test_damaged_and_foreign_folders_do_not_break_history(cate_app):
    client, _app, ws = cate_app
    runs = ws / "runs"
    contents = {
        "20260101-000000-0001": {},  # the app closed before the run ended
        "20260101-000000-0002": {"run.json": "{not json", "job.toml": "= ="},
        "20260101-000000-0003": {"run.json": '{"job": "../x", "outcome": 5, "started": "x"}'},
        "20260101-000000-0004": {"run.json": '{"job": "j", "outcome": "passed", "started": 1, "ended": NaN}',
                                 "j.signals.json": '{"counts": [], "notes": "x", "latency": 3}'},
        "20269999-999999-0005": {},  # not a real date
        "notes": {"run.json": "{}"},
    }
    for name, files in contents.items():
        (runs / name).mkdir()
        for file, text in files.items():
            (runs / name / file).write_text(text)
    (runs / "20260101-000000-0006").symlink_to(ws / "jobs")
    listed = client.get("/api/history").json()
    assert [r["id"][-1] for r in listed["runs"]] == ["5", "4", "3", "2", "1"]
    assert {r["id"][-1]: r["outcome"] for r in listed["runs"]}["1"] == "did not finish"
    for run in listed["runs"]:
        assert client.get(f"/api/history/{run['id']}").status_code == 200
    for bad in ("notes", "..", "..%2Fjobs", "20260101-000000-0006", "20260101-000000-ffff"):
        assert client.get(f"/api/history/{bad}").status_code == 404
        assert client.get(f"/api/runs/{bad}/files/run.json").status_code == 404


def test_a_missing_word_list_is_named(tmp_path, monkeypatch, capsys):
    from cate.cli import main
    monkeypatch.chdir(tmp_path)
    assert main(["http-fuzz", "--url", "http://127.0.0.1:1/{payload}", "--wordlist", "nope.txt"]) == 1
    assert "Word list not found: nope.txt" in capsys.readouterr().out
