# cate/app/server.py
"""`cate app`: a local page for building, checking and running job files.

It serves only this computer (127.0.0.1), answers only its own page, and loads nothing from the
internet. Every run is `cate run <job>` in a separate process, so the page can do nothing the
command line cannot, and the safety limits, production guard and host checks apply unchanged.
"""
from __future__ import annotations

import argparse
import contextlib
import io
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import threading
import time
import tomllib
import uuid
import webbrowser
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Tuple
from urllib.parse import parse_qs, unquote, urlsplit

from . import history
from ..ceilings import CeilingsError, default_paths, load_ceilings
from ..flows import lint_flows
from ..jobs import (
    COMMANDS,
    NOT_IN_JOBS,
    PATH_SETTINGS,
    JobError,
    _flag,
    _is_list,
    _is_switch,
    _options,
    _subparser,
    env_refs,
    load_job,
    render_job,
    secret_problems,
    settings_argv,
)

STATIC = Path(__file__).with_name("static")
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")
LOCAL_NAMES = {"127.0.0.1", "localhost", "[::1]", "::1"}
PREVIEW_TIMEOUT_S = 60

# Options the page never offers: the app sets the output itself, and the rest are typed per run
# or do not run a test.
HIDDEN = NOT_IN_JOBS | {"output", "quiet"}

# Plain labels, help and grouping for the options people use most. Everything else appears under
# "More options" with its command-line help, so new CLI options show up without changes here.
FIELDS: Dict[str, List[Tuple[str, str, str, str]]] = {
    # (setting, group, label, help)
    "http-fuzz": [
        ("url", "Target", "Address", "Put {payload} where each word from the list goes, for example http://127.0.0.1:8000/search?q={payload}."),
        ("method", "Target", "Method", "GET unless the target expects something else."),
        ("body_template", "Target", "Body", "What to send with POST or PUT. Use {payload} for the word, for example username=analyst&password={payload}."),
        ("wordlist", "Target", "Word list", "A text file with one word per line, relative to the app's folder."),
        ("header", "Target", "Headers", "One per line, like X-Env: dev. Write secrets as ${NAME}."),
        ("env", "Safety", "Environment", "Local targets default to dev. Anything else is treated as production unless you choose dev or stage."),
        ("allow_host", "Safety", "Other hosts it may contact", "Hosts a redirect may go to. Nothing else is contacted."),
        ("max_rps", "Safety", "Requests per second", "The run never goes faster, retries and redirects included."),
        ("concurrency", "Safety", "Requests at once", ""),
        ("stop_on_error_rate", "Safety", "Stop when this share of requests fail", "Between 0 and 1."),
        ("mode", "Result", "What to look for", "auth-pressure checks whether a login slows down repeated failures."),
        ("fail_on", "Result", "Fail the release at", "The run fails (exit code 3) when the finding is this severe or worse."),
    ],
    "http-flow": [
        ("flows_file", "Flow", "Flows file", "The file that defines the steps, relative to the app's folder."),
        ("flow", "Flow", "Flow", "Which flow in that file to run."),
        ("var", "Flow", "Variables", "Values the steps use, like base=http://127.0.0.1:8000. Write secrets as ${NAME}."),
        ("env", "Safety", "Environment", "Local targets default to dev. Anything else is treated as production unless you choose dev or stage."),
        ("allow_host", "Safety", "Other hosts it may contact", "Hosts a redirect may go to. Nothing else is contacted."),
        ("max_rps", "Safety", "Requests per second", "The run never goes faster, retries and redirects included."),
        ("timeout", "Safety", "Seconds to wait for each answer", ""),
        ("mode", "Result", "What to look for", ""),
        ("stop_on_fail", "Result", "Stop at the first failing step", ""),
        ("continue_on_fail", "Result", "Run every step even after a failure", ""),
    ],
    "sign-in": [
        ("url", "Target", "Address", "The login address, for example http://127.0.0.1:8000/login."),
        ("method", "Target", "Method", "POST unless the login expects something else."),
        ("body_template", "Target", "Body", "What to send. Use {username} and {password}, for example username={username}&password={password}."),
        ("accounts", "Target", "Test accounts", "A CSV with name,password,role (role is 'target' or 'real-person'), relative to the app's folder."),
        ("passwords", "Target", "Guess list", "A text file with one password guess per line, relative to the app's folder."),
        ("success_when", "Rules", "A sign-in worked when", "For example status 200, redirect to /home, or text Welcome."),
        ("wrong_when", "Rules", "A wrong password looks like", "For example status 401."),
        ("blocked_when", "Rules", "A block looks like", "For example status 429 or status 423."),
        ("max_opened", "Result", "Accounts allowed to open", "The test fails if more than this many test accounts are opened. 0 by default."),
        ("header", "Target", "Headers", "One per line, like X-Env: dev. Write secrets as ${NAME}."),
        ("env", "Safety", "Environment", "Sign-in only runs against local targets; production is always refused."),
        ("allow_host", "Safety", "Other hosts it may contact", "Local hosts a redirect may go to. Nothing else is contacted."),
        ("max_rps", "Safety", "Requests per second", "The run never goes faster, retries and redirects included."),
        ("timeout", "Safety", "Seconds to wait for each answer", ""),
    ],
}


def field_schema(parser: argparse.ArgumentParser, command: str) -> List[Dict[str, Any]]:
    """The fields the page shows for a command, built from the command's own options."""
    options = _options(_subparser(parser, command))
    curated = {key: (group, label, help_) for key, group, label, help_ in FIELDS.get(command, [])}
    order = [k for k, *_ in FIELDS.get(command, [])] + sorted(k for k in options if k not in curated)
    out = []
    for key in order:
        action = options.get(key)
        if action is None or key in HIDDEN:
            continue
        group, label, help_ = curated.get(key, ("More options", _flag(action), action.help or ""))
        if _is_switch(action):
            kind = "switch"
        elif key == "var":
            kind = "vars"
        elif _is_list(action):
            kind = "list"
        elif action.choices:
            kind = "choice"
        elif action.type in (int, float):
            kind = "number"
        else:
            kind = "text"
        field = {"key": key, "group": group, "label": label, "help": help_ or (action.help or ""), "kind": kind, "flag": _flag(action)}
        if action.choices:
            field["choices"] = list(action.choices)
        if key == "method":
            field["kind"], field["choices"] = "choice", ["GET", "POST", "PUT", "PATCH", "DELETE"]
        if action.default not in (None, False) and not _is_list(action):
            field["default"] = action.default
        out.append(field)
    return out


class _AnyEnv(dict):
    """Stands in for the environment when checking a job, so ${NAME} need not be set yet."""

    def __contains__(self, key: object) -> bool:
        return True

    def __getitem__(self, key: str) -> str:
        return "x"


def _parse_error(parser: argparse.ArgumentParser, argv: List[str]) -> Optional[str]:
    err = io.StringIO()
    with contextlib.redirect_stderr(err):
        try:
            parser.parse_args(argv)
        except SystemExit:
            lines = [l for l in err.getvalue().splitlines() if l.strip()]
            msg = lines[-1] if lines else "The settings are not valid."
            return re.sub(r"^cate [\w-]+: error: ", "", msg)
    return None


class Workspace:
    """The folder the app works in: jobs/ for job files and runs/ for results."""

    def __init__(self, root: Path) -> None:
        self.root = root.resolve()
        self.jobs = self.root / "jobs"
        self.runs = self.root / "runs"
        self.jobs.mkdir(parents=True, exist_ok=True)
        self.runs.mkdir(parents=True, exist_ok=True)

    def job_path(self, name: str) -> Path:
        if not NAME_RE.match(name):
            raise JobError("A job name may use letters, numbers, - and _, and must start with a letter or number.")
        return self.jobs / f"{name}.toml"

    def inside(self, rel: str) -> Path:
        target = (self.root / rel).resolve()
        if target != self.root and self.root not in target.parents:
            raise JobError(f"{rel} is outside the app's folder.")
        return target

    # Paths in the page are relative to the workspace; in the job file they are relative to jobs/.
    def to_job_paths(self, settings: Dict[str, Any]) -> Dict[str, Any]:
        out = dict(settings)
        for key in PATH_SETTINGS:
            if isinstance(out.get(key), str) and out[key] and "${" not in out[key]:
                out[key] = os.path.relpath(self.inside(out[key]), self.jobs)
        return out

    def to_page_paths(self, settings: Dict[str, Any]) -> Dict[str, Any]:
        out = dict(settings)
        for key in PATH_SETTINGS:
            if isinstance(out.get(key), str) and out[key] and "${" not in out[key]:
                out[key] = os.path.relpath((self.jobs / out[key]).resolve(), self.root)
        return out


def clean_settings(command: str, settings: Mapping[str, Any], parser: argparse.ArgumentParser) -> Dict[str, Any]:
    """Keep the settings the command has, drop empty ones, and give each its right type."""
    options = _options(_subparser(parser, command))
    out: Dict[str, Any] = {}
    for key, value in settings.items():
        action = options.get(key)
        if action is None or key in HIDDEN:
            raise JobError(f"{key} is not a setting the app can save for {command}.")
        if value in (None, "", [], {}, False):
            continue
        if key == "var" and isinstance(value, dict):
            value = {str(k).strip(): str(v) for k, v in value.items() if str(k).strip()}
            if not value:
                continue
        elif _is_list(action) and isinstance(value, list):
            value = [str(v).strip() for v in value if str(v).strip()]
            if not value:
                continue
        elif action.type in (int, float) and isinstance(value, str):
            try:
                value = action.type(value)
            except ValueError:
                raise JobError(f"{_flag(action)} must be a number.")
        out[key] = value
    return out


def check_job(ws: Workspace, parser: argparse.ArgumentParser, command: str, settings: Dict[str, Any]) -> Dict[str, Any]:
    """Problems that would stop the job, and what the page should show about it. Sends nothing."""
    problems: List[str] = []
    warnings: List[str] = []
    info: Dict[str, Any] = {"needs_env": [{"name": n, "set": n in os.environ} for n in env_refs(settings)]}
    if command not in COMMANDS:
        return {"problems": [f"Choose a test type: {', '.join(COMMANDS)}."], "warnings": [], **info}

    problems += secret_problems(settings)
    try:
        argv = settings_argv(parser, command, ws.to_job_paths(settings), ws.jobs, _AnyEnv())
    except JobError as e:
        return {"problems": problems + [str(e)], "warnings": warnings, **info}
    err = _parse_error(parser, argv)
    if err:
        problems.append(err)

    if command == "http-fuzz":
        if not settings.get("profile"):
            for key, label in (("url", "an address"), ("wordlist", "a word list")):
                if not settings.get(key):
                    problems.append(f"Add {label}.")
    elif command == "sign-in":
        for key, label in (("url", "an address"), ("accounts", "a test accounts file"), ("passwords", "a guess list"),
                           ("success_when", "a success rule"), ("wrong_when", "a wrong-password rule"), ("blocked_when", "a blocked rule")):
            if not settings.get(key):
                problems.append(f"Add {label}.")
    else:
        if not settings.get("flow"):
            problems.append("Choose a flow.")
    for key in PATH_SETTINGS:
        value = settings.get(key) or ("flows.toml" if key == "flows_file" and command == "http-flow" else None)
        if isinstance(value, str) and "${" not in value:
            try:
                if not ws.inside(value).is_file():
                    problems.append(f"{value} was not found in the app's folder.")
            except JobError as e:
                problems.append(str(e))

    if command == "http-flow":
        info["flow"] = flow_info(ws, settings.get("flows_file") or "flows.toml", settings.get("flow"))
        problems += info["flow"].get("problems", [])

    for need in info["needs_env"]:
        if not need["set"]:
            warnings.append(f"Set the environment variable {need['name']} before starting the app, or the run will stop.")
    return {"problems": problems, "warnings": warnings, **info}


def flow_info(ws: Workspace, flows_file: str, flow: Optional[str]) -> Dict[str, Any]:
    """The flows in a file, the chosen flow's steps, and lint problems. Reads only."""
    try:
        path = ws.inside(flows_file)
    except JobError as e:
        return {"flows": [], "steps": [], "problems": [str(e)]}
    if not path.is_file():
        return {"flows": [], "steps": [], "problems": []}
    try:
        flows, _warnings, errors = lint_flows(path)
        names = sorted(tomllib.loads(path.read_text(encoding="utf-8")).get("flows", {}))
    except (FileNotFoundError, ValueError, tomllib.TOMLDecodeError) as e:
        return {"flows": [], "steps": [], "problems": [str(e)]}
    # Any error in the file stops every flow in it, as on the command line.
    out: Dict[str, Any] = {"flows": names, "steps": [], "problems": list(errors)}
    if flow and not errors:
        if flow not in flows:
            out["problems"].append(f"{flows_file} has no flow named {flow}.")
        else:
            f = flows[flow]
            out["description"] = f.description or ""
            out["steps"] = [{"name": s.name, "method": s.method, "url": s.url} for s in f.steps]
    return out


# -----------------------------
# Runs
# -----------------------------
class Run:
    def __init__(self, run_id: str, job: str, folder: Path, proc: subprocess.Popen) -> None:
        self.id, self.job, self.folder, self.proc = run_id, job, folder, proc
        self.started = time.time()
        self.ended: Optional[float] = None
        self.lines: List[str] = []
        self.stopped = False
        self.lock = threading.Lock()
        threading.Thread(target=self._read, daemon=True).start()

    def _read(self) -> None:
        assert self.proc.stdout is not None
        for line in self.proc.stdout:
            with self.lock:
                self.lines.append(line.rstrip("\n"))
        self.proc.wait()
        ended = time.time()
        try:
            self._save_record(ended)
        finally:
            self.ended = ended  # last, so a finished run always has its files

    @property
    def returncode(self) -> Optional[int]:
        return self.proc.poll()

    def outcome(self) -> str:
        rc = self.returncode
        if rc is None:
            return "running"
        if self.stopped:
            return "stopped"
        return history.outcome_of(rc, self.folder)

    def files(self) -> List[str]:
        return history.result_files(self.folder)

    def _save_record(self, ended: float) -> None:
        (self.folder / history.OUTPUT_FILE).write_text("\n".join(self.lines) + "\n", encoding="utf-8")
        record = {"id": self.id, "job": self.job, "started": self.started, "ended": ended,
                  "returncode": self.returncode, "outcome": self.outcome()}
        (self.folder / "run.json").write_text(json.dumps(record, indent=2))

    def view(self, since: int = 0) -> Dict[str, Any]:
        with self.lock:
            lines = self.lines[since:]
            total = len(self.lines)
        done = self.ended is not None
        return {
            "id": self.id, "job": self.job, "started": self.started,
            "elapsed": round((self.ended or time.time()) - self.started, 1),
            "done": done, "returncode": self.returncode if done else None,
            "outcome": self.outcome() if done else "running",
            "lines": lines, "next": total,
            "files": self.files() if done else [],
            "needs_prod_ok": done and self.returncode == 1 and _needs_prod_ok("\n".join(self.lines)),
        }

    def stop(self) -> None:
        if self.proc.poll() is None:
            self.stopped = True
            self.proc.send_signal(signal.SIGINT)
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()


def _needs_prod_ok(output: str) -> bool:
    """True if the run was refused because its target counts as production and nobody confirmed it."""
    return any("Refusing to run" in line and "--i-understand-prod" in line for line in output.splitlines())


def _interruptible() -> None:
    # A program started in the background ignores Ctrl-C, and its children inherit that.
    # Turn it back on so Stop ends a run cleanly, with its report, instead of killing it.
    signal.signal(signal.SIGINT, signal.SIG_DFL)


class App:
    def __init__(self, root: Path) -> None:
        from ..cli import build_parser  # the CLI's own options are the source of truth

        self.parser = build_parser()
        self.ws = Workspace(root)
        self.runs: Dict[str, Run] = {}
        self.lock = threading.Lock()

    def cate(self, *args: str) -> List[str]:
        return [sys.executable, "-m", "cate.cli", *args]

    # ---- jobs ----
    def list_jobs(self) -> List[Dict[str, Any]]:
        out = []
        for path in sorted(self.ws.jobs.glob("*.toml")):
            item: Dict[str, Any] = {"name": path.stem}
            try:
                data = load_job(path)
                item.update(command=data["job"]["command"], description=data["job"].get("description", ""))
            except JobError as e:
                item["error"] = str(e)
            out.append(item)
        return out

    def get_job(self, name: str) -> Dict[str, Any]:
        data = load_job(self.ws.job_path(name))
        settings = {k.replace("-", "_"): v for k, v in data["settings"].items()}
        if isinstance(settings.get("var"), list):
            settings["var"] = dict(str(v).partition("=")[::2] for v in settings["var"])
        settings = self.ws.to_page_paths(settings)
        return {"name": name, "command": data["job"]["command"], "description": data["job"].get("description", ""),
                "settings": settings, "check": check_job(self.ws, self.parser, data["job"]["command"], settings)}

    def save_job(self, name: str, body: Mapping[str, Any], create: bool) -> Dict[str, Any]:
        path = self.ws.job_path(name)
        if create and path.exists():
            raise JobError(f"A job named {name} already exists.")
        command = body.get("command")
        if command not in COMMANDS:
            raise JobError(f"Choose a test type: {', '.join(COMMANDS)}.")
        settings = clean_settings(command, body.get("settings") or {}, self.parser)
        check = check_job(self.ws, self.parser, command, settings)
        # A new job starts as an empty draft; after that, only a job without problems is saved.
        if check["problems"] and not (create and not settings):
            return {"saved": False, "check": check}
        job_settings = self.ws.to_job_paths(settings)
        text = render_job(command, job_settings, (body.get("description") or "").strip() or None)
        if tomllib.loads(text).get("settings") != job_settings:  # never keep a file that reads back differently
            raise JobError("The job could not be saved exactly as entered. Nothing was changed.")
        tmp = path.with_suffix(".toml.tmp")
        tmp.write_text(text, encoding="utf-8")
        tmp.replace(path)
        return {"saved": True, "check": check}

    def delete_job(self, name: str) -> None:
        path = self.ws.job_path(name)
        if not path.exists():
            raise JobError(f"There is no job named {name}.")
        bin_ = self.ws.jobs / ".deleted"
        bin_.mkdir(exist_ok=True)
        shutil.move(str(path), bin_ / f"{name}-{time.strftime('%Y%m%d-%H%M%S')}.toml")

    def copy_job(self, name: str, new_name: str) -> None:
        src, dst = self.ws.job_path(name), self.ws.job_path(new_name)
        if dst.exists():
            raise JobError(f"A job named {new_name} already exists.")
        shutil.copyfile(src, dst)

    # ---- checks, preview, runs ----
    def preview(self, name: str, prod_ok: bool) -> Dict[str, Any]:
        args = ["run", str(self.ws.job_path(name)), "--dry-run"] + (["--i-understand-prod"] if prod_ok else [])
        try:
            done = subprocess.run(self.cate(*args), cwd=self.ws.root, capture_output=True, text=True, timeout=PREVIEW_TIMEOUT_S)
        except subprocess.TimeoutExpired:
            return {"ok": False, "output": "The preview took too long and was stopped."}
        output = (done.stdout + done.stderr).strip()
        return {"ok": done.returncode == 0 and "would be refused" not in output, "output": output,
                "needs_prod_ok": _needs_prod_ok(output)}

    def start_run(self, name: str, prod_ok: bool) -> Run:
        path = self.ws.job_path(name)
        command = load_job(path)["job"]["command"]
        with self.lock:
            if any(r.ended is None for r in self.runs.values()):
                raise JobError("Another run is still going. Wait for it or stop it first.")
            run_id = time.strftime("%Y%m%d-%H%M%S") + "-" + uuid.uuid4().hex[:4]
            folder = self.ws.runs / run_id
            folder.mkdir(parents=True)
            shutil.copyfile(path, folder / "job.toml")  # a record of what was run, even if the job changes later
            # http-fuzz writes results to the file named; http-flow takes a prefix for its files.
            output = folder / (f"{name}.jsonl" if command == "http-fuzz" else name)
            args = ["run", str(path), "--output", str(output)]
            if prod_ok:
                args.append("--i-understand-prod")
            proc = subprocess.Popen(
                self.cate(*args), cwd=self.ws.root, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                text=True, bufsize=1, env={**os.environ, "PYTHONUNBUFFERED": "1"},
                preexec_fn=_interruptible if os.name == "posix" else None,
            )
            run = Run(run_id, name, folder, proc)
            self.runs[run_id] = run
            return run

    # ---- history ----
    def _with_live(self, item: Dict[str, Any]) -> Dict[str, Any]:
        run = self.runs.get(item["id"])
        if run is not None and run.ended is None:
            item.update(job=run.job, started=run.started, elapsed=round(time.time() - run.started, 1), outcome="running")
        return item

    def list_history(self) -> Dict[str, Any]:
        out = history.list_runs(self.ws.runs)
        out["runs"] = [self._with_live(r) for r in out["runs"]]
        return out

    def get_history(self, folder: Path) -> Dict[str, Any]:
        item = self._with_live(history.run_detail(folder))
        item["settings"] = self.ws.to_page_paths(item["settings"])
        job = item["job"] or ""
        # Running again uses the job as it is now, so the page says if it has changed since.
        item["same_test"] = history.same_test(folder, self.ws.job_path(job)) if NAME_RE.match(job) else None
        return item

    def limits(self) -> Dict[str, Any]:
        try:
            # The same files a run reads: runs start in the app's folder.
            c = load_ceilings(default_paths(os.environ, self.ws.root, Path.home()))
        except CeilingsError as e:
            return {"error": str(e), "lines": []}
        return {"lines": c.describe(), "max_rps": c.max_rps, "max_concurrency": c.max_concurrency,
                "allowed_envs": sorted(c.allowed_envs) if c.allowed_envs is not None else None}

    def meta(self) -> Dict[str, Any]:
        toml_files = sorted(
            str(p.relative_to(self.ws.root)) for p in self.ws.root.rglob("*.toml")
            if not {"jobs", "runs", ".git", ".venv", "node_modules"} & set(p.relative_to(self.ws.root).parts)
        )[:200]
        return {
            "folder": str(self.ws.root),
            "commands": {c: field_schema(self.parser, c) for c in COMMANDS},
            "limits": self.limits(),
            "toml_files": toml_files,
        }

    def stop_all(self) -> None:
        for run in self.runs.values():
            run.stop()


# -----------------------------
# HTTP
# -----------------------------
CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; "
       "frame-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
STATIC_TYPES = {".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8", ".css": "text/css; charset=utf-8"}
FILE_TYPES = {".html": "text/html; charset=utf-8", ".md": "text/plain; charset=utf-8", ".json": "application/json",
              ".jsonl": "text/plain; charset=utf-8", ".png": "image/png", ".toml": "text/plain; charset=utf-8",
              ".txt": "text/plain; charset=utf-8", ".zip": "application/zip"}


class Handler(BaseHTTPRequestHandler):
    app: App  # set by make_server
    server_version = "cate-app"
    sys_version = ""

    def log_message(self, *args: Any) -> None:
        pass

    # ---- responses ----
    def _send(self, status: int, body: bytes, ctype: str, extra: Optional[Dict[str, str]] = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _json(self, data: Any, status: int = 200) -> None:
        self._send(status, json.dumps(data).encode(), "application/json")

    def _error(self, status: int, message: str) -> None:
        self._json({"error": message}, status)

    # ---- who may ask ----
    def _allowed(self) -> bool:
        try:
            host = urlsplit("//" + (self.headers.get("Host") or "")).hostname or ""
        except ValueError:
            host = ""
        if host not in LOCAL_NAMES:
            self._error(403, "Open this page at http://127.0.0.1.")
            return False
        origin = self.headers.get("Origin")
        if origin is not None and origin != f"http://{self.headers.get('Host')}":
            self._error(403, "Requests from other pages are not allowed.")
            return False
        if self.headers.get("Sec-Fetch-Site", "none") not in ("none", "same-origin"):
            self._error(403, "Requests from other pages are not allowed.")
            return False
        # JSON cannot be sent from another site without the browser asking first. DELETE always asks.
        if self.command in ("POST", "PUT") and self.headers.get("Content-Type", "").split(";")[0] != "application/json":
            self._error(415, "Send JSON.")
            return False
        return True

    def _body(self) -> Dict[str, Any]:
        length = int(self.headers.get("Content-Length") or 0)
        if length > 1_000_000:
            raise JobError("The request is too large.")
        data = json.loads(self.rfile.read(length) or b"{}")
        if not isinstance(data, dict):
            raise JobError("Send a JSON object.")
        return data

    # ---- routing ----
    def do_GET(self) -> None:
        self._route("GET")

    def do_POST(self) -> None:
        self._route("POST")

    def do_PUT(self) -> None:
        self._route("PUT")

    def do_DELETE(self) -> None:
        self._route("DELETE")

    def _route(self, method: str) -> None:
        if not self._allowed():
            return
        url = urlsplit(self.path)
        parts = [unquote(p) for p in url.path.split("/") if p]
        query = parse_qs(url.query)
        app = self.app
        try:
            if method == "GET" and parts in ([], ["index.html"]):
                return self._static("index.html")
            if method == "GET" and len(parts) == 2 and parts[0] == "static":
                return self._static(parts[1])
            if parts[:1] != ["api"]:
                return self._error(404, "Not found.")
            p = parts[1:]
            if method == "GET" and p == ["meta"]:
                return self._json(app.meta())
            if method == "GET" and p == ["jobs"]:
                return self._json(app.list_jobs())
            if method == "POST" and p == ["check"]:
                body = self._body()
                command = body.get("command")
                settings = clean_settings(command, body.get("settings") or {}, app.parser) if command in COMMANDS else {}
                return self._json(check_job(app.ws, app.parser, command, settings))
            if method == "GET" and p == ["flows"]:
                return self._json(flow_info(app.ws, query.get("file", ["flows.toml"])[0], query.get("flow", [None])[0]))
            if len(p) == 2 and p[0] == "jobs":
                if method == "GET":
                    return self._json(app.get_job(p[1]))
                if method in ("PUT", "POST"):
                    return self._json(app.save_job(p[1], self._body(), create=method == "POST"))
                if method == "DELETE":
                    app.delete_job(p[1])
                    return self._json({"deleted": True})
            if method == "POST" and len(p) == 3 and p[0] == "jobs":
                body = self._body()
                if p[2] == "copy":
                    app.copy_job(p[1], str(body.get("name", "")))
                    return self._json({"copied": True})
                if p[2] == "preview":
                    return self._json(app.preview(p[1], bool(body.get("i_understand_prod"))))
                if p[2] == "run":
                    return self._json(app.start_run(p[1], bool(body.get("i_understand_prod"))).view())
            if method == "GET" and p == ["history"]:
                return self._json(app.list_history())
            if method == "GET" and (len(p) == 2 and p[0] == "history" or len(p) == 4 and p[0] == "runs" and p[2] == "files"):
                # Read from the run's folder, so runs from before the app was started work too.
                folder = history.run_folder(app.ws.runs, p[1])
                if folder is None:
                    return self._error(404, "Unknown run.")
                return self._json(app.get_history(folder)) if p[0] == "history" else self._run_file(folder, p[3])
            if len(p) >= 2 and p[0] == "runs":
                run = app.runs.get(p[1])
                if run is None:
                    return self._error(404, "Unknown run.")
                if method == "GET" and len(p) == 2:
                    return self._json(run.view(int(query.get("since", ["0"])[0] or 0)))
                if method == "POST" and p[2:] == ["stop"]:
                    run.stop()
                    return self._json(run.view())
            return self._error(404, "Not found.")
        except JobError as e:
            return self._error(400, str(e))
        except (ValueError, json.JSONDecodeError) as e:
            return self._error(400, f"Bad request: {e}")

    def _static(self, name: str) -> None:
        path = STATIC / name
        if path.suffix not in STATIC_TYPES or path.parent != STATIC or not path.is_file():
            return self._error(404, "Not found.")
        self._send(200, path.read_bytes(), STATIC_TYPES[path.suffix], {"Content-Security-Policy": CSP})

    def _run_file(self, folder: Path, name: str) -> None:
        path = folder / name
        if "/" in name or name.startswith(".") or path.resolve().parent != folder.resolve() or not path.is_file():
            return self._error(404, "Not found.")
        ctype = FILE_TYPES.get(path.suffix, "application/octet-stream")
        # Files hold text from the tested system, so they open sandboxed: no network and no access to
        # this app. Only CATE's own HTML report may run its script (filters and expandable rows).
        script = " allow-scripts" if name.endswith(".report.html") else ""
        self._send(200, path.read_bytes(), ctype, {"Content-Security-Policy":
                   f"sandbox{script}; default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data:"})


def make_server(root: Path, port: int) -> Tuple[ThreadingHTTPServer, App]:
    app = App(root)
    handler = type("BoundHandler", (Handler,), {"app": app})
    server = ThreadingHTTPServer(("127.0.0.1", port), handler)
    server.daemon_threads = True
    return server, app


def serve(root: Path, port: int, open_browser: bool) -> int:
    try:
        server, app = make_server(root, port)
    except OSError as e:
        print(f"[CATE] Cannot start the app on port {port}: {e}. Try another with --port.")
        return 1
    url = f"http://127.0.0.1:{server.server_address[1]}/"
    print(f"[CATE] App running at {url} for the folder {app.ws.root}")
    print("[CATE] Only this computer can open it. Press Ctrl+C to stop.")
    if open_browser:
        webbrowser.open(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[CATE] Stopping.")
    finally:
        app.stop_all()
        server.server_close()
    return 0
