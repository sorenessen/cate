# cate/ci.py
"""`cate ci`: run job files as a check in a build pipeline.

Each job is `cate run <job>` in a separate process, so the production guard, rate limits and safety
limits apply unchanged. Nothing here can confirm a production target: that needs a person each time,
so a pipeline is always refused one. The exit code is 0 only if every job ran and passed.
"""
from __future__ import annotations

import glob
import hashlib
import html
import json
import os
import re
import shutil
import subprocess
import sys
import time
import uuid
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

import httpx

from .app import history
from .jobs import JobError, load_job

COMMENT_TOKEN = "CATE_COMMENT_TOKEN"
MAX_COMMENT = 60_000  # GitHub refuses comments above 65,536 characters
OUTPUT_TAIL = 4_000


def run_ci(patterns: Sequence[str], results: Path, fail_on: str, comment: bool) -> int:
    try:
        jobs = find_jobs(patterns)
        folders = [prepare(results, name) for _, name in jobs]
    except JobError as e:
        print(f"[CATE] {e}")
        return 1
    done = [run_one(path, name, folder, fail_on) for (path, name), folder in zip(jobs, folders)]

    text = summary_md(done)
    (results / "summary.md").write_text(text, encoding="utf-8")
    write_junit(done, results / "junit.xml")
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as f:
            f.write(text)
    print("")
    for r in done:
        print(f"[CATE] {r['job']}: {r['outcome']}" + (f" (severity {r['severity']})" if r["severity"] else ""))
    print(f"[CATE] Results are in {results}/ (junit.xml, summary.md and a folder for each job).")
    if comment:
        print(f"[CATE] {post_comment(text, os.environ)}")
    return exit_code(done)


def exit_code(done: Sequence[Mapping[str, Any]]) -> int:
    """1 if any job did not run, 3 if every job ran and one failed, 0 if all passed."""
    outcomes = {r["outcome"] for r in done}
    if history.DID_NOT_RUN in outcomes or not outcomes:
        return 1
    return 0 if outcomes == {"passed"} else 3


# -----------------------------
# Jobs
# -----------------------------
def find_jobs(patterns: Sequence[str]) -> List[Tuple[Path, str]]:
    """The job files to run, each with a unique name. A pattern that matches nothing is an error, so a
    renamed file cannot turn the check into a pass."""
    paths: List[Path] = []
    for pattern in patterns:
        found = sorted(glob.glob(pattern, recursive=True)) if glob.has_magic(pattern) else [pattern]
        if not found:
            raise JobError(f"No job files match {pattern}.")
        paths += [Path(p) for p in found if Path(p) not in paths]
    if not paths:
        raise JobError("Name at least one job file.")
    out: List[Tuple[Path, str]] = []
    used: set = set()
    for path in paths:
        if not path.is_file():
            raise JobError(f"Job file not found: {path}")
        base = name = re.sub(r"[^A-Za-z0-9_-]+", "-", path.stem).strip("-") or "job"
        n = 2
        while name.lower() in used:
            name, n = f"{base}-{n}", n + 1
        used.add(name.lower())
        out.append((path, name))
    return out


def prepare(results: Path, name: str) -> Path:
    """An empty folder for one job. Only a folder left by an earlier `cate ci` is cleared."""
    folder = results / name
    if folder.exists():
        if folder.is_symlink() or not (folder / "run.json").is_file() or not (folder / "job.toml").is_file():
            raise JobError(f"{folder} already exists and does not hold CATE results. Choose another --results folder.")
        shutil.rmtree(folder)
    folder.mkdir(parents=True)
    return folder


def run_one(path: Path, name: str, folder: Path, fail_on: str) -> Dict[str, Any]:
    shutil.copyfile(path, folder / "job.toml")
    args = ["run", str(path)]
    command, gate = None, None
    try:
        data = load_job(path)
        command = data["job"]["command"]
        if command == "http-fuzz":
            own = data["settings"].get("fail_on", data["settings"].get("fail-on"))
            gate = own or fail_on
            if not own:  # without a gate the run could never fail the check
                args += ["--fail-on", fail_on]
        elif command == "sign-in":
            gate = "built-in"  # the sign-in verdict decides; there is no severity gate to set
    except JobError:
        pass  # `cate run` explains what is wrong, and the job counts as not run
    args += ["--output", str(folder / (name if command == "http-flow" else f"{name}.jsonl"))]

    env = {k: v for k, v in os.environ.items() if k != COMMENT_TOKEN}  # a job must not be able to send it anywhere
    env["PYTHONUNBUFFERED"] = "1"
    started = time.time()
    lines: List[str] = []
    with _log_group(f"CATE job {name}"):
        proc = subprocess.Popen([sys.executable, "-m", "cate.cli", *args], env=env, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, text=True, encoding="utf-8", errors="replace")
        assert proc.stdout is not None
        for line in proc.stdout:
            lines.append(line.rstrip("\n"))
            print(lines[-1], flush=True)
        rc = proc.wait()
    (folder / history.OUTPUT_FILE).write_text("\n".join(lines) + "\n", encoding="utf-8")
    record = {"id": name, "job": name, "started": started, "ended": time.time(), "returncode": rc,
              "outcome": history.outcome_of(rc, folder)}
    (folder / "run.json").write_text(json.dumps(record, indent=2))
    return {**history.run_detail(folder), "job": name, "gate": gate}


class _log_group:
    """A foldable section in the GitHub log. Lines inside it cannot act as commands to the runner."""

    def __init__(self, title: str) -> None:
        self.title, self.token = title, uuid.uuid4().hex
        self.on = os.environ.get("GITHUB_ACTIONS") == "true"

    def __enter__(self) -> None:
        print(f"::group::{self.title}\n::stop-commands::{self.token}" if self.on else f"[CATE] {self.title}", flush=True)

    def __exit__(self, *exc: Any) -> None:
        if self.on:
            print(f"::{self.token}::\n::endgroup::", flush=True)


# -----------------------------
# What the pipeline shows
# -----------------------------
def _md(value: Any) -> str:
    """Text for a Markdown table or list. Every symbol is encoded, so it cannot add links, mentions or HTML."""
    text = " ".join(str("–" if value is None or value == "" else value).split())
    return re.sub(r"[!-/:-@\[-`{-~]", lambda m: f"&#{ord(m.group())};", text)


def _cap(text: Optional[str]) -> Optional[str]:
    return text[:1].upper() + text[1:] if text else text


def summary_md(done: Sequence[Mapping[str, Any]]) -> str:
    good = sum(r["outcome"] == "passed" for r in done)
    lines = [f"## CATE: {'passed' if good == len(done) else 'failed'}", "", f"{good} of {len(done)} {'job' if len(done) == 1 else 'jobs'} passed.", "",
             "| Job | Target | Result | Severity | Fails at | Requests or steps | Errors | Time |", "|---|---|---|---|---|---|---|---|"]
    for r in done:
        cells = [r["job"], r["target"], _cap(r["outcome"]), _cap(r["severity"]), _cap(r["gate"]) or "Any failed step",
                 r["requests"], r["errors"], f"{r['elapsed']} s"]
        lines.append("| " + " | ".join(_md(c) for c in cells) + " |")
    for r in done:
        if r["outcome"] == "passed":
            continue
        lines += ["", f"### {_md(r['job'])}", ""]
        if r["outcome"] == history.DID_NOT_RUN:
            tail = "\n".join(line for line in (r["output"] or "").splitlines() if line.strip())[-OUTPUT_TAIL:]
            lines += ["This job did not run, so nothing was tested.", "", f"<pre>{html.escape(tail)}</pre>"]
        else:
            lines += [f"- {_md(f)}" for f in r["findings"]] or ["- See the report for details."]
    lines += ["", "The full reports are with this pipeline run's saved files.", ""]
    return "\n".join(lines)


def write_junit(done: Sequence[Mapping[str, Any]], path: Path) -> None:
    """The results format that Jenkins, GitLab and most other pipelines read."""
    missing = [r for r in done if r["outcome"] == history.DID_NOT_RUN]
    failed = [r for r in done if r["outcome"] not in ("passed", history.DID_NOT_RUN)]
    suite = ET.Element("testsuite", name="CATE", tests=str(len(done)), failures=str(len(failed)), errors=str(len(missing)),
                       skipped="0", time=str(round(sum(r["elapsed"] or 0 for r in done), 1)))
    for r in done:
        case = ET.SubElement(suite, "testcase", classname="cate", name=r["job"], time=str(r["elapsed"] or 0))
        if r in missing:
            ET.SubElement(case, "error", message="The job did not run").text = _xml((r["output"] or "")[-OUTPUT_TAIL:])
        elif r in failed:
            severity = f", severity {r['severity']}" if r["severity"] else ""
            ET.SubElement(case, "failure", message=_xml(f"{_cap(r['outcome'])}{severity}")).text = _xml("\n".join(r["findings"]))
    root = ET.Element("testsuites")
    root.append(suite)
    ET.ElementTree(root).write(path, encoding="utf-8", xml_declaration=True)


def _xml(text: str) -> str:
    return re.sub(r"[^\t\n\r\x20-\ud7ff\ue000-\ufffd\U00010000-\U0010ffff]", "?", text)


# -----------------------------
# Pull request comment
# -----------------------------
def post_comment(text: str, env: Mapping[str, str]) -> str:
    """Add the summary to the pull request, or update the one this check added before.

    Returns what happened. A comment that cannot be posted never changes the result of the check.
    """
    try:
        event = json.loads(Path(env["GITHUB_EVENT_PATH"]).read_text(encoding="utf-8"))
        number = int(event["pull_request"]["number"])
        repo, token = env["GITHUB_REPOSITORY"], env[COMMENT_TOKEN]
    except (KeyError, TypeError, ValueError, OSError):
        return "No pull request to comment on."
    key = hashlib.sha256(f"{env.get('GITHUB_WORKFLOW')}/{env.get('GITHUB_JOB')}".encode()).hexdigest()[:12]
    marker = f"<!-- cate-ci:{key} -->"
    body = {"body": f"{marker}\n{text}"[:MAX_COMMENT]}
    base = f"{env.get('GITHUB_API_URL', 'https://api.github.com')}/repos/{repo}/issues"
    headers = {"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json"}
    try:
        with httpx.Client(headers=headers, timeout=20) as client:
            old = _own_comment(client, f"{base}/{number}/comments", marker)
            res = client.patch(f"{base}/comments/{old}", json=body) if old else client.post(f"{base}/{number}/comments", json=body)
            if res.status_code in (401, 403, 404):
                return ("The summary could not be added to the pull request. The workflow needs `pull-requests: write`, "
                        "and GitHub does not allow it for pull requests from forks. The result is not affected.")
            res.raise_for_status()
    except (httpx.HTTPError, ValueError, TypeError, AttributeError) as e:
        return f"The summary could not be added to the pull request ({type(e).__name__}). The result is not affected."
    return "Updated the summary on the pull request." if old else "Added the summary to the pull request."


def _own_comment(client: httpx.Client, url: str, marker: str) -> Optional[int]:
    for page in range(1, 11):
        res = client.get(url, params={"per_page": 100, "page": page})
        res.raise_for_status()
        comments = res.json()
        for c in comments:
            # Only a comment by a bot: a person could paste the marker into their own.
            if (c.get("user") or {}).get("type") == "Bot" and str(c.get("body") or "").startswith(marker):
                return int(c["id"])
        if len(comments) < 100:
            break
    return None
