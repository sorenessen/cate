# cate/app/history.py
"""Past runs, read back from the files each run left in runs/.

There is no database: a run is a folder, so history survives a restart and a deleted folder simply
disappears from the list. A missing or damaged file leaves gaps in that run and never hides the others.
"""
from __future__ import annotations

import json
import re
import time
import tomllib
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional

RUN_ID_RE = re.compile(r"^\d{8}-\d{6}-[0-9a-f]{4}$")
MAX_LISTED = 500
OUTPUT_FILE = "output.txt"  # what the run printed; CATE has already hidden recognized secrets
NOT_RESULTS = {"run.json", "job.toml", OUTPUT_FILE}
UNFINISHED = "did not finish"
DID_NOT_RUN = "did not run"

# Plain wording for the finding codes in signals.json. A code not listed here is shown as it is.
FINDINGS = {
    "no_login_throttling_seen": "The login never slowed down or blocked repeated failures.",
    "rate_limited_429_seen": "The target limited the rate of requests (status 429).",
    "auth_denied_seen": "The target denied access to some requests (status 401 or 403).",
    "server_errors_seen": "The target answered with server errors (status 500 or above).",
    "high_error_rate": "Many requests failed.",
    "flow_failures_seen": "At least one step failed.",
    "all_steps_failed": "Every step failed.",
    "slow_flow": "The steps were slow to answer.",
    "sign_in_accounts_opened": "The attack signed in to at least one test account.",
    "sign_in_no_block": "The login never blocked the guessing.",
    "sign_in_blocked_in_time": "The login blocked the guessing before any account opened.",
    "sign_in_inconclusive_setup": "CATE could not tell a correct sign-in from a wrong one, so nothing was tested.",
    "sign_in_could_not_work": "No test account's password was in the guess list, so the attack could not have worked.",
    "sign_in_correct_rejected": "A correct password was tried but not accepted; check the success rule.",
    "sign_in_too_many_unknown": "Too many answers matched none of the success, wrong or blocked rules.",
}


def run_folder(runs: Path, run_id: str) -> Optional[Path]:
    """The folder of a past run, or None. Only names the app itself makes are accepted."""
    folder = runs / run_id
    return folder if RUN_ID_RE.match(run_id) and folder.is_dir() and not folder.is_symlink() else None


def result_files(folder: Path) -> List[str]:
    return sorted(p.name for p in folder.iterdir() if p.is_file() and p.name != "run.json")


def outcome_of(returncode: int, folder: Path) -> str:
    """What a finished `cate run` amounted to."""
    if returncode in (0, 3):
        return "passed" if returncode == 0 else "failed the release gate"
    # A sign-in test that could not be trusted exits 1 but still writes a report; it did not really test anything.
    if _signals_verdict(folder) == "inconclusive":
        return DID_NOT_RUN
    # Refused or could not start: it left no results. A flow with failing steps also ends with 1, but has them.
    return "failed" if any(f not in NOT_RESULTS for f in result_files(folder)) else DID_NOT_RUN


def _signals_verdict(folder: Path) -> Optional[str]:
    """The verdict a command recorded in its signals file, if any (only sign-in sets one today)."""
    for path in sorted(folder.glob("*.signals.json")):
        verdict = _json(path).get("verdict")
        if isinstance(verdict, str):
            return verdict
    return None


def list_runs(runs: Path) -> Dict[str, Any]:
    """The newest runs first."""
    ids = sorted((p.name for p in runs.iterdir() if run_folder(runs, p.name)), reverse=True)
    return {"runs": [run_summary(runs / i) for i in ids[:MAX_LISTED]], "total": len(ids)}


def run_summary(folder: Path) -> Dict[str, Any]:
    """One line of the list."""
    record = _json(folder / "run.json")
    job = _job(folder)
    signals = _result(folder, record, ".signals.json")
    counts = _dict(signals.get("counts"))
    settings = _dict(job.get("settings"))
    command = _dict(job.get("job")).get("command")
    started, ended = _number(record.get("started")), _number(record.get("ended"))
    if started is None:  # the app closed before the run ended; the folder name still says when it began
        try:
            started = time.mktime(time.strptime(folder.name[:15], "%Y%m%d-%H%M%S"))
        except (ValueError, OverflowError):
            started = folder.stat().st_mtime
    flow = command == "http-flow"
    return {
        "id": folder.name,
        "job": _text(record.get("job")),
        "command": _text(command),
        "target": _text(settings.get("flow") if flow else settings.get("url")),
        "started": started,
        "elapsed": round(ended - started, 1) if ended is not None else None,
        "outcome": _text(record.get("outcome")) or UNFINISHED,
        "severity": _text(signals.get("severity")),
        "requests": _number(counts.get("steps" if flow else "total_payloads")),
        "errors": _number(counts.get("failures" if flow else "error_count")),
    }


def run_detail(folder: Path) -> Dict[str, Any]:
    """Everything the page shows for one run, and what it needs to compare two."""
    record = _json(folder / "run.json")
    signals = _result(folder, record, ".signals.json")
    notes = signals.get("notes")
    latency = {k: _number(v) for k, v in _dict(signals.get("latency")).items()}
    try:
        output = (folder / OUTPUT_FILE).read_text(encoding="utf-8", errors="replace")
    except OSError:
        output = None  # runs made before the output was kept
    return {
        **run_summary(folder),
        "status_counts": {str(k): _number(v) for k, v in _dict(_dict(signals.get("counts")).get("status_counts")).items()},
        "latency": {k: v for k, v in latency.items() if v is not None},
        "findings": [FINDINGS.get(str(n), str(n)) for n in notes] if isinstance(notes, list) else [],
        "settings": _dict(_job(folder).get("settings")),
        "files": result_files(folder),
        "output": output,
    }


def same_test(folder: Path, job_path: Path) -> Optional[bool]:
    """Whether the saved job still has the settings this run used. None if the job is gone or unreadable."""
    then, now = _job(folder), _toml(job_path)
    if not now:
        return None
    return (_dict(then.get("job")).get("command"), then.get("settings")) == (_dict(now.get("job")).get("command"), now.get("settings"))


# -----------------------------
# Reading files that may be missing, cut short or edited
# -----------------------------
def _json(path: Path) -> Dict[str, Any]:
    try:
        return _dict(json.loads(path.read_text(encoding="utf-8")))
    except (OSError, ValueError, RecursionError):
        return {}


def _toml(path: Path) -> Dict[str, Any]:
    try:
        return tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, RecursionError):
        return {}


def _job(folder: Path) -> Dict[str, Any]:
    return _toml(folder / "job.toml")


def _result(folder: Path, record: Mapping[str, Any], suffix: str) -> Dict[str, Any]:
    job = _text(record.get("job"))
    return _json(folder / f"{job}{suffix}") if job and "/" not in job else {}


def _dict(value: Any) -> Dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _text(value: Any) -> Optional[str]:
    return value if isinstance(value, str) else None


def _number(value: Any) -> Optional[float]:
    ok = isinstance(value, (int, float)) and not isinstance(value, bool) and value == value and abs(value) < 1e15
    return value if ok else None
