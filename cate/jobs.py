# cate/jobs.py
"""Job files: a saved, readable test that `cate run` runs exactly as the command line would.

A job file names a command and the settings for it, using the command's own option names:

    [job]
    command = "http-fuzz"
    description = "Guess 40 passwords against the login"

    [settings]
    url = "http://127.0.0.1:8000/login"
    method = "POST"
    wordlist = "passwords.txt"
    max_rps = 20
    fail_on = "high"
    header = ["Authorization: Bearer ${API_TOKEN}"]

`cate run` turns the file into command-line options and runs them, so a job can do nothing the
command line cannot. Secrets are written as ${NAME} and read from the environment when the job runs.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import tomllib
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from .redact import Redactor, is_secret_name

COMMANDS = ("http-fuzz", "http-flow", "sign-in")

# Settings a job file may not hold. They must be typed by the person running the job:
# acknowledging production, previewing instead of running, and options that do not run a test.
NOT_IN_JOBS = frozenset({"i_understand_prod", "dry_run", "list", "lint", "save_job", "help"})

# Settings that name an input file. In a job file they are relative to the job file's folder.
PATH_SETTINGS = frozenset({"wordlist", "flows_file", "accounts", "passwords"})

_ENV_REF = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")
_JOB_KEYS = {"command", "name", "description"}


class JobError(Exception):
    """The job file cannot be run as written."""


def _subparser(parser: argparse.ArgumentParser, command: str) -> argparse.ArgumentParser:
    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction) and command in action.choices:
            return action.choices[command]
    raise JobError(f"Unknown command {command!r}.")


def _options(sub: argparse.ArgumentParser) -> Dict[str, argparse.Action]:
    """The command's options, by setting name (dest)."""
    return {a.dest: a for a in sub._actions if a.option_strings and a.dest != "help"}


def _flag(action: argparse.Action) -> str:
    longs = [s for s in action.option_strings if s.startswith("--")]
    return longs[0] if longs else action.option_strings[0]


def _is_switch(action: argparse.Action) -> bool:
    return action.nargs == 0


def _is_list(action: argparse.Action) -> bool:
    return isinstance(action, argparse._AppendAction)


def expand_env(value: str, where: str, environ: Mapping[str, str]) -> str:
    """Replace ${NAME} with the environment variable NAME. A missing variable is an error."""

    def sub(m: re.Match) -> str:
        name = m.group(1)
        if name not in environ:
            raise JobError(f"{where} uses ${{{name}}}, but the environment variable {name} is not set.")
        return environ[name]

    return _ENV_REF.sub(sub, value)


def load_job(path: Path) -> Dict[str, Any]:
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise JobError(f"Job file not found: {path}")
    except (tomllib.TOMLDecodeError, UnicodeDecodeError) as e:
        raise JobError(f"{path} is not valid TOML: {e}")
    unknown = set(data) - {"job", "settings"}
    if unknown:
        raise JobError(f"{path}: unknown section(s) {', '.join(sorted(unknown))}. Use [job] and [settings].")
    job = data.get("job")
    if not isinstance(job, dict):
        raise JobError(f"{path}: a [job] section with a command is required.")
    unknown = set(job) - _JOB_KEYS
    if unknown:
        raise JobError(f"{path}: unknown setting(s) in [job]: {', '.join(sorted(unknown))}.")
    if job.get("command") not in COMMANDS:
        raise JobError(f"{path}: [job] command must be one of {', '.join(COMMANDS)}, got {job.get('command')!r}.")
    for key in ("name", "description"):
        if key in job and not isinstance(job[key], str):
            raise JobError(f"{path}: [job] {key} must be text.")
    settings = data.get("settings", {})
    if not isinstance(settings, dict):
        raise JobError(f"{path}: [settings] must be a table.")
    return {"job": job, "settings": settings}


def job_argv(
    parser: argparse.ArgumentParser,
    path: Path,
    environ: Optional[Mapping[str, str]] = None,
) -> List[str]:
    """The command-line options that a job file stands for."""
    data = load_job(path)
    return settings_argv(parser, data["job"]["command"], data["settings"], path.parent, environ, str(path))


def settings_argv(
    parser: argparse.ArgumentParser,
    command: str,
    settings: Mapping[str, Any],
    base: Path,
    environ: Optional[Mapping[str, str]] = None,
    label: str = "job",
) -> List[str]:
    """The command-line options for a command and its job settings. Input paths are relative to base."""
    environ = os.environ if environ is None else environ
    options = _options(_subparser(parser, command))
    argv: List[str] = [command]

    for raw_key, value in settings.items():
        key = raw_key.replace("-", "_")
        where = f"{label}: setting {raw_key!r}"
        if key in NOT_IN_JOBS:
            raise JobError(f"{where} cannot be saved in a job file. Type it on the command line when you run the job.")
        action = options.get(key)
        if action is None:
            raise JobError(f"{where} is not an option of {command}.")
        flag = _flag(action)

        if _is_switch(action):
            if not isinstance(value, bool):
                raise JobError(f"{where} must be true or false.")
            if value:
                argv.append(flag)
            continue

        if _is_list(action):
            if key == "var" and isinstance(value, dict):
                value = [f"{k}={v}" for k, v in value.items()]
            if isinstance(value, str):
                value = [value]
            if not isinstance(value, list) or not all(isinstance(v, (str, int, float)) and not isinstance(v, bool) for v in value):
                raise JobError(f"{where} must be a list of text values.")
            for item in value:
                argv += [flag, expand_env(str(item), where, environ)]
            continue

        if isinstance(value, bool) or not isinstance(value, (str, int, float)):
            raise JobError(f"{where} must be text or a number.")
        text = expand_env(str(value), where, environ)
        if key in PATH_SETTINGS:
            text = str(base / text) if not Path(text).is_absolute() else text
        argv += [flag, text]

    return argv


# -----------------------------
# Saving what was run
# -----------------------------
def _toml_value(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return repr(value)
    if isinstance(value, list):
        return "[" + ", ".join(_toml_value(v) for v in value) + "]"
    if isinstance(value, dict):
        return "{ " + ", ".join(f"{json.dumps(str(k), ensure_ascii=False)} = {_toml_value(v)}" for k, v in value.items()) + " }"
    return json.dumps(str(value), ensure_ascii=False)


def env_refs(settings: Mapping[str, Any]) -> List[str]:
    """The environment variables a job's settings read, in order of first use."""
    names: List[str] = []
    for value in settings.values():
        items = value.values() if isinstance(value, dict) else value if isinstance(value, list) else [value]
        for item in items:
            for name in _ENV_REF.findall(str(item)):
                if name not in names:
                    names.append(name)
    return names


def secret_problems(settings: Mapping[str, Any]) -> List[str]:
    """Settings that would store a secret in plain text. Secrets must be written as ${NAME}."""
    problems: List[str] = []
    redactor = Redactor()
    for raw_key, value in settings.items():
        key = raw_key.replace("-", "_")
        if key == "var" and isinstance(value, dict):
            value = [f"{k}={v}" for k, v in value.items()]
        for item in value if isinstance(value, list) else [value]:
            if not isinstance(item, str) or not item:
                continue
            if key == "header":
                name, sep, val = item.partition(":")
                if sep and is_secret_name(name.strip()) and val.strip() and not _ENV_REF.search(val):
                    problems.append(f"The {name.strip()} header holds a secret. Write it as ${{NAME}} and set NAME in the environment.")
                    continue
            if key == "var":
                name, sep, val = item.partition("=")
                if sep and is_secret_name(name.strip()) and val and not _ENV_REF.search(val):
                    problems.append(f"The variable {name.strip()} holds a secret. Write it as ${{NAME}} and set NAME in the environment.")
                    continue
            if not _ENV_REF.search(item) and redactor.text(item) != item:
                problems.append(f"The {raw_key} setting looks like it contains a secret. Write it as ${{NAME}} and set NAME in the environment.")
    return problems


def _env_name(prefix: str, name: str) -> str:
    return "CATE_" + prefix + re.sub(r"[^A-Za-z0-9]+", "_", name).strip("_").upper()


def job_settings_from_args(
    parser: argparse.ArgumentParser,
    args: argparse.Namespace,
    job_path: Path,
) -> Tuple[Dict[str, Any], List[str]]:
    """Settings for a job file from a parsed command line, and the environment variables it will need.

    Secret header and variable values are replaced with ${NAME}, so the file never holds them.
    Any other value that looks like it holds a secret stops the save.
    """
    options = _options(_subparser(parser, args.command))
    redactor = Redactor()
    settings: Dict[str, Any] = {}
    needed: List[str] = []
    base = job_path.resolve().parent

    for key, action in options.items():
        if key in NOT_IN_JOBS:
            continue
        value = getattr(args, key, None)
        if value is None or value == action.default or value is False:
            continue

        if key == "header":
            saved = []
            for line in value:
                name, sep, val = line.partition(":")
                if sep and is_secret_name(name.strip()) and val.strip():
                    ref = _env_name("HEADER_", name.strip())
                    needed.append(ref)
                    scheme = re.match(r"\s*((?:Bearer|Basic|Token)\s+)\S", val, re.IGNORECASE)
                    saved.append(f"{name.strip()}: {scheme.group(1) if scheme else ''}${{{ref}}}")
                else:
                    saved.append(line)
            value = saved
        elif key == "var":
            saved = []
            for item in value:
                name, sep, val = item.partition("=")
                if sep and is_secret_name(name.strip()) and val:
                    ref = _env_name("VAR_", name.strip())
                    needed.append(ref)
                    saved.append(f"{name.strip()}=${{{ref}}}")
                else:
                    saved.append(item)
            value = saved
        elif key in PATH_SETTINGS:
            value = os.path.relpath(Path(value).resolve(), base)

        for text in value if isinstance(value, list) else [value]:
            if isinstance(text, str) and "${" not in text and redactor.text(text) != text:
                raise JobError(
                    f"The {_flag(action)} value looks like it contains a secret, so it was not saved. "
                    "Put the secret in an environment variable and write ${NAME} in its place."
                )
        settings[key] = value

    return settings, needed


def render_job(command: str, settings: Mapping[str, Any], description: Optional[str] = None) -> str:
    lines = ["# CATE job file. Run it with: cate run <this file>", "", "[job]", f"command = {_toml_value(command)}"]
    if description:
        lines.append(f"description = {_toml_value(description)}")
    lines += ["", "[settings]"]
    for key, value in settings.items():
        lines.append(f"{key} = {_toml_value(value)}")
    return "\n".join(lines) + "\n"


def save_job(parser: argparse.ArgumentParser, args: argparse.Namespace, path: Path) -> List[str]:
    """Write the job file for this command line. Returns the environment variables the job needs."""
    settings, needed = job_settings_from_args(parser, args, path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(render_job(args.command, settings), encoding="utf-8")
    return needed


def split_run_args(rest: Sequence[str]) -> List[str]:
    """Extra options typed after the job file. A leading "--" is dropped."""
    rest = list(rest)
    return rest[1:] if rest[:1] == ["--"] else rest
