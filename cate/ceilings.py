# cate/ceilings.py
"""Safety ceilings: limits a security officer sets that no job, profile or flag can go above.

A ceilings file looks like this:

    max_rps = 20
    max_concurrency = 10
    allowed_envs = ["dev", "stage"]
    allowed_hosts = ["127.0.0.1", "localhost", "*.staging.example.com"]

Every setting is optional. CATE reads every file that exists, in this order, and the strictest
value wins, so adding a file can only tighten the limits:

1. the file named by the CATE_LIMITS environment variable (it must exist if the variable is set);
2. ~/.config/cate/limits.toml;
3. cate-limits.toml in the folder CATE is run from, for limits kept and reviewed with a project.

A file that cannot be read or checked stops the run.
"""
from __future__ import annotations

import math
import os
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, List, Mapping, Optional, Tuple

from .safety import _canonical, host_of

ENVS = ("dev", "stage", "prod")
_KEYS = {"max_rps", "max_concurrency", "allowed_envs", "allowed_hosts"}


class CeilingsError(Exception):
    """A ceilings file cannot be used."""


@dataclass
class Ceilings:
    max_rps: Optional[float] = None
    max_concurrency: Optional[int] = None
    allowed_envs: Optional[frozenset] = None
    # One list per file that sets allowed_hosts. A host must match every list.
    host_lists: List[Tuple[str, Tuple[str, ...]]] = field(default_factory=list)
    sources: List[str] = field(default_factory=list)
    _where: dict = field(default_factory=dict)

    @property
    def active(self) -> bool:
        return bool(self.sources)

    def host_allowed(self, host: str) -> bool:
        host = _canonical(host) if host else ""
        return all(any(_matches(host, p) for p in patterns) for _src, patterns in self.host_lists)

    def describe(self) -> List[str]:
        """Plain lines for showing the limits in effect."""
        out = []
        if self.max_rps is not None:
            out.append(f"max_rps = {self.max_rps:g} ({self._where['max_rps']})")
        if self.max_concurrency is not None:
            out.append(f"max_concurrency = {self.max_concurrency} ({self._where['max_concurrency']})")
        if self.allowed_envs is not None:
            out.append(f"allowed_envs = {', '.join(e for e in ENVS if e in self.allowed_envs) or 'none'} ({self._where['allowed_envs']})")
        for src, patterns in self.host_lists:
            out.append(f"allowed_hosts = {', '.join(patterns)} ({src})")
        return out


def _matches(host: str, pattern: str) -> bool:
    if pattern.startswith("*."):
        suffix = _canonical(pattern[2:])
        return host.endswith("." + suffix)
    return host == _canonical(pattern)


def default_paths(environ: Mapping[str, str], cwd: Path, home: Path) -> List[Tuple[Path, bool]]:
    """(path, must exist) for each place a ceilings file is read from."""
    paths: List[Tuple[Path, bool]] = []
    if environ.get("CATE_LIMITS"):
        paths.append((Path(environ["CATE_LIMITS"]).expanduser(), True))
    paths.append((home / ".config" / "cate" / "limits.toml", False))
    paths.append((cwd / "cate-limits.toml", False))
    return paths


def _number(path: Path, key: str, value, whole: bool):
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise CeilingsError(f"{path}: {key} must be a number.")
    if whole and not isinstance(value, int):
        raise CeilingsError(f"{path}: {key} must be a whole number.")
    if not math.isfinite(value) or value <= 0:
        raise CeilingsError(f"{path}: {key} must be above 0.")
    return value


def _text_list(path: Path, key: str, value) -> Tuple[str, ...]:
    if not isinstance(value, list) or not all(isinstance(v, str) and v.strip() for v in value):
        raise CeilingsError(f"{path}: {key} must be a list of text values.")
    return tuple(v.strip() for v in value)


def load_ceilings(paths: Iterable[Tuple[Path, bool]]) -> Ceilings:
    c = Ceilings()
    for path, required in paths:
        if not path.exists():
            if required:
                raise CeilingsError(f"CATE_LIMITS names {path}, which does not exist.")
            continue
        try:
            data = tomllib.loads(path.read_text(encoding="utf-8"))
        except (OSError, tomllib.TOMLDecodeError, UnicodeDecodeError) as e:
            raise CeilingsError(f"Cannot read the limits file {path}: {e}")
        unknown = set(data) - _KEYS
        if unknown:
            raise CeilingsError(f"{path}: unknown setting(s) {', '.join(sorted(unknown))}.")
        src = str(path)
        c.sources.append(src)

        if "max_rps" in data:
            v = float(_number(path, "max_rps", data["max_rps"], whole=False))
            if c.max_rps is None or v < c.max_rps:
                c.max_rps, c._where["max_rps"] = v, src
        if "max_concurrency" in data:
            v = _number(path, "max_concurrency", data["max_concurrency"], whole=True)
            if c.max_concurrency is None or v < c.max_concurrency:
                c.max_concurrency, c._where["max_concurrency"] = v, src
        if "allowed_envs" in data:
            envs = _text_list(path, "allowed_envs", data["allowed_envs"]) if data["allowed_envs"] else ()
            bad = [e for e in envs if e not in ENVS]
            if bad:
                raise CeilingsError(f"{path}: allowed_envs may only contain {', '.join(ENVS)}, got {', '.join(bad)}.")
            v = frozenset(envs)
            c.allowed_envs = v if c.allowed_envs is None else c.allowed_envs & v
            c._where["allowed_envs"] = src if "allowed_envs" not in c._where else c._where["allowed_envs"] + ", " + src
        if "allowed_hosts" in data:
            c.host_lists.append((src, _text_list(path, "allowed_hosts", data["allowed_hosts"])))
    return c


def current_ceilings() -> Ceilings:
    return load_ceilings(default_paths(os.environ, Path.cwd(), Path.home()))


def ceiling_problem(
    c: Ceilings,
    env: str,
    max_rps: float,
    concurrency: int,
    urls: Iterable[str],
    allow_hosts: Iterable[str] = (),
) -> Optional[str]:
    """Why this run goes above the ceilings, or None."""
    if not c.active:
        return None
    if c.allowed_envs is not None and env not in c.allowed_envs:
        allowed = ", ".join(e for e in ENVS if e in c.allowed_envs) or "none"
        return f"env={env} is not allowed by the limits in {c._where['allowed_envs']} (allowed: {allowed})."
    if c.max_rps is not None and max_rps > c.max_rps:
        return f"--max-rps {max_rps:g} is above the limit of {c.max_rps:g} set in {c._where['max_rps']}."
    if c.max_concurrency is not None and concurrency > c.max_concurrency:
        return f"--concurrency {concurrency} is above the limit of {c.max_concurrency} set in {c._where['max_concurrency']}."
    if c.host_lists:
        hosts = [host_of(u) for u in urls] + list(allow_hosts)
        for host in hosts:
            if not host or "{" in host or "}" in host:
                return "The target host is not written out in full, so it cannot be checked against the allowed hosts in the limits file."
            if not c.host_allowed(host):
                srcs = ", ".join(src for src, _ in c.host_lists)
                return f"{host} is not in the allowed hosts set in {srcs}."
    return None
