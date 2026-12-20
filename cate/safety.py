# cate/safety.py
"""Decide whether CATE may send traffic to a target, and how fast."""
from __future__ import annotations

import asyncio
import math
import time
from ipaddress import ip_address
from typing import Callable, Iterable, Optional, Tuple
from urllib.parse import urlsplit

import httpx

_LOCAL_SUFFIXES = (".localhost", ".test", ".local", ".internal")


def host_of(url: str) -> str:
    """The host in a URL, or "" if there is none we can read."""
    try:
        return (urlsplit(url).hostname or "").rstrip(".")
    except ValueError:
        return ""


def is_local_target(url: str) -> bool:
    """True for this machine, private networks and names that cannot be public.

    Anything we cannot read (no host, or a template still in the host) is not local.
    """
    return is_local_host(host_of(url))


def is_local_host(host: str) -> bool:
    if not host or "{" in host or "}" in host:
        return False
    try:
        addr = ip_address(host)
        addr = getattr(addr, "ipv4_mapped", None) or addr  # ::ffff:8.8.8.8 is 8.8.8.8
        return addr.is_loopback or addr.is_private
    except ValueError:
        pass
    # A name with no dot ("app", "localhost") only resolves locally, for example in Docker.
    # An all-digit name is a disguised IP address, so it does not count.
    return host.endswith(_LOCAL_SUFFIXES) or ("." not in host and not host[0].isdigit())


def resolve_env(urls: Iterable[str], env: Optional[str], acknowledged: bool) -> Tuple[str, Optional[str]]:
    """Return (environment, reason to refuse or None).

    With no --env given, a local target is "dev" and anything else is treated as production.
    """
    outside = [u for u in urls if not is_local_target(u)]
    effective = env or ("prod" if outside else "dev")
    if effective != "prod" or acknowledged:
        return effective, None
    if env:
        return effective, "Refusing to run against env=prod without --i-understand-prod flag."
    return effective, (
        f"Refusing to run: {outside[0]} is not on this machine or a private network, so it is treated as "
        "production. If you are authorized to test it, add --env dev or --env stage, or --i-understand-prod."
    )


def blocked_by_limits(host: str) -> bool:
    """True if the safety limits file, not the run's own host list, keeps CATE from this host."""
    return bool(host) and _host_ceiling is not None and not _host_ceiling(_canonical(host))


class BlockedTarget(Exception):
    """CATE refused to send a request to a host that is not part of this run."""

    def __init__(self, host: str) -> None:
        if blocked_by_limits(host):
            super().__init__(f"{host} is not in the allowed hosts of the limits file, so nothing was sent to it.")
            return
        super().__init__(
            f"{host or 'unknown host'} is not part of this run, so nothing was sent to it. "
            f"If you are authorized to test it, add --allow-host {host or 'HOST'}."
        )


def _canonical(host: str) -> str:
    """Spell a host the way httpx does when it connects, so that two spellings compare equal."""
    try:
        return httpx.URL(scheme="http", host=host).raw_host.decode("ascii").lower().rstrip(".")
    except Exception:
        return host.lower().rstrip(".")


# Set from the safety ceilings for the length of a run. A host it rejects is never contacted,
# even if the operator named it or the run is local-only.
_host_ceiling: Optional[Callable[[str], bool]] = None


def set_host_ceiling(check: Optional[Callable[[str], bool]]) -> None:
    global _host_ceiling
    _host_ceiling = check


class TargetGuard:
    """The hosts this run may reach. Checked before every request, redirects included.

    Allowed: hosts the operator named before the run. A run whose targets are all local may
    also reach other local hosts. Nothing the tested system answers can add a host.
    """

    def __init__(self, urls: Iterable[str], allow_hosts: Iterable[str] = ()) -> None:
        urls = list(urls)
        self.local_only = bool(urls) and all(is_local_target(u) for u in urls)
        self.hosts: set[str] = set()
        for url in urls:
            self.name(url)
        self.hosts.update(_canonical(h) for h in allow_hosts)

    def name(self, url: str) -> None:
        """Add the host of a URL that the operator wrote."""
        host = host_of(url)
        if host and "{" not in host and "}" not in host:
            self.hosts.add(_canonical(host))

    def is_named(self, url: httpx.URL) -> bool:
        return _canonical(url.host) in self.hosts

    def allows(self, url: httpx.URL) -> bool:
        host = _canonical(url.host)
        if _host_ceiling is not None and not _host_ceiling(host):
            return False
        return self.is_named(url) or (self.local_only and is_local_host(host))


class RateLimiter:
    """Spaces requests evenly so that a run never goes faster than max_rps."""

    def __init__(self, max_rps: float) -> None:
        if not (math.isfinite(max_rps) and max_rps > 0):
            raise ValueError("max_rps must be a number above 0")
        self._interval = 1.0 / max_rps
        self._next = 0.0

    async def wait(self) -> float:
        """Wait for the next free slot. Returns the seconds spent waiting."""
        start = now = time.monotonic()
        slot = max(now, self._next)
        self._next = slot + self._interval
        while now < slot:
            await asyncio.sleep(slot - now)
            now = time.monotonic()
        return now - start
