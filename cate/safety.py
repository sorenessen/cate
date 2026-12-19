# cate/safety.py
"""Decide whether CATE may send traffic to a target."""
from __future__ import annotations

from ipaddress import ip_address
from typing import Iterable, Optional, Tuple
from urllib.parse import urlsplit

_LOCAL_SUFFIXES = (".localhost", ".test", ".local", ".internal")


def is_local_target(url: str) -> bool:
    """True for this machine, private networks and names that cannot be public.

    Anything we cannot read (no host, or a template still in the host) is not local.
    """
    try:
        host = (urlsplit(url).hostname or "").rstrip(".")
    except ValueError:
        return False
    if not host or "{" in host or "}" in host:
        return False
    try:
        addr = ip_address(host)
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
