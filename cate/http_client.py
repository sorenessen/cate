# cate/http_client.py
from __future__ import annotations

import httpx
from typing import Any, Dict, List, Optional

from .redact import is_secret_name
from .safety import BlockedTarget, RateLimiter, TargetGuard

MAX_REDIRECTS = 20


class GuardedClient(httpx.AsyncClient):
    """An HTTP client that cannot send to a host the guard does not allow.

    It never follows redirects by itself. send_request does, so each hop is checked and rate limited.
    """

    def __init__(self, *, guard: TargetGuard, limiter: RateLimiter, **kwargs: Any) -> None:
        super().__init__(follow_redirects=False, **kwargs)
        self.guard = guard
        self.limiter = limiter

    async def send(self, request: httpx.Request, **kwargs: Any) -> httpx.Response:
        if not self.guard.allows(request.url):
            raise BlockedTarget(request.url.host)
        kwargs["follow_redirects"] = False
        return await super().send(request, **kwargs)


def _same_place(a: httpx.URL, b: httpx.URL) -> bool:
    """Same host and port. Moving from http to https on one host also counts."""
    def port(u: httpx.URL) -> Optional[int]:
        return u.port or {"http": 80, "https": 443}.get(u.scheme)
    upgraded = (a.scheme, port(a), b.scheme, port(b)) == ("http", 80, "https", 443)
    return a.host == b.host and (port(a) == port(b) or upgraded)


def without_secrets(headers: Optional[Dict[str, str]]) -> Dict[str, str]:
    return {k: v for k, v in (headers or {}).items() if not is_secret_name(k)}


async def send_request(
    client: GuardedClient,
    method: str,
    url: str,
    *,
    headers: Optional[Dict[str, str]] = None,
    data: Optional[str] = None,
    timeout: float = 10.0,
    follow_redirects: bool = True,
) -> httpx.Response:
    """Send one request and follow allowed redirects.

    The caller waits for the first rate-limit slot; each redirect waits for its own.
    On the response, extensions["cate_waited"] is the seconds spent waiting for those slots and
    extensions["cate_blocked_redirect"] is the host of a redirect that was not followed.

    Secret headers are not passed on to another host or port. A body is only sent again to a host
    the operator named, because it may hold a password.
    """
    resp = await client.request(method=method.upper(), url=url, headers=headers, content=data, timeout=timeout)
    history: List[httpx.Response] = []
    waited = 0.0
    while follow_redirects and resp.next_request is not None:
        hop = resp.next_request
        moved = not _same_place(resp.request.url, hop.url)
        resends_body = moved and "content-length" in hop.headers and hop.headers["content-length"] != "0"
        if not client.guard.allows(hop.url) or (resends_body and not client.guard.is_named(hop.url)):
            resp.extensions["cate_blocked_redirect"] = hop.url.host
            break
        if moved:
            for name in headers or {}:
                if is_secret_name(name):
                    hop.headers.pop(name, None)
        if len(history) >= MAX_REDIRECTS:
            raise httpx.TooManyRedirects("Exceeded maximum allowed redirects.", request=hop)
        history.append(resp)
        waited += await client.limiter.wait()
        resp = await client.send(hop)
        resp.history = list(history)
    resp.extensions["cate_waited"] = waited
    return resp

def extract_forensic_headers(resp) -> dict:
    # keep it tight: only your demo/forensics headers
    want = ["x-cate-waf", "x-cate-limit", "x-cate-upstream"]
    out = {}
    for k in want:
        v = resp.headers.get(k)
        if v is not None:
            out[k] = v
    return out
