# cate/http_client.py
from __future__ import annotations

import httpx
from typing import Any, Dict, List, Optional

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
    """
    resp = await client.request(method=method.upper(), url=url, headers=headers, content=data, timeout=timeout)
    history: List[httpx.Response] = []
    waited = 0.0
    while follow_redirects and resp.next_request is not None:
        if not client.guard.allows(resp.next_request.url):
            resp.extensions["cate_blocked_redirect"] = resp.next_request.url.host
            break
        if len(history) >= MAX_REDIRECTS:
            raise httpx.TooManyRedirects("Exceeded maximum allowed redirects.", request=resp.next_request)
        history.append(resp)
        waited += await client.limiter.wait()
        resp = await client.send(resp.next_request)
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
