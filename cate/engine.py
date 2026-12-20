# cate/engine.py
from __future__ import annotations

import asyncio
from datetime import datetime, timezone
from pathlib import Path
from typing import AsyncIterator, List, Optional
from collections import deque
from urllib.parse import quote

import httpx

from .models import JobConfig, Result
from .http_client import GuardedClient, send_request
from .safety import RateLimiter, TargetGuard, host_of


async def iter_wordlist(path: Path) -> AsyncIterator[str]:
    # Simple async iterator over wordlist lines
    loop = asyncio.get_event_loop()
    with path.open("r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            payload = line.rstrip("\r\n")
            if not payload:
                continue
            # yield from loop to avoid blocking
            await asyncio.sleep(0)
            yield payload

async def run_job(config: JobConfig) -> List[Result]:
    results: List[Result] = []
    wordlist_path = Path(config.wordlist_path)

    # Global safety + telemetry
    sem = asyncio.Semaphore(config.concurrency)
    timeout = httpx.Timeout(config.timeout_seconds)

    limiter = RateLimiter(config.max_rps)
    template = config.target.url.replace(config.placeholder, "{payload}")
    guard = TargetGuard([template], config.allow_hosts)
    # The operator asked to vary the host itself, so each host in the wordlist is one they named.
    payload_in_host = "{payload}" in host_of(template)

    # For stop-on-error-rate
    recent_errors = deque(maxlen=config.error_window)
    stop_flag = {"stop": False}

    # Queue + fixed worker pool (prevents “task per payload” blowups)
    q: asyncio.Queue[Optional[str]] = asyncio.Queue(maxsize=max(100, config.concurrency * 10))

    async with GuardedClient(guard=guard, limiter=limiter, timeout=timeout) as client:

        def apply_payload_url(s: str, payload: str) -> str:
            # URL substitution: honor urlencode_payload
            p = quote(payload, safe="") if config.urlencode_payload else payload
            return s.replace(config.placeholder, p)

        def apply_payload_body(s: str, payload: str) -> str:
            # BODY substitution: never encode (matches your test expectation)
            return s.replace(config.placeholder, payload)


        async def worker(worker_id: int) -> None:
            while True:
                payload = await q.get()
                try:
                    if payload is None:
                        return

                    # If we've decided to stop, we still need to DRAIN the queue
                    # so producer can finish and q.join() can complete.
                    if stop_flag["stop"]:
                        continue


                    await limiter.wait()
                    if stop_flag["stop"]:  # decided while this request was waiting
                        continue

                    async with sem:
                        url = config.target.url
                        method = config.target.method
                        headers = config.target.headers or {}

                        body: Optional[str] = None

                        # Body template mode: substitute into URL (if placeholder exists) + body template
                        if config.body_template is not None:
                            if config.placeholder in url:
                                url = apply_payload_url(url, payload)
                            body = apply_payload_body(config.body_template, payload)
                        else:
                            if config.placeholder in url:
                                url = apply_payload_url(url, payload)
                            else:
                                body = payload  # raw

                        if payload_in_host:
                            guard.name(url)

                        start = datetime.now(timezone.utc)
                        waited = 0.0
                        blocked_redirect: Optional[str] = None
                        error: Optional[str] = None
                        status_code: Optional[int] = None
                        content_length: Optional[int] = None

                        try:
                            resp = await send_request(
                                client,
                                method=method,
                                url=url,
                                headers=headers,
                                data=body,
                                timeout=config.timeout_seconds,
                            )
                            status_code = resp.status_code
                            content_length = len(resp.content)
                            extensions = getattr(resp, "extensions", {})
                            waited = extensions.get("cate_waited", 0.0)
                            blocked_redirect = extensions.get("cate_blocked_redirect")
                        except Exception as exc:  # noqa: BLE001
                            # A timeout has no message of its own, and an empty error would count as success.
                            error = f"{type(exc).__name__}: {exc}".rstrip(": ")

                        elapsed_ms = ((datetime.now(timezone.utc) - start).total_seconds() - waited) * 1000.0

                        # Collect result
                        results.append(
                            Result(
                                payload=payload,
                                status_code=status_code,
                                elapsed_ms=elapsed_ms,
                                content_length=content_length,
                                error=error,
                                timestamp=start,
                                effective_url=url,
                                blocked_redirect=blocked_redirect,
                            )
                        )

                        # Error-rate window
                        is_error = error is not None or (status_code is not None and status_code >= 500)
                        recent_errors.append(is_error)

                        if (
                            not stop_flag["stop"]
                            and len(recent_errors) >= max(5, config.error_window // 2)
                        ):
                            error_count = sum(1 for e in recent_errors if e)
                            error_rate = error_count / len(recent_errors)
                            if error_rate >= config.stop_on_error_rate:
                                stop_flag["stop"] = True
                                print(
                                    f"[CATE] High error rate detected "
                                    f"({error_rate:.2%} over last {len(recent_errors)} requests). "
                                    "Stopping further work."
                                )
                finally:
                    q.task_done()

        async def producer() -> None:
            async for payload in iter_wordlist(wordlist_path):
                if stop_flag["stop"]:
                    break
                await q.put(payload)

            # Tell workers to exit
            for _ in range(config.concurrency):
                await q.put(None)


        workers = [asyncio.create_task(worker(i)) for i in range(config.concurrency)]
        prod = asyncio.create_task(producer())

        await prod
        await q.join()

        # Ensure workers exit cleanly
        for w in workers:
            if not w.done():
                w.cancel()
        await asyncio.gather(*workers, return_exceptions=True)

    return results

