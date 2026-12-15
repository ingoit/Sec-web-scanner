"""Scoped, rate-limited async HTTP client.

All scanner traffic goes through this wrapper. It enforces:
- domain scope on every request and every redirect hop
- private/reserved IP blocking (unless explicitly allowed for local testing)
- a per-scan rate limit (token-bucket style minimum interval)
- a hard timeout per request
"""
import asyncio
import time
from urllib.parse import urljoin, urlsplit

import httpx

from .scope import Scope, ScopeViolation, assert_public_ip
from .. import config


class RateLimiter:
    def __init__(self, rate_per_second: float):
        self.min_interval = 1.0 / max(rate_per_second, 0.1)
        self._lock = asyncio.Lock()
        self._next_slot = 0.0

    async def wait(self):
        async with self._lock:
            now = time.monotonic()
            slot = max(now, self._next_slot)
            self._next_slot = slot + self.min_interval
            delay = slot - now
        if delay > 0:
            await asyncio.sleep(delay)


class ScopedClient:
    def __init__(self, scope: Scope, rate_limit: float, allow_private: bool = False):
        self.scope = scope
        self.allow_private = allow_private
        self.rate_limiter = RateLimiter(rate_limit)
        self._client = httpx.AsyncClient(
            timeout=config.REQUEST_TIMEOUT,
            follow_redirects=False,  # redirects worden handmatig scope-gecheckt
            headers={"User-Agent": "SecWebScanner/1.0 (geautoriseerde security scan)"},
            verify=True,
        )
        assert_public_ip(scope.host, allow_private=allow_private)

    async def request(self, method: str, url: str, **kwargs) -> httpx.Response:
        scheme, host, port = self.scope.check_url(url)
        assert_public_ip(host, allow_private=self.allow_private)
        await self.rate_limiter.wait()
        kwargs.setdefault("headers", {})
        return await self._client.request(method, url, **kwargs)

    async def get(self, url: str, **kwargs) -> httpx.Response:
        return await self.request("GET", url, **kwargs)

    async def head(self, url: str, **kwargs) -> httpx.Response:
        return await self.request("HEAD", url, **kwargs)

    async def get_following_in_scope_redirects(self, url: str, max_hops: int = 5) -> httpx.Response:
        """Volg redirects, maar stop bij de eerste hop buiten scope (meld als ScopeViolation)."""
        current = url
        for _ in range(max_hops):
            resp = await self.get(current)
            if resp.is_redirect and "location" in resp.headers:
                nxt = urljoin(current, resp.headers["location"])
                self.scope.check_url(nxt)  # raise bij out-of-scope redirect
                current = nxt
                continue
            return resp
        return resp

    async def close(self):
        await self._client.aclose()


def normalize_url(url: str) -> str:
    parts = urlsplit(url)
    path = parts.path or "/"
    return f"{parts.scheme}://{parts.netloc}{path}" + (f"?{parts.query}" if parts.query else "")
