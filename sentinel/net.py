from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass
import httpx

logger = logging.getLogger("sentinel.net")

DEFAULT_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)


@dataclass
class CanaryHealth:
    domestic_ok: bool = True
    proxy_ok: bool = True
    domestic_detail: str = ""
    proxy_detail: str = ""


@dataclass
class FetchResult:
    status_code: int
    content: bytes
    headers: dict[str, str]
    from_cache: bool = False
    url: str = ""

    def text(self, encoding: str = "utf-8") -> str:
        return self.content.decode(encoding, errors="replace")


class SplitHttpClient:
    """Optional dual-channel HTTP client (Direct vs customizable Overseas Proxy) with ETag cache and Dual Canary Guard."""

    DOMESTIC_CANARIES = [
        "https://www.baidu.com",
        "https://www.qq.com",
        "https://www.aliyun.com",
    ]
    PROXY_CANARIES = [
        "https://www.gstatic.com/generate_204",
        "https://1.1.1.1",
        "https://example.com",
    ]

    def __init__(
        self,
        overseas_proxy: str | None = None,
        timeout_seconds: float = 12.0,
        max_cache_entries: int = 256,
    ) -> None:
        self.overseas_proxy = (overseas_proxy or "").strip() or None
        self.timeout = httpx.Timeout(timeout_seconds, connect=min(6.5, timeout_seconds))
        self.max_cache_entries = max_cache_entries
        self._cache: dict[str, tuple[str | None, str | None, bytes, dict[str, str]]] = {}
        self._direct_client: httpx.AsyncClient | None = None
        self._proxy_client: httpx.AsyncClient | None = None

    async def start(self) -> None:
        direct_limits = httpx.Limits(max_connections=80, max_keepalive_connections=20, keepalive_expiry=15.0)
        # Disable keep-alive reuse on HTTP CONNECT proxy tunnels to prevent httpcore PoolTimeout exhaustion
        # when proxy/upstream nodes drop idle tunnels over 24/7 operation.
        proxy_limits = httpx.Limits(max_connections=100, max_keepalive_connections=0)
        headers = {"User-Agent": DEFAULT_UA, "Accept": "*/*"}
        if self._direct_client is None:
            self._direct_client = httpx.AsyncClient(
                trust_env=False,
                follow_redirects=True,
                timeout=self.timeout,
                limits=direct_limits,
                headers=headers,
            )
        if self._proxy_client is None:
            if self.overseas_proxy:
                self._proxy_client = httpx.AsyncClient(
                    proxy=self.overseas_proxy,
                    trust_env=False,
                    follow_redirects=True,
                    timeout=self.timeout,
                    limits=proxy_limits,
                    headers=headers,
                )
            else:
                self._proxy_client = self._direct_client

    async def reset_proxy_client(self) -> None:
        """Recreates the proxy HTTP client pool if PoolTimeout or stale tunnel exhaustion is detected."""
        if not self.overseas_proxy:
            return
        old = self._proxy_client
        self._proxy_client = None
        if old is not None and old is not self._direct_client:
            try:
                await old.aclose()
            except Exception:
                pass
        await self.start()

    async def close(self) -> None:
        if self._proxy_client and self._proxy_client is not self._direct_client:
            await self._proxy_client.aclose()
        if self._direct_client:
            await self._direct_client.aclose()
        self._direct_client = None
        self._proxy_client = None

    def client_for(self, route: str) -> httpx.AsyncClient:
        if self._direct_client is None or self._proxy_client is None:
            raise RuntimeError("SplitHttpClient.start() must be awaited before requests")
        return self._proxy_client if route == "proxy" else self._direct_client

    async def fetch(
        self,
        url: str,
        route: str = "proxy",
        use_conditional_cache: bool = True,
        extra_headers: dict[str, str] | None = None,
        retries: int = 1,
        timeout_override: float | None = None,
    ) -> FetchResult:
        if self._direct_client is None:
            await self.start()

        req_headers: dict[str, str] = {}
        if extra_headers:
            req_headers.update(extra_headers)

        cached = self._cache.get(url) if use_conditional_cache else None
        if cached:
            etag, last_mod, _, _ = cached
            if etag:
                req_headers["If-None-Match"] = etag
            if last_mod:
                req_headers["If-Modified-Since"] = last_mod

        last_exc: Exception | None = None
        routes_to_try = [route]
        if self.overseas_proxy:
            alt_route = "direct" if route == "proxy" else "proxy"
            routes_to_try.append(alt_route)

        for cur_route in routes_to_try:
            cur_client = self.client_for(cur_route)
            for attempt in range(retries + 1):
                try:
                    resp = await cur_client.get(
                        url,
                        headers=req_headers,
                        timeout=timeout_override or self.timeout,
                    )
                    if resp.status_code == 304 and cached:
                        _, _, body, hdrs = cached
                        return FetchResult(
                            status_code=200,
                            content=body,
                            headers=hdrs,
                            from_cache=True,
                            url=str(resp.url),
                        )
                    resp_headers = {k.lower(): v for k, v in resp.headers.items()}
                    body = resp.content
                    if use_conditional_cache and resp.status_code == 200:
                        etag = resp_headers.get("etag")
                        last_mod = resp_headers.get("last-modified")
                        if etag or last_mod:
                            if len(self._cache) >= self.max_cache_entries and url not in self._cache:
                                oldest_key = next(iter(self._cache))
                                self._cache.pop(oldest_key, None)
                            self._cache[url] = (etag, last_mod, body, resp_headers)
                    return FetchResult(
                        status_code=resp.status_code,
                        content=body,
                        headers=resp_headers,
                        from_cache=False,
                        url=str(resp.url),
                    )
                except Exception as exc:
                    last_exc = exc
                    if isinstance(exc, httpx.PoolTimeout) and cur_route == "proxy":
                        await self.reset_proxy_client()
                        cur_client = self.client_for(cur_route)
                    if attempt < retries:
                        await asyncio.sleep(0.4 * (attempt + 1))
        assert last_exc is not None
        raise last_exc

    async def check_canaries(self) -> CanaryHealth:
        if self._direct_client is None:
            await self.start()

        async def _probe_any(urls: list[str], route: str) -> tuple[bool, str]:
            client = self.client_for(route)
            tasks = [
                client.get(u, timeout=httpx.Timeout(5.0, connect=4.0))
                for u in urls
            ]
            results = await asyncio.gather(*tasks, return_exceptions=True)
            ok_urls: list[str] = []
            errs: list[str] = []
            for u, r in zip(urls, results):
                if isinstance(r, httpx.Response) and r.status_code < 500:
                    ok_urls.append(u)
                else:
                    errs.append(f"{u}:{type(r).__name__ if isinstance(r, Exception) else r.status_code}")
            if ok_urls:
                return True, f"ok({len(ok_urls)}/{len(urls)})"
            return False, "; ".join(errs)

        (dom_ok, dom_msg), (prx_ok, prx_msg) = await asyncio.gather(
            _probe_any(self.DOMESTIC_CANARIES, "direct"),
            _probe_any(self.PROXY_CANARIES, "proxy"),
        )
        if not dom_ok:
            logger.warning("Domestic Canary FAILED (%s) - local network appears offline!", dom_msg)
        if not prx_ok:
            if "PoolTimeout" in prx_msg:
                logger.warning("Overseas Proxy pool exhausted (%s) - recycling proxy client pool.", prx_msg)
                await self.reset_proxy_client()
                prx_ok, prx_msg = await _probe_any(self.PROXY_CANARIES, "proxy")
            if not prx_ok:
                logger.warning("Overseas Canary FAILED (%s) - overseas route (%s) may be down!", prx_msg, self.overseas_proxy or "direct")
        return CanaryHealth(
            domestic_ok=dom_ok,
            proxy_ok=prx_ok,
            domestic_detail=dom_msg,
            proxy_detail=prx_msg,
        )
