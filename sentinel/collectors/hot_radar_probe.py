from __future__ import annotations

import asyncio
import json
import logging
import re
from dataclasses import dataclass
from datetime import datetime, timezone

from sentinel.models import LifecycleStatus, NormalizedIncident, ProviderConfig, Severity
from sentinel.net import CanaryHealth, SplitHttpClient

logger = logging.getLogger("sentinel.collectors.hot_radar_probe")

OUTAGE_PREDICATE_RE = re.compile(
    r"(崩了|宕机|瘫痪|大面积故障|服务中断|服务器崩|服务器炸|无法登录|登不上|打不开|加载不出|发不出消息|刷不出|支付失败|集体异常|全挂了|连接失败|502|503|504)",
    re.IGNORECASE,
)

GOSSIP_BLACKLIST_RE = re.compile(
    r"(股价|跌停|大跌|暴跌|市值|财报|裁员|辟谣|回应去年|剧情|大结局|人设|心态崩了|票房|演技|恋情|离婚|输了|夺冠|防沉迷)",
    re.IGNORECASE,
)


@dataclass
class HotTopicItem:
    board: str        # "百度热搜" | "头条热榜" | "B站热搜"
    rank: int
    title: str
    url: str
    heat: str = ""


class HotRadarAndProbeEngine:
    """Shared real-time 3-board Hot-Topic Outage Radar + Consecutive Multi-Endpoint 5xx Synthetic Prober."""

    BAIDU_URL = "https://top.baidu.com/api/board?platform=wise&tab=realtime"
    TOUTIAO_URL = "https://www.toutiao.com/hot-event/hot-board/?origin=toutiao_pc"
    BILIBILI_URL = "https://app.bilibili.com/x/v2/search/trending/ranking?limit=30"

    def __init__(
        self,
        probe_failure_threshold: int = 5,
        enable_standalone_probe_alerts: bool = False,
        hot_confirm_cycles: int = 2,
    ) -> None:
        self.probe_failure_threshold = max(4, probe_failure_threshold)
        self.enable_standalone_probe_alerts = enable_standalone_probe_alerts
        self.hot_confirm_cycles = max(1, hot_confirm_cycles)
        self._consecutive_failures: dict[str, int] = {}
        self._consecutive_hot_hits: dict[str, int] = {}

    async def fetch_all_hot_boards(self, http: SplitHttpClient) -> list[HotTopicItem]:
        results = await asyncio.gather(
            self._fetch_baidu(http),
            self._fetch_toutiao(http),
            self._fetch_bilibili(http),
            return_exceptions=True,
        )
        merged: list[HotTopicItem] = []
        for res in results:
            if isinstance(res, list):
                merged.extend(res)
            elif isinstance(res, Exception):
                logger.debug("Hot board fetch error: %s", res)
        return merged

    async def _fetch_baidu(self, http: SplitHttpClient) -> list[HotTopicItem]:
        res = await http.fetch(self.BAIDU_URL, route="direct", use_conditional_cache=False, timeout_override=6.0)
        if res.status_code != 200:
            return []
        data = json.loads(res.text())
        items: list[HotTopicItem] = []
        cards = (data.get("data") or {}).get("cards") or []

        def _walk_entries(node: object) -> None:
            if isinstance(node, list):
                for el in node:
                    _walk_entries(el)
            elif isinstance(node, dict):
                word = str(node.get("word") or node.get("query") or "").strip()
                if word and ("url" in node or "rawUrl" in node or "hotScore" in node or "index" in node):
                    rank_val = node.get("index")
                    rank = int(rank_val) + 1 if isinstance(rank_val, int) else len(items) + 1
                    url = str(node.get("rawUrl") or node.get("url") or "https://top.baidu.com/board?tab=realtime")
                    heat = str(node.get("hotScore") or "")
                    items.append(HotTopicItem(board="百度热搜", rank=rank, title=word, url=url, heat=heat))
                for k in ("content",):
                    if k in node:
                        _walk_entries(node[k])

        _walk_entries(cards)
        return items[:35]

    async def _fetch_toutiao(self, http: SplitHttpClient) -> list[HotTopicItem]:
        res = await http.fetch(self.TOUTIAO_URL, route="direct", use_conditional_cache=False, timeout_override=6.0)
        if res.status_code != 200:
            return []
        data = json.loads(res.text())
        items: list[HotTopicItem] = []
        for idx, row in enumerate((data.get("data") or [])[:35], start=1):
            title = str(row.get("Title") or "").strip()
            if title:
                items.append(
                    HotTopicItem(
                        board="头条热榜",
                        rank=idx,
                        title=title,
                        url=str(row.get("Url") or "https://www.toutiao.com/"),
                        heat=str(row.get("HotValue") or ""),
                    )
                )
        return items

    async def _fetch_bilibili(self, http: SplitHttpClient) -> list[HotTopicItem]:
        res = await http.fetch(self.BILIBILI_URL, route="direct", use_conditional_cache=False, timeout_override=6.0)
        if res.status_code != 200:
            return []
        data = json.loads(res.text())
        rows = ((data.get("data") or {}).get("list")) or []
        items: list[HotTopicItem] = []
        for idx, row in enumerate(rows[:30], start=1):
            kw = str(row.get("show_name") or row.get("keyword") or "").strip()
            if kw:
                pos = int(row.get("position") or idx)
                items.append(
                    HotTopicItem(
                        board="B站热搜",
                        rank=pos,
                        title=kw,
                        url=f"https://search.bilibili.com/all?keyword={kw}",
                    )
                )
        return items

    def match_hot_outage_for_provider(
        self,
        provider: ProviderConfig,
        hot_items: list[HotTopicItem],
    ) -> list[HotTopicItem]:
        if not provider.hot_aliases or not hot_items:
            return []
        matched: list[HotTopicItem] = []
        for item in hot_items:
            t_low = item.title.lower()
            if not any(alias.lower() in t_low for alias in provider.hot_aliases):
                continue
            if GOSSIP_BLACKLIST_RE.search(item.title):
                continue
            if OUTAGE_PREDICATE_RE.search(item.title):
                matched.append(item)
        return matched

    async def probe_endpoints(
        self,
        provider: ProviderConfig,
        http: SplitHttpClient,
        canaries: CanaryHealth,
    ) -> tuple[bool, list[str]]:
        """Returns (all_endpoints_failing_hard, diagnostics_list).
        Protected by CanaryHealth so local network / Clash drops NEVER trigger false positives.
        """
        if not provider.probe_urls:
            return False, []
        if provider.route == "direct" and not canaries.domestic_ok:
            return False, ["skipped:domestic_canary_down"]
        if provider.route == "proxy" and not canaries.proxy_ok:
            return False, ["skipped:proxy_canary_down"]

        client = http.client_for(provider.route)
        tasks = [
            client.get(u, timeout=7.5)
            for u in provider.probe_urls
        ]
        responses = await asyncio.gather(*tasks, return_exceptions=True)

        hard_failures = 0
        diags: list[str] = []
        for url, resp in zip(provider.probe_urls, responses):
            if isinstance(resp, Exception):
                hard_failures += 1
                diags.append(f"{url} -> {type(resp).__name__}")
            elif resp.status_code >= 500:
                hard_failures += 1
                diags.append(f"{url} -> HTTP {resp.status_code}")
            else:
                diags.append(f"{url} -> HTTP {resp.status_code} (reachable)")

        # Require ALL configured core endpoints (>=2) to fail hard (5xx or transport error)
        all_failed = len(provider.probe_urls) >= 2 and hard_failures == len(provider.probe_urls)
        return all_failed, diags

    async def evaluate_provider(
        self,
        provider: ProviderConfig,
        http: SplitHttpClient,
        canaries: CanaryHealth,
        hot_items: list[HotTopicItem],
        tracked_open_uids: set[str] | None = None,
    ) -> list[NormalizedIncident]:
        now = datetime.now(timezone.utc)
        hot_hits = self.match_hot_outage_for_provider(provider, hot_items)
        boards_hit = {h.board for h in hot_hits}
        best_rank = min((h.rank for h in hot_hits), default=999)

        # Gateway probing is strictly auxiliary diagnostic context by default (never triggers standalone alerts)
        all_probes_failed = False
        probe_diags: list[str] = []
        if self.enable_standalone_probe_alerts or hot_hits:
            all_probes_failed, probe_diags = await self.probe_endpoints(provider, http, canaries)

        if self.enable_standalone_probe_alerts and all_probes_failed:
            self._consecutive_failures[provider.id] = self._consecutive_failures.get(provider.id, 0) + 1
        else:
            self._consecutive_failures[provider.id] = 0

        consec = self._consecutive_failures[provider.id]

        raw_hot_signal = len(boards_hit) >= 2 or best_rank <= 10
        if raw_hot_signal:
            self._consecutive_hot_hits[provider.id] = self._consecutive_hot_hits.get(provider.id, 0) + 1
        else:
            self._consecutive_hot_hits[provider.id] = 0
        hot_consec = self._consecutive_hot_hits[provider.id]

        hot_confirmed = len(boards_hit) >= 2 or hot_consec >= self.hot_confirm_cycles
        probe_confirmed = self.enable_standalone_probe_alerts and consec >= self.probe_failure_threshold

        results: list[NormalizedIncident] = []
        day_key = now.strftime("%Y%m%d")
        uid = f"{provider.id}:radar-{day_key}"

        if hot_confirmed or probe_confirmed:
            if len(boards_hit) >= 2 or (hot_confirmed and all_probes_failed) or consec >= self.probe_failure_threshold + 2:
                severity = Severity.CRITICAL
            else:
                severity = Severity.MAJOR

            evidence_parts: list[str] = []
            if hot_hits:
                board_desc = "；".join(
                    f"[{h.board} Top {h.rank}]《{h.title}》" + (f" (热度:{h.heat})" if h.heat else "")
                    for h in hot_hits[:4]
                )
                evidence_parts.append(f"实时多源舆情监测命中：{board_desc}")
            if probe_diags:
                evidence_parts.append(
                    f"核心业务网关拨测状态（连续异常轮次 {consec}）：" + " | ".join(probe_diags[:4])
                )

            title = (
                f"{provider.name} 疑似发生重大服务异常（{hot_hits[0].title}）"
                if hot_hits
                else f"{provider.name} 多核心网关端点持续不可用 (HTTP 5xx/连接超时)"
            )
            status_link = hot_hits[0].url if hot_hits else provider.portal_url

            results.append(
                NormalizedIncident(
                    incident_uid=uid,
                    provider_id=provider.id,
                    provider_name=provider.name,
                    category=provider.category,
                    severity=severity,
                    status=LifecycleStatus.INVESTIGATING,
                    raw_title=title,
                    raw_message="\n".join(evidence_parts),
                    raw_severity_label="MultiBoard_HotRadar" if hot_confirmed else f"SyntheticProbe_{consec}x",
                    affected_components=[provider.name],
                    affected_regions=["CN / Global"],
                    status_url=status_link,
                    portal_url=provider.portal_url,
                    started_at=now,
                    updated_at=now,
                    source_type="hot_radar" if hot_confirmed else "synthetic_probe",
                )
            )
        else:
            # If previously alerted radar/probe incident is now clear (0 hot hits and 0 probe failures)
            if not hot_hits and consec == 0:
                for open_uid in tracked_open_uids or set():
                    if ":radar-" in open_uid:
                        results.append(
                            NormalizedIncident(
                                incident_uid=open_uid,
                                provider_id=provider.id,
                                provider_name=provider.name,
                                category=provider.category,
                                severity=Severity.MAJOR,
                                status=LifecycleStatus.RESOLVED,
                                raw_title=f"{provider.name} 核心网关拨测与舆情热度已恢复正常",
                                raw_message="核心网关端点拨测均已恢复正常响应，且实时热搜异常词条已消退。",
                                raw_severity_label="resolved",
                                affected_components=[provider.name],
                                affected_regions=["CN / Global"],
                                status_url=provider.portal_url,
                                portal_url=provider.portal_url,
                                started_at=now,
                                updated_at=now,
                                resolved_at=now,
                                source_type="hot_radar",
                            )
                        )
        return results
