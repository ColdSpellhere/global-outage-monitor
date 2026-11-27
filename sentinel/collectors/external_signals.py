from __future__ import annotations

import asyncio
import logging
import os
import time
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlparse

import httpx

from sentinel.net import SplitHttpClient

logger = logging.getLogger("sentinel.collectors.external_signals")

PROVIDER_ASN_MAP: dict[str, int] = {
    "aws": 16509,
    "cloudflare": 13335,
    "azure": 8075,
    "m365": 8075,
    "github": 36459,
    "gcp": 15169,
    "gworkspace": 15169,
    "gemini": 15169,
    "youtube": 15169,
    "fastly": 54113,
    "meta": 32934,
    "apple": 714,
    "digitalocean": 14061,
    "linode": 63949,
    "aliyun": 37963,
    "tencentcloud": 45090,
    "wechat": 45090,
    "wecom": 45090,
    "huaweicloud": 55990,
}

DEFAULT_GLOBALPING_COUNTRIES = ["US", "DE", "SG", "JP", "GB"]


@dataclass
class VantageProbeSample:
    country: str
    asn: int
    network: str
    status_code: int | None
    failed: bool
    raw_status: str


@dataclass
class ExternalSignalEvidence:
    """Strictly auxiliary external corroboration data. NEVER triggers standalone alerts."""

    globalping_checked: bool = False
    globalping_corroborated: bool = False
    failing_countries: list[str] = field(default_factory=list)
    failing_asns: list[int] = field(default_factory=list)
    vantage_samples: list[VantageProbeSample] = field(default_factory=list)

    ioda_status: str = "not_checked"  # "corroborated" | "clear" | "unreachable" | "no_asn_mapping"
    ioda_events_count: int = 0

    cf_radar_status: str = "not_checked"  # "corroborated" | "clear" | "unconfigured_token" | "error"
    cf_radar_matches: list[str] = field(default_factory=list)

    def to_summary_text(self) -> str:
        parts: list[str] = []
        if self.globalping_checked:
            if self.globalping_corroborated:
                parts.append(
                    f"Globalping 多国独立节点投票确认异常（失败国家={','.join(self.failing_countries)}，"
                    f"独立ASN数={len(self.failing_asns)}）"
                )
            else:
                ok_cnt = sum(1 for s in self.vantage_samples if not s.failed)
                parts.append(
                    f"Globalping 多点探测：{ok_cnt}/{len(self.vantage_samples)} 个海外独立节点可达（未见全球网络层断联）"
                )
        if self.ioda_status == "corroborated":
            parts.append(f"CAIDA IODA 观测到对应自治域 BGP/主动探测异常事件 ({self.ioda_events_count} 起)")
        if self.cf_radar_status == "corroborated" and self.cf_radar_matches:
            parts.append(f"Cloudflare Radar 记录到关联流量/中断注解：{', '.join(self.cf_radar_matches[:2])}")
        return "；".join(parts)


class ExternalSignalVerifier:
    """Queries Globalping (multi-country/multi-ASN quorum), CAIDA IODA, and Cloudflare Radar.
    Zero reliance on local machine probing; strictly used as auxiliary evidence on candidate incidents.
    """

    GLOBALPING_URL = "https://api.globalping.io/v1/measurements"
    IODA_URL = "https://api.ioda.inetintel.cc.gatech.edu/v2/outages/events"
    CF_RADAR_URL = "https://api.cloudflare.com/client/v4/radar/annotations/outages"

    def __init__(
        self,
        cloudflare_radar_token: str = "",
        globalping_token: str = "",
        min_failing_countries: int = 3,
        min_failing_asns: int = 3,
    ) -> None:
        self.cf_token = (cloudflare_radar_token or os.environ.get("CLOUDFLARE_RADAR_TOKEN", "")).strip()
        self.gp_token = (globalping_token or os.environ.get("GLOBALPING_TOKEN", "")).strip()
        self.min_countries = max(3, min_failing_countries)
        self.min_asns = max(3, min_failing_asns)

    async def verify_globalping_http(
        self,
        target_url: str,
        http: SplitHttpClient,
        countries: list[str] | None = None,
    ) -> ExternalSignalEvidence:
        ev = ExternalSignalEvidence(globalping_checked=True)
        parsed = urlparse(target_url)
        host = parsed.hostname or target_url
        path = parsed.path or "/"
        proto = "HTTPS" if parsed.scheme.lower() != "http" else "HTTP"
        locs = [{"country": c} for c in (countries or DEFAULT_GLOBALPING_COUNTRIES)]

        headers: dict[str, str] = {"User-Agent": "OutageSentinel-ExternalVerifier/2.0"}
        if self.gp_token:
            headers["Authorization"] = f"Bearer {self.gp_token}"

        payload = {
            "type": "http",
            "target": host,
            "locations": locs,
            "measurementOptions": {
                "protocol": proto,
                "request": {"method": "HEAD", "path": path},
            },
        }

        client = http.client_for("proxy")
        try:
            resp = await client.post(self.GLOBALPING_URL, json=payload, headers=headers, timeout=10.0)
            if resp.status_code not in (200, 201, 202):
                logger.debug("Globalping POST HTTP %s: %s", resp.status_code, resp.text[:150])
                ev.globalping_checked = False
                return ev
            m_id = resp.json().get("id")
            if not m_id:
                ev.globalping_checked = False
                return ev

            poll_url = f"{self.GLOBALPING_URL}/{m_id}"
            data: dict[str, Any] = {}
            for _ in range(4):
                await asyncio.sleep(1.1)
                pr = await client.get(poll_url, headers=headers, timeout=8.0)
                if pr.status_code == 200:
                    data = pr.json()
                    if data.get("status") in ("finished", "partially-finished"):
                        break

            fail_countries: set[str] = set()
            fail_asns: set[int] = set()
            for item in data.get("results") or []:
                probe = item.get("probe") or {}
                res_obj = item.get("result") or {}
                country = str(probe.get("country") or "??")
                asn = int(probe.get("asn") or 0)
                net_name = str(probe.get("network") or "")
                raw_st = str(res_obj.get("status") or "")
                code = res_obj.get("statusCode")
                code_int = int(code) if isinstance(code, int) else None
                # Hard failure = transport failure or HTTP 5xx (401/403/404/405/429 means edge/gateway is reachable)
                is_fail = (raw_st != "finished") or (code_int is not None and code_int >= 500) or (code_int is None)
                ev.vantage_samples.append(
                    VantageProbeSample(
                        country=country,
                        asn=asn,
                        network=net_name,
                        status_code=code_int,
                        failed=is_fail,
                        raw_status=raw_st,
                    )
                )
                if is_fail:
                    fail_countries.add(country)
                    if asn > 0:
                        fail_asns.add(asn)

            ev.failing_countries = sorted(fail_countries)
            ev.failing_asns = sorted(fail_asns)
            ev.globalping_corroborated = (
                len(fail_countries) >= self.min_countries and len(fail_asns) >= self.min_asns
            )
            return ev
        except Exception as exc:
            logger.debug("Globalping verification error for %s: %s", host, exc)
            ev.globalping_checked = False
            return ev

    async def check_ioda_asn(
        self,
        provider_id: str,
        http: SplitHttpClient,
        lookback_seconds: int = 3600,
    ) -> tuple[str, int]:
        asn = PROVIDER_ASN_MAP.get(provider_id.lower())
        if not asn:
            return "no_asn_mapping", 0

        now_ts = int(time.time())
        url = (
            f"{self.IODA_URL}?entityType=asn&entityCode={asn}"
            f"&from={now_ts - lookback_seconds}&until={now_ts}&limit=5"
        )
        try:
            res = await http.fetch(url, route="proxy", use_conditional_cache=False, retries=0, timeout_override=8.0)
            if res.status_code != 200:
                return "unreachable", 0
            import json
            body = json.loads(res.text())
            events = body if isinstance(body, list) else (body.get("data") or {}).get("events") or []
            if events:
                return "corroborated", len(events)
            return "clear", 0
        except Exception:
            return "unreachable", 0

    async def check_cloudflare_radar(
        self,
        provider_id: str,
        http: SplitHttpClient,
    ) -> tuple[str, list[str]]:
        if not self.cf_token:
            return "unconfigured_token", []

        asn = PROVIDER_ASN_MAP.get(provider_id.lower())
        url = f"{self.CF_RADAR_URL}?dateRange=1d&limit=10&format=json"
        if asn:
            url += f"&asn={asn}"

        client = http.client_for("proxy")
        try:
            resp = await client.get(
                url,
                headers={"Authorization": f"Bearer {self.cf_token}"},
                timeout=8.0,
            )
            if resp.status_code != 200:
                return "error", []
            anns = (resp.json().get("result") or {}).get("annotations") or []
            active_descs = [
                str(a.get("description") or a.get("scope") or f"ASN-{asn} outage")
                for a in anns
                if not a.get("endDate")
            ]
            if active_descs:
                return "corroborated", active_descs
            return "clear", []
        except Exception:
            return "error", []

    async def enrich_incident(
        self,
        provider_id: str,
        target_url: str,
        http: SplitHttpClient,
    ) -> ExternalSignalEvidence:
        gp_task = self.verify_globalping_http(target_url, http) if target_url else None
        ioda_task = self.check_ioda_asn(provider_id, http)
        cf_task = self.check_cloudflare_radar(provider_id, http)

        if gp_task:
            ev, (ioda_st, ioda_cnt), (cf_st, cf_m) = await asyncio.gather(gp_task, ioda_task, cf_task)
        else:
            ev = ExternalSignalEvidence(globalping_checked=False)
            (ioda_st, ioda_cnt), (cf_st, cf_m) = await asyncio.gather(ioda_task, cf_task)

        ev.ioda_status = ioda_st
        ev.ioda_events_count = ioda_cnt
        ev.cf_radar_status = cf_st
        ev.cf_radar_matches = cf_m
        return ev
