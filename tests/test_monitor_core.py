from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
import pytest

from sentinel.collectors.hot_radar_probe import HotRadarAndProbeEngine, HotTopicItem
from sentinel.collectors.statuspage_v2 import parse_statuspage_incident
from sentinel.engine.filter import SeverityFilterEngine
from sentinel.engine.state_machine import IncidentStateMachine
from sentinel.models import (
    AlertAction,
    LifecycleStatus,
    NormalizedIncident,
    ProviderConfig,
    Severity,
)
from sentinel.net import CanaryHealth, SplitHttpClient
from sentinel.sinks import EventDispatcher, format_incident_markdown


def test_github_critical_vs_minor_lfs_replay() -> None:
    gh_prov = ProviderConfig(
        id="github",
        name="GitHub",
        category="dev",
        collector="statuspage_v2",
        url="https://www.githubstatus.com/api/v2/summary.json",
        portal_url="https://www.githubstatus.com/",
    )
    filt = SeverityFilterEngine()

    critical_payload = {
        "id": "crit_1",
        "name": "Investigating degraded experiences across GitHub products",
        "impact": "critical",
        "status": "investigating",
        "created_at": "2026-11-25T15:55:19.609Z",
        "updated_at": "2026-11-25T15:55:19.609Z",
        "shortlink": "https://stspg.io/5qj9j0p5g4cr",
        "components": [{"name": "Git Operations", "status": "major_outage"}],
        "incident_updates": [{"status": "investigating", "body": "Degraded performance across GitHub services."}],
    }
    minor_payload = {
        "id": "minor_1",
        "name": "LFS degradation for some customers",
        "impact": "minor",
        "status": "investigating",
        "created_at": "2026-11-25T23:06:54.830Z",
        "updated_at": "2026-11-25T23:06:54.830Z",
        "components": [{"name": "Git LFS", "status": "degraded_performance"}],
        "incident_updates": [{"status": "investigating", "body": "Some Git LFS requests are slow."}],
    }

    assert filt.should_accept(parse_statuspage_incident(gh_prov, critical_payload), gh_prov)[0] is True
    assert filt.should_accept(parse_statuspage_incident(gh_prov, minor_payload), gh_prov)[0] is False


def test_peripheral_addin_and_niche_region_dropped() -> None:
    filt = SeverityFilterEngine()
    claude_prov = ProviderConfig(id="claude", name="Claude", category="ai", collector="statuspage_v2")
    mongo_prov = ProviderConfig(id="mongodb", name="MongoDB", category="dev", collector="statuspage_v2")

    addin_inc = NormalizedIncident(
        incident_uid="claude:addin1",
        provider_id="claude",
        provider_name="Claude",
        category="ai",
        severity=Severity.MAJOR,
        status=LifecycleStatus.IDENTIFIED,
        raw_title="Claude for Microsoft 365 add-in missing for some users",
        raw_message="Claude add-in disappears from Excel, Word, and PowerPoint on Mac.",
        raw_severity_label="major",
    )
    niche_inc = NormalizedIncident(
        incident_uid="mongodb:me1",
        provider_id="mongodb",
        provider_name="MongoDB",
        category="dev",
        severity=Severity.MAJOR,
        status=LifecycleStatus.MONITORING,
        raw_title="Impaired Cluster operations in AWS me-central-1 and AWS me-south-1",
        raw_message="Continuing to monitor.",
        raw_severity_label="major",
    )

    assert filt.should_accept(addin_inc, claude_prov)[0] is False
    assert filt.should_accept(niche_inc, mongo_prov)[0] is False


def test_hot_search_radar_filters_gossip() -> None:
    engine = HotRadarAndProbeEngine()
    wc_prov = ProviderConfig(id="wechat", name="微信", category="consumer", collector="probe_radar", hot_aliases=["微信"])
    dy_prov = ProviderConfig(id="douyin", name="抖音", category="consumer", collector="probe_radar", hot_aliases=["抖音"])

    boards = [
        HotTopicItem(board="百度热搜", rank=2, title="微信崩了 发不出消息", url="https://top.baidu.com"),
        HotTopicItem(board="头条热榜", rank=4, title="网友反馈微信无法登录", url="https://toutiao.com"),
        HotTopicItem(board="百度热搜", rank=6, title="某抖音网红人设崩了", url="https://top.baidu.com"),
    ]
    assert len(engine.match_hot_outage_for_provider(wc_prov, boards)) == 2
    assert len(engine.match_hot_outage_for_provider(dy_prov, boards)) == 0


@pytest.mark.asyncio
async def test_lifecycle_and_jsonl_sink(tmp_path: Path) -> None:
    db_file = tmp_path / "monitor.db"
    jsonl_file = tmp_path / "events.jsonl"
    t0 = datetime(2026, 11, 25, 15, 55, 0, tzinfo=timezone.utc)

    sm = IncidentStateMachine(db_file, progress_cooldown_minutes=20, major_dwell_minutes=0)
    inc = NormalizedIncident(
        incident_uid="github:live-1",
        provider_id="github",
        provider_name="GitHub",
        category="dev",
        severity=Severity.CRITICAL,
        status=LifecycleStatus.INVESTIGATING,
        raw_title="Degraded experiences across GitHub products",
        raw_message="Investigating degraded performance.",
        raw_severity_label="critical",
        status_url="https://stspg.io/5qj9j0p5g4cr",
        portal_url="https://www.githubstatus.com",
        started_at=t0,
        updated_at=t0,
    )
    dec1 = sm.evaluate_and_persist(inc, now=t0)
    assert dec1.action == AlertAction.OUTBREAK

    dispatcher = EventDispatcher(console_enabled=False, jsonl_path=str(jsonl_file))
    await dispatcher.emit(dec1)

    inc.status = LifecycleStatus.RESOLVED
    inc.raw_message = "Resolved."
    inc.updated_at = t0 + timedelta(minutes=78)
    inc.resolved_at = t0 + timedelta(minutes=78)
    dec2 = sm.evaluate_and_persist(inc, now=t0 + timedelta(minutes=78))
    assert dec2.action == AlertAction.RESOLVED
    assert dec2.duration_seconds == 78 * 60
    await dispatcher.emit(dec2)

    lines = [json.loads(ln) for ln in jsonl_file.read_text(encoding="utf-8").splitlines()]
    assert len(lines) == 2
    assert lines[0]["event_type"] == "outbreak"
    assert lines[1]["event_type"] == "resolved"
    title, _ = format_incident_markdown(dec2)
    assert "外部故障恢复同步" in title
    sm.close()


@pytest.mark.asyncio
async def test_canary_blackout_guard() -> None:
    engine = HotRadarAndProbeEngine(probe_failure_threshold=2)
    prov = ProviderConfig(
        id="tiktok",
        name="TikTok",
        category="consumer",
        collector="probe_radar",
        route="proxy",
        probe_urls=["http://127.0.0.1:9/p1", "http://127.0.0.1:9/p2"],
    )
    http = SplitHttpClient(overseas_proxy=None, timeout_seconds=1.0)
    await http.start()
    try:
        offline = CanaryHealth(domestic_ok=True, proxy_ok=False)
        for _ in range(3):
            assert await engine.evaluate_provider(prov, http, offline, hot_items=[]) == []
    finally:
        await http.close()


def test_rubric_v2_blocks_flyio_nrt_and_cloudflare_control_plane() -> None:
    filt = SeverityFilterEngine(alert_threshold=80)
    fly_prov = ProviderConfig(id="flyio", name="Fly.io", category="cloud", collector="statuspage_v2")
    cf_prov = ProviderConfig(id="cloudflare", name="Cloudflare", category="cloud", collector="statuspage_v2")

    fly_inc = NormalizedIncident(
        incident_uid="flyio:nrt1",
        provider_id="flyio",
        provider_name="Fly.io",
        category="cloud",
        severity=Severity.MAJOR,
        status=LifecycleStatus.INVESTIGATING,
        raw_title="NRT partial outage",
        raw_message="A subset of hosts in the NRT (Tokyo) region are currently unreachable.",
        raw_severity_label="major",
    )
    cf_inc = NormalizedIncident(
        incident_uid="cloudflare:dash1",
        provider_id="cloudflare",
        provider_name="Cloudflare",
        category="cloud",
        severity=Severity.MAJOR,
        status=LifecycleStatus.INVESTIGATING,
        raw_title="Cloudflare Dashboard and Cloudflare API service issues",
        raw_message="These issues do not affect the serving of cached files via the Cloudflare CDN or other security features at the Cloudflare Edge.",
        raw_severity_label="major",
        affected_components=["Dashboard", "API"],
    )

    assert filt.should_accept(fly_inc, fly_prov)[0] is False
    assert filt.should_accept(cf_inc, cf_prov)[0] is False
