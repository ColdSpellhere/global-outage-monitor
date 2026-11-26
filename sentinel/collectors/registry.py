from __future__ import annotations

import logging

from sentinel.collectors.hot_radar_probe import HotRadarAndProbeEngine, HotTopicItem
from sentinel.collectors.rss_feed import collect_rss_feed
from sentinel.collectors.statuspage_v2 import collect_statuspage_v2
from sentinel.collectors.vendor_json import (
    collect_apple_status,
    collect_aws_health,
    collect_google_incidents,
    collect_m365_status,
    collect_meta_status,
    collect_slack_status,
)
from sentinel.models import NormalizedIncident, ProviderConfig
from sentinel.net import CanaryHealth, SplitHttpClient

logger = logging.getLogger("sentinel.collectors.registry")


async def collect_for_provider(
    provider: ProviderConfig,
    http: SplitHttpClient,
    radar_engine: HotRadarAndProbeEngine,
    canaries: CanaryHealth,
    hot_items: list[HotTopicItem],
    tracked_open_uids: set[str] | None = None,
) -> list[NormalizedIncident]:
    ctype = provider.collector
    incidents: list[NormalizedIncident] = []

    if ctype == "statuspage_v2":
        incidents = await collect_statuspage_v2(provider, http, tracked_open_uids)
    elif ctype == "aws_health":
        incidents = await collect_aws_health(provider, http, tracked_open_uids)
    elif ctype in ("gcp_json", "gworkspace_json"):
        incidents = await collect_google_incidents(provider, http, tracked_open_uids)
    elif ctype == "m365_json":
        incidents = await collect_m365_status(provider, http, tracked_open_uids)
    elif ctype == "apple_jsonp":
        incidents = await collect_apple_status(provider, http, tracked_open_uids)
    elif ctype == "slack_json":
        incidents = await collect_slack_status(provider, http, tracked_open_uids)
    elif ctype == "meta_json":
        incidents = await collect_meta_status(provider, http, tracked_open_uids)
    elif ctype == "rss":
        incidents = await collect_rss_feed(provider, http, tracked_open_uids)
    elif ctype == "probe_radar":
        incidents = await radar_engine.evaluate_provider(
            provider, http, canaries, hot_items, tracked_open_uids
        )
    else:
        raise ValueError(f"Unknown collector type '{ctype}' for provider {provider.id}")

    # Also allow hot-search cross-supplement for structured providers if official status page lags behind real-world crash!
    if ctype != "probe_radar" and provider.hot_aliases and not any(
        i.status.value != "resolved" and i.severity.rank >= 2 for i in incidents
    ):
        hot_hits = radar_engine.match_hot_outage_for_provider(provider, hot_items)
        boards = {h.board for h in hot_hits}
        best_rank = min((h.rank for h in hot_hits), default=999)
        if len(boards) >= 2 or best_rank <= 8:
            supp = await radar_engine.evaluate_provider(
                provider, http, canaries, hot_items, tracked_open_uids
            )
            incidents.extend(supp)

    return incidents
