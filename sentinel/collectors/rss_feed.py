from __future__ import annotations

import hashlib
import re
from datetime import datetime, timedelta, timezone
import feedparser

from sentinel.collectors.utils import (
    infer_severity_from_text,
    map_status_string,
    parse_any_datetime,
    strip_html,
)
from sentinel.models import LifecycleStatus, NormalizedIncident, ProviderConfig, Severity
from sentinel.net import SplitHttpClient

_STATUS_PREFIX_RE = re.compile(
    r"(?:status\s*[:：]\s*|^\s*)(investigating|identified|monitoring|resolved|completed|in progress|mitigated|恢复|已解决|调查中)",
    re.IGNORECASE | re.MULTILINE,
)


async def collect_rss_feed(
    provider: ProviderConfig,
    http: SplitHttpClient,
    tracked_open_uids: set[str] | None = None,
) -> list[NormalizedIncident]:
    res = await http.fetch(provider.url, route=provider.route)
    if res.status_code != 200:
        raise RuntimeError(f"RSS HTTP {res.status_code} from {provider.url}")

    parsed = feedparser.parse(res.text())
    cutoff = datetime.now(timezone.utc) - timedelta(days=5)
    results: list[NormalizedIncident] = []

    for entry in (parsed.entries or [])[:25]:
        raw_guid = str(entry.get("id") or entry.get("guid") or entry.get("link") or entry.get("title") or "")
        if not raw_guid:
            continue
        short_hash = hashlib.sha1(raw_guid.encode("utf-8")).hexdigest()[:14]
        uid = f"{provider.id}:{short_hash}"

        pub_dt = parse_any_datetime(entry.get("published") or entry.get("updated"))
        upd_dt = parse_any_datetime(entry.get("updated") or entry.get("published"))
        if upd_dt < cutoff and uid not in (tracked_open_uids or set()):
            continue

        title = strip_html(str(entry.get("title") or "Service Incident"))
        raw_desc = ""
        if entry.get("content"):
            raw_desc = str(entry["content"][0].get("value", ""))
        if not raw_desc:
            raw_desc = str(entry.get("summary") or entry.get("description") or "")
        body = strip_html(raw_desc)

        combined_lower = f"{title} {body}".lower()
        if any(k in combined_lower for k in ("scheduled maintenance", "planned maintenance", "计划维护", "例行维护")):
            continue

        m = _STATUS_PREFIX_RE.search(body) or _STATUS_PREFIX_RE.search(title)
        if m:
            lc_status = map_status_string(m.group(1))
        else:
            lc_status = map_status_string(body[:180] or title)

        severity = infer_severity_from_text(title, body, default=Severity.MINOR)
        # If core_keywords specified (e.g. OpenAI), boost if core matched and not ignored
        if provider.core_keywords and severity == Severity.MINOR:
            if any(ck in combined_lower for ck in provider.core_keywords):
                severity = Severity.MAJOR

        link = str(entry.get("link") or provider.portal_url).strip()
        # Clean double slash in status.openai.com//incidents/...
        link = re.sub(r"(?<!:)//+", "/", link)

        results.append(
            NormalizedIncident(
                incident_uid=uid,
                provider_id=provider.id,
                provider_name=provider.name,
                category=provider.category,
                severity=severity,
                status=lc_status,
                raw_title=title,
                raw_message=body[:900] if body else title,
                raw_severity_label=f"rss_{severity.value}",
                affected_components=[provider.name],
                affected_regions=["Global"],
                status_url=link or provider.portal_url,
                portal_url=provider.portal_url,
                started_at=pub_dt,
                updated_at=upd_dt,
                resolved_at=upd_dt if lc_status == LifecycleStatus.RESOLVED else None,
                source_type="official_rss",
            )
        )
    return results
