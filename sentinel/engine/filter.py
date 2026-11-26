from __future__ import annotations

from sentinel.models import NormalizedIncident, ProviderConfig, Severity

GLOBAL_MAINTENANCE_PHRASES = (
    "scheduled maintenance",
    "planned maintenance",
    "routine maintenance",
    "undergoing maintenance",
    "计划维护",
    "例行维护",
    "计划内升级",
    "系统割接公告",
)

# Peripheral / non-core surface patterns (e.g. Office add-ins, browser extensions, niche non-core regions)
PERIPHERAL_SURFACE_PHRASES = (
    "add-in",
    "office add-in",
    "excel, word, and powerpoint",
    "browser extension",
    "chrome extension",
    "slack app integration",
    "scim provisioning delay",
    "audit log delay",
    "billing portal",
)

NICHE_ISOLATED_REGIONS = (
    "me-central-1",
    "me-south-1",
    "af-south-1",
    "il-central-1",
)


class SeverityFilterEngine:
    """Three-gate deterministic noise filter ensuring ONLY major/head incidents trigger alerts."""

    def should_accept(
        self,
        incident: NormalizedIncident,
        provider: ProviderConfig,
        already_tracked_open: bool = False,
    ) -> tuple[bool, str]:
        # Always allow lifecycle updates & resolutions for incidents we already alerted on!
        if already_tracked_open:
            return True, "tracked_open_lifecycle"

        title_low = incident.raw_title.lower()
        text_blob = f"{incident.raw_title} {incident.raw_message} {' '.join(incident.affected_components)}".lower()

        # Gate 1: Scheduled maintenance & explicit noise blacklist
        if any(phrase in text_blob for phrase in GLOBAL_MAINTENANCE_PHRASES):
            return False, "dropped:maintenance"

        # Gate 1b: Peripheral add-ins / plugins / isolated niche region tickets (unless CRITICAL global outage)
        if incident.severity != Severity.CRITICAL:
            if any(p in text_blob for p in PERIPHERAL_SURFACE_PHRASES):
                return False, "dropped:peripheral_addin_or_plugin"
            if any(r in title_low for r in NICHE_ISOLATED_REGIONS) and not any(
                core_r in title_low for core_r in ("us-east", "us-west", "eu-", "ap-northeast", "ap-southeast", "global")
            ):
                return False, "dropped:isolated_niche_region"

        if provider.ignore_keywords:
            matched_ignore = [kw for kw in provider.ignore_keywords if kw.lower() in text_blob]
            if matched_ignore:
                # Only allow override if Critical AND global/all-services outage
                is_global_catastrophe = (
                    incident.severity == Severity.CRITICAL
                    and any(w in text_blob for w in ("all services", "across github", "global outage", "全站", "全面中断"))
                )
                if not is_global_catastrophe:
                    return False, f"dropped:ignore_keyword({matched_ignore[0]})"

        # Gate 2: Minimum severity threshold (default MAJOR -> drops INFO and MINOR)
        min_sev = Severity(provider.min_severity.lower()) if provider.min_severity else Severity.MAJOR
        if incident.severity.rank < min_sev.rank:
            return False, f"dropped:below_min_severity({incident.severity.value}<{min_sev.value})"

        # Gate 3: Core capability check when provider specifies core_keywords (unless CRITICAL)
        if provider.core_keywords and incident.severity != Severity.CRITICAL:
            if not any(ck.lower() in text_blob for ck in provider.core_keywords):
                return False, "dropped:non_core_component"

        return True, "accepted"
