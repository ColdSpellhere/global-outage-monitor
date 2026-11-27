from __future__ import annotations

import asyncio
import json
import logging
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from sentinel.collectors.external_signals import ExternalSignalVerifier
from sentinel.collectors.hot_radar_probe import HotRadarAndProbeEngine
from sentinel.collectors.registry import collect_for_provider
from sentinel.config_loader import ROOT_DIR, AppConfig
from sentinel.engine.correlator import DependencyGraphCorrelator
from sentinel.engine.filter import SeverityFilterEngine
from sentinel.engine.state_machine import IncidentStateMachine
from sentinel.models import (
    AlertAction,
    DispatchDecision,
    NormalizedIncident,
    ProviderConfig,
)
from sentinel.net import CanaryHealth, SplitHttpClient
from sentinel.sinks import EventDispatcher

logger = logging.getLogger("sentinel.runner")


@dataclass
class ProviderScanOutcome:
    provider: ProviderConfig
    ok: bool
    elapsed_ms: int
    incidents: list[NormalizedIncident] = field(default_factory=list)
    error: str = ""


@dataclass
class CycleReport:
    total_providers: int
    succeeded_providers: int
    failed_providers: int
    hot_topics_scanned: int
    canary_health: CanaryHealth
    raw_incidents_found: int
    filtered_noise_count: int
    decisions: list[DispatchDecision]
    outcomes: list[ProviderScanOutcome]
    elapsed_seconds: float


class MonitorCoordinator:
    """Pure deterministic 24/7 concurrent multi-source outage monitor coordinator."""

    def __init__(
        self,
        app_config: AppConfig,
        providers: list[ProviderConfig],
        state_machine: IncidentStateMachine,
    ) -> None:
        self.cfg = app_config
        self.providers = providers
        self.state = state_machine
        self.http = SplitHttpClient(
            overseas_proxy=app_config.overseas_proxy,
            timeout_seconds=app_config.request_timeout_seconds,
        )
        self.radar = HotRadarAndProbeEngine(
            probe_failure_threshold=app_config.probe_failure_threshold,
            enable_standalone_probe_alerts=app_config.enable_standalone_probe_alerts,
        )
        self.filter_engine = SeverityFilterEngine(alert_threshold=app_config.alert_rubric_threshold)
        self.correlator = DependencyGraphCorrelator(ROOT_DIR / "config" / "dependency_graph.yaml")
        self.external_verifier = ExternalSignalVerifier()
        self.dispatcher = EventDispatcher(
            console_enabled=app_config.console_enabled,
            console_format=app_config.console_format,
            jsonl_path=app_config.jsonl_path,
            webhook_url=app_config.webhook_url,
            webhook_timeout_seconds=app_config.webhook_timeout_seconds,
        )

    async def start(self) -> None:
        await self.http.start()

    async def close(self) -> None:
        await self.http.close()

    async def run_cycle(self, dry_run: bool = False) -> CycleReport:
        t0 = time.perf_counter()
        await self.start()

        is_first_bootstrap = self.cfg.bootstrap_active_only and not self.state.is_bootstrapped()

        canaries, hot_items = await asyncio.gather(
            self.http.check_canaries(),
            self.radar.fetch_all_hot_boards(self.http),
        )

        sem = asyncio.Semaphore(self.cfg.max_concurrency)

        async def _scan_one(prov: ProviderConfig) -> ProviderScanOutcome:
            async with sem:
                p_t0 = time.perf_counter()
                tracked_uids = self.state.get_open_alerted_uids(prov.id)
                try:
                    incs = await collect_for_provider(
                        prov, self.http, self.radar, canaries, hot_items, tracked_uids
                    )
                    ms = int((time.perf_counter() - p_t0) * 1000)
                    return ProviderScanOutcome(provider=prov, ok=True, elapsed_ms=ms, incidents=incs)
                except Exception as exc:
                    ms = int((time.perf_counter() - p_t0) * 1000)
                    logger.warning("Provider %s (%s) scan error: %s", prov.id, prov.name, exc)
                    return ProviderScanOutcome(provider=prov, ok=False, elapsed_ms=ms, error=str(exc))

        outcomes = list(await asyncio.gather(*[_scan_one(p) for p in self.providers]))

        raw_count = 0
        filtered_count = 0
        decisions: list[DispatchDecision] = []
        accepted_candidates: list[tuple[ProviderConfig, NormalizedIncident]] = []

        for out in outcomes:
            if not out.ok:
                continue
            tracked_open = self.state.get_open_alerted_uids(out.provider.id)
            for inc in out.incidents:
                raw_count += 1
                already_open = inc.incident_uid in tracked_open
                accepted, reason = self.filter_engine.should_accept(
                    inc, out.provider, already_tracked_open=already_open
                )
                if not accepted:
                    filtered_count += 1
                    logger.debug("Filtered %s (%s): %s", inc.incident_uid, inc.raw_title, reason)
                    continue
                accepted_candidates.append((out.provider, inc))

        # Correlate co-occurring upstream/downstream alerts into root-cause events
        provider_by_uid = {inc.incident_uid: prov for prov, inc in accepted_candidates}
        correlated_incs = self.correlator.correlate_incidents([inc for _, inc in accepted_candidates])

        for inc in correlated_incs:
            if dry_run:
                if inc.status.value != "resolved":
                    decisions.append(DispatchDecision(action=AlertAction.OUTBREAK, incident=inc))
                continue

            decision = self.state.evaluate_and_persist(inc, is_bootstrap=is_first_bootstrap)
            if decision.action != AlertAction.NONE:
                if decision.action == AlertAction.OUTBREAK:
                    prov = provider_by_uid.get(inc.incident_uid)
                    try:
                        ext = await self.external_verifier.verify_incident(inc, prov, self.http)
                        if ext.summary_zh:
                            inc.extra_meta["external_signals"] = ext.summary_zh
                            inc.extra_meta["external_quorum_met"] = ext.globalping_quorum_met
                    except Exception as exc:
                        logger.debug("External verification skipped for %s: %s", inc.provider_id, exc)

                decisions.append(decision)
                if self.cfg.shadow_mode:
                    self._record_shadow_audit(decision)
                else:
                    await self.dispatcher.emit(decision, http=self.http)

        if is_first_bootstrap and not dry_run:
            self.state.mark_bootstrapped()

        elapsed = time.perf_counter() - t0
        ok_cnt = sum(1 for o in outcomes if o.ok)
        return CycleReport(
            total_providers=len(outcomes),
            succeeded_providers=ok_cnt,
            failed_providers=len(outcomes) - ok_cnt,
            hot_topics_scanned=len(hot_items),
            canary_health=canaries,
            raw_incidents_found=raw_count,
            filtered_noise_count=filtered_count,
            decisions=decisions,
            outcomes=outcomes,
            elapsed_seconds=elapsed,
        )

    def _record_shadow_audit(self, decision: DispatchDecision) -> None:
        audit_path = Path(self.cfg.shadow_audit_path)
        if not audit_path.is_absolute():
            audit_path = ROOT_DIR / audit_path
        audit_path.parent.mkdir(parents=True, exist_ok=True)
        record = {
            "logged_at": datetime.now(timezone.utc).isoformat(),
            "action": decision.action.value,
            "incident_uid": decision.incident.incident_uid,
            "provider_id": decision.incident.provider_id,
            "provider_name": decision.incident.provider_name,
            "severity": decision.incident.severity.value,
            "status": decision.incident.status.value,
            "title": decision.incident.raw_title,
            "extra_meta": decision.incident.extra_meta,
        }
        with audit_path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(record, ensure_ascii=False) + "\n")
