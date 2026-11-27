from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
import yaml

from sentinel.config_loader import ROOT_DIR
from sentinel.models import AlertAction, DispatchDecision


@dataclass
class DependencyContext:
    provider_id: str
    upstream_providers: list[tuple[str, str, str]] = field(default_factory=list)   # (up_id, up_name, relation)
    known_dependents: list[tuple[str, str]] = field(default_factory=list)          # (dep_id, relation)
    shared_primitives: list[str] = field(default_factory=list)
    active_upstream_root: str | None = None
    correlated_downstream_names: list[str] = field(default_factory=list)


class DependencyGraphCorrelator:
    """Maintains upstream->downstream dependency topology to:
    1. Merge simultaneous multi-provider alerts into a single root-cause incident cluster;
    2. Supply exact dependency subgraphs to the AI impact analyzer so it explains cascade pathways
       instead of paraphrasing official text.
    """

    def __init__(
        self,
        graph_path: Path | None = None,
        correlation_window_minutes: int = 30,
    ) -> None:
        self.graph_path = graph_path or (ROOT_DIR / "config" / "dependency_graph.yaml")
        self.window = timedelta(minutes=max(5, correlation_window_minutes))
        self.upstream_meta: dict[str, dict] = {}
        self.downstream_to_upstreams: dict[str, list[tuple[str, str, str]]] = {}
        self._active_upstreams: dict[str, tuple[datetime, str]] = {}  # up_id -> (alerted_at, title)
        self._load_graph()

    def _load_graph(self) -> None:
        if not self.graph_path.exists():
            return
        raw = yaml.safe_load(self.graph_path.read_text(encoding="utf-8")) or {}
        for up_id, info in (raw.get("upstreams") or {}).items():
            up_name = str(info.get("name") or up_id)
            primitives = [str(p) for p in (info.get("critical_shared_primitives") or [])]
            deps: list[tuple[str, str]] = []
            for d in info.get("dependents") or []:
                dep_id = str(d["id"])
                rel = str(d.get("relation") or "")
                deps.append((dep_id, rel))
                self.downstream_to_upstreams.setdefault(dep_id, []).append((up_id, up_name, rel))
            self.upstream_meta[up_id] = {
                "name": up_name,
                "primitives": primitives,
                "dependents": deps,
            }

    def get_context(self, provider_id: str) -> DependencyContext:
        pid = provider_id.lower()
        up_info = self.upstream_meta.get(pid)
        known_deps = list(up_info["dependents"]) if up_info else []
        primitives = list(up_info["primitives"]) if up_info else []
        ups = list(self.downstream_to_upstreams.get(pid, []))
        return DependencyContext(
            provider_id=pid,
            upstream_providers=ups,
            known_dependents=known_deps,
            shared_primitives=primitives,
        )

    def correlate_cycle_decisions(
        self,
        decisions: list[DispatchDecision],
        open_alerted_provider_ids: set[str] | None = None,
        now: datetime | None = None,
    ) -> list[tuple[DispatchDecision, DependencyContext]]:
        """Merges concurrent outbreak alerts caused by the same upstream infrastructure failure.
        - If an upstream root (e.g. AWS / Cloudflare / Azure) breaks out in the same cycle as 1+ dependents,
          suppresses standalone outbreak spam for the dependents and folds their names into the root incident's context!
        - If an upstream root is ALREADY open within the correlation window, annotates or folds newly failing dependents.
        """
        cur_now = now or datetime.now(timezone.utc)
        # Expire old upstream entries outside window
        self._active_upstreams = {
            uid: (ts, title)
            for uid, (ts, title) in self._active_upstreams.items()
            if cur_now - ts <= self.window
        }

        outbreak_by_pid: dict[str, DispatchDecision] = {
            d.incident.provider_id: d
            for d in decisions
            if d.action in (AlertAction.OUTBREAK, AlertAction.ESCALATED)
        }

        # Record any upstream roots breaking out in this cycle
        for pid, dec in outbreak_by_pid.items():
            if pid in self.upstream_meta:
                self._active_upstreams[pid] = (cur_now, dec.incident.raw_title)

        open_roots = set(self._active_upstreams.keys()) | (
            (open_alerted_provider_ids or set()) & set(self.upstream_meta.keys())
        )

        suppressed_dependents: set[str] = set()
        folded_into_root: dict[str, list[str]] = {}

        for pid, dec in outbreak_by_pid.items():
            if pid in self.upstream_meta:
                continue
            for up_id, up_name, _ in self.downstream_to_upstreams.get(pid, []):
                if up_id in outbreak_by_pid:
                    # Upstream root is alerting in THIS exact cycle -> fold dependent into root!
                    suppressed_dependents.add(dec.incident.incident_uid)
                    folded_into_root.setdefault(up_id, []).append(dec.incident.provider_name)
                    break

        # What if >=2 downstream dependents of the SAME upstream break out simultaneously while upstream hasn't posted yet?
        shared_up_candidates: dict[str, list[DispatchDecision]] = {}
        for pid, dec in outbreak_by_pid.items():
            if dec.incident.incident_uid in suppressed_dependents:
                continue
            for up_id, _, _ in self.downstream_to_upstreams.get(pid, []):
                shared_up_candidates.setdefault(up_id, []).append(dec)

        for up_id, dep_decs in shared_up_candidates.items():
            if len(dep_decs) >= 2 and up_id not in outbreak_by_pid:
                # Merge secondary dependents into the primary dependent alert so we don't spam N separate messages!
                primary = dep_decs[0]
                others = dep_decs[1:]
                for o in others:
                    suppressed_dependents.add(o.incident.incident_uid)
                folded_into_root[primary.incident.provider_id] = [o.incident.provider_name for o in others]

        final_output: list[tuple[DispatchDecision, DependencyContext]] = []
        for dec in decisions:
            if dec.incident.incident_uid in suppressed_dependents:
                continue
            pid = dec.incident.provider_id
            ctx = self.get_context(pid)
            if pid in folded_into_root:
                ctx.correlated_downstream_names = folded_into_root[pid]
                # Also append correlated names onto extra_meta for deterministic bulletin rendering
                dec.incident.extra_meta["correlated_services"] = folded_into_root[pid]
            for up_id, up_name, _ in ctx.upstream_providers:
                if up_id in open_roots:
                    ctx.active_upstream_root = up_name
                    dec.incident.extra_meta["active_upstream_root"] = up_name
                    break
            final_output.append((dec, ctx))

        return final_output
