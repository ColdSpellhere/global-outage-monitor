from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any


class Severity(str, Enum):
    INFO = "info"
    MINOR = "minor"
    MAJOR = "major"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return {
            Severity.INFO: 0,
            Severity.MINOR: 1,
            Severity.MAJOR: 2,
            Severity.CRITICAL: 3,
        }[self]

    @property
    def label_zh(self) -> str:
        if self == Severity.CRITICAL:
            return "严重服务中断"
        if self == Severity.MAJOR:
            return "重大服务降级"
        return "局部服务异常"


class LifecycleStatus(str, Enum):
    INVESTIGATING = "investigating"
    IDENTIFIED = "identified"
    MONITORING = "monitoring"
    RESOLVED = "resolved"

    @property
    def zh_label(self) -> str:
        return {
            LifecycleStatus.INVESTIGATING: "Investigating（排查定位中）",
            LifecycleStatus.IDENTIFIED: "Identified（根因已定位）",
            LifecycleStatus.MONITORING: "Monitoring（修复观察中）",
            LifecycleStatus.RESOLVED: "Resolved（服务已恢复）",
        }[self]


class AlertAction(str, Enum):
    NONE = "none"
    OUTBREAK = "outbreak"
    ESCALATED = "escalated"
    PROGRESS = "progress"
    RESOLVED = "resolved"


@dataclass
class ProviderConfig:
    id: str
    name: str
    category: str  # cloud | ai | dev | saas | consumer
    collector: str
    route: str = "proxy"  # proxy | direct
    enabled: bool = True
    url: str = ""
    secondary_url: str = ""
    portal_url: str = ""
    probe_urls: list[str] = field(default_factory=list)
    hot_aliases: list[str] = field(default_factory=list)
    core_keywords: list[str] = field(default_factory=list)
    ignore_keywords: list[str] = field(default_factory=list)
    min_severity: str = "major"


@dataclass
class NormalizedIncident:
    incident_uid: str
    provider_id: str
    provider_name: str
    category: str
    severity: Severity
    status: LifecycleStatus
    raw_title: str
    raw_message: str
    raw_severity_label: str
    affected_components: list[str] = field(default_factory=list)
    affected_regions: list[str] = field(default_factory=list)
    status_url: str = ""
    portal_url: str = ""
    started_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    updated_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    resolved_at: datetime | None = None
    source_type: str = "official_api"
    extra_meta: dict[str, Any] = field(default_factory=dict)

    def ensure_utc(self) -> None:
        if self.started_at.tzinfo is None:
            self.started_at = self.started_at.replace(tzinfo=timezone.utc)
        if self.updated_at.tzinfo is None:
            self.updated_at = self.updated_at.replace(tzinfo=timezone.utc)
        if self.resolved_at is not None and self.resolved_at.tzinfo is None:
            self.resolved_at = self.resolved_at.replace(tzinfo=timezone.utc)

    def to_dict(self) -> dict[str, Any]:
        return {
            "incident_uid": self.incident_uid,
            "provider_id": self.provider_id,
            "provider_name": self.provider_name,
            "category": self.category,
            "severity": self.severity.value,
            "status": self.status.value,
            "raw_title": self.raw_title,
            "raw_message": self.raw_message,
            "raw_severity_label": self.raw_severity_label,
            "affected_components": self.affected_components,
            "affected_regions": self.affected_regions,
            "status_url": self.status_url,
            "portal_url": self.portal_url,
            "started_at": self.started_at.isoformat(),
            "updated_at": self.updated_at.isoformat(),
            "resolved_at": self.resolved_at.isoformat() if self.resolved_at else None,
            "source_type": self.source_type,
        }


@dataclass
class DispatchDecision:
    action: AlertAction
    incident: NormalizedIncident
    previous_status: LifecycleStatus | None = None
    previous_severity: Severity | None = None
    duration_seconds: int | None = None
