from __future__ import annotations

from sentinel.engine.rubric import OutageRubricEvaluator, RubricScore
from sentinel.models import NormalizedIncident, ProviderConfig


class SeverityFilterEngine:
    """Multi-dimensional rubric gate replacing naive reliance on vendor-supplied severity strings."""

    def __init__(self, alert_threshold: int = 75) -> None:
        self.rubric = OutageRubricEvaluator(alert_threshold=alert_threshold)

    def evaluate_score(
        self,
        incident: NormalizedIncident,
        provider: ProviderConfig | None = None,
    ) -> RubricScore:
        return self.rubric.evaluate(incident, provider)

    def should_accept(
        self,
        incident: NormalizedIncident,
        provider: ProviderConfig,
        already_tracked_open: bool = False,
    ) -> tuple[bool, str]:
        if already_tracked_open:
            return True, "tracked_open_lifecycle"

        score = self.rubric.evaluate(incident, provider)
        incident.extra_meta["rubric_score"] = score.total
        incident.extra_meta["rubric_summary"] = score.summary_line()

        if not score.should_alert:
            return False, f"dropped:{score.summary_line()}"
        return True, f"accepted:{score.summary_line()}"
