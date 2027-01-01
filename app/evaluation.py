from __future__ import annotations

from datetime import datetime, timezone
from typing import Any


def _age_days(value: str | None, now: datetime) -> int | None:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return max(0, (now - parsed.astimezone(timezone.utc)).days)
    except (TypeError, ValueError):
        return None


def evaluate_repository_metadata(metadata: dict[str, Any], now: datetime | None = None) -> dict[str, Any]:
    """Produce transparent metadata-only maintenance signals, never a security verdict."""
    current = now or datetime.now(timezone.utc)
    factors: list[dict[str, Any]] = []
    score = 100

    archived = metadata.get("archived")
    disabled = metadata.get("disabled")
    if archived is True:
        score -= 45
        factors.append({"factor": "archived", "status": "negative", "impact": -45, "evidence": True})
    elif archived is False:
        factors.append({"factor": "archived", "status": "no_negative_signal", "impact": 0, "evidence": False})
    else:
        factors.append({"factor": "archived", "status": "unknown", "impact": None, "evidence": None})

    if disabled is True:
        score -= 35
        factors.append({"factor": "disabled", "status": "negative", "impact": -35, "evidence": True})
    elif disabled is False:
        factors.append({"factor": "disabled", "status": "no_negative_signal", "impact": 0, "evidence": False})
    else:
        factors.append({"factor": "disabled", "status": "unknown", "impact": None, "evidence": None})

    pushed_age = _age_days(metadata.get("pushed_at"), current)
    if pushed_age is None:
        factors.append({"factor": "last_push", "status": "unknown", "impact": None, "age_days": None})
    else:
        impact = -35 if pushed_age > 730 else -20 if pushed_age > 365 else -8 if pushed_age > 180 else 0
        score += impact
        factors.append({
            "factor": "last_push",
            "status": "stale" if impact < 0 else "recent_or_current",
            "impact": impact,
            "age_days": pushed_age,
        })

    license_id = metadata.get("license_spdx_id")
    factors.append({
        "factor": "license_metadata",
        "status": "declared" if license_id else "unknown_or_missing",
        "impact": None,
        "evidence": license_id,
    })

    score = max(0, min(100, score))
    return {
        "assessment_type": "metadata_maintenance_screen",
        "score": score,
        "band": "strong_metadata_signals" if score >= 80 else "mixed_metadata_signals" if score >= 55 else "weak_metadata_signals",
        "factors": factors,
        "generated_at": current.isoformat(),
        "limitations": [
            "This is a heuristic metadata screen, not a quality, security, license-compliance, or installability verdict.",
            "Missing metadata is unknown, not proof of a defect.",
            "Popularity metrics are intentionally excluded from the score.",
            "A human review and isolated installation test are still required.",
        ],
        "recommendation": "continue_review_not_approval",
    }
