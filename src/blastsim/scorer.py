"""Deterministic 0-100 Blast-Radius Risk Scorer & Safe-Patch Recommender."""

from __future__ import annotations

from typing import Any, Dict, Iterable, List

from .cloudtrail import match_runtime_callers
from .models import ImpactFinding, PlannedChange, SimulationReport


def score_to_severity(score: int) -> str:
    if score >= 80:
        return "CRITICAL"
    if score >= 60:
        return "HIGH"
    if score >= 35:
        return "MEDIUM"
    if score >= 15:
        return "LOW"
    return "SAFE"


def evaluate_change(
    change: PlannedChange,
    records: Iterable[Dict[str, Any]],
    target_account: str = "",
) -> ImpactFinding:
    """Compute a transparent 0-100 blast-radius score for a single PlannedChange."""
    callers, matched_items = match_runtime_callers(change, records, target_account=target_account)
    total_calls = sum(c.call_count for c in callers)
    cross_accounts = {c.account_id for c in callers if c.is_cross_account}
    cross_count = len(cross_accounts)
    has_tier1 = any("Tier-1" in c.estimated_tier for c in callers)

    if change.change_kind == "sg_ingress_removed":
        candidates = change.removed_cidrs
    else:
        candidates = change.removed_actions

    unsafe_removals = sorted(matched_items)
    safe_removals = sorted(set(candidates) - matched_items)

    rationale: List[str] = []
    score = 0

    if not callers:
        if change.change_kind == "resource_deleted":
            score = 25
            rationale.append("Destructive resource deletion (+25), though 0 active runtime calls matched.")
        else:
            score = 10
            rationale.append("0 live callers observed in lookback window (+10 baseline config-change risk).")
    else:
        # 1. Volume component (up to +62)
        if total_calls >= 10000:
            score += 62
            rationale.append(f"High production call volume: {total_calls:,} live calls observed (+62).")
        elif total_calls >= 1000:
            score += 50
            rationale.append(f"Significant live call volume: {total_calls:,} calls observed (+50).")
        elif total_calls >= 100:
            score += 38
            rationale.append(f"Active runtime traffic: {total_calls:,} calls observed (+38).")
        else:
            score += 24
            rationale.append(f"Live runtime traffic detected: {total_calls:,} call(s) observed (+24).")

        # 2. Cross-account blind-spot multiplier (up to +20)
        if cross_count >= 2:
            score += 20
            rationale.append(f"Cross-account blast radius: {cross_count} external AWS accounts depend on this (+20).")
        elif cross_count == 1:
            score += 14
            rationale.append("Cross-account dependency: 1 external AWS account calls this resource (+14).")

        # 3. Multiple distinct services/callers (up to +12)
        if len(callers) > 1:
            extra = min(12, (len(callers) - 1) * 5)
            score += extra
            rationale.append(f"Multi-service impact: {len(callers)} distinct callers affected (+{extra}).")

        # 4. Tier-1 / Production naming signal (+10)
        if has_tier1:
            score += 10
            rationale.append("Tier-1 / production workload naming detected on active caller(s) (+10).")

    score = min(100, score)
    severity = score_to_severity(score)

    # Actionable Safe-Patch Recommendation
    if not callers:
        recommendation = (
            f"Safe to apply: 0 live callers matched {', '.join(candidates) or change.target_name} "
            "during the telemetry window."
        )
    elif change.change_kind == "sg_ingress_removed":
        active_ips = sorted({c.source_ip for c in callers if c.source_ip})
        ip_hint = ", ".join(f"{ip}/32" for ip in active_ips[:4])
        recommendation = (
            f"Do NOT drop {', '.join(unsafe_removals)} on port {change.from_port}. "
            f"Instead, narrow the CIDR rule to verified active hosts ({ip_hint}) to satisfy least-privilege safely."
        )
    else:
        parts: List[str] = []
        if safe_removals:
            parts.append(f"Safe to remove {', '.join(safe_removals)} (0 live calls observed).")
        parts.append(
            f"KEEP {', '.join(unsafe_removals)} for active caller(s) "
            f"({', '.join(c.principal for c in callers[:3])}) or scope to their exact ARN prefix before merging."
        )
        recommendation = " ".join(parts)

    return ImpactFinding(
        change=change,
        risk_score=score,
        severity=severity,
        impacted_callers=callers,
        total_calls_observed=total_calls,
        cross_account_count=cross_count,
        safe_removals=safe_removals,
        unsafe_removals=unsafe_removals,
        recommendation=recommendation,
        rationale=rationale,
    )


def run_simulation(
    plan_source: str,
    telemetry_source: str,
    risky_changes: List[PlannedChange],
    safe_summaries: List[str],
    total_resource_changes: int,
    records: List[Dict[str, Any]],
    target_account: str = "",
    lookback_days: int = 30,
    fail_threshold: int = 50,
) -> SimulationReport:
    """Run blast-radius simulation across all parsed Terraform changes."""
    findings = [
        evaluate_change(ch, records, target_account=target_account)
        for ch in risky_changes
    ]
    findings.sort(key=lambda f: f.risk_score, reverse=True)

    overall_score = max((f.risk_score for f in findings), default=5)
    overall_severity = score_to_severity(overall_score)
    status = "BLOCKED" if overall_score >= fail_threshold else "SAFE"

    return SimulationReport(
        plan_source=plan_source,
        telemetry_source=telemetry_source,
        lookback_days=lookback_days,
        target_account=target_account or "unknown",
        total_resource_changes=total_resource_changes,
        analyzed_risky_changes=len(risky_changes),
        overall_score=overall_score,
        overall_severity=overall_severity,
        status=status,
        fail_threshold=fail_threshold,
        findings=findings,
        safe_changes_summary=safe_summaries,
    )
