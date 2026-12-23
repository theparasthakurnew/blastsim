"""Deterministic 0-100 Blast-Radius Risk Scorer & Safe-Patch Recommender (AWS + GCP)."""

from __future__ import annotations

from typing import Any, Dict, Iterable, List

from .cloudtrail import match_runtime_callers
from .gcp import match_gcp_runtime_callers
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
    """Compute a transparent 0-100 blast-radius score for an AWS or GCP PlannedChange."""
    is_gcp = change.cloud_provider == "gcp"
    if is_gcp:
        callers, matched_items = match_gcp_runtime_callers(change, records, target_project=target_account)
    else:
        callers, matched_items = match_runtime_callers(change, records, target_account=target_account)

    total_calls = sum(c.call_count for c in callers)
    cross_accounts = {c.account_id for c in callers if c.is_cross_account}
    cross_count = len(cross_accounts)
    has_tier1 = any("Tier-1" in c.estimated_tier for c in callers)

    if change.change_kind in ("sg_ingress_removed", "gcp_firewall_ingress_removed"):
        candidates = change.removed_cidrs
    elif change.change_kind in ("gcp_iam_member_removed", "gcp_authoritative_iam_wipe"):
        candidates = change.removed_members
    elif change.change_kind == "aws_iam_trust_removed" and change.removed_principals:
        candidates = change.removed_principals
    else:
        candidates = change.removed_actions

    unsafe_removals = sorted(matched_items)
    safe_removals = sorted(set(candidates) - matched_items)

    boundary_singular = "GCP project" if is_gcp else "AWS account"
    boundary_plural = "GCP projects" if is_gcp else "AWS accounts"
    cross_label = "Cross-project" if is_gcp else "Cross-account"

    rationale: List[str] = []
    score = 0

    # Special baseline for brand-new authoritative GCP `google_*_iam_policy` creation (notorious full-overwrite trap)
    is_new_auth_wipe = change.change_kind == "gcp_authoritative_iam_wipe" and change.terraform_actions == ["create"]

    if not callers:
        if is_new_auth_wipe:
            score = 78
            rationale.append(
                "Authoritative GCP IAM policy creation (+78): replaces ALL pre-existing IAM bindings "
                "on the target resource not explicitly listed in policy_data."
            )
        elif change.change_kind == "resource_deleted":
            score = 25
            rationale.append("Destructive resource deletion (+25), though 0 active runtime calls matched.")
        else:
            score = 10
            rationale.append("0 live callers observed in lookback window (+10 baseline config-change risk).")
    else:
        if is_new_auth_wipe:
            score += 25
            rationale.append("Authoritative GCP IAM policy wipe (+25) with active unlisted callers detected.")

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

        if cross_count >= 2:
            score += 20
            rationale.append(f"{cross_label} blast radius: {cross_count} external {boundary_plural} depend on this (+20).")
        elif cross_count == 1:
            score += 14
            rationale.append(f"{cross_label} dependency: 1 external {boundary_singular} calls this resource (+14).")

        if len(callers) > 1:
            extra = min(12, (len(callers) - 1) * 5)
            score += extra
            rationale.append(f"Multi-service impact: {len(callers)} distinct callers affected (+{extra}).")

        if has_tier1:
            score += 10
            rationale.append("Tier-1 / production workload naming detected on active caller(s) (+10).")

    score = min(100, score)
    severity = score_to_severity(score)

    if is_new_auth_wipe:
        unlisted = ", ".join(c.principal for c in callers[:3])
        extra_msg = f" Active unlisted caller(s) at immediate wipe risk: {unlisted}." if callers else ""
        recommendation = (
            f"Replace authoritative {change.resource_type} with additive "
            f"{change.resource_type.replace('_policy', '_member')} (or _binding) to avoid wiping other teams' IAM access.{extra_msg}"
        )
    elif not callers:
        recommendation = (
            f"Safe to apply: 0 live callers matched {', '.join(candidates) or change.target_name} "
            "during the telemetry window."
        )
    elif change.change_kind in ("sg_ingress_removed", "gcp_firewall_ingress_removed"):
        active_ips = sorted({c.source_ip for c in callers if c.source_ip})
        ip_hint = ", ".join(f"{ip}/32" for ip in active_ips[:4])
        rule_kind = "GCP firewall source_ranges" if is_gcp else "Security Group CIDR rule"
        port_txt = f" on port {change.from_port}" if change.from_port is not None else ""
        recommendation = (
            f"Do NOT drop {', '.join(unsafe_removals)}{port_txt}. "
            f"Instead, narrow the {rule_kind} to verified active hosts ({ip_hint}) to satisfy least-privilege safely."
        )
    elif change.change_kind == "aws_iam_trust_removed":
        recommendation = (
            f"KEEP trust relationship for active sts:AssumeRole caller(s) ({', '.join(c.principal for c in callers[:3])}) "
            f"on role {change.target_name} — revoking {', '.join(unsafe_removals)} will break cross-account AssumeRole immediately."
        )
    elif change.change_kind in ("gcp_iam_member_removed", "gcp_authoritative_iam_wipe"):
        parts: List[str] = []
        if safe_removals:
            parts.append(f"Safe to revoke {', '.join(safe_removals)} (0 Cloud Audit Log calls observed).")
        parts.append(
            f"KEEP {change.role} for active principal(s) ({', '.join(unsafe_removals)}) "
            f"or migrate them to a narrower IAM Condition / custom role before applying."
        )
        recommendation = " ".join(parts)
    else:
        parts = []
        if safe_removals:
            parts.append(f"Safe to remove {', '.join(safe_removals)} (0 live calls observed).")
        parts.append(
            f"KEEP {', '.join(unsafe_removals)} for active caller(s) "
            f"({', '.join(c.principal for c in callers[:3])}) or scope to their exact resource prefix before merging."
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
