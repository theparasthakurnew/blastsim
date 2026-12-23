"""Core data models for BlastSim."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


@dataclass
class PlannedChange:
    """A single risky removal or narrowing extracted from a Terraform plan."""

    address: str
    resource_type: str
    change_kind: str  # "iam_action_removed", "iam_resource_narrowed", "aws_iam_trust_removed", "sg_ingress_removed", "gcp_iam_member_removed", "gcp_iam_permission_removed", "gcp_authoritative_iam_wipe", "gcp_firewall_ingress_removed", "resource_deleted"
    terraform_actions: List[str]
    target_name: str
    cloud_provider: str = "aws"  # "aws" or "gcp"
    target_account: str = ""  # AWS account ID or GCP project ID
    removed_actions: List[str] = field(default_factory=list)
    retained_actions: List[str] = field(default_factory=list)
    removed_members: List[str] = field(default_factory=list)
    removed_principals: List[str] = field(default_factory=list)
    role: str = ""
    affected_resources: List[str] = field(default_factory=list)
    removed_cidrs: List[str] = field(default_factory=list)
    from_port: Optional[int] = None
    to_port: Optional[int] = None
    protocol: str = ""
    raw_summary: str = ""


@dataclass
class RuntimeCaller:
    """Observed live caller from AWS CloudTrail or VPC Flow Logs."""

    principal: str
    account_id: str
    event_source: str
    event_name: str
    iam_action: str
    resource_arn: str
    call_count: int
    last_seen: str
    source_ip: str = ""
    is_cross_account: bool = False
    estimated_tier: str = "Tier-2"


@dataclass
class ImpactFinding:
    """Correlation of a PlannedChange against observed RuntimeCallers."""

    change: PlannedChange
    risk_score: int  # 0..100
    severity: str  # "SAFE", "LOW", "MEDIUM", "HIGH", "CRITICAL"
    impacted_callers: List[RuntimeCaller] = field(default_factory=list)
    total_calls_observed: int = 0
    cross_account_count: int = 0
    safe_removals: List[str] = field(default_factory=list)
    unsafe_removals: List[str] = field(default_factory=list)
    recommendation: str = ""
    rationale: List[str] = field(default_factory=list)


@dataclass
class SimulationReport:
    """Aggregate report for a Terraform plan simulation run."""

    plan_source: str
    telemetry_source: str
    lookback_days: int
    target_account: str
    total_resource_changes: int
    analyzed_risky_changes: int
    overall_score: int
    overall_severity: str
    status: str  # "SAFE" or "BLOCKED"
    fail_threshold: int
    findings: List[ImpactFinding] = field(default_factory=list)
    safe_changes_summary: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "plan_source": self.plan_source,
            "telemetry_source": self.telemetry_source,
            "lookback_days": self.lookback_days,
            "target_account": self.target_account,
            "total_resource_changes": self.total_resource_changes,
            "analyzed_risky_changes": self.analyzed_risky_changes,
            "overall_score": self.overall_score,
            "overall_severity": self.overall_severity,
            "status": self.status,
            "fail_threshold": self.fail_threshold,
            "findings": [
                {
                    "address": f.change.address,
                    "cloud_provider": f.change.cloud_provider,
                    "resource_type": f.change.resource_type,
                    "change_kind": f.change.change_kind,
                    "target_name": f.change.target_name,
                    "risk_score": f.risk_score,
                    "severity": f.severity,
                    "total_calls_observed": f.total_calls_observed,
                    "cross_account_count": f.cross_account_count,
                    "safe_removals": f.safe_removals,
                    "unsafe_removals": f.unsafe_removals,
                    "recommendation": f.recommendation,
                    "rationale": f.rationale,
                    "impacted_callers": [
                        {
                            "principal": c.principal,
                            "account_id": c.account_id,
                            "iam_action": c.iam_action,
                            "resource_arn": c.resource_arn,
                            "call_count": c.call_count,
                            "last_seen": c.last_seen,
                            "is_cross_account": c.is_cross_account,
                            "estimated_tier": c.estimated_tier,
                        }
                        for c in f.impacted_callers
                    ],
                }
                for f in self.findings
            ],
            "safe_changes_summary": self.safe_changes_summary,
        }
