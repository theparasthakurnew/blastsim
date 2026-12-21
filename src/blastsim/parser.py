"""Terraform `show -json` plan parser for IAM & Security Group blast-radius diffs."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

from .models import PlannedChange

IAM_POLICY_TYPES = {
    "aws_iam_policy",
    "aws_iam_role_policy",
    "aws_iam_group_policy",
    "aws_iam_user_policy",
}

ACCOUNT_ARN_RE = re.compile(r"arn:aws[a-z-]*:[a-z0-9-]+:[a-z0-9-]*:(\d{12}):")


def _as_list(value: Any) -> List[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [str(v) for v in value]
    return []


def _extract_account_from_obj(obj: Optional[Dict[str, Any]]) -> str:
    if not obj:
        return ""
    for key in ("arn", "owner_id", "policy_arn"):
        val = obj.get(key)
        if isinstance(val, str):
            if val.isdigit() and len(val) == 12:
                return val
            match = ACCOUNT_ARN_RE.search(val)
            if match:
                return match.group(1)
    return ""


def _parse_policy_document(raw_policy: Any) -> List[Tuple[Set[str], Set[str]]]:
    """Return list of (allow_actions, resources) tuples from an IAM policy JSON doc."""
    if not raw_policy:
        return []
    if isinstance(raw_policy, str):
        try:
            doc = json.loads(raw_policy)
        except json.JSONDecodeError:
            return []
    elif isinstance(raw_policy, dict):
        doc = raw_policy
    else:
        return []

    statements = doc.get("Statement", [])
    if isinstance(statements, dict):
        statements = [statements]

    parsed: List[Tuple[Set[str], Set[str]]] = []
    for stmt in statements:
        if not isinstance(stmt, dict):
            continue
        if str(stmt.get("Effect", "")).lower() != "allow":
            continue
        actions = {a.strip() for a in _as_list(stmt.get("Action")) if a.strip()}
        resources = {r.strip() for r in _as_list(stmt.get("Resource")) if r.strip()}
        if actions:
            parsed.append((actions, resources))
    return parsed


def _flatten_policy(statements: Iterable[Tuple[Set[str], Set[str]]]) -> Tuple[Set[str], Set[str]]:
    all_actions: Set[str] = set()
    all_resources: Set[str] = set()
    for actions, resources in statements:
        all_actions.update(actions)
        all_resources.update(resources)
    return all_actions, all_resources


def _diff_iam_policy(rc: Dict[str, Any]) -> Optional[PlannedChange]:
    change = rc.get("change", {})
    actions = change.get("actions", [])
    before = change.get("before") or {}
    after = change.get("after") or {}

    if actions == ["create"] or actions == ["no-op"] or actions == ["read"]:
        return None

    before_stmts = _parse_policy_document(before.get("policy"))
    after_stmts = _parse_policy_document(after.get("policy"))

    before_actions, before_resources = _flatten_policy(before_stmts)
    after_actions, after_resources = _flatten_policy(after_stmts)

    removed_actions = sorted(before_actions - after_actions)
    retained_actions = sorted(before_actions & after_actions)
    removed_resources = sorted(before_resources - after_resources)

    target_name = str(before.get("name") or after.get("name") or rc.get("address", "unknown"))
    target_account = _extract_account_from_obj(before) or _extract_account_from_obj(after)

    if removed_actions:
        return PlannedChange(
            address=rc.get("address", target_name),
            resource_type=rc.get("type", "aws_iam_policy"),
            change_kind="resource_deleted" if actions == ["delete"] else "iam_action_removed",
            terraform_actions=actions,
            target_name=target_name,
            target_account=target_account,
            removed_actions=removed_actions,
            retained_actions=retained_actions,
            affected_resources=sorted(before_resources or after_resources),
            raw_summary=f"Removes {len(removed_actions)} IAM action(s): {', '.join(removed_actions)}",
        )

    if removed_resources and before_actions:
        return PlannedChange(
            address=rc.get("address", target_name),
            resource_type=rc.get("type", "aws_iam_policy"),
            change_kind="iam_resource_narrowed",
            terraform_actions=actions,
            target_name=target_name,
            target_account=target_account,
            removed_actions=sorted(before_actions),
            retained_actions=retained_actions,
            affected_resources=removed_resources,
            raw_summary=f"Narrows IAM resource scope removing {len(removed_resources)} ARN(s)",
        )

    return None


def _ingress_key(rule: Dict[str, Any]) -> Tuple[Optional[int], Optional[int], str]:
    return (
        rule.get("from_port"),
        rule.get("to_port"),
        str(rule.get("protocol", "")).lower(),
    )


def _diff_security_group(rc: Dict[str, Any]) -> List[PlannedChange]:
    change = rc.get("change", {})
    actions = change.get("actions", [])
    before = change.get("before") or {}
    after = change.get("after") or {}

    if actions == ["create"] or actions == ["no-op"] or actions == ["read"]:
        return []

    target_name = str(before.get("name") or before.get("id") or rc.get("address", "sg"))
    target_account = _extract_account_from_obj(before) or _extract_account_from_obj(after)
    findings: List[PlannedChange] = []

    if rc.get("type") == "aws_security_group_rule":
        rule_type = str(before.get("type") or after.get("type") or "").lower()
        if rule_type != "ingress":
            return []
        before_cidrs = set(_as_list(before.get("cidr_blocks")))
        after_cidrs = set(_as_list(after.get("cidr_blocks")))
        removed_cidrs = sorted(before_cidrs - after_cidrs)
        if removed_cidrs:
            from_p = before.get("from_port")
            to_p = before.get("to_port")
            proto = str(before.get("protocol", "tcp"))
            sg_id = str(before.get("security_group_id") or target_name)
            findings.append(
                PlannedChange(
                    address=rc.get("address", sg_id),
                    resource_type="aws_security_group_rule",
                    change_kind="sg_ingress_removed",
                    terraform_actions=actions,
                    target_name=sg_id,
                    target_account=target_account,
                    removed_cidrs=removed_cidrs,
                    from_port=from_p,
                    to_port=to_p,
                    protocol=proto,
                    raw_summary=f"Removes ingress {proto.upper()}:{from_p}-{to_p} for {', '.join(removed_cidrs)}",
                )
            )
        return findings

    # Inline aws_security_group ingress blocks
    before_rules = before.get("ingress") or []
    after_rules = after.get("ingress") or []

    after_by_port: Dict[Tuple[Optional[int], Optional[int], str], Set[str]] = {}
    for r in after_rules:
        if not isinstance(r, dict):
            continue
        k = _ingress_key(r)
        after_by_port.setdefault(k, set()).update(_as_list(r.get("cidr_blocks")))

    for r in before_rules:
        if not isinstance(r, dict):
            continue
        k = _ingress_key(r)
        before_cidrs = set(_as_list(r.get("cidr_blocks")))
        after_cidrs = after_by_port.get(k, set())
        removed_cidrs = sorted(before_cidrs - after_cidrs)
        if removed_cidrs:
            from_p, to_p, proto = k
            findings.append(
                PlannedChange(
                    address=rc.get("address", target_name),
                    resource_type="aws_security_group",
                    change_kind="sg_ingress_removed",
                    terraform_actions=actions,
                    target_name=target_name,
                    target_account=target_account,
                    removed_cidrs=removed_cidrs,
                    from_port=from_p,
                    to_port=to_p,
                    protocol=proto,
                    raw_summary=f"Removes ingress {proto.upper()}:{from_p}-{to_p} for {', '.join(removed_cidrs)}",
                )
            )

    return findings


def parse_terraform_plan(plan_data: Dict[str, Any]) -> Tuple[List[PlannedChange], List[str], int, str]:
    """Parse a Terraform plan JSON dict.

    Returns:
        (risky_changes, safe_summaries, total_resource_changes, detected_account_id)
    """
    resource_changes = plan_data.get("resource_changes") or []
    risky_changes: List[PlannedChange] = []
    safe_summaries: List[str] = []
    detected_account = ""

    for rc in resource_changes:
        if not isinstance(rc, dict):
            continue
        rc_type = rc.get("type", "")
        rc_addr = rc.get("address", "unknown")
        actions = (rc.get("change") or {}).get("actions", [])

        if actions == ["no-op"] or actions == ["read"]:
            continue

        if not detected_account:
            before = (rc.get("change") or {}).get("before") or {}
            after = (rc.get("change") or {}).get("after") or {}
            detected_account = _extract_account_from_obj(before) or _extract_account_from_obj(after)

        if rc_type in IAM_POLICY_TYPES:
            diff = _diff_iam_policy(rc)
            if diff:
                risky_changes.append(diff)
            else:
                safe_summaries.append(f"{rc_addr} ({'/'.join(actions)}: additive IAM change)")
        elif rc_type in ("aws_security_group", "aws_security_group_rule"):
            sg_diffs = _diff_security_group(rc)
            if sg_diffs:
                risky_changes.extend(sg_diffs)
            else:
                safe_summaries.append(f"{rc_addr} ({'/'.join(actions)}: additive SG change)")
        elif "delete" in actions:
            before = (rc.get("change") or {}).get("before") or {}
            name = str(before.get("name") or before.get("id") or rc_addr)
            risky_changes.append(
                PlannedChange(
                    address=rc_addr,
                    resource_type=rc_type,
                    change_kind="resource_deleted",
                    terraform_actions=actions,
                    target_name=name,
                    target_account=_extract_account_from_obj(before),
                    raw_summary=f"Destroys {rc_type} ({name})",
                )
            )
        else:
            safe_summaries.append(f"{rc_addr} ({'/'.join(actions)}: non-destructive)")

    return risky_changes, safe_summaries, len(resource_changes), detected_account


def load_terraform_plan(path: Path) -> Tuple[List[PlannedChange], List[str], int, str]:
    """Load and parse a `terraform show -json tfplan` file from disk."""
    raw = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict) or "resource_changes" not in raw:
        raise ValueError(
            f"File '{path}' does not look like a Terraform JSON plan "
            "(missing 'resource_changes'). Generate one with: terraform show -json tfplan > tfplan.json"
        )
    return parse_terraform_plan(raw)
