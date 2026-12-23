"""Terraform `show -json` plan parser for AWS & Google Cloud (GCP) IAM, resource policy, and firewall diffs."""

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

AWS_RESOURCE_POLICY_TYPES = {
    "aws_s3_bucket_policy",
    "aws_kms_key",
    "aws_kms_key_policy",
    "aws_sqs_queue_policy",
    "aws_sns_topic_policy",
}

GCP_IAM_MEMBER_TYPES = {
    "google_project_iam_member",
    "google_storage_bucket_iam_member",
    "google_folder_iam_member",
    "google_organization_iam_member",
    "google_service_account_iam_member",
    "google_secret_manager_secret_iam_member",
    "google_kms_crypto_key_iam_member",
    "google_bigquery_dataset_iam_member",
    "google_pubsub_topic_iam_member",
    "google_pubsub_subscription_iam_member",
}

GCP_IAM_BINDING_TYPES = {
    "google_project_iam_binding",
    "google_storage_bucket_iam_binding",
    "google_folder_iam_binding",
    "google_organization_iam_binding",
    "google_service_account_iam_binding",
    "google_secret_manager_secret_iam_binding",
    "google_kms_crypto_key_iam_binding",
    "google_bigquery_dataset_iam_binding",
    "google_pubsub_topic_iam_binding",
    "google_pubsub_subscription_iam_binding",
}

GCP_AUTHORITATIVE_POLICY_TYPES = {
    "google_project_iam_policy",
    "google_storage_bucket_iam_policy",
    "google_folder_iam_policy",
    "google_organization_iam_policy",
    "google_secret_manager_secret_iam_policy",
    "google_kms_crypto_key_iam_policy",
    "google_service_account_iam_policy",
}

GCP_CUSTOM_ROLE_TYPES = {
    "google_project_iam_custom_role",
    "google_organization_iam_custom_role",
}

ACCOUNT_ARN_RE = re.compile(r"arn:aws[a-z-]*:[a-z0-9-]+:[a-z0-9-]*:(\d{12}):")
GCP_PROJECT_PATH_RE = re.compile(r"projects/([a-z][a-z0-9-]{4,29})")


def _as_list(value: Any) -> List[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [str(v) for v in value]
    return []


def _extract_principals(principal_obj: Any) -> Set[str]:
    out: Set[str] = set()
    if isinstance(principal_obj, str):
        if principal_obj.strip():
            out.add(principal_obj.strip())
    elif isinstance(principal_obj, dict):
        for _, val in principal_obj.items():
            for item in _as_list(val):
                if item.strip():
                    out.add(item.strip())
    return out


def _extract_account_from_obj(obj: Optional[Dict[str, Any]]) -> str:
    if not obj:
        return ""
    for key in ("arn", "owner_id", "policy_arn", "queue_url", "key_id"):
        val = obj.get(key)
        if isinstance(val, str):
            if val.isdigit() and len(val) == 12:
                return val
            match = ACCOUNT_ARN_RE.search(val)
            if match:
                return match.group(1)
    for key in ("project", "project_id"):
        val = obj.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    for key in ("secret_id", "crypto_key_id", "service_account_id", "network", "self_link"):
        val = obj.get(key)
        if isinstance(val, str):
            m = GCP_PROJECT_PATH_RE.search(val)
            if m:
                return m.group(1)
    return ""


def _parse_policy_document(raw_policy: Any) -> List[Tuple[Set[str], Set[str], Set[str]]]:
    """Return list of (allow_actions, resources, principals) tuples from an AWS policy JSON doc."""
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

    parsed: List[Tuple[Set[str], Set[str], Set[str]]] = []
    for stmt in statements:
        if not isinstance(stmt, dict):
            continue
        if str(stmt.get("Effect", "")).lower() != "allow":
            continue
        actions = {a.strip() for a in _as_list(stmt.get("Action")) if a.strip()}
        resources = {r.strip() for r in _as_list(stmt.get("Resource")) if r.strip()}
        principals = _extract_principals(stmt.get("Principal"))
        if actions or principals:
            parsed.append((actions, resources, principals))
    return parsed


def _flatten_policy(
    statements: Iterable[Tuple[Set[str], Set[str], Set[str]]]
) -> Tuple[Set[str], Set[str], Set[str]]:
    all_actions: Set[str] = set()
    all_resources: Set[str] = set()
    all_principals: Set[str] = set()
    for actions, resources, principals in statements:
        all_actions.update(actions)
        all_resources.update(resources)
        all_principals.update(principals)
    return all_actions, all_resources, all_principals


def _diff_iam_policy(rc: Dict[str, Any]) -> Optional[PlannedChange]:
    change = rc.get("change", {})
    actions = change.get("actions", [])
    before = change.get("before") or {}
    after = change.get("after") or {}

    if actions == ["create"] or actions == ["no-op"] or actions == ["read"]:
        return None

    before_stmts = _parse_policy_document(before.get("policy"))
    after_stmts = _parse_policy_document(after.get("policy"))

    before_actions, before_resources, before_principals = _flatten_policy(before_stmts)
    after_actions, after_resources, after_principals = _flatten_policy(after_stmts)

    removed_actions = sorted(before_actions - after_actions)
    retained_actions = sorted(before_actions & after_actions)
    removed_resources = sorted(before_resources - after_resources)
    removed_principals = sorted(before_principals - after_principals)

    rc_type = rc.get("type", "aws_iam_policy")
    target_name = str(
        before.get("name")
        or before.get("bucket")
        or before.get("key_id")
        or before.get("queue_url")
        or before.get("arn")
        or after.get("name")
        or rc.get("address", "unknown")
    )
    target_account = _extract_account_from_obj(before) or _extract_account_from_obj(after)

    # Infer default resource ARN for resource-based policies (e.g. aws_s3_bucket_policy)
    inferred_resources = sorted(before_resources or after_resources)
    if not inferred_resources and before.get("bucket"):
        inferred_resources = [f"arn:aws:s3:::{before['bucket']}/*"]

    if removed_actions:
        return PlannedChange(
            address=rc.get("address", target_name),
            resource_type=rc_type,
            change_kind="resource_deleted" if actions == ["delete"] else "iam_action_removed",
            terraform_actions=actions,
            target_name=target_name,
            cloud_provider="aws",
            target_account=target_account,
            removed_actions=removed_actions,
            retained_actions=retained_actions,
            removed_principals=removed_principals,
            affected_resources=inferred_resources,
            raw_summary=f"Removes {len(removed_actions)} IAM action(s) from {rc_type}: {', '.join(removed_actions)}",
        )

    if removed_principals:
        return PlannedChange(
            address=rc.get("address", target_name),
            resource_type=rc_type,
            change_kind="iam_action_removed",
            terraform_actions=actions,
            target_name=target_name,
            cloud_provider="aws",
            target_account=target_account,
            removed_actions=sorted(before_actions),
            retained_actions=retained_actions,
            removed_principals=removed_principals,
            affected_resources=inferred_resources,
            raw_summary=f"Removes {len(removed_principals)} principal(s) from {rc_type}: {', '.join(removed_principals)}",
        )

    if removed_resources and before_actions:
        return PlannedChange(
            address=rc.get("address", target_name),
            resource_type=rc_type,
            change_kind="iam_resource_narrowed",
            terraform_actions=actions,
            target_name=target_name,
            cloud_provider="aws",
            target_account=target_account,
            removed_actions=sorted(before_actions),
            retained_actions=retained_actions,
            affected_resources=removed_resources,
            raw_summary=f"Narrows IAM resource scope removing {len(removed_resources)} ARN(s)",
        )

    return None


def _diff_aws_iam_role_trust(rc: Dict[str, Any]) -> Optional[PlannedChange]:
    """Detect removed trust principals or sts:AssumeRole actions in `aws_iam_role.assume_role_policy`."""
    change = rc.get("change", {})
    actions = change.get("actions", [])
    before = change.get("before") or {}
    after = change.get("after") or {}

    if actions == ["create"] or actions == ["no-op"] or actions == ["read"]:
        return None

    before_stmts = _parse_policy_document(before.get("assume_role_policy"))
    after_stmts = _parse_policy_document(after.get("assume_role_policy"))
    before_actions, _, before_principals = _flatten_policy(before_stmts)
    after_actions, _, after_principals = _flatten_policy(after_stmts)

    removed_principals = sorted(before_principals - after_principals)
    removed_actions = sorted(before_actions - after_actions)

    if not removed_principals and not removed_actions:
        return None

    role_name = str(before.get("name") or after.get("name") or rc.get("address", "iam-role"))
    role_arn = str(before.get("arn") or after.get("arn") or "")
    target_account = _extract_account_from_obj(before) or _extract_account_from_obj(after)

    effective_actions = removed_actions or sorted(before_actions) or ["sts:AssumeRole"]
    summary = (
        f"Revokes trust principal(s) on IAM role {role_name}: {', '.join(removed_principals)}"
        if removed_principals
        else f"Removes trust action(s) on IAM role {role_name}: {', '.join(removed_actions)}"
    )

    return PlannedChange(
        address=rc.get("address", role_name),
        resource_type="aws_iam_role",
        change_kind="aws_iam_trust_removed",
        terraform_actions=actions,
        target_name=role_name,
        cloud_provider="aws",
        target_account=target_account,
        removed_actions=effective_actions,
        removed_principals=removed_principals,
        affected_resources=[role_arn] if role_arn else [f"*{role_name}*"],
        raw_summary=summary,
    )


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
                    cloud_provider="aws",
                    target_account=target_account,
                    removed_cidrs=removed_cidrs,
                    from_port=from_p,
                    to_port=to_p,
                    protocol=proto,
                    raw_summary=f"Removes ingress {proto.upper()}:{from_p}-{to_p} for {', '.join(removed_cidrs)}",
                )
            )
        return findings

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
                    cloud_provider="aws",
                    target_account=target_account,
                    removed_cidrs=removed_cidrs,
                    from_port=from_p,
                    to_port=to_p,
                    protocol=proto,
                    raw_summary=f"Removes ingress {proto.upper()}:{from_p}-{to_p} for {', '.join(removed_cidrs)}",
                )
            )

    return findings


# ---------------------------------------------------------------------------
# Google Cloud (GCP) Terraform Parsers
# ---------------------------------------------------------------------------

def _gcp_target_resource(before: Dict[str, Any], after: Dict[str, Any], fallback: str) -> Tuple[str, List[str]]:
    obj = before or after or {}
    for key in ("bucket", "secret_id", "crypto_key_id", "dataset_id", "topic", "subscription", "service_account_id", "project", "folder", "org_id"):
        val = obj.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip(), [val.strip()]
    return fallback, []


def _diff_gcp_iam_member(rc: Dict[str, Any]) -> Optional[PlannedChange]:
    change = rc.get("change", {})
    actions = change.get("actions", [])
    before = change.get("before") or {}
    after = change.get("after") or {}

    if actions == ["create"] or actions == ["no-op"] or actions == ["read"]:
        return None

    before_member = str(before.get("member") or "").strip()
    after_member = str(after.get("member") or "").strip()
    before_role = str(before.get("role") or "").strip()
    after_role = str(after.get("role") or "").strip()

    if not before_member or not before_role:
        return None

    removed = (
        "delete" in actions
        or (before_member != after_member)
        or (before_role != after_role)
    )
    if not removed:
        return None

    target_name, affected = _gcp_target_resource(before, after, rc.get("address", "gcp-iam"))
    target_project = _extract_account_from_obj(before) or _extract_account_from_obj(after)

    return PlannedChange(
        address=rc.get("address", target_name),
        resource_type=rc.get("type", "google_project_iam_member"),
        change_kind="gcp_iam_member_removed",
        terraform_actions=actions,
        target_name=target_name,
        cloud_provider="gcp",
        target_account=target_project,
        removed_members=[before_member],
        role=before_role,
        affected_resources=affected,
        raw_summary=f"Revokes {before_role} from {before_member} on {target_name}",
    )


def _diff_gcp_iam_binding(rc: Dict[str, Any]) -> Optional[PlannedChange]:
    change = rc.get("change", {})
    actions = change.get("actions", [])
    before = change.get("before") or {}
    after = change.get("after") or {}

    if actions == ["create"] or actions == ["no-op"] or actions == ["read"]:
        return None

    before_members = set(_as_list(before.get("members")))
    after_members = set(_as_list(after.get("members")))
    before_role = str(before.get("role") or "").strip()
    after_role = str(after.get("role") or "").strip()

    if "delete" in actions or (before_role and after_role and before_role != after_role):
        removed_members = sorted(before_members)
    else:
        removed_members = sorted(before_members - after_members)

    if not removed_members:
        return None

    target_name, affected = _gcp_target_resource(before, after, rc.get("address", "gcp-iam-binding"))
    target_project = _extract_account_from_obj(before) or _extract_account_from_obj(after)

    return PlannedChange(
        address=rc.get("address", target_name),
        resource_type=rc.get("type", "google_project_iam_binding"),
        change_kind="gcp_iam_member_removed",
        terraform_actions=actions,
        target_name=target_name,
        cloud_provider="gcp",
        target_account=target_project,
        removed_members=removed_members,
        role=before_role,
        affected_resources=affected,
        raw_summary=f"Removes {len(removed_members)} member(s) from {before_role} on {target_name}: {', '.join(removed_members)}",
    )


def _parse_gcp_policy_data(raw_data: Any) -> Dict[str, Set[str]]:
    """Parse GCP `policy_data` JSON into {role: set(members)}."""
    if not raw_data:
        return {}
    if isinstance(raw_data, str):
        try:
            doc = json.loads(raw_data)
        except json.JSONDecodeError:
            return {}
    elif isinstance(raw_data, dict):
        doc = raw_data
    else:
        return {}
    bindings: Dict[str, Set[str]] = {}
    for b in doc.get("bindings") or []:
        if not isinstance(b, dict):
            continue
        role = str(b.get("role") or "").strip()
        members = set(_as_list(b.get("members")))
        if role:
            bindings.setdefault(role, set()).update(members)
    return bindings


def _diff_gcp_authoritative_policy(rc: Dict[str, Any]) -> List[PlannedChange]:
    """Detect authoritative `google_*_iam_policy` overwrites (the #1 GCP Terraform IAM wipe trap)."""
    change = rc.get("change", {})
    actions = change.get("actions", [])
    before = change.get("before") or {}
    after = change.get("after") or {}

    if actions == ["no-op"] or actions == ["read"]:
        return []

    rc_type = rc.get("type", "google_project_iam_policy")
    target_name, affected = _gcp_target_resource(before, after, rc.get("address", "gcp-iam-policy"))
    target_project = _extract_account_from_obj(before) or _extract_account_from_obj(after)

    # Creating a brand-new authoritative policy wipes EVERY pre-existing IAM binding on the target!
    if actions == ["create"]:
        after_bindings = _parse_gcp_policy_data(after.get("policy_data"))
        listed_members = sorted({m for ms in after_bindings.values() for m in ms})
        return [
            PlannedChange(
                address=rc.get("address", target_name),
                resource_type=rc_type,
                change_kind="gcp_authoritative_iam_wipe",
                terraform_actions=actions,
                target_name=target_name,
                cloud_provider="gcp",
                target_account=target_project,
                removed_members=[],
                retained_actions=listed_members,
                affected_resources=affected,
                raw_summary=(
                    f"AUTHORITATIVE OVERWRITE: Creating {rc_type} on {target_name} will wipe ALL "
                    f"existing IAM bindings not explicitly listed in policy_data ({len(listed_members)} listed)"
                ),
            )
        ]

    before_bindings = _parse_gcp_policy_data(before.get("policy_data"))
    after_bindings = _parse_gcp_policy_data(after.get("policy_data")) if "delete" not in actions else {}

    findings: List[PlannedChange] = []
    for role, b_members in sorted(before_bindings.items()):
        a_members = after_bindings.get(role, set())
        removed = sorted(b_members - a_members)
        if removed:
            findings.append(
                PlannedChange(
                    address=rc.get("address", target_name),
                    resource_type=rc_type,
                    change_kind="gcp_authoritative_iam_wipe",
                    terraform_actions=actions,
                    target_name=target_name,
                    cloud_provider="gcp",
                    target_account=target_project,
                    removed_members=removed,
                    role=role,
                    affected_resources=affected,
                    raw_summary=f"Authoritative {rc_type} strips {role} from {len(removed)} member(s) on {target_name}: {', '.join(removed)}",
                )
            )
    return findings


def _diff_gcp_custom_role(rc: Dict[str, Any]) -> Optional[PlannedChange]:
    change = rc.get("change", {})
    actions = change.get("actions", [])
    before = change.get("before") or {}
    after = change.get("after") or {}

    if actions == ["create"] or actions == ["no-op"] or actions == ["read"]:
        return None

    before_perms = set(_as_list(before.get("permissions")))
    after_perms = set(_as_list(after.get("permissions")))
    removed_perms = sorted(before_perms - after_perms)
    retained_perms = sorted(before_perms & after_perms)

    if not removed_perms:
        return None

    role_id = str(before.get("role_id") or before.get("name") or rc.get("address", "gcp-custom-role"))
    target_project = _extract_account_from_obj(before) or _extract_account_from_obj(after)

    return PlannedChange(
        address=rc.get("address", role_id),
        resource_type=rc.get("type", "google_project_iam_custom_role"),
        change_kind="gcp_iam_permission_removed",
        terraform_actions=actions,
        target_name=role_id,
        cloud_provider="gcp",
        target_account=target_project,
        removed_actions=removed_perms,
        retained_actions=retained_perms,
        role=str(before.get("name") or role_id),
        raw_summary=f"Removes {len(removed_perms)} GCP permission(s) from custom role {role_id}: {', '.join(removed_perms)}",
    )


def _parse_gcp_port_spec(port_spec: str) -> Tuple[Optional[int], Optional[int]]:
    s = str(port_spec).strip()
    if not s:
        return None, None
    if "-" in s:
        parts = s.split("-", 1)
        try:
            return int(parts[0]), int(parts[1])
        except ValueError:
            return None, None
    try:
        p = int(s)
        return p, p
    except ValueError:
        return None, None


def _diff_gcp_firewall(rc: Dict[str, Any]) -> List[PlannedChange]:
    change = rc.get("change", {})
    actions = change.get("actions", [])
    before = change.get("before") or {}
    after = change.get("after") or {}

    if actions == ["create"] or actions == ["no-op"] or actions == ["read"]:
        return []

    direction = str(before.get("direction") or "INGRESS").upper()
    if direction != "INGRESS":
        return []

    before_allows = before.get("allow") or []
    if not before_allows:
        return []

    fw_name = str(before.get("name") or rc.get("address", "gcp-firewall"))
    target_project = _extract_account_from_obj(before) or _extract_account_from_obj(after)

    before_cidrs = set(_as_list(before.get("source_ranges")))
    after_cidrs = set(_as_list(after.get("source_ranges"))) if "delete" not in actions else set()
    removed_cidrs = sorted(before_cidrs - after_cidrs)

    was_disabled = bool(before.get("disabled", False))
    now_disabled = bool(after.get("disabled", False)) if "delete" not in actions else True
    if not removed_cidrs and (not was_disabled and now_disabled):
        removed_cidrs = sorted(before_cidrs)

    findings: List[PlannedChange] = []
    if removed_cidrs:
        for allow_rule in before_allows:
            if not isinstance(allow_rule, dict):
                continue
            proto = str(allow_rule.get("protocol", "tcp")).lower()
            ports = _as_list(allow_rule.get("ports")) or [""]
            for port_spec in ports:
                from_p, to_p = _parse_gcp_port_spec(port_spec)
                port_txt = f"{proto.upper()}:{port_spec}" if port_spec else proto.upper()
                findings.append(
                    PlannedChange(
                        address=rc.get("address", fw_name),
                        resource_type="google_compute_firewall",
                        change_kind="gcp_firewall_ingress_removed",
                        terraform_actions=actions,
                        target_name=fw_name,
                        cloud_provider="gcp",
                        target_account=target_project,
                        removed_cidrs=removed_cidrs,
                        from_port=from_p,
                        to_port=to_p,
                        protocol=proto,
                        raw_summary=f"Removes GCP firewall ingress {port_txt} for {', '.join(removed_cidrs)}",
                    )
                )
    return findings


def parse_terraform_plan(plan_data: Dict[str, Any]) -> Tuple[List[PlannedChange], List[str], int, str]:
    """Parse an AWS or GCP Terraform plan JSON dict.

    Returns:
        (risky_changes, safe_summaries, total_resource_changes, detected_account_or_project)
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

        # AWS handlers
        if rc_type in IAM_POLICY_TYPES or rc_type in AWS_RESOURCE_POLICY_TYPES:
            diff = _diff_iam_policy(rc)
            if diff:
                risky_changes.append(diff)
            else:
                safe_summaries.append(f"{rc_addr} ({'/'.join(actions)}: additive AWS policy change)")
        elif rc_type == "aws_iam_role":
            diff = _diff_aws_iam_role_trust(rc)
            if diff:
                risky_changes.append(diff)
            else:
                safe_summaries.append(f"{rc_addr} ({'/'.join(actions)}: non-breaking IAM role update)")
        elif rc_type in ("aws_security_group", "aws_security_group_rule"):
            sg_diffs = _diff_security_group(rc)
            if sg_diffs:
                risky_changes.extend(sg_diffs)
            else:
                safe_summaries.append(f"{rc_addr} ({'/'.join(actions)}: additive AWS SG change)")
        # GCP handlers
        elif rc_type in GCP_AUTHORITATIVE_POLICY_TYPES:
            auth_diffs = _diff_gcp_authoritative_policy(rc)
            if auth_diffs:
                risky_changes.extend(auth_diffs)
            else:
                safe_summaries.append(f"{rc_addr} ({'/'.join(actions)}: non-narrowing GCP policy)")
        elif rc_type in GCP_IAM_MEMBER_TYPES:
            diff = _diff_gcp_iam_member(rc)
            if diff:
                risky_changes.append(diff)
            else:
                safe_summaries.append(f"{rc_addr} ({'/'.join(actions)}: additive GCP IAM member)")
        elif rc_type in GCP_IAM_BINDING_TYPES:
            diff = _diff_gcp_iam_binding(rc)
            if diff:
                risky_changes.append(diff)
            else:
                safe_summaries.append(f"{rc_addr} ({'/'.join(actions)}: additive GCP IAM binding)")
        elif rc_type in GCP_CUSTOM_ROLE_TYPES:
            diff = _diff_gcp_custom_role(rc)
            if diff:
                risky_changes.append(diff)
            else:
                safe_summaries.append(f"{rc_addr} ({'/'.join(actions)}: additive GCP custom role)")
        elif rc_type == "google_compute_firewall":
            fw_diffs = _diff_gcp_firewall(rc)
            if fw_diffs:
                risky_changes.extend(fw_diffs)
            else:
                safe_summaries.append(f"{rc_addr} ({'/'.join(actions)}: additive GCP firewall change)")
        elif "delete" in actions:
            before = (rc.get("change") or {}).get("before") or {}
            name = str(before.get("name") or before.get("id") or rc_addr)
            provider = "gcp" if rc_type.startswith("google_") else "aws"
            risky_changes.append(
                PlannedChange(
                    address=rc_addr,
                    resource_type=rc_type,
                    change_kind="resource_deleted",
                    terraform_actions=actions,
                    target_name=name,
                    cloud_provider=provider,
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
