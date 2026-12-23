"""Google Cloud (GCP) Cloud Audit Logs, BigQuery Audit Log Sink, & VPC Flow Logs telemetry verifier."""

from __future__ import annotations

import datetime as dt
import fnmatch
import ipaddress
import re
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

from .cloudtrail import _infer_tier
from .models import PlannedChange, RuntimeCaller

GCP_SA_PROJECT_RE = re.compile(r"@([a-z][a-z0-9-]{4,29})\.iam\.gserviceaccount\.com$", re.IGNORECASE)
SAFE_BQ_TABLE_RE = re.compile(r"^[a-zA-Z0-9_.-]+$")
SAFE_EMAIL_RE = re.compile(r"^[a-zA-Z0-9_.+-]+@[a-zA-Z0-9.-]+$")

GCP_ROLE_PERMISSION_PATTERNS: Dict[str, List[str]] = {
    "roles/storage.objectviewer": ["storage.objects.get*", "storage.objects.list*"],
    "roles/storage.objectcreator": ["storage.objects.create*"],
    "roles/storage.objectuser": ["storage.objects.*"],
    "roles/storage.objectadmin": ["storage.objects.*"],
    "roles/storage.admin": ["storage.*"],
    "roles/bigquery.dataviewer": ["bigquery.tables.get*", "bigquery.tables.list*", "bigquery.datasets.get*"],
    "roles/bigquery.dataeditor": ["bigquery.tables.*", "bigquery.datasets.get*"],
    "roles/bigquery.jobuser": ["bigquery.jobs.*"],
    "roles/secretmanager.secretaccessor": ["secretmanager.versions.access*"],
    "roles/secretmanager.admin": ["secretmanager.*"],
    "roles/cloudkms.cryptokeydecrypter": ["cloudkms.cryptoKeyVersions.useToDecrypt*"],
    "roles/cloudkms.cryptokeyencrypterdecrypter": ["cloudkms.cryptoKeyVersions.useTo*"],
    "roles/pubsub.publisher": ["pubsub.topics.publish*"],
    "roles/pubsub.subscriber": ["pubsub.subscriptions.consume*", "pubsub.snapshots.*"],
    "roles/cloudsql.client": ["cloudsql.instances.connect*", "cloudsql.instances.get*"],
    "roles/viewer": ["*.get*", "*.list*"],
    "roles/editor": ["*"],
    "roles/owner": ["*"],
}


def _strip_member_prefix(member: str) -> str:
    if ":" in member:
        return member.split(":", 1)[1].strip()
    return member.strip()


def _extract_gcp_caller_project(principal_email: str, record: Dict[str, Any]) -> str:
    m = GCP_SA_PROJECT_RE.search(principal_email or "")
    if m:
        return m.group(1)
    if record.get("callerProject"):
        return str(record["callerProject"])
    res_labels = (record.get("resource") or {}).get("labels") or {}
    if res_labels.get("project_id"):
        return str(res_labels["project_id"])
    return str(record.get("projectId") or "unknown")


def _ip_in_cidrs(ip_str: str, cidrs: List[str]) -> bool:
    if not ip_str or not cidrs:
        return False
    try:
        ip_obj = ipaddress.ip_address(ip_str.strip())
    except ValueError:
        return False
    for cidr in cidrs:
        try:
            net = ipaddress.ip_network(cidr.strip(), strict=False)
            if ip_obj in net:
                return True
        except ValueError:
            continue
    return False


def _extract_audit_permissions(payload: Dict[str, Any]) -> List[str]:
    perms: List[str] = []
    for auth in payload.get("authorizationInfo") or []:
        if isinstance(auth, dict):
            if auth.get("granted") is False:
                continue
            p = str(auth.get("permission") or "").strip()
            if p:
                perms.append(p)
    method = str(payload.get("methodName") or "").strip()
    if method:
        perms.append(method)
    return perms


def _role_matches_permissions(role: str, observed_perms: List[str]) -> bool:
    patterns = GCP_ROLE_PERMISSION_PATTERNS.get(role.lower())
    if not patterns:
        return bool(observed_perms)
    for obs in observed_perms:
        obs_l = obs.lower()
        for pat in patterns:
            if fnmatch.fnmatch(obs_l, pat.lower()):
                return True
    return False


def _resource_matches_gcp(affected: List[str], resource_name: str) -> bool:
    if not affected:
        return True
    rn = (resource_name or "").lower()
    if not rn:
        return True
    for target in affected:
        if target.lower() in rn:
            return True
    return False


def build_gcp_bigquery_sql(
    table_fqn: str,
    changes: Iterable[PlannedChange],
    lookback_days: int = 30,
    limit: int = 500,
) -> str:
    """Build a Standard SQL query for a GCP Cloud Logging -> BigQuery Audit Log sink table.

    Supports both Admin Activity and high-volume Data Access audit logs (`cloudaudit_googleapis_com_data_access`).
    """
    tbl = table_fqn.strip().strip("`")
    if not SAFE_BQ_TABLE_RE.match(tbl) or tbl.count(".") < 2:
        raise ValueError(
            f"Invalid BigQuery table '{table_fqn}'. Expected format: project.dataset.table"
        )

    changes_list = list(changes)
    # If all changes only target specific removed members (no authoritative create/custom role), narrow by principalEmail
    can_filter_emails = bool(changes_list) and all(
        ch.change_kind == "gcp_iam_member_removed" and ch.removed_members for ch in changes_list
    )
    where_parts = [
        f"timestamp >= TIMESTAMP_SUB(CURRENT_TIMESTAMP(), INTERVAL {int(lookback_days)} DAY)",
        "COALESCE(protopayload_auditlog.status.code, 0) = 0",
        "protopayload_auditlog.authenticationInfo.principalEmail IS NOT NULL",
    ]
    if can_filter_emails:
        emails = sorted(
            {
                _strip_member_prefix(m)
                for ch in changes_list
                for m in ch.removed_members
                if SAFE_EMAIL_RE.match(_strip_member_prefix(m))
            }
        )
        if emails:
            quoted = ", ".join(f"'{e}'" for e in emails)
            where_parts.append(f"protopayload_auditlog.authenticationInfo.principalEmail IN ({quoted})")

    where_sql = " AND ".join(where_parts)
    return (
        "SELECT "
        "protopayload_auditlog.serviceName AS service_name, "
        "protopayload_auditlog.methodName AS method_name, "
        "protopayload_auditlog.resourceName AS resource_name, "
        "protopayload_auditlog.authenticationInfo.principalEmail AS principal_email, "
        "COUNT(*) AS call_count, "
        "MAX(timestamp) AS last_seen "
        f"FROM `{tbl}` "
        f"WHERE {where_sql} "
        "GROUP BY 1, 2, 3, 4 "
        "ORDER BY call_count DESC "
        f"LIMIT {int(limit)}"
    )


def fetch_gcp_bigquery_audit_logs(
    table_fqn: str,
    changes: Iterable[PlannedChange],
    lookback_days: int = 30,
    project_id: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """Query a BigQuery Cloud Audit Log sink table (handles high-volume Data Access logs)."""
    try:
        from google.cloud import bigquery  # type: ignore
    except ImportError as exc:
        raise RuntimeError(
            "GCP BigQuery Audit Log mode requires 'google-cloud-bigquery'. "
            "Install it with: pip install 'blastsim[gcp]'"
        ) from exc

    sql = build_gcp_bigquery_sql(table_fqn, changes, lookback_days=lookback_days)
    client = bigquery.Client(project=project_id) if project_id else bigquery.Client()
    rows = client.query(sql).result()

    records: List[Dict[str, Any]] = []
    for row in rows:
        last_seen = row["last_seen"]
        ts_str = last_seen.isoformat() if hasattr(last_seen, "isoformat") else str(last_seen or "recent")
        records.append(
            {
                "timestamp": ts_str,
                "callCount": int(row["call_count"] or 1),
                "protoPayload": {
                    "serviceName": str(row["service_name"] or ""),
                    "methodName": str(row["method_name"] or ""),
                    "resourceName": str(row["resource_name"] or ""),
                    "authenticationInfo": {
                        "principalEmail": str(row["principal_email"] or ""),
                    },
                    "authorizationInfo": [
                        {"permission": str(row["method_name"] or ""), "granted": True}
                    ],
                },
            }
        )
    return records


def fetch_live_gcp_audit_logs(
    changes: Iterable[PlannedChange],
    project_id: Optional[str] = None,
    lookback_days: int = 30,
    max_entries: int = 500,
) -> List[Dict[str, Any]]:
    """Fetch read-only Google Cloud Audit Logs using `google-cloud-logging`."""
    try:
        from google.cloud import logging as gcp_logging  # type: ignore
    except ImportError as exc:
        raise RuntimeError(
            "Live GCP mode requires 'google-cloud-logging'. "
            "Install it with: pip install 'blastsim[gcp]' (or pip install google-cloud-logging)"
        ) from exc

    target_project = project_id
    if not target_project:
        for ch in changes:
            if ch.cloud_provider == "gcp" and ch.target_account:
                target_project = ch.target_account
                break

    client = gcp_logging.Client(project=target_project) if target_project else gcp_logging.Client()

    start_time = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=lookback_days)).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )
    log_filter = (
        'protoPayload."@type"="type.googleapis.com/google.cloud.audit.AuditLog" '
        f'AND timestamp>="{start_time}"'
    )

    records: List[Dict[str, Any]] = []
    entries = client.list_entries(filter_=log_filter, page_size=min(200, max_entries))
    for entry in entries:
        payload = entry.payload if isinstance(entry.payload, dict) else {}
        if not payload:
            continue
        records.append(
            {
                "timestamp": entry.timestamp.isoformat() if entry.timestamp else "recent",
                "protoPayload": payload,
                "resource": {
                    "type": getattr(entry.resource, "type", ""),
                    "labels": dict(getattr(entry.resource, "labels", {}) or {}),
                },
            }
        )
        if len(records) >= max_entries:
            break

    return records


def match_gcp_runtime_callers(
    change: PlannedChange,
    records: Iterable[Dict[str, Any]],
    target_project: str = "",
) -> Tuple[List[RuntimeCaller], Set[str]]:
    """Correlate a GCP PlannedChange against Cloud Audit Logs or VPC Flow Logs."""
    effective_target_proj = change.target_account or target_project
    grouped: Dict[Tuple[str, str, str, str], RuntimeCaller] = {}
    matched_items: Set[str] = set()

    for rec in records:
        if not isinstance(rec, dict):
            continue

        # Branch A: GCP VPC Firewall ingress removal matched against VPC Flow Log records
        if change.change_kind == "gcp_firewall_ingress_removed":
            src_ip = str(rec.get("src_ip") or rec.get("sourceIPAddress") or "")
            dst_port = rec.get("dest_port") if rec.get("dest_port") is not None else rec.get("dstPort")
            rec_fw = str(rec.get("firewallRule") or rec.get("firewallName") or "")

            if not src_ip or dst_port is None:
                continue

            port_ok = True
            if change.from_port is not None and change.to_port is not None:
                port_ok = int(change.from_port) <= int(dst_port) <= int(change.to_port)

            fw_ok = (not rec_fw) or (rec_fw == change.target_name) or (change.target_name in rec_fw)
            if not (port_ok and fw_ok):
                continue

            matched_cidr = None
            for cidr in change.removed_cidrs:
                if _ip_in_cidrs(src_ip, [cidr]):
                    matched_cidr = cidr
                    break
            if not matched_cidr:
                continue

            matched_items.add(matched_cidr)
            principal = str(rec.get("callerService") or f"gce/{src_ip}")
            caller_proj = str(rec.get("callerProject") or rec.get("project_id") or "unknown")
            count = int(rec.get("connectionCount") or rec.get("callCount") or 1)
            last_seen = str(rec.get("timestamp") or rec.get("eventTime") or "recent")
            proto = str(rec.get("protocol") or change.protocol or "tcp").upper()
            action_label = f"{proto}:{dst_port}"
            key = (principal, caller_proj, action_label, matched_cidr)

            is_cross = bool(effective_target_proj and caller_proj != "unknown" and caller_proj != effective_target_proj)
            if key in grouped:
                grouped[key].call_count += count
                if last_seen > grouped[key].last_seen:
                    grouped[key].last_seen = last_seen
            else:
                grouped[key] = RuntimeCaller(
                    principal=principal,
                    account_id=caller_proj,
                    event_source="gcp-vpc-flow-logs",
                    event_name=action_label,
                    iam_action=action_label,
                    resource_arn=f"{change.target_name} ({matched_cidr})",
                    call_count=count,
                    last_seen=last_seen,
                    source_ip=src_ip,
                    is_cross_account=is_cross,
                    estimated_tier=_infer_tier(principal, caller_proj, change.target_name),
                )
            continue

        # Branch B: GCP IAM member/binding revocation, authoritative policy wipe, or custom role permission removal
        payload = rec.get("protoPayload") or {}
        if not isinstance(payload, dict) or not payload:
            continue

        status_obj = payload.get("status") or {}
        if isinstance(status_obj, dict) and status_obj.get("code", 0) not in (0, None):
            continue

        auth_info = payload.get("authenticationInfo") or {}
        principal_email = str(auth_info.get("principalEmail") or "").strip()
        if not principal_email:
            continue

        resource_name = str(payload.get("resourceName") or "")
        observed_perms = _extract_audit_permissions(payload)
        if not observed_perms:
            continue

        caller_proj = _extract_gcp_caller_project(principal_email, rec)
        count = int(rec.get("callCount") or 1)
        last_seen = str(rec.get("timestamp") or "recent")
        is_cross = bool(effective_target_proj and caller_proj != "unknown" and caller_proj != effective_target_proj)

        if change.change_kind in ("gcp_iam_member_removed", "gcp_authoritative_iam_wipe"):
            if change.change_kind == "gcp_authoritative_iam_wipe" and not change.removed_members:
                # Brand-new authoritative `create`: ANY active caller NOT listed in retained_actions will be wiped!
                listed_emails = {_strip_member_prefix(m).lower() for m in change.retained_actions}
                if principal_email.lower() in listed_emails:
                    continue
                if not _resource_matches_gcp(change.affected_resources, resource_name):
                    continue
                matched_member = f"serviceAccount:{principal_email}"
            else:
                removed_emails = {_strip_member_prefix(m).lower(): m for m in change.removed_members}
                matched_member = removed_emails.get(principal_email.lower())
                if not matched_member:
                    continue
                if not _resource_matches_gcp(change.affected_resources, resource_name):
                    continue
                if change.role and not _role_matches_permissions(change.role, observed_perms):
                    continue

            matched_items.add(matched_member)
            primary_perm = observed_perms[0]
            key = (principal_email, caller_proj, primary_perm, resource_name or change.target_name)
            if key in grouped:
                grouped[key].call_count += count
                if last_seen > grouped[key].last_seen:
                    grouped[key].last_seen = last_seen
            else:
                grouped[key] = RuntimeCaller(
                    principal=principal_email,
                    account_id=caller_proj,
                    event_source=str(payload.get("serviceName") or "gcp-audit"),
                    event_name=str(payload.get("methodName") or primary_perm),
                    iam_action=primary_perm,
                    resource_arn=resource_name or change.target_name,
                    call_count=count,
                    last_seen=last_seen,
                    is_cross_account=is_cross,
                    estimated_tier=_infer_tier(principal_email, caller_proj, resource_name or change.target_name),
                )

        elif change.change_kind == "gcp_iam_permission_removed":
            matched_perm = None
            for removed_p in change.removed_actions:
                for obs_p in observed_perms:
                    if fnmatch.fnmatch(obs_p.lower(), removed_p.lower()):
                        matched_perm = removed_p
                        break
                if matched_perm:
                    break
            if not matched_perm:
                continue

            matched_items.add(matched_perm)
            key = (principal_email, caller_proj, matched_perm, resource_name or change.target_name)
            if key in grouped:
                grouped[key].call_count += count
                if last_seen > grouped[key].last_seen:
                    grouped[key].last_seen = last_seen
            else:
                grouped[key] = RuntimeCaller(
                    principal=principal_email,
                    account_id=caller_proj,
                    event_source=str(payload.get("serviceName") or "gcp-audit"),
                    event_name=str(payload.get("methodName") or matched_perm),
                    iam_action=matched_perm,
                    resource_arn=resource_name or change.target_name,
                    call_count=count,
                    last_seen=last_seen,
                    is_cross_account=is_cross,
                    estimated_tier=_infer_tier(principal_email, caller_proj, resource_name or change.target_name),
                )

    callers = sorted(grouped.values(), key=lambda c: c.call_count, reverse=True)
    return callers, matched_items
