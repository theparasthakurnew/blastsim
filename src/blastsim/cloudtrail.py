"""Runtime telemetry providers (AWS CloudTrail LookupEvents, CloudTrail Lake SQL, and offline JSON)."""

from __future__ import annotations

import datetime as dt
import fnmatch
import ipaddress
import json
import re
import time
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

from .models import PlannedChange, RuntimeCaller

PROD_KEYWORDS = (
    "prod",
    "billing",
    "payment",
    "checkout",
    "fraud",
    "auth",
    "finance",
    "erp",
    "core",
    "order",
)

SAFE_ID_RE = re.compile(r"^[a-zA-Z0-9-]+$")
SAFE_EVENT_RE = re.compile(r"^[A-Za-z0-9_]+$")


def _normalize_service(event_source: str) -> str:
    """Convert 's3.amazonaws.com' -> 's3'."""
    src = (event_source or "").strip().lower()
    if src.endswith(".amazonaws.com"):
        src = src[: -len(".amazonaws.com")]
    return src


def _extract_principal(record: Dict[str, Any]) -> Tuple[str, str]:
    """Return (principal_display, account_id) from a CloudTrail record."""
    ui = record.get("userIdentity") or {}
    account_id = str(ui.get("accountId") or record.get("accountId") or "unknown")
    arn = str(ui.get("arn") or "")
    session_ctx = (ui.get("sessionContext") or {}).get("sessionIssuer") or {}
    issuer_name = str(session_ctx.get("userName") or "")
    user_name = str(ui.get("userName") or "")

    if issuer_name:
        principal = f"role/{issuer_name}"
    elif ":assumed-role/" in arn:
        parts = arn.split(":assumed-role/", 1)[1].split("/")
        principal = f"role/{parts[0]}" if parts else arn
    elif user_name:
        principal = user_name
    elif arn:
        principal = arn.split(":")[-1]
    else:
        principal = str(record.get("principal") or "unknown-principal")

    return principal, account_id


def _extract_resource_arns(record: Dict[str, Any]) -> List[str]:
    arns: List[str] = []
    for res in record.get("resources") or []:
        if isinstance(res, dict) and res.get("ARN"):
            arns.append(str(res["ARN"]))
    req = record.get("requestParameters") or {}
    if isinstance(req, dict):
        bucket = req.get("bucketName")
        key = req.get("key")
        if bucket:
            if key:
                arns.append(f"arn:aws:s3:::{bucket}/{key}")
            else:
                arns.append(f"arn:aws:s3:::{bucket}")
        for arn_key in ("roleArn", "resourceArn", "secretId", "keyId", "queueUrl", "tableName"):
            if req.get(arn_key):
                arns.append(str(req[arn_key]))
    if record.get("resourceArn"):
        arns.append(str(record["resourceArn"]))
    return arns or ["*"]


def _infer_tier(principal: str, account_id: str, resource_arn: str) -> str:
    combined = f"{principal} {account_id} {resource_arn}".lower()
    if any(k in combined for k in PROD_KEYWORDS):
        return "Tier-1 Prod"
    if any(k in combined for k in ("staging", "uat", "preprod", "qa")):
        return "Tier-2 Staging"
    if any(k in combined for k in ("dev", "sandbox", "test")):
        return "Non-Prod Dev"
    return "Tier-2"


def load_events_from_file(path: Path) -> List[Dict[str, Any]]:
    """Load CloudTrail / GCP Audit Logs / VPC flow telemetry records from a JSON file."""
    raw = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(raw, dict) and isinstance(raw.get("Records"), list):
        return raw["Records"]
    if isinstance(raw, list):
        return raw
    raise ValueError(f"Unsupported telemetry JSON format in '{path}'. Expected list or {{\"Records\": [...]}}.")


def _extract_event_names(changes: Iterable[PlannedChange]) -> List[str]:
    event_names: Set[str] = set()
    for ch in changes:
        for act in ch.removed_actions:
            if ":" in act:
                _, action_part = act.split(":", 1)
                if "*" not in action_part and "?" not in action_part and SAFE_EVENT_RE.match(action_part):
                    event_names.add(action_part)
    return sorted(event_names)


def build_cloudtrail_lake_sql(
    event_data_store_id: str,
    changes: Iterable[PlannedChange],
    lookback_days: int = 30,
    limit: int = 500,
) -> str:
    """Build a safe Trino SQL query for AWS CloudTrail Lake (supports Management + S3/DynamoDB/Lambda Data Events)."""
    eds_id = event_data_store_id.strip()
    if not SAFE_ID_RE.match(eds_id):
        raise ValueError(f"Invalid CloudTrail Lake Event Data Store ID: '{event_data_store_id}'")

    start_iso = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=int(lookback_days))).strftime(
        "%Y-%m-%d %H:%M:%S"
    )
    event_names = _extract_event_names(changes)
    where_clauses = [
        f"eventTime >= '{start_iso}'",
        "errorCode IS NULL",
    ]
    if event_names:
        quoted = ", ".join(f"'{n}'" for n in event_names)
        where_clauses.append(f"eventName IN ({quoted})")

    where_sql = " AND ".join(where_clauses)
    return (
        "SELECT eventSource, eventName, userIdentity.arn AS principal_arn, "
        "userIdentity.accountId AS account_id, "
        "element_at(resources, 1).ARN AS resource_arn, "
        "COUNT(*) AS call_count, MAX(eventTime) AS last_seen "
        f"FROM {eds_id} "
        f"WHERE {where_sql} "
        "GROUP BY 1, 2, 3, 4, 5 "
        "ORDER BY call_count DESC "
        f"LIMIT {int(limit)}"
    )


def fetch_cloudtrail_lake_events(
    event_data_store_id: str,
    changes: Iterable[PlannedChange],
    lookback_days: int = 30,
    region: Optional[str] = None,
    profile: Optional[str] = None,
    timeout_seconds: int = 60,
) -> List[Dict[str, Any]]:
    """Query AWS CloudTrail Lake via read-only StartQuery/GetQueryResults (supports Data Events + Organizations)."""
    try:
        import boto3  # type: ignore
    except ImportError as exc:
        raise RuntimeError(
            "CloudTrail Lake mode requires 'boto3'. Install it with: pip install 'blastsim[aws]'"
        ) from exc

    sql = build_cloudtrail_lake_sql(event_data_store_id, changes, lookback_days=lookback_days)
    session_kwargs: Dict[str, Any] = {}
    if profile:
        session_kwargs["profile_name"] = profile
    if region:
        session_kwargs["region_name"] = region

    ct = boto3.Session(**session_kwargs).client("cloudtrail")
    start_resp = ct.start_query(QueryStatement=sql)
    query_id = start_resp["QueryId"]

    deadline = time.monotonic() + timeout_seconds
    status = "RUNNING"
    while time.monotonic() < deadline:
        desc = ct.describe_query(QueryId=query_id)
        status = desc.get("QueryStatus", "FAILED")
        if status == "FINISHED":
            break
        if status in ("FAILED", "CANCELLED", "TIMED_OUT"):
            raise RuntimeError(f"CloudTrail Lake query {query_id} ended with status {status}: {desc.get('ErrorMessage', '')}")
        time.sleep(1.5)

    if status != "FINISHED":
        raise RuntimeError(f"CloudTrail Lake query {query_id} timed out after {timeout_seconds}s")

    records: List[Dict[str, Any]] = []
    next_token: Optional[str] = None
    while True:
        kwargs: Dict[str, Any] = {"QueryId": query_id, "MaxQueryResults": 500}
        if next_token:
            kwargs["NextToken"] = next_token
        res = ct.get_query_results(**kwargs)
        for row_items in res.get("QueryResultRows", []):
            row: Dict[str, str] = {}
            for col in row_items:
                row.update(col)
            records.append(
                {
                    "eventSource": row.get("eventSource", ""),
                    "eventName": row.get("eventName", ""),
                    "eventTime": row.get("last_seen", "recent"),
                    "callCount": int(row.get("call_count") or 1),
                    "resourceArn": row.get("resource_arn") or "*",
                    "userIdentity": {
                        "arn": row.get("principal_arn", ""),
                        "accountId": row.get("account_id", "unknown"),
                    },
                }
            )
        next_token = res.get("NextToken")
        if not next_token:
            break

    return records


def fetch_live_cloudtrail_events(
    changes: Iterable[PlannedChange],
    lookback_days: int = 30,
    region: Optional[str] = None,
    profile: Optional[str] = None,
    max_events_per_action: int = 200,
) -> List[Dict[str, Any]]:
    """Fetch read-only CloudTrail LookupEvents matching planned IAM action removals."""
    try:
        import boto3  # type: ignore
    except ImportError as exc:
        raise RuntimeError(
            "Live AWS mode requires 'boto3'. Install it with: pip install 'blastsim[aws]' (or pip install boto3)"
        ) from exc

    session_kwargs: Dict[str, Any] = {}
    if profile:
        session_kwargs["profile_name"] = profile
    if region:
        session_kwargs["region_name"] = region

    session = boto3.Session(**session_kwargs)
    ct = session.client("cloudtrail")

    end_time = dt.datetime.now(dt.timezone.utc)
    start_time = end_time - dt.timedelta(days=lookback_days)
    event_names = _extract_event_names(changes)

    records: List[Dict[str, Any]] = []
    if not event_names:
        resp = ct.lookup_events(StartTime=start_time, EndTime=end_time, MaxResults=50)
        for ev in resp.get("Events", []):
            raw_ct = ev.get("CloudTrailEvent")
            if raw_ct:
                try:
                    records.append(json.loads(raw_ct))
                except json.JSONDecodeError:
                    continue
        return records

    for event_name in event_names:
        fetched = 0
        paginator = ct.get_paginator("lookup_events")
        pages = paginator.paginate(
            LookupAttributes=[{"AttributeKey": "EventName", "AttributeValue": event_name}],
            StartTime=start_time,
            EndTime=end_time,
        )
        for page in pages:
            for ev in page.get("Events", []):
                raw_ct = ev.get("CloudTrailEvent")
                if not raw_ct:
                    continue
                try:
                    records.append(json.loads(raw_ct))
                except json.JSONDecodeError:
                    continue
                fetched += 1
                if fetched >= max_events_per_action:
                    break
            if fetched >= max_events_per_action:
                break

    return records


def _iam_action_matches(pattern: str, iam_action: str) -> bool:
    """Match an IAM action pattern (supports wildcards like s3:* or s3:Get*) case-insensitively."""
    return fnmatch.fnmatch(iam_action.lower(), pattern.lower())


def _resource_matches(policy_resources: List[str], event_arns: List[str]) -> bool:
    if not policy_resources or "*" in policy_resources:
        return True
    for p_res in policy_resources:
        for e_arn in event_arns:
            if e_arn == "*" or fnmatch.fnmatch(e_arn.lower(), p_res.lower()):
                return True
            if p_res.endswith("/*") and fnmatch.fnmatch(e_arn.lower(), p_res[:-2].lower()):
                return True
    return False


def _principal_matches(removed_principals: List[str], caller_arn: str, caller_acct: str) -> bool:
    if not removed_principals:
        return True
    c_arn = (caller_arn or "").lower()
    c_acct = (caller_acct or "").lower()
    for p in removed_principals:
        pl = p.lower()
        if pl == "*":
            return True
        if c_arn and (pl == c_arn or fnmatch.fnmatch(c_arn, pl) or (pl.endswith(":root") and c_acct and c_acct in pl)):
            return True
        if c_acct and c_acct != "unknown" and c_acct in pl:
            return True
    return False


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


def match_runtime_callers(
    change: PlannedChange,
    records: Iterable[Dict[str, Any]],
    target_account: str = "",
) -> Tuple[List[RuntimeCaller], Set[str]]:
    """Correlate an AWS PlannedChange against raw CloudTrail / Flow Log records."""
    effective_target_acct = change.target_account or target_account
    grouped: Dict[Tuple[str, str, str, str], RuntimeCaller] = {}
    matched_items: Set[str] = set()

    for rec in records:
        if not isinstance(rec, dict):
            continue

        # Branch A: Security Group ingress removal matched against VPC Flow Log / Network telemetry records
        if change.change_kind == "sg_ingress_removed":
            src_ip = str(rec.get("sourceIPAddress") or rec.get("srcAddr") or "")
            dst_port = rec.get("dstPort")
            rec_sg = str(rec.get("securityGroupId") or rec.get("securityGroupName") or "")

            if not src_ip or dst_port is None:
                continue

            port_ok = True
            if change.from_port is not None and change.to_port is not None:
                port_ok = int(change.from_port) <= int(dst_port) <= int(change.to_port)

            sg_ok = (not rec_sg) or (rec_sg == change.target_name) or (change.target_name in rec_sg)
            if not (port_ok and sg_ok):
                continue

            matched_cidr = None
            for cidr in change.removed_cidrs:
                if _ip_in_cidrs(src_ip, [cidr]):
                    matched_cidr = cidr
                    break
            if not matched_cidr:
                continue

            matched_items.add(matched_cidr)
            principal = str(rec.get("callerService") or f"host/{src_ip}")
            acct_id = str(rec.get("accountId") or (rec.get("userIdentity") or {}).get("accountId") or "unknown")
            count = int(rec.get("callCount") or rec.get("connectionCount") or 1)
            last_seen = str(rec.get("eventTime") or "recent")
            proto = str(rec.get("protocol") or change.protocol or "tcp").upper()
            action_label = f"{proto}:{dst_port}"
            key = (principal, acct_id, action_label, matched_cidr)

            is_cross = bool(effective_target_acct and acct_id != "unknown" and acct_id != effective_target_acct)
            if key in grouped:
                grouped[key].call_count += count
                if last_seen > grouped[key].last_seen:
                    grouped[key].last_seen = last_seen
            else:
                grouped[key] = RuntimeCaller(
                    principal=principal,
                    account_id=acct_id,
                    event_source="vpc-flow-logs",
                    event_name=action_label,
                    iam_action=action_label,
                    resource_arn=f"{change.target_name} ({matched_cidr})",
                    call_count=count,
                    last_seen=last_seen,
                    source_ip=src_ip,
                    is_cross_account=is_cross,
                    estimated_tier=_infer_tier(principal, acct_id, change.target_name),
                )
            continue

        # Branch B: IAM policy, Resource Policy (S3/KMS/SQS/SNS), or Role Trust Policy removals
        if change.change_kind in ("iam_action_removed", "iam_resource_narrowed", "aws_iam_trust_removed", "resource_deleted"):
            if rec.get("errorCode"):
                continue
            event_source = _normalize_service(str(rec.get("eventSource") or ""))
            event_name = str(rec.get("eventName") or "")
            if not event_source or not event_name:
                continue

            iam_action = f"{event_source}:{event_name}"
            matched_pattern = None
            for pat in change.removed_actions:
                if _iam_action_matches(pat, iam_action):
                    matched_pattern = pat
                    break
            if not matched_pattern:
                continue

            event_arns = _extract_resource_arns(rec)
            if not _resource_matches(change.affected_resources, event_arns):
                continue

            principal, acct_id = _extract_principal(rec)
            caller_arn = str((rec.get("userIdentity") or {}).get("arn") or "")
            if change.removed_principals and not _principal_matches(change.removed_principals, caller_arn, acct_id):
                continue

            if change.change_kind == "aws_iam_trust_removed" and change.removed_principals:
                for p in change.removed_principals:
                    if _principal_matches([p], caller_arn, acct_id):
                        matched_items.add(p)
            else:
                matched_items.add(matched_pattern)

            count = int(rec.get("callCount") or 1)
            last_seen = str(rec.get("eventTime") or "recent")
            primary_arn = event_arns[0]
            key = (principal, acct_id, iam_action, primary_arn)

            is_cross = bool(effective_target_acct and acct_id != "unknown" and acct_id != effective_target_acct)
            if key in grouped:
                grouped[key].call_count += count
                if last_seen > grouped[key].last_seen:
                    grouped[key].last_seen = last_seen
            else:
                grouped[key] = RuntimeCaller(
                    principal=principal,
                    account_id=acct_id,
                    event_source=event_source,
                    event_name=event_name,
                    iam_action=iam_action,
                    resource_arn=primary_arn,
                    call_count=count,
                    last_seen=last_seen,
                    source_ip=str(rec.get("sourceIPAddress") or ""),
                    is_cross_account=is_cross,
                    estimated_tier=_infer_tier(principal, acct_id, primary_arn),
                )

    callers = sorted(grouped.values(), key=lambda c: c.call_count, reverse=True)
    return callers, matched_items
