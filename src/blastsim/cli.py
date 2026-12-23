"""Command-line interface for BlastSim (AWS + Google Cloud)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

from . import __version__
from .cloudtrail import (
    fetch_cloudtrail_lake_events,
    fetch_live_cloudtrail_events,
    load_events_from_file,
)
from .formatters import format_html, format_markdown, format_terminal
from .gcp import fetch_gcp_bigquery_audit_logs, fetch_live_gcp_audit_logs
from .parser import load_terraform_plan
from .scorer import run_simulation


def _bundled_data_dir() -> Path:
    return Path(__file__).resolve().parent / "data"


def _render_init_workflow(cloud: str, fail_threshold: int) -> str:
    provider_line = "auto" if cloud == "all" else cloud
    extra_inputs = ""
    if cloud in ("aws", "all"):
        extra_inputs += (
            "          # Optional: Use CloudTrail Lake for S3/DynamoDB Data Events & AWS Organizations\n"
            "          # cloudtrail_lake_id: ${{ vars.CLOUDTRAIL_LAKE_EDS_ID }}\n"
        )
    if cloud in ("gcp", "all"):
        extra_inputs += (
            "          # Optional: Set GCP project or BigQuery Audit Log sink table for Data Access logs\n"
            "          # gcp_project: ${{ vars.GCP_PROJECT_ID }}\n"
            "          # gcp_bq_table: ${{ vars.GCP_AUDIT_BQ_TABLE }}\n"
        )

    return f"""name: BlastSim Cloud Change Check

on:
  pull_request:
    paths:
      - "**/*.tf"
      - "**/*.tfvars"

permissions:
  contents: read
  pull-requests: write
  id-token: write

jobs:
  blastsim:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7

      # Configure your read-only cloud credentials (AWS OIDC or GCP Workload Identity)
      # See docs/iam-policy-readonly.json and docs/gcp-role-readonly.yaml

      - name: Generate Terraform JSON Plan
        run: |
          terraform init -input=false
          terraform plan -no-color -out=tfplan
          terraform show -json tfplan > tfplan.json

      - name: Run BlastSim Flight Simulator
        uses: theparasthakurnew/blastsim@v1
        with:
          plan_path: tfplan.json
          provider: "{provider_line}"
          live_aws: "true"
          lookback_days: "30"
          fail_threshold: "{fail_threshold}"
{extra_inputs}"""


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="blastsim",
        description="BlastSim — Multi-Cloud Change Flight Simulator (AWS & GCP Terraform IAM, resource policy & firewall blast-radius checker).",
    )
    parser.add_argument("--version", action="version", version=f"blastsim {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    # `blastsim demo`
    demo = sub.add_parser(
        "demo",
        help="Run a zero-config built-in simulation showing cross-account/cross-project IAM & firewall breakage (no cloud credentials required).",
    )
    demo.add_argument(
        "--cloud",
        choices=["aws", "gcp", "all"],
        default="aws",
        help="Cloud demo scenario to run: aws, gcp, or all (multi-cloud) (default: aws).",
    )
    demo.add_argument("--format", choices=["terminal", "markdown", "json"], default="terminal")
    demo.add_argument("--html", type=Path, default=None, help="Optional path to write a self-contained HTML blast-radius graph.")
    demo.add_argument("--fail-threshold", type=int, default=50, help="Exit with code 2 when overall score >= threshold (default: 50).")
    demo.add_argument("--no-fail", action="store_true", help="Always exit 0 even when score exceeds fail-threshold.")

    # `blastsim init`
    init_cmd = sub.add_parser(
        "init",
        help="Scaffold a ready-to-commit `.github/workflows/blastsim.yml` GitHub Action workflow in the current Terraform repo.",
    )
    init_cmd.add_argument("--cloud", choices=["aws", "gcp", "all"], default="all", help="Target cloud provider(s) (default: all).")
    init_cmd.add_argument(
        "--output",
        type=Path,
        default=Path(".github/workflows/blastsim.yml"),
        help="Destination workflow YAML path (default: .github/workflows/blastsim.yml).",
    )
    init_cmd.add_argument("--fail-threshold", type=int, default=50, help="CI merge gate score threshold (default: 50).")
    init_cmd.add_argument("--force", action="store_true", help="Overwrite existing workflow file if present.")

    # `blastsim check`
    chk = sub.add_parser(
        "check",
        help="Simulate blast radius of a `terraform show -json tfplan` file against live AWS CloudTrail / CloudTrail Lake / GCP Audit Logs / BigQuery or local JSON.",
    )
    chk.add_argument("--plan", type=Path, required=True, help="Path to Terraform JSON plan (`terraform show -json tfplan > tfplan.json`).")
    chk.add_argument(
        "--provider",
        choices=["auto", "aws", "gcp"],
        default="auto",
        help="Cloud provider for live telemetry lookup (default: auto-detected from Terraform resource types).",
    )
    chk.add_argument("--events", type=Path, default=None, help="Path to offline CloudTrail / GCP Cloud Audit Logs / VPC Flow Log JSON records.")
    chk.add_argument("--live", action="store_true", help="Query live read-only AWS CloudTrail and/or GCP Cloud Audit Logs.")
    chk.add_argument(
        "--cloudtrail-lake",
        type=str,
        default=None,
        help="AWS CloudTrail Lake Event Data Store ID (queries both Management + S3/DynamoDB/Lambda Data Events across Organizations).",
    )
    chk.add_argument(
        "--gcp-bq-table",
        type=str,
        default=None,
        help="GCP BigQuery Cloud Audit Log sink table (format: project.dataset.table) for high-volume Data Access logs.",
    )
    chk.add_argument("--days", type=int, default=30, help="Telemetry lookback window in days (default: 30).")
    chk.add_argument("--region", type=str, default=None, help="AWS region for live CloudTrail / CloudTrail Lake lookup.")
    chk.add_argument("--profile", type=str, default=None, help="AWS named profile for live CloudTrail lookup.")
    chk.add_argument("--gcp-project", type=str, default=None, help="GCP project ID for live Cloud Audit Logs / BigQuery lookup.")
    chk.add_argument("--account-id", type=str, default="", help="Override target AWS account ID or GCP project ID for cross-boundary detection.")
    chk.add_argument("--format", choices=["terminal", "markdown", "json"], default="terminal")
    chk.add_argument("--output", type=Path, default=None, help="Optional file path to write formatted report output.")
    chk.add_argument("--html", type=Path, default=None, help="Optional path to write a self-contained HTML blast-radius graph.")
    chk.add_argument("--fail-threshold", type=int, default=50, help="Exit with code 2 when overall score >= threshold (default: 50).")
    chk.add_argument("--no-fail", action="store_true", help="Always exit 0 even when score exceeds fail-threshold.")

    return parser


def _emit_report(report, fmt: str, output_path: Optional[Path], html_path: Optional[Path]) -> None:
    if fmt == "json":
        rendered = json.dumps(report.to_dict(), indent=2)
    elif fmt == "markdown":
        rendered = format_markdown(report)
    else:
        rendered = format_terminal(report)

    if output_path:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(rendered, encoding="utf-8")
    else:
        print(rendered)

    if html_path:
        html_path.parent.mkdir(parents=True, exist_ok=True)
        html_path.write_text(format_html(report), encoding="utf-8")
        print(f"HTML blast-radius graph written to: {html_path}", file=sys.stderr)


def main(argv: Optional[List[str]] = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.command == "init":
        dest: Path = args.output
        if dest.exists() and not args.force:
            print(f"File '{dest}' already exists. Pass --force to overwrite.", file=sys.stderr)
            return 1
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(_render_init_workflow(args.cloud, args.fail_threshold), encoding="utf-8")
        print(f"Created BlastSim GitHub Action workflow: {dest}")
        print("Next: configure read-only AWS/GCP OIDC credentials and open a Terraform PR.")
        return 0

    if args.command == "demo":
        data_dir = _bundled_data_dir()
        if args.cloud == "gcp":
            risky, safe, total, proj = load_terraform_plan(data_dir / "demo_gcp_tfplan.json")
            records = load_events_from_file(data_dir / "demo_gcp_audit_logs.json")
            plan_src = "bundled://demo_gcp_tfplan.json (GCP PR #204)"
            tel_src = "bundled://demo_gcp_audit_logs.json (Cloud Audit + VPC Flow)"
            acct = proj
        elif args.cloud == "all":
            aws_r, aws_s, aws_t, aws_acct = load_terraform_plan(data_dir / "demo_tfplan.json")
            gcp_r, gcp_s, gcp_t, gcp_proj = load_terraform_plan(data_dir / "demo_gcp_tfplan.json")
            risky = aws_r + gcp_r
            safe = aws_s + gcp_s
            total = aws_t + gcp_t
            records = load_events_from_file(data_dir / "demo_cloudtrail.json") + load_events_from_file(
                data_dir / "demo_gcp_audit_logs.json"
            )
            plan_src = "bundled://multi-cloud (AWS + GCP)"
            tel_src = "bundled://cloudtrail + gcp-audit-logs"
            acct = f"{aws_acct} / {gcp_proj}"
        else:
            risky, safe, total, acct = load_terraform_plan(data_dir / "demo_tfplan.json")
            records = load_events_from_file(data_dir / "demo_cloudtrail.json")
            plan_src = "bundled://demo_tfplan.json (PR #1842)"
            tel_src = "bundled://demo_cloudtrail.json"

        report = run_simulation(
            plan_source=plan_src,
            telemetry_source=tel_src,
            risky_changes=risky,
            safe_summaries=safe,
            total_resource_changes=total,
            records=records,
            target_account=acct,
            lookback_days=30,
            fail_threshold=args.fail_threshold,
        )
        _emit_report(report, args.format, None, args.html)
        if not args.no_fail and report.status == "BLOCKED":
            return 2
        return 0

    if args.command == "check":
        try:
            risky, safe, total, detected_acct = load_terraform_plan(args.plan)
        except Exception as exc:
            print(f"Error reading Terraform plan: {exc}", file=sys.stderr)
            return 1

        use_live_backend = bool(args.live or args.cloudtrail_lake or args.gcp_bq_table)
        if use_live_backend and args.events:
            print("Error: Specify either live telemetry (--live/--cloudtrail-lake/--gcp-bq-table) or --events, not both.", file=sys.stderr)
            return 1

        detected_providers = {ch.cloud_provider for ch in risky}
        if args.provider == "auto":
            active_providers = detected_providers or {"aws"}
        else:
            active_providers = {args.provider}

        records: List[Dict[str, Any]] = []
        if use_live_backend:
            sources: List[str] = []
            try:
                if args.cloudtrail_lake:
                    aws_changes = [ch for ch in risky if ch.cloud_provider == "aws"]
                    records.extend(
                        fetch_cloudtrail_lake_events(
                            args.cloudtrail_lake,
                            aws_changes or risky,
                            lookback_days=args.days,
                            region=args.region,
                            profile=args.profile,
                        )
                    )
                    sources.append(f"aws-cloudtrail-lake ({args.cloudtrail_lake})")
                elif args.live and "aws" in active_providers:
                    aws_changes = [ch for ch in risky if ch.cloud_provider == "aws"]
                    records.extend(
                        fetch_live_cloudtrail_events(
                            aws_changes or risky,
                            lookback_days=args.days,
                            region=args.region,
                            profile=args.profile,
                        )
                    )
                    sources.append(f"aws-cloudtrail-live ({args.region or 'default-region'})")

                if args.gcp_bq_table:
                    gcp_changes = [ch for ch in risky if ch.cloud_provider == "gcp"]
                    records.extend(
                        fetch_gcp_bigquery_audit_logs(
                            args.gcp_bq_table,
                            gcp_changes or risky,
                            lookback_days=args.days,
                            project_id=args.gcp_project or args.account_id or None,
                        )
                    )
                    sources.append(f"gcp-bigquery-audit ({args.gcp_bq_table})")
                elif args.live and "gcp" in active_providers:
                    gcp_changes = [ch for ch in risky if ch.cloud_provider == "gcp"]
                    records.extend(
                        fetch_live_gcp_audit_logs(
                            gcp_changes or risky,
                            project_id=args.gcp_project or args.account_id or None,
                            lookback_days=args.days,
                        )
                    )
                    sources.append(f"gcp-audit-logs-live ({args.gcp_project or detected_acct or 'default-project'})")

                telemetry_source = " + ".join(sources) or "live-empty"
            except Exception as exc:
                print(f"Error querying live cloud telemetry: {exc}", file=sys.stderr)
                return 1
        elif args.events:
            try:
                records = load_events_from_file(args.events)
                telemetry_source = str(args.events)
            except Exception as exc:
                print(f"Error reading telemetry events file: {exc}", file=sys.stderr)
                return 1
        else:
            telemetry_source = "static-plan-only (pass --live, --cloudtrail-lake, --gcp-bq-table, or --events)"

        target_id = args.account_id or args.gcp_project or detected_acct
        report = run_simulation(
            plan_source=str(args.plan),
            telemetry_source=telemetry_source,
            risky_changes=risky,
            safe_summaries=safe,
            total_resource_changes=total,
            records=records,
            target_account=target_id,
            lookback_days=args.days,
            fail_threshold=args.fail_threshold,
        )
        _emit_report(report, args.format, args.output, args.html)
        if not args.no_fail and report.status == "BLOCKED":
            return 2
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
