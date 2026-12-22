"""Unit and end-to-end tests for Google Cloud (GCP) Terraform parsing, Audit Logs, and CLI."""

from __future__ import annotations

import io
import json
import unittest
from contextlib import redirect_stdout

from blastsim.cli import main
from blastsim.parser import parse_terraform_plan
from blastsim.scorer import evaluate_change


class TestGCPSupport(unittest.TestCase):
    def test_parses_gcp_iam_binding_and_detects_cross_project_caller(self) -> None:
        plan = {
            "resource_changes": [
                {
                    "address": "google_storage_bucket_iam_binding.invoices",
                    "type": "google_storage_bucket_iam_binding",
                    "change": {
                        "actions": ["update"],
                        "before": {
                            "bucket": "corp-prod-invoices-gcs",
                            "project": "prod-shared-01",
                            "role": "roles/storage.objectViewer",
                            "members": [
                                "serviceAccount:invoice-worker@prod-finance-02.iam.gserviceaccount.com",
                                "serviceAccount:stale-bot@dev-sandbox-09.iam.gserviceaccount.com",
                            ],
                        },
                        "after": {
                            "bucket": "corp-prod-invoices-gcs",
                            "project": "prod-shared-01",
                            "role": "roles/storage.objectViewer",
                            "members": [],
                        },
                    },
                }
            ]
        }

        risky, _, total, proj = parse_terraform_plan(plan)
        self.assertEqual(total, 1)
        self.assertEqual(proj, "prod-shared-01")
        self.assertEqual(len(risky), 1)
        self.assertEqual(risky[0].cloud_provider, "gcp")
        self.assertEqual(risky[0].change_kind, "gcp_iam_member_removed")

        records = [
            {
                "timestamp": "2026-12-22T10:00:00Z",
                "callCount": 16420,
                "protoPayload": {
                    "serviceName": "storage.googleapis.com",
                    "methodName": "storage.objects.get",
                    "resourceName": "projects/_/buckets/corp-prod-invoices-gcs/objects/inv.pdf",
                    "authenticationInfo": {
                        "principalEmail": "invoice-worker@prod-finance-02.iam.gserviceaccount.com"
                    },
                    "authorizationInfo": [
                        {"permission": "storage.objects.get", "granted": True}
                    ],
                },
            }
        ]

        finding = evaluate_change(risky[0], records, target_account="prod-shared-01")
        self.assertGreaterEqual(finding.risk_score, 80)
        self.assertEqual(finding.cross_account_count, 1)
        self.assertEqual(finding.safe_removals, ["serviceAccount:stale-bot@dev-sandbox-09.iam.gserviceaccount.com"])
        self.assertEqual(finding.unsafe_removals, ["serviceAccount:invoice-worker@prod-finance-02.iam.gserviceaccount.com"])
        self.assertIn("Safe to revoke serviceAccount:stale-bot@dev-sandbox-09.iam.gserviceaccount.com", finding.recommendation)

    def test_parses_gcp_custom_role_permission_removal(self) -> None:
        plan = {
            "resource_changes": [
                {
                    "address": "google_project_iam_custom_role.billing_reader",
                    "type": "google_project_iam_custom_role",
                    "change": {
                        "actions": ["update"],
                        "before": {
                            "role_id": "billingReader",
                            "project": "prod-shared-01",
                            "permissions": ["bigquery.tables.getData", "bigquery.datasets.get"],
                        },
                        "after": {
                            "role_id": "billingReader",
                            "project": "prod-shared-01",
                            "permissions": ["bigquery.datasets.get"],
                        },
                    },
                }
            ]
        }
        risky, _, _, _ = parse_terraform_plan(plan)
        self.assertEqual(len(risky), 1)
        self.assertEqual(risky[0].change_kind, "gcp_iam_permission_removed")
        self.assertEqual(risky[0].removed_actions, ["bigquery.tables.getData"])

        records = [
            {
                "timestamp": "2026-12-22T10:00:00Z",
                "callCount": 2400,
                "protoPayload": {
                    "serviceName": "bigquery.googleapis.com",
                    "methodName": "google.cloud.bigquery.v2.TableDataService.List",
                    "authenticationInfo": {
                        "principalEmail": "analytics-etl@prod-analytics-05.iam.gserviceaccount.com"
                    },
                    "authorizationInfo": [
                        {"permission": "bigquery.tables.getData", "granted": True}
                    ],
                },
            }
        ]
        finding = evaluate_change(risky[0], records, target_account="prod-shared-01")
        self.assertEqual(finding.total_calls_observed, 2400)
        self.assertEqual(finding.cross_account_count, 1)

    def test_parses_gcp_firewall_cidr_removal_and_flow_log_match(self) -> None:
        plan = {
            "resource_changes": [
                {
                    "address": "google_compute_firewall.allow_pg",
                    "type": "google_compute_firewall",
                    "change": {
                        "actions": ["update"],
                        "before": {
                            "name": "allow-prod-cloudsql-pg",
                            "project": "prod-shared-01",
                            "direction": "INGRESS",
                            "disabled": False,
                            "source_ranges": ["10.20.0.0/16", "10.64.8.0/24"],
                            "allow": [{"protocol": "tcp", "ports": ["5432"]}],
                        },
                        "after": {
                            "name": "allow-prod-cloudsql-pg",
                            "project": "prod-shared-01",
                            "direction": "INGRESS",
                            "disabled": False,
                            "source_ranges": ["10.20.0.0/16"],
                            "allow": [{"protocol": "tcp", "ports": ["5432"]}],
                        },
                    },
                }
            ]
        }
        risky, _, _, _ = parse_terraform_plan(plan)
        self.assertEqual(len(risky), 1)
        self.assertEqual(risky[0].change_kind, "gcp_firewall_ingress_removed")
        self.assertEqual(risky[0].removed_cidrs, ["10.64.8.0/24"])

        records = [
            {
                "src_ip": "10.64.8.24",
                "dest_port": 5432,
                "protocol": "tcp",
                "firewallRule": "allow-prod-cloudsql-pg",
                "callerService": "gke-risk-engine-prod",
                "callerProject": "prod-risk-03",
                "connectionCount": 54800,
            }
        ]
        finding = evaluate_change(risky[0], records, target_account="prod-shared-01")
        self.assertGreaterEqual(finding.risk_score, 80)
        self.assertIn("10.64.8.24/32", finding.recommendation)

    def test_cli_demo_gcp_and_multi_cloud(self) -> None:
        buf_gcp = io.StringIO()
        with redirect_stdout(buf_gcp):
            code_gcp = main(["demo", "--cloud", "gcp", "--format", "json"])
        self.assertEqual(code_gcp, 2)
        payload_gcp = json.loads(buf_gcp.getvalue())
        self.assertEqual(payload_gcp["status"], "BLOCKED")
        self.assertEqual(len(payload_gcp["findings"]), 2)
        self.assertTrue(all(f["cloud_provider"] == "gcp" for f in payload_gcp["findings"]))

        buf_all = io.StringIO()
        with redirect_stdout(buf_all):
            code_all = main(["demo", "--cloud", "all", "--format", "json"])
        self.assertEqual(code_all, 2)
        payload_all = json.loads(buf_all.getvalue())
        providers = {f["cloud_provider"] for f in payload_all["findings"]}
        self.assertEqual(providers, {"aws", "gcp"})


if __name__ == "__main__":
    unittest.main()
