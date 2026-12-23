"""Tests for BlastSim v0.3.0 features: AWS resource/trust policies, GCP authoritative IAM wipe, Lake/BQ SQL, and `blastsim init`."""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from blastsim.cli import main
from blastsim.cloudtrail import build_cloudtrail_lake_sql
from blastsim.gcp import build_gcp_bigquery_sql
from blastsim.parser import parse_terraform_plan
from blastsim.scorer import evaluate_change


class TestV03Features(unittest.TestCase):
    def test_aws_s3_bucket_policy_and_kms_policy_diffs(self) -> None:
        plan = {
            "resource_changes": [
                {
                    "address": "aws_s3_bucket_policy.invoices",
                    "type": "aws_s3_bucket_policy",
                    "change": {
                        "actions": ["update"],
                        "before": {
                            "bucket": "corp-prod-invoices",
                            "policy": json.dumps(
                                {
                                    "Version": "2012-10-17",
                                    "Statement": [
                                        {
                                            "Effect": "Allow",
                                            "Principal": {"AWS": ["arn:aws:iam::482188120901:root", "arn:aws:iam::111122223333:root"]},
                                            "Action": ["s3:GetObject"],
                                            "Resource": "arn:aws:s3:::corp-prod-invoices/*",
                                        }
                                    ],
                                }
                            ),
                        },
                        "after": {
                            "bucket": "corp-prod-invoices",
                            "policy": json.dumps(
                                {
                                    "Version": "2012-10-17",
                                    "Statement": [
                                        {
                                            "Effect": "Allow",
                                            "Principal": {"AWS": ["arn:aws:iam::111122223333:root"]},
                                            "Action": ["s3:GetObject"],
                                            "Resource": "arn:aws:s3:::corp-prod-invoices/*",
                                        }
                                    ],
                                }
                            ),
                        },
                    },
                },
                {
                    "address": "aws_kms_key.billing_cmk",
                    "type": "aws_kms_key",
                    "change": {
                        "actions": ["update"],
                        "before": {
                            "arn": "arn:aws:kms:us-east-1:111122223333:key/abcd-1234",
                            "policy": json.dumps(
                                {
                                    "Version": "2012-10-17",
                                    "Statement": [
                                        {
                                            "Effect": "Allow",
                                            "Principal": {"AWS": "*"},
                                            "Action": ["kms:Decrypt", "kms:GenerateDataKey"],
                                            "Resource": "*",
                                        }
                                    ],
                                }
                            ),
                        },
                        "after": {
                            "arn": "arn:aws:kms:us-east-1:111122223333:key/abcd-1234",
                            "policy": json.dumps(
                                {
                                    "Version": "2012-10-17",
                                    "Statement": [
                                        {
                                            "Effect": "Allow",
                                            "Principal": {"AWS": "*"},
                                            "Action": ["kms:GenerateDataKey"],
                                            "Resource": "*",
                                        }
                                    ],
                                }
                            ),
                        },
                    },
                },
            ]
        }

        risky, _, _, _ = parse_terraform_plan(plan)
        self.assertEqual(len(risky), 2)
        self.assertEqual(risky[0].resource_type, "aws_s3_bucket_policy")
        self.assertEqual(risky[0].removed_principals, ["arn:aws:iam::482188120901:root"])
        self.assertEqual(risky[1].resource_type, "aws_kms_key")
        self.assertEqual(risky[1].removed_actions, ["kms:Decrypt"])

    def test_aws_iam_role_trust_policy_removal_matches_assumerole(self) -> None:
        plan = {
            "resource_changes": [
                {
                    "address": "aws_iam_role.cross_acct_billing",
                    "type": "aws_iam_role",
                    "change": {
                        "actions": ["update"],
                        "before": {
                            "name": "cross-acct-billing",
                            "arn": "arn:aws:iam::111122223333:role/cross-acct-billing",
                            "assume_role_policy": json.dumps(
                                {
                                    "Version": "2012-10-17",
                                    "Statement": [
                                        {
                                            "Effect": "Allow",
                                            "Principal": {"AWS": ["arn:aws:iam::482188120901:root"]},
                                            "Action": "sts:AssumeRole",
                                        }
                                    ],
                                }
                            ),
                        },
                        "after": {
                            "name": "cross-acct-billing",
                            "arn": "arn:aws:iam::111122223333:role/cross-acct-billing",
                            "assume_role_policy": json.dumps(
                                {
                                    "Version": "2012-10-17",
                                    "Statement": [
                                        {
                                            "Effect": "Allow",
                                            "Principal": {"AWS": ["arn:aws:iam::111122223333:root"]},
                                            "Action": "sts:AssumeRole",
                                        }
                                    ],
                                }
                            ),
                        },
                    },
                }
            ]
        }
        risky, _, _, acct = parse_terraform_plan(plan)
        self.assertEqual(len(risky), 1)
        self.assertEqual(risky[0].change_kind, "aws_iam_trust_removed")

        records = [
            {
                "eventTime": "2026-12-23T08:00:00Z",
                "eventSource": "sts.amazonaws.com",
                "eventName": "AssumeRole",
                "callCount": 4200,
                "userIdentity": {
                    "accountId": "482188120901",
                    "arn": "arn:aws:sts::482188120901:assumed-role/payments-caller-prod/task-1",
                },
                "requestParameters": {
                    "roleArn": "arn:aws:iam::111122223333:role/cross-acct-billing",
                },
            }
        ]
        finding = evaluate_change(risky[0], records, target_account=acct)
        self.assertGreaterEqual(finding.risk_score, 70)
        self.assertEqual(finding.cross_account_count, 1)
        self.assertIn("AssumeRole", finding.recommendation)

    def test_gcp_authoritative_iam_policy_create_flags_wipe_risk(self) -> None:
        plan = {
            "resource_changes": [
                {
                    "address": "google_project_iam_policy.prod_policy",
                    "type": "google_project_iam_policy",
                    "change": {
                        "actions": ["create"],
                        "before": None,
                        "after": {
                            "project": "prod-shared-01",
                            "policy_data": json.dumps(
                                {
                                    "bindings": [
                                        {
                                            "role": "roles/viewer",
                                            "members": ["serviceAccount:safe-viewer@prod-shared-01.iam.gserviceaccount.com"],
                                        }
                                    ]
                                }
                            ),
                        },
                    },
                }
            ]
        }
        risky, _, _, proj = parse_terraform_plan(plan)
        self.assertEqual(len(risky), 1)
        self.assertEqual(risky[0].change_kind, "gcp_authoritative_iam_wipe")

        # Even with 0 telemetry, authoritative create flags HIGH risk (>= 75)
        f_static = evaluate_change(risky[0], [], target_account=proj)
        self.assertGreaterEqual(f_static.risk_score, 75)
        self.assertIn("google_project_iam_member", f_static.recommendation)

        # With live telemetry showing an UNLISTED prod SA, score jumps to CRITICAL and names the victim
        records = [
            {
                "timestamp": "2026-12-23T09:00:00Z",
                "callCount": 12000,
                "protoPayload": {
                    "serviceName": "storage.googleapis.com",
                    "methodName": "storage.objects.get",
                    "resourceName": "projects/prod-shared-01/buckets/prod-data",
                    "authenticationInfo": {
                        "principalEmail": "checkout-worker@prod-finance-02.iam.gserviceaccount.com"
                    },
                    "authorizationInfo": [{"permission": "storage.objects.get", "granted": True}],
                },
            }
        ]
        f_live = evaluate_change(risky[0], records, target_account=proj)
        self.assertGreaterEqual(f_live.risk_score, 90)
        self.assertEqual(len(f_live.impacted_callers), 1)
        self.assertIn("checkout-worker@prod-finance-02.iam.gserviceaccount.com", f_live.recommendation)

    def test_cloudtrail_lake_and_bigquery_sql_builders(self) -> None:
        plan_aws = {
            "resource_changes": [
                {
                    "address": "aws_iam_policy.p",
                    "type": "aws_iam_policy",
                    "change": {
                        "actions": ["update"],
                        "before": {
                            "name": "p",
                            "policy": json.dumps({"Statement": [{"Effect": "Allow", "Action": ["s3:GetObject"], "Resource": "*"}]}),
                        },
                        "after": {
                            "name": "p",
                            "policy": json.dumps({"Statement": [{"Effect": "Allow", "Action": ["s3:PutObject"], "Resource": "*"}]}),
                        },
                    },
                }
            ]
        }
        aws_changes, _, _, _ = parse_terraform_plan(plan_aws)
        lake_sql = build_cloudtrail_lake_sql("eds-1234-abcd", aws_changes, lookback_days=14)
        self.assertIn("FROM eds-1234-abcd", lake_sql)
        self.assertIn("eventName IN ('GetObject')", lake_sql)
        self.assertIn("errorCode IS NULL", lake_sql)

        with self.assertRaises(ValueError):
            build_cloudtrail_lake_sql("eds; DROP TABLE x", aws_changes)

        bq_sql = build_gcp_bigquery_sql("audit-proj.audit_ds.cloudaudit_data_access", [], lookback_days=30)
        self.assertIn("FROM `audit-proj.audit_ds.cloudaudit_data_access`", bq_sql)
        self.assertIn("INTERVAL 30 DAY", bq_sql)

        with self.assertRaises(ValueError):
            build_gcp_bigquery_sql("invalid_table_name", [])

    def test_blastsim_init_scaffolds_workflow(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_file = Path(tmp) / ".github" / "workflows" / "blastsim.yml"
            buf = io.StringIO()
            with redirect_stdout(buf):
                code = main(["init", "--cloud", "all", "--output", str(out_file)])
            self.assertEqual(code, 0)
            self.assertTrue(out_file.exists())
            content = out_file.read_text(encoding="utf-8")
            self.assertIn("uses: theparasthakurnew/blastsim@v1", content)
            self.assertIn("cloudtrail_lake_id", content)
            self.assertIn("gcp_bq_table", content)


if __name__ == "__main__":
    unittest.main()
