"""Unit tests for CloudTrail matching, CIDR matching, and blast-radius scoring."""

from __future__ import annotations

import unittest

from blastsim.models import PlannedChange
from blastsim.scorer import evaluate_change


class TestScorer(unittest.TestCase):
    def test_cross_account_iam_match_and_safe_removal_split(self) -> None:
        change = PlannedChange(
            address="aws_iam_policy.billing",
            resource_type="aws_iam_policy",
            change_kind="iam_action_removed",
            terraform_actions=["update"],
            target_name="prod-billing",
            target_account="111122223333",
            removed_actions=["s3:GetObject", "s3:ListBucket"],
            affected_resources=["arn:aws:s3:::corp-prod-invoices/*"],
        )
        records = [
            {
                "eventTime": "2026-12-21T12:00:00Z",
                "eventSource": "s3.amazonaws.com",
                "eventName": "GetObject",
                "callCount": 14000,
                "userIdentity": {
                    "accountId": "482188120901",
                    "sessionContext": {"sessionIssuer": {"userName": "svc-invoice-pdf-prod"}},
                },
                "requestParameters": {"bucketName": "corp-prod-invoices", "key": "2026/a.pdf"},
            }
        ]

        finding = evaluate_change(change, records, target_account="111122223333")
        self.assertGreaterEqual(finding.risk_score, 80)
        self.assertEqual(finding.severity, "CRITICAL")
        self.assertEqual(finding.cross_account_count, 1)
        self.assertEqual(finding.safe_removals, ["s3:ListBucket"])
        self.assertEqual(finding.unsafe_removals, ["s3:GetObject"])
        self.assertIn("Safe to remove s3:ListBucket", finding.recommendation)

    def test_wildcard_iam_pattern_matches_cloudtrail(self) -> None:
        change = PlannedChange(
            address="aws_iam_policy.kms",
            resource_type="aws_iam_policy",
            change_kind="iam_action_removed",
            terraform_actions=["update"],
            target_name="kms-policy",
            target_account="111122223333",
            removed_actions=["kms:Dec*"],
            affected_resources=["*"],
        )
        records = [
            {
                "eventTime": "2026-12-21T12:00:00Z",
                "eventSource": "kms.amazonaws.com",
                "eventName": "Decrypt",
                "callCount": 500,
                "userIdentity": {"accountId": "111122223333", "userName": "payments-worker"},
            }
        ]
        finding = evaluate_change(change, records, target_account="111122223333")
        self.assertEqual(finding.total_calls_observed, 500)
        self.assertEqual(finding.unsafe_removals, ["kms:Dec*"])

    def test_security_group_cidr_subnet_matching(self) -> None:
        change = PlannedChange(
            address="aws_security_group_rule.pg",
            resource_type="aws_security_group_rule",
            change_kind="sg_ingress_removed",
            terraform_actions=["update"],
            target_name="sg-prod-pg",
            target_account="111122223333",
            removed_cidrs=["10.44.12.0/24"],
            from_port=5432,
            to_port=5432,
            protocol="tcp",
        )
        records = [
            {
                "sourceIPAddress": "10.44.12.18",
                "dstPort": 5432,
                "protocol": "tcp",
                "securityGroupId": "sg-prod-pg",
                "callerService": "fraud-scorer-prod",
                "accountId": "910233100442",
                "connectionCount": 12500,
            }
        ]
        finding = evaluate_change(change, records, target_account="111122223333")
        self.assertGreaterEqual(finding.risk_score, 80)
        self.assertEqual(finding.cross_account_count, 1)
        self.assertIn("10.44.12.18/32", finding.recommendation)

    def test_zero_callers_returns_safe_low_score(self) -> None:
        change = PlannedChange(
            address="aws_iam_policy.unused",
            resource_type="aws_iam_policy",
            change_kind="iam_action_removed",
            terraform_actions=["update"],
            target_name="unused-policy",
            removed_actions=["s3:ListBucket"],
        )
        finding = evaluate_change(change, [])
        self.assertEqual(finding.risk_score, 10)
        self.assertEqual(finding.severity, "SAFE")


if __name__ == "__main__":
    unittest.main()
