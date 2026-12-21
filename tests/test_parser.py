"""Unit tests for Terraform plan JSON parsing."""

from __future__ import annotations

import json
import unittest

from blastsim.parser import parse_terraform_plan


class TestTerraformParser(unittest.TestCase):
    def test_detects_iam_action_removal(self) -> None:
        plan = {
            "resource_changes": [
                {
                    "address": "aws_iam_policy.payments",
                    "type": "aws_iam_policy",
                    "change": {
                        "actions": ["update"],
                        "before": {
                            "arn": "arn:aws:iam::111122223333:policy/payments",
                            "name": "payments",
                            "policy": json.dumps(
                                {
                                    "Version": "2012-10-17",
                                    "Statement": [
                                        {
                                            "Effect": "Allow",
                                            "Action": ["s3:GetObject", "s3:ListBucket", "s3:PutObject"],
                                            "Resource": ["arn:aws:s3:::prod-bucket/*"],
                                        }
                                    ],
                                }
                            ),
                        },
                        "after": {
                            "arn": "arn:aws:iam::111122223333:policy/payments",
                            "name": "payments",
                            "policy": json.dumps(
                                {
                                    "Version": "2012-10-17",
                                    "Statement": [
                                        {
                                            "Effect": "Allow",
                                            "Action": ["s3:PutObject"],
                                            "Resource": ["arn:aws:s3:::prod-bucket/*"],
                                        }
                                    ],
                                }
                            ),
                        },
                    },
                }
            ]
        }

        risky, safe, total, acct = parse_terraform_plan(plan)
        self.assertEqual(total, 1)
        self.assertEqual(acct, "111122223333")
        self.assertEqual(len(safe), 0)
        self.assertEqual(len(risky), 1)
        self.assertEqual(risky[0].change_kind, "iam_action_removed")
        self.assertEqual(risky[0].removed_actions, ["s3:GetObject", "s3:ListBucket"])
        self.assertEqual(risky[0].retained_actions, ["s3:PutObject"])

    def test_ignores_additive_iam_and_cw_changes(self) -> None:
        plan = {
            "resource_changes": [
                {
                    "address": "aws_cloudwatch_metric_alarm.ok",
                    "type": "aws_cloudwatch_metric_alarm",
                    "change": {"actions": ["create"], "before": None, "after": {"alarm_name": "ok"}},
                }
            ]
        }
        risky, safe, total, _ = parse_terraform_plan(plan)
        self.assertEqual(total, 1)
        self.assertEqual(len(risky), 0)
        self.assertEqual(len(safe), 1)

    def test_detects_inline_security_group_cidr_removal(self) -> None:
        plan = {
            "resource_changes": [
                {
                    "address": "aws_security_group.db",
                    "type": "aws_security_group",
                    "change": {
                        "actions": ["update"],
                        "before": {
                            "name": "sg-prod-db",
                            "ingress": [
                                {"from_port": 5432, "to_port": 5432, "protocol": "tcp", "cidr_blocks": ["10.0.0.0/16", "10.44.12.0/24"]}
                            ],
                        },
                        "after": {
                            "name": "sg-prod-db",
                            "ingress": [
                                {"from_port": 5432, "to_port": 5432, "protocol": "tcp", "cidr_blocks": ["10.0.0.0/16"]}
                            ],
                        },
                    },
                }
            ]
        }
        risky, _, _, _ = parse_terraform_plan(plan)
        self.assertEqual(len(risky), 1)
        self.assertEqual(risky[0].change_kind, "sg_ingress_removed")
        self.assertEqual(risky[0].removed_cidrs, ["10.44.12.0/24"])
        self.assertEqual(risky[0].from_port, 5432)


if __name__ == "__main__":
    unittest.main()
