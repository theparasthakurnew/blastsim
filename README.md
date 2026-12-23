# BlastSim — Cloud Change Flight Simulator

[![CI](https://github.com/theparasthakurnew/blastsim/actions/workflows/ci.yml/badge.svg)](https://github.com/theparasthakurnew/blastsim/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/blastsim.svg)](https://pypi.org/project/blastsim/)
[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](https://github.com/theparasthakurnew/blastsim/blob/main/LICENSE)
[![Python 3.9+](https://img.shields.io/badge/python-3.9+-blue.svg)](https://www.python.org/downloads/)

**Simulate the real production blast radius of AWS & Google Cloud (GCP) Terraform IAM and firewall changes against live CloudTrail & Cloud Audit Logs—before you merge.**

<p align="center">
  <img src="https://raw.githubusercontent.com/theparasthakurnew/blastsim/main/docs/demo-preview.svg" alt="BlastSim preview comparing static terraform plan against live AWS CloudTrail blast-radius verification" width="100%" />
</p>

> Static `terraform plan` only sees a single state file. It happily reports `0 to add, 1 to change, 0 to destroy` right before an IAM policy or Security Group tweak breaks 14 production microservices in another AWS account.
>
> **BlastSim** cross-checks planned Terraform removals against live runtime AWS telemetry, calculates a transparent **0–100 Blast-Radius Score**, suggests a **safe least-privilege patch**, and posts the verdict directly on your Pull Request.

---

## Try It in 10 Seconds (Zero Cloud Credentials Needed)

```bash
pip install blastsim

# AWS demo (cross-account IAM + Security Group breakage)
blastsim demo

# Google Cloud (GCP) demo (cross-project IAM binding + VPC Firewall breakage)
blastsim demo --cloud gcp

# Multi-Cloud demo (AWS + GCP combined)
blastsim demo --cloud all
```

Or generate an interactive offline HTML blast-radius graph:

```bash
blastsim demo --html blastsim-report.html
```

---

## Why Developers & SREs Use BlastSim

| Problem | Static `terraform plan` | **BlastSim** |
| :--- | :---: | :---: |
| Detects syntax & single-state diffs | Yes | Yes |
| Sees **cross-account / cross-project callers** in separate Terraform repos | No | **Yes (AWS CloudTrail + GCP Cloud Audit Logs)** |
| Verifies AWS SG & GCP Firewall CIDR removals via real subnet math | No | **Yes (IP/CIDR telemetry)** |
| Tells you which IAM actions are **safe** vs. **unsafe** to remove | No | **Yes (Safe Patch split)** |
| Blocks risky human & AI-agent PRs in CI | No | **Yes (Exit code 2 + PR Bot)** |
| Leaves your AWS perimeter / sends logs to SaaS? | N/A | **Never (100% Local / BYOC)** |

---

## Quickstart with Your Own Terraform Plan

### 1. Generate a Terraform JSON plan
```bash
terraform plan -out=tfplan
terraform show -json tfplan > tfplan.json
```

### 2. Run BlastSim against Live AWS CloudTrail / CloudTrail Lake or GCP Cloud Audit Logs / BigQuery (Read-Only)
```bash
# AWS (Management events via LookupEvents)
pip install "blastsim[aws]"
blastsim check --plan tfplan.json --live --days 30

# AWS Enterprise (Management + S3/DynamoDB/Lambda Data Events across AWS Organizations via CloudTrail Lake)
blastsim check --plan tfplan.json --cloudtrail-lake <event-data-store-id> --days 30

# Google Cloud (Cloud Audit Logs via Cloud Logging)
pip install "blastsim[gcp]"
blastsim check --plan tfplan.json --live --gcp-project prod-shared-01 --days 30

# Google Cloud Enterprise (High-volume Data Access logs via BigQuery Audit Sink)
blastsim check --plan tfplan.json --gcp-bq-table my-audit-proj.audit_logs.cloudaudit_googleapis_com_data_access --days 30

# Multi-cloud (auto-detects AWS + GCP resources from your plan)
pip install "blastsim[all]"
blastsim check --plan tfplan.json --live --days 30
```

### 3. One-Command CI Setup (`blastsim init`)
Scaffold `.github/workflows/blastsim.yml` directly inside any Terraform repo:
```bash
blastsim init --cloud all
```

### 3. Or run offline against exported CloudTrail / VPC Flow Log JSON
```bash
blastsim check --plan tfplan.json --events cloudtrail-export.json --html report.html
```

---

## Drop-In GitHub Action (6 Lines)

Add BlastSim as an automated Pull Request check that posts a sticky blast-radius report and blocks high-risk merges:

```yaml
- name: Run BlastSim Flight Simulator
  uses: theparasthakurnew/blastsim@v1
  with:
    plan_path: tfplan.json
    live_aws: "true"
    lookback_days: "30"
    fail_threshold: "50"
```

---

## Least-Privilege Read-Only Cloud Policies (AWS & GCP)

BlastSim **never** modifies cloud resources and **never** ships your logs off-premise.

**AWS** ([`docs/iam-policy-readonly.json`](https://github.com/theparasthakurnew/blastsim/blob/main/docs/iam-policy-readonly.json)):

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "BlastSimReadOnlyCloudTrail",
      "Effect": "Allow",
      "Action": ["cloudtrail:LookupEvents"],
      "Resource": "*"
    },
    {
      "Sid": "BlastSimReadOnlyMetadata",
      "Effect": "Allow",
      "Action": [
        "iam:GetPolicy",
        "iam:GetPolicyVersion",
        "ec2:DescribeSecurityGroups"
      ],
      "Resource": "*"
    }
  ]
}
```

**Google Cloud (GCP)** ([`docs/gcp-role-readonly.yaml`](https://github.com/theparasthakurnew/blastsim/blob/main/docs/gcp-role-readonly.yaml)):
Only requires read-only audit log viewing (`logging.logEntries.list`, `iam.roles.get`, `compute.firewalls.get` — or built-in `roles/logging.viewer`).

---

## Transparent 0–100 Blast-Radius Scoring

Every finding includes a full point-by-point breakdown:
* **Observed Live Call Volume:** Up to `+62` points based on active production call volume.
* **Cross-Account Blind Spot:** `+14` (1 external AWS account) to `+20` (2+ external accounts).
* **Multi-Service Fan-Out:** `+5` per additional impacted caller (up to `+12`).
* **Tier-1 / Production Signal:** `+10` when active callers match production/critical service patterns.
* **Safe Changes:** `0` live callers observed → Score `10/100 (SAFE)`.

---

## Roadmap

- [x] Terraform JSON Plan parser (AWS IAM, S3/KMS/SQS/SNS resource policies, IAM role trust policies, Security Groups)
- [x] Google Cloud (GCP) IAM bindings, members, custom roles, VPC firewalls, & **Authoritative `google_*_iam_policy` Wipe Detector**
- [x] Enterprise Data-Event Backends: **AWS CloudTrail Lake SQL** (`--cloudtrail-lake`) & **GCP BigQuery Audit Log Sink** (`--gcp-bq-table`)
- [x] One-command GitHub Actions scaffolding (`blastsim init`)
- [x] Terminal, GitHub PR Markdown, JSON, and self-contained HTML graph reports
- [ ] Azure Activity Log & NSG support
- [ ] ServiceNow CAB auto-approval gate

Have a feature request or want multi-account / enterprise support? Open a GitHub Issue!

## License

Apache 2.0 — see [`LICENSE`](https://github.com/theparasthakurnew/blastsim/blob/main/LICENSE).
