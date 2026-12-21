# BlastSim — Copy-Paste Launch Posts

---

## 1. Hacker News (`Show HN`)

**Title:**
`Show HN: BlastSim – Catch Terraform IAM/SG outages using live AWS CloudTrail`

**URL:**
`https://github.com/theparasthakurnew/blastsim`

**First Comment (post immediately after submitting):**
> Hey HN, I built BlastSim to solve an outage pattern that hits almost every multi-account AWS/Terraform org:
>
> `terraform plan` only sees a single state file. When someone tightens an IAM policy or removes a Security Group CIDR in Repo A / Account 1, Terraform happily reports `0 to add, 1 to change, 0 to destroy` — right before breaking a production service in Account 2 that actively calls that permission or port.
>
> With AI coding agents now generating Terraform PRs much faster than humans, static syntax checks aren't enough.
>
> **How BlastSim works:**
> - Parses `terraform show -json tfplan` to find IAM action removals, resource narrowings, and Security Group CIDR removals.
> - Cross-checks them against read-only AWS CloudTrail (`cloudtrail:LookupEvents`) or local flow-log JSON.
> - Calculates a transparent 0–100 Blast-Radius Score, tells you which actions are safe vs. unsafe to delete, and posts a sticky GitHub PR comment (plus an optional offline HTML dependency graph).
> - Runs 100% locally or inside your own GitHub Actions runner — zero SaaS backend, zero log egress, read-only IAM policy only.
>
> You can try the zero-config demo in 10 seconds without touching AWS:
> `pip install blastsim && blastsim demo`
>
> Would love honest feedback from SREs and Platform Engineers on what resource types or telemetry backends (CloudTrail Lake / Athena / VPC Flow Logs / Azure) would make this genuinely useful in your CI pipeline.

---

## 2. Reddit (`r/terraform`, `r/devops`, `r/aws`)

**Title:**
`Built an open-source tool to check Terraform IAM & Security Group removals against live AWS CloudTrail before merge`

**Body:**
> One of the nastiest failure modes in multi-account AWS setups is the "valid" Terraform change: `terraform plan` says `1 to change, 0 to destroy`, everyone approves the PR, and 3 minutes later a microservice in another AWS account (and separate Terraform repo) starts throwing `AccessDenied` or timing out on port 5432.
>
> I put together a lightweight, Apache-2.0 open-source CLI + GitHub Action called **BlastSim** to close that gap:
> - Reads `terraform show -json tfplan`
> - Extracts removed/narrowed IAM actions and Security Group ingress CIDRs
> - Checks live read-only AWS CloudTrail (or exported JSON) for active callers still hitting those permissions/subnets
> - Outputs a 0–100 Blast-Radius Score + a Safe Patch recommendation (e.g. *"Safe to remove `s3:ListBucket` (0 calls in 30d), keep `s3:GetObject` for `role/svc-invoice-pdf-prod`"*)
>
> Everything runs locally / inside your own runner with a minimal read-only IAM policy (no SaaS account, no logs leave AWS).
>
> Repo: https://github.com/theparasthakurnew/blastsim
>
> There's a built-in `blastsim demo` command if you want to see the output without connecting AWS. Curious what other AWS resources (KMS policies? Route tables? S3 bucket policies?) bite your teams most often!

---

## 3. LinkedIn / X Launch Post

> `terraform plan` said: **0 to add, 1 to change, 0 to destroy.**
> 4 minutes later, production checkout went down.
>
> Why? Because static IaC tools only see one Terraform state file. They have no idea that a microservice in *another* AWS account made 14,280 calls to that exact `s3:GetObject` permission yesterday.
>
> And as teams let AI coding agents open Terraform PRs, static syntax checks aren't going to cut it anymore.
>
> Today I'm open-sourcing **BlastSim (v0.1)** — a lightweight Cloud Change Flight Simulator for AWS & Terraform:
> - Parses your `terraform show -json tfplan`
> - Verifies IAM & Security Group removals against live read-only AWS CloudTrail telemetry
> - Scores real cross-account blast radius (0–100) and tells you exactly what's safe vs. unsafe to delete
> - Drops into any repo as a 6-line GitHub Action (zero SaaS, zero data leaves your AWS account)
>
> Try the 10-second demo locally (no AWS creds needed):
> `pip install blastsim && blastsim demo`
>
> Repo (Apache 2.0): https://github.com/theparasthakurnew/blastsim
>
> If you run AWS + Terraform in production, I'd love your brutal feedback — star the repo or drop an issue with the next AWS resource or backend (CloudTrail Lake, VPC Flow Logs, Azure) you'd want supported!
