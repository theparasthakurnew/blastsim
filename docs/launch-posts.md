# BlastSim v0.2.0 — Copy-Paste Launch Posts (Multi-Cloud: AWS + Google Cloud)

---

## 1. LinkedIn Post
*(Attach `docs/launch-thumbnail.jpg` directly. Paste the First Comment immediately after publishing.)*

> `terraform plan` said: **0 to add, 1 to change, 0 to destroy.**
>
> 4 minutes later, production went down.
>
> Why?
> Because static IaC tools only see **one Terraform state file**.
>
> They have zero clue that a microservice in *another* **AWS account** or **GCP project** made **15,000+ live calls** to that exact IAM permission or firewall rule yesterday.
>
> And now that AI coding agents are opening Terraform PRs 10x faster than humans, static syntax checks aren't enough.
>
> So I built & open-sourced **BlastSim (v0.2.0)** — a lightweight, multi-cloud **Change Flight Simulator** for **AWS & Google Cloud (GCP)**:
>
> → Parses your `terraform show -json tfplan` (AWS IAM / Security Groups + GCP IAM Bindings / Custom Roles / VPC Firewalls)
> → Cross-checks removals against **live read-only AWS CloudTrail & Google Cloud Audit Logs**
> → Flags **cross-account & cross-project** callers before merge with a **0–100 Blast-Radius Score**
> → Tells you exactly which permissions or Service Accounts are **safe to revoke** vs. **active in prod**
> → Runs 100% locally / inside your own GitHub Runner (zero SaaS, zero log egress)
>
> Try the 10-second multi-cloud demo without even connecting AWS or GCP:
> `pip install blastsim && blastsim demo --cloud all`
>
> **Please check the first comment below for the GitHub repo, PyPI package, and GitHub Action link to try it out!** 👇
>
> If you run AWS or GCP with Terraform in prod, what resource bites your team most—KMS, GCS/S3 bucket policies, or VPC peering/routes?
>
> `#AWS #GoogleCloud #GCP #Terraform #DevOps #SRE #CloudSecurity #PlatformEngineering #OpenSource`

### LinkedIn First Comment (Paste Immediately)
> Here are the links to try **BlastSim v0.2.0** (100% free & Apache 2.0 open source):
>
> • GitHub Repo: https://github.com/theparasthakurnew/blastsim
> • PyPI (`pip install blastsim`): https://pypi.org/project/blastsim/
> • GitHub Marketplace Action: https://github.com/theparasthakurnew/blastsim/releases/tag/v0.2.0
>
> Try the zero-config multi-cloud demo in 10 seconds (no cloud credentials needed):
> `pip install blastsim`
> `blastsim demo` (AWS)
> `blastsim demo --cloud gcp` (Google Cloud)
> `blastsim demo --cloud all` (Multi-Cloud)
>
> If you find it useful, a ⭐ on GitHub goes a long way—and feel free to open an issue for the next AWS/GCP/Azure resource you want supported!

---

## 2. X (Twitter) Post
*(Attach `docs/launch-thumbnail.jpg` to Tweet 1, then drop Tweet 2 immediately as a reply.)*

**Tweet 1 (262 chars):**
> `terraform plan` says `0 to destroy` right before an IAM or firewall edit breaks prod in another AWS account or GCP project.
>
> I open-sourced **BlastSim v0.2** — checks AWS & GCP Terraform removals against live CloudTrail & Cloud Audit Logs.
>
> `pip install blastsim` 👇

**Tweet 2 (Reply immediately):**
> 100% open source (Apache 2.0), read-only, zero SaaS — runs inside your terminal or GitHub Runner:
>
> • GitHub: https://github.com/theparasthakurnew/blastsim
> • PyPI: https://pypi.org/project/blastsim/
> • Try AWS + GCP demo in 10s: `blastsim demo --cloud all`
>
> Drop a ⭐ if you've ever been burned by a "valid" Terraform PR!

---

## 3. Reddit (`r/terraform`, `r/googlecloud`, `r/aws`, `r/devops`)

**Title:**
`Built an open-source tool to check AWS & GCP Terraform IAM/firewall removals against live CloudTrail & Cloud Audit Logs before merge`

**Body:**
> One of the nastiest failure modes in multi-account AWS and multi-project GCP setups is the "valid" Terraform change: `terraform plan` says `1 to change, 0 to destroy`, everyone approves the PR, and 3 minutes later a microservice in another account/project (and separate Terraform repo) starts throwing `AccessDenied` / `PERMISSION_DENIED` or timing out on port 5432.
>
> I put together a lightweight, Apache-2.0 open-source CLI + GitHub Action called **BlastSim (v0.2.0)** to close that gap across both **AWS and Google Cloud**:
> - Reads `terraform show -json tfplan`
> - Extracts removed AWS IAM actions / Security Group CIDRs and GCP IAM bindings / custom role permissions / VPC firewall `source_ranges`
> - Checks live read-only **AWS CloudTrail** & **GCP Cloud Audit Logs** (or exported JSON) for active callers still hitting those permissions/subnets
> - Outputs a 0–100 Blast-Radius Score + a Safe Patch recommendation splitting unused vs. active removals
>
> Everything runs locally / inside your own runner with a minimal read-only IAM policy/role (no SaaS account, zero log egress).
>
> Repo: https://github.com/theparasthakurnew/blastsim
> PyPI: `pip install blastsim && blastsim demo --cloud all`
>
> Curious what other AWS/GCP resources (KMS keys, Cloud SQL IAM, Shared VPC routes?) bite your teams most often!

---

## 4. Hacker News (`Show HN` — Save for once your HN account has 2–3 weeks of comments)

**Title:**
`Show HN: BlastSim – Catch AWS & GCP Terraform outages using live CloudTrail and Audit Logs`

**URL:**
`https://github.com/theparasthakurnew/blastsim`
