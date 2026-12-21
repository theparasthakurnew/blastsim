# BlastSim — Phase 1 Open-Source GitHub Launch Checklist

Follow this step-by-step sequence to publish BlastSim on GitHub + PyPI and drive your first **500–2,000 stars** and inbound mid-enterprise users.

---

## Step 1: Publish to GitHub & PyPI (Day 1–2)
- [ ] Create a public GitHub repo (`github.com/theparasthakurnew/blastsim`) and push this codebase.
- [x] Replace `your-org` in `pyproject.toml`, `README.md`, and `src/blastsim/formatters.py` with `theparasthakurnew`.
- [ ] Add GitHub repository topics: `terraform`, `aws`, `iam`, `cloudtrail`, `devops`, `sre`, `platform-engineering`, `iac`, `blast-radius`.
- [ ] Publish v0.1.0 to PyPI so devs can run `pip install blastsim`:
  ```bash
  pip install build twine
  python3 -m build
  twine upload dist/*
  ```
- [ ] Tag release `v1` on GitHub so teams can drop `uses: theparasthakurnew/blastsim@v1` into `.github/workflows/`.

## Step 2: Record a 12-Second Hero GIF (Day 3)
Developers star repos based on the first 10 seconds of `README.md`.
- [ ] Record your terminal running `blastsim demo` (use free `vhs`, `asciinema`, or macOS screen record → GIF).
- [ ] Embed the GIF at the very top of `README.md`, right under the one-liner.

## Step 3: Sequential Dev-Community Launch (Days 4–10)
Post to one channel every 1–2 days so you can respond to every comment personally:

1. **Hacker News (`Show HN`):**
   - *Title:* `Show HN: BlastSim – Catch Terraform IAM/SG outages using live AWS CloudTrail`
   - *First comment:* Explain *why* static `terraform plan` is blind across AWS accounts/repos, how BlastSim runs locally with 100% read-only CloudTrail lookup, and invite people to run `pip install blastsim && blastsim demo` in 10 seconds.
2. **Reddit (`r/terraform`, `r/devops`, `r/aws`):**
   - Share the real engineering problem (*"We kept breaking cross-account services with valid `terraform plan` PRs — built an open-source read-only CloudTrail checker"*). Avoid salesy copy.
3. **DevOps & Cloud Newsletters (High-intent SRE readers):**
   - Submit the GitHub URL to *DevOps Weekly*, *Last Week in AWS*, *CloudSecList*, and *Terraform Weekly*.
4. **LinkedIn / X Technical Thread:**
   - Post a screenshot of the GitHub PR comment + highlight the **AI coding agent guardrail** angle (*"When AI agents write Terraform PRs, static syntax checks aren't enough—you need runtime CloudTrail verification"*).

## Step 4: Turn GitHub Pull Into Paid Mid-Enterprise Pilots (Weeks 4–8)
Watch your GitHub Issues & Discussions for these exact enterprise buying signals:
- *"Can this query across 40 AWS Organizations accounts?"*
- *"Can we use CloudTrail Lake / Athena instead of LookupEvents for 90-day high-volume trails?"*
- *"Can it integrate with ServiceNow Change Management / Slack approval gates?"*

When an engineer at a 200+ person company opens one of those issues, reply publicly, then DM them to offer a **\$1,500–\$3,000/mo Design-Partner Pro tier**!
