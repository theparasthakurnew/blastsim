"""Output formatters: Terminal ANSI, GitHub PR Markdown, and Self-Contained HTML Graph."""

from __future__ import annotations

import html
import os
from typing import List

from .models import ImpactFinding, SimulationReport


def _supports_color() -> bool:
    if os.environ.get("NO_COLOR"):
        return False
    return True


def _c(text: str, code: str) -> str:
    if not _supports_color():
        return text
    return f"\033[{code}m{text}\033[0m"


def _sev_color(severity: str) -> str:
    return {
        "CRITICAL": "1;31",
        "HIGH": "1;31",
        "MEDIUM": "1;33",
        "LOW": "1;36",
        "SAFE": "1;32",
    }.get(severity, "1;37")


def format_terminal(report: SimulationReport) -> str:
    """Render a crisp, scannable terminal report."""
    lines: List[str] = []
    bar = "=" * 74
    status_badge = _c(
        f" {report.status} ({report.overall_severity}) ",
        "41;1;37" if report.status == "BLOCKED" else "42;1;30",
    )

    lines.append(_c(bar, "90"))
    lines.append(
        f"{_c('BlastSim', '1;36')} — Cloud Change Flight Simulator   "
        f"Score: {_c(f'{report.overall_score}/100', _sev_color(report.overall_severity))}   {status_badge}"
    )
    lines.append(_c(bar, "90"))
    lines.append(f"  Plan Source      : {report.plan_source}")
    lines.append(f"  Telemetry Source : {report.telemetry_source} (last {report.lookback_days}d)")
    lines.append(f"  Target Acct/Proj : {report.target_account}")
    lines.append(
        f"  Changes Scanned  : {report.total_resource_changes} total | "
        f"{report.analyzed_risky_changes} narrowing/destructive | "
        f"Fail Threshold: >= {report.fail_threshold}"
    )
    lines.append("")

    if not report.findings:
        lines.append(_c("  [PASS] No risky IAM or Security Group removals detected in this plan.", "1;32"))
    else:
        for idx, f in enumerate(report.findings, start=1):
            sev_txt = _c(f"[{f.severity} {f.risk_score}/100]", _sev_color(f.severity))
            cloud_tag = _c(f"[{f.change.cloud_provider.upper()}]", "1;34")
            lines.append(f"{idx}. {sev_txt} {cloud_tag} {_c(f.change.address, '1')} ({f.change.target_name})")
            lines.append(f"   Diff       : {f.change.raw_summary}")
            if f.impacted_callers:
                x_noun = "cross-project" if f.change.cloud_provider == "gcp" else "cross-account"
                lines.append(
                    f"   Live Proof : {f.total_calls_observed:,} live calls across "
                    f"{len(f.impacted_callers)} caller(s) ({f.cross_account_count} {x_noun})"
                )
                lines.append("   Callers    :")
                for c in f.impacted_callers:
                    x_tag = " [CROSS-PROJECT]" if f.change.cloud_provider == "gcp" else " [CROSS-ACCOUNT]"
                    xacct = _c(x_tag, "1;33") if c.is_cross_account else ""
                    id_lbl = "proj" if f.change.cloud_provider == "gcp" else "acct"
                    lines.append(
                        f"     - {c.principal} ({id_lbl}: {c.account_id}) -> {c.iam_action} "
                        f"| {c.call_count:,} calls | {c.estimated_tier}{xacct}"
                    )
            else:
                lines.append("   Live Proof : 0 active callers observed in lookback window.")

            lines.append(f"   Safe Patch : {_c(f.recommendation, '36')}")
            lines.append("")

    if report.safe_changes_summary:
        lines.append(_c(f"Non-destructive changes ({len(report.safe_changes_summary)}):", "90"))
        for s in report.safe_changes_summary[:5]:
            lines.append(f"  + {s}")
        if len(report.safe_changes_summary) > 5:
            lines.append(f"  ... and {len(report.safe_changes_summary) - 5} more")

    lines.append(_c(bar, "90"))
    return "\n".join(lines)


def format_markdown(report: SimulationReport) -> str:
    """Render a sticky GitHub Pull Request Markdown comment."""
    icon = "🚨" if report.status == "BLOCKED" else "✅"
    lines: List[str] = [
        "<!-- blastsim-report -->",
        f"## {icon} BlastSim Flight-Simulator Report — **{report.status}** (Score: `{report.overall_score}/100`)",
        "",
        f"> **Severity:** `{report.overall_severity}` | **Telemetry:** `{report.telemetry_source}` ({report.lookback_days}d) | **Target Account:** `{report.target_account}` | **Threshold:** `>= {report.fail_threshold}`",
        "",
    ]

    if not report.findings:
        lines.append("✅ **Zero risky IAM or Security Group removals detected.** Safe to merge.")
        return "\n".join(lines)

    for f in report.findings:
        f_icon = "🔴" if f.risk_score >= 60 else ("🟡" if f.risk_score >= 35 else "🟢")
        lines.append(f"### {f_icon} `[{f.change.cloud_provider.upper()}]` `{f.change.address}` — Risk Score `{f.risk_score}/100` ({f.severity})")
        lines.append(f"- **Planned Change:** {f.change.raw_summary}")
        lines.append(f"- **Recommended Safe Patch:** {f.recommendation}")
        lines.append("")

        if f.impacted_callers:
            acct_col = "GCP Project" if f.change.cloud_provider == "gcp" else "AWS Account"
            cross_col = "Cross-Project" if f.change.cloud_provider == "gcp" else "Cross-Account"
            lines.append(f"| Impacted Caller | {acct_col} | Observed Action | Live Volume | Tier | {cross_col} |")
            lines.append("| :--- | :--- | :--- | ---: | :--- | :--- |")
            for c in f.impacted_callers:
                x_badge = "⚠️ Yes" if c.is_cross_account else "No"
                lines.append(
                    f"| `{c.principal}` | `{c.account_id}` | `{c.iam_action}` | **{c.call_count:,}** | {c.estimated_tier} | {x_badge} |"
                )
            lines.append("")

        lines.append("<details>")
        lines.append("<summary>View Scoring Breakdown</summary>")
        lines.append("")
        for r in f.rationale:
            lines.append(f"- {r}")
        lines.append("")
        lines.append("</details>")
        lines.append("")

    lines.append("---")
    lines.append("*Generated locally/BYOC by [BlastSim](https://github.com/theparasthakurnew/blastsim) — Read-only AWS & GCP telemetry verification.*")
    return "\n".join(lines)


def _build_svg_for_finding(f: ImpactFinding) -> str:
    """Build a crisp inline SVG dependency graph for a finding."""
    callers = f.impacted_callers[:5]
    height = max(180, 70 + len(callers) * 76)
    src_y = height // 2
    stroke = "#ef4444" if f.risk_score >= 60 else ("#f59e0b" if f.risk_score >= 35 else "#22c55e")

    parts = [
        f'<svg viewBox="0 0 760 {height}" style="width:100%;max-width:760px;height:auto;display:block;background:#0f172a;border-radius:10px;border:1px solid #1e293b;">',
    ]

    if not callers:
        parts.append(
            f'<rect x="40" y="{src_y - 32}" width="240" height="64" rx="8" fill="#1e293b" stroke="#22c55e" stroke-width="2"/>'
            f'<text x="56" y="{src_y - 6}" fill="#f8fafc" font-size="13" font-weight="700">{html.escape(f.change.target_name[:28])}</text>'
            f'<text x="56" y="{src_y + 16}" fill="#86efac" font-size="12">0 active callers observed</text>'
        )
    else:
        for i, c in enumerate(callers):
            ty = 48 + i * 76
            mx = 355
            parts.append(
                f'<path d="M 260 {src_y} C {mx} {src_y}, {mx} {ty}, 460 {ty}" fill="none" stroke="{stroke}" stroke-width="2" stroke-dasharray="6 4"/>'
                f'<rect x="305" y="{(src_y + ty)//2 - 11}" width="118" height="22" rx="5" fill="#1e293b" stroke="{stroke}" stroke-width="1"/>'
                f'<text x="364" y="{(src_y + ty)//2 + 4}" text-anchor="middle" fill="#f8fafc" font-size="11" font-family="monospace">{c.call_count:,} calls</text>'
                f'<rect x="460" y="{ty - 28}" width="270" height="56" rx="8" fill="#1e293b" stroke="{stroke}" stroke-width="1.8"/>'
                f'<text x="474" y="{ty - 6}" fill="#f8fafc" font-size="12" font-weight="700">{html.escape(c.principal[:30])}</text>'
                f'<text x="474" y="{ty + 14}" fill="#94a3b8" font-size="11" font-family="monospace">acct:{html.escape(c.account_id)} | {html.escape(c.iam_action[:18])}</text>'
            )
        parts.append(
            f'<rect x="24" y="{src_y - 34}" width="236" height="68" rx="8" fill="#1e293b" stroke="{stroke}" stroke-width="2.2"/>'
            f'<text x="38" y="{src_y - 8}" fill="#f8fafc" font-size="13" font-weight="700">{html.escape(f.change.target_name[:26])}</text>'
            f'<text x="38" y="{src_y + 12}" fill="#fca5a5" font-size="12">Risk Score: {f.risk_score}/100 ({f.severity})</text>'
        )

    parts.append("</svg>")
    return "\n".join(parts)


def format_html(report: SimulationReport) -> str:
    """Render a self-contained, offline-viewable HTML Blast-Radius Report."""
    status_bg = "#7f1d1d" if report.status == "BLOCKED" else "#14532d"
    status_fg = "#fecaca" if report.status == "BLOCKED" else "#bbf7d0"

    cards_html: List[str] = []
    for f in report.findings:
        rows = "".join(
            f"<tr><td><code>{html.escape(c.principal)}</code></td>"
            f"<td><code>{html.escape(c.account_id)}</code></td>"
            f"<td><code>{html.escape(c.iam_action)}</code></td>"
            f"<td style='text-align:right;font-weight:700'>{c.call_count:,}</td>"
            f"<td>{html.escape(c.estimated_tier)}</td>"
            f"<td>{'Yes' if c.is_cross_account else 'No'}</td></tr>"
            for c in f.impacted_callers
        ) or "<tr><td colspan='6' style='text-align:center;color:#94a3b8'>No active callers observed</td></tr>"

        cards_html.append(f"""
        <section class="card">
          <div class="card-head">
            <div>
              <h2><code>{html.escape(f.change.address)}</code></h2>
              <p class="muted">{html.escape(f.change.raw_summary)}</p>
            </div>
            <span class="pill" style="background:{'#7f1d1d' if f.risk_score >= 60 else '#14532d'};color:#fff;">
              {f.severity} &bull; {f.risk_score}/100
            </span>
          </div>
          <div class="patch"><strong>Recommended Safe Patch:</strong> {html.escape(f.recommendation)}</div>
          <div style="margin:16px 0;">{_build_svg_for_finding(f)}</div>
          <table>
            <thead><tr><th>Caller</th><th>AWS Account</th><th>Action / Port</th><th style="text-align:right">Live Calls</th><th>Tier</th><th>Cross-Account</th></tr></thead>
            <tbody>{rows}</tbody>
          </table>
        </section>
        """)

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8"/>
<title>BlastSim Report — {html.escape(report.status)} ({report.overall_score}/100)</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; background:#020617; color:#e2e8f0; margin:0; padding:24px; }}
  .wrap {{ max-width:960px; margin:0 auto; }}
  .hero {{ background:#0f172a; border:1px solid #1e293b; border-radius:12px; padding:20px; display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:12px; }}
  .pill {{ padding:6px 12px; border-radius:999px; font-weight:700; font-size:13px; }}
  .card {{ background:#0f172a; border:1px solid #1e293b; border-radius:12px; padding:20px; margin-top:18px; }}
  .card-head {{ display:flex; justify-content:space-between; align-items:flex-start; gap:12px; flex-wrap:wrap; }}
  h1, h2 {{ margin:0 0 6px 0; }}
  .muted {{ color:#94a3b8; font-size:13px; margin:0; }}
  .patch {{ background:#0c4a6e; border:1px solid #0284c7; border-radius:8px; padding:12px; margin-top:12px; font-size:13px; color:#e0f2fe; }}
  table {{ width:100%; border-collapse:collapse; font-size:13px; margin-top:12px; }}
  th, td {{ padding:8px 10px; border-bottom:1px solid #1e293b; text-align:left; }}
  th {{ color:#94a3b8; }}
  code {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size:12px; }}
</style>
</head>
<body>
<div class="wrap">
  <div class="hero">
    <div>
      <h1>BlastSim — Cloud Change Flight Simulator</h1>
      <p class="muted">Plan: {html.escape(report.plan_source)} &bull; Telemetry: {html.escape(report.telemetry_source)} ({report.lookback_days}d) &bull; Account: {html.escape(report.target_account)}</p>
    </div>
    <span class="pill" style="background:{status_bg};color:{status_fg};">
      {report.status} &bull; Score {report.overall_score}/100
    </span>
  </div>
  {''.join(cards_html) or '<div class="card"><p>No risky removals detected. Safe to merge.</p></div>'}
</div>
</body>
</html>
"""
