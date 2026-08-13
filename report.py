"""
Security report generator.

Renders a self-contained HTML report from whatever is currently in the DB and
writes it to reports/. No external dependencies — stdlib string building only.
Open the .html in a browser and print-to-PDF if a PDF is needed.
"""

import html
import os
from collections import Counter
from datetime import datetime, timezone

import db

REPORT_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "reports")

SEV_ORDER  = ["critical", "high", "medium", "low"]
SEV_COLOR  = {"critical": "#E5484D", "high": "#F76B15",
              "medium": "#E0A82E", "low": "#8AA0B4"}

# Remediation guidance keyed by the rule_id prefix the scanners emit.
# Keeps the report actionable instead of just a list of complaints.
REMEDIATION = {
    "HDR": "Set the header at the edge (vercel.json / nginx.conf / CDN rules) so it "
           "applies to every response, including static assets and error pages.",
    "B105": "Move the credential to an environment variable and rotate the exposed value.",
    "B608": "Replace string interpolation with parameterised queries.",
    "B201": "Disable debug mode in any non-development environment.",
    "E501": "Escape or sanitise the value before it reaches the response body.",
}


def _esc(s):
    return html.escape(str(s if s is not None else ""))


def _risk_band(score):
    if score >= 75: return "Critical", "#E5484D"
    if score >= 50: return "High",     "#F76B15"
    if score >= 25: return "Moderate", "#E0A82E"
    return "Low", "#4FA894"


def _remediation_for(finding):
    rid = (finding.get("rule_id") or "")
    for prefix, text in REMEDIATION.items():
        if rid.startswith(prefix):
            return text
    if finding.get("cve_id"):
        return f"Upgrade the affected package to a release that patches {finding['cve_id']}."
    return None


def _fmt_ts(iso):
    if not iso:
        return "—"
    try:
        return datetime.fromisoformat(iso.replace("Z", "")).strftime("%Y-%m-%d %H:%M UTC")
    except ValueError:
        return iso


def build_html(product_id=None) -> str:
    """Render the full report. product_id=None covers every product."""
    generated = datetime.now(timezone.utc)

    products = db.get_all_products()
    if product_id:
        products = [p for p in products if p["product_id"] == product_id]

    findings = []
    for p in products:
        findings.extend(db.get_findings(product_id=p["product_id"], resolved=False))

    actions = db.get_action_log(product_id=product_id)

    sev_counts = Counter(f["severity"] for f in findings)
    total_open = len(findings)
    worst = max((p["risk_score"] for p in products), default=0.0)
    band, band_color = _risk_band(worst)
    quarantined = [p for p in products if p["quarantined"]]
    blocked = [p for p in products if p["deploy_blocked"]]

    scope = products[0]["name"] if product_id and products else "All monitored products"

    # ── Executive summary sentence — states the actual posture, not boilerplate
    if sev_counts.get("critical"):
        verdict = (f"{sev_counts['critical']} critical finding(s) require immediate "
                   f"remediation before the next release.")
    elif sev_counts.get("high"):
        verdict = (f"No critical issues. {sev_counts['high']} high-severity finding(s) "
                   f"should be scheduled into the current sprint.")
    elif total_open:
        verdict = (f"No critical or high-severity issues. {total_open} lower-severity "
                   f"item(s) remain open as hardening work.")
    else:
        verdict = "No open findings across the monitored scope."

    sev_rows = "".join(
        f'<div class="sev-chip"><span class="dot" style="background:{SEV_COLOR[s]}"></span>'
        f'<span class="sev-n" style="color:{SEV_COLOR[s]}">{sev_counts.get(s,0)}</span>'
        f'<span class="sev-l">{s.title()}</span></div>'
        for s in SEV_ORDER
    )

    prod_rows = "".join(
        f"<tr><td><strong>{_esc(p['name'])}</strong><div class='mono'>{_esc(p['product_id'])}</div></td>"
        f"<td>{_esc(p['environment'] or 'prod')}</td>"
        f"<td>{_esc(p['language'] or '—')}</td>"
        f"<td class='num' style='color:{_risk_band(p['risk_score'])[1]}'><strong>{p['risk_score']}</strong></td>"
        f"<td>{'Quarantined' if p['quarantined'] else 'Deploy blocked' if p['deploy_blocked'] else 'Clean'}</td></tr>"
        for p in sorted(products, key=lambda x: -x["risk_score"])
    ) or "<tr><td colspan='5' class='empty'>No products in scope</td></tr>"

    # Findings grouped by severity, most severe first
    finding_blocks = []
    for sev in SEV_ORDER:
        group = [f for f in findings if f["severity"] == sev]
        if not group:
            continue
        rows = []
        for f in group:
            rem = _remediation_for(f)
            loc = ""
            if f.get("file_path"):
                loc = _esc(f["file_path"]) + (f":{f['line_num']}" if f.get("line_num") else "")
            ident = ""
            if f.get("cve_id"):
                ident = (f'<a href="https://nvd.nist.gov/vuln/detail/{_esc(f["cve_id"])}">'
                         f'{_esc(f["cve_id"])}</a>')
            elif f.get("rule_id"):
                ident = _esc(f["rule_id"])
            detail_html = f'<div class="detail">{_esc(f["detail"])}</div>' if f.get("detail") else ""
            fix_html    = f'<div class="fix"><strong>Fix:</strong> {_esc(rem)}</div>' if rem else ""
            std_html    = (f'<div class="detail" style="color:#4FA894">Ref: {_esc(f["standard_ref"])}</div>'
                          if f.get("standard_ref") else "")
            ai_html     = (f'<div class="fix" style="border-left-color:#9B7EDE"><strong>AI triage:</strong> '
                          f'{_esc(f["ai_summary"])}</div>' if f.get("ai_summary") else "")
            cvss_html   = f["cvss"] if f.get("cvss") else "—"
            rows.append(
                f"<tr><td class='mono'>{_esc(f['product_id'])}</td>"
                f"<td>{_esc(f['source'])}</td>"
                f"<td class='num'>{cvss_html}</td>"
                f"<td class='mono'>{ident or '—'}</td>"
                f"<td><strong>{_esc(f['title'])}</strong>{detail_html}{std_html}{fix_html}{ai_html}</td>"
                f"<td class='mono loc'>{loc or '—'}</td>"
                f"<td class='ts'>{_fmt_ts(f.get('created_at'))}</td></tr>"
            )
        finding_blocks.append(
            f"<h3 class='sev-head'><span class='dot' style='background:{SEV_COLOR[sev]}'></span>"
            f"{sev.title()} <span class='cnt'>{len(group)}</span></h3>"
            f"<table><thead><tr><th>Product</th><th>Source</th><th>CVSS</th><th>Identifier</th>"
            f"<th>Finding</th><th>Location</th><th>First seen</th></tr></thead>"
            f"<tbody>{''.join(rows)}</tbody></table>"
        )
    findings_html = "".join(finding_blocks) or "<p class='empty'>No open findings.</p>"

    action_rows = "".join(
        f"<tr><td class='ts'>{_fmt_ts(a.get('created_at'))}</td>"
        f"<td class='mono'>{_esc(a['product_id'])}</td>"
        f"<td>{_esc(a['action_type'])}</td>"
        f"<td>{_esc(a.get('detail'))}</td>"
        f"<td>{_esc(a.get('triggered_by'))}</td></tr>"
        for a in actions[:50]
    ) or "<tr><td colspan='5' class='empty'>No automated actions recorded</td></tr>"

    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Security Report — {_esc(scope)}</title>
<style>
*{{box-sizing:border-box;margin:0;padding:0}}
body{{font-family:system-ui,-apple-system,sans-serif;color:#1a2332;background:#eef1f5;
  font-size:13.5px;line-height:1.6;padding:32px 20px}}
.page{{max-width:1080px;margin:0 auto;background:#fff;border-radius:10px;
  box-shadow:0 2px 16px #0000000f;overflow:hidden}}
header{{background:linear-gradient(140deg,#101A1C,#16262A);color:#fff;padding:34px 40px}}
.brand{{display:flex;align-items:center;gap:11px;margin-bottom:20px}}
.brand .mark{{width:34px;height:34px;border-radius:9px;
  background:linear-gradient(150deg,#1C2A2E,#101619);border:1px solid #2E4A44;
  display:flex;align-items:center;justify-content:center;color:#4FA894}}
.brand .mark svg{{width:20px;height:20px}}
.brand .t{{font-size:14px;font-weight:700;letter-spacing:2.4px}}
.brand .s{{font-size:10.5px;color:#8DA8A2}}
header h1{{font-size:25px;font-weight:800;letter-spacing:-.5px;margin-bottom:6px}}
header .meta{{font-size:12px;color:#9DBBD4}}
.verdict{{margin-top:20px;padding:13px 17px;background:#ffffff0f;
  border-left:3px solid {band_color};border-radius:0 6px 6px 0;font-size:13px}}
section{{padding:28px 40px;border-bottom:1px solid #e4e9ef}}
section:last-child{{border-bottom:none}}
h2{{font-size:11px;font-weight:700;letter-spacing:1px;text-transform:uppercase;
  color:#6B7F94;margin-bottom:16px}}
.grid{{display:grid;grid-template-columns:auto 1fr;gap:28px;align-items:center}}
.score{{text-align:center;padding:18px 26px;border-radius:10px;
  background:#f6f8fa;border:1px solid #e4e9ef;min-width:140px}}
.score .n{{font-size:38px;font-weight:800;line-height:1;color:{band_color}}}
.score .d{{font-size:11px;color:#8595A6;margin-top:2px}}
.score .b{{font-size:10.5px;font-weight:700;text-transform:uppercase;
  letter-spacing:.6px;color:{band_color};margin-top:7px}}
.sev-grid{{display:flex;gap:10px;flex-wrap:wrap}}
.sev-chip{{display:flex;align-items:center;gap:7px;padding:11px 15px;
  background:#f6f8fa;border:1px solid #e4e9ef;border-radius:8px;min-width:104px}}
.sev-chip .dot{{width:8px;height:8px;border-radius:50%;flex-shrink:0}}
.sev-n{{font-size:19px;font-weight:800}}
.sev-l{{font-size:11px;color:#6B7F94}}
table{{width:100%;border-collapse:collapse;font-size:12px;margin-bottom:20px}}
th{{text-align:left;padding:8px 11px;background:#f6f8fa;color:#6B7F94;
  font-size:10px;font-weight:700;letter-spacing:.5px;text-transform:uppercase;
  border-bottom:1px solid #e4e9ef;white-space:nowrap}}
td{{padding:9px 11px;border-bottom:1px solid #eff2f6;vertical-align:top}}
tr:last-child td{{border-bottom:none}}
.mono{{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:11px;color:#6B7F94}}
.num{{text-align:right;font-variant-numeric:tabular-nums}}
.ts{{color:#8595A6;font-size:11px;white-space:nowrap}}
.loc{{max-width:200px;word-break:break-all}}
.detail{{color:#5A6D80;font-size:11.5px;margin-top:3px}}
.fix{{margin-top:5px;padding:6px 9px;background:#eef6f4;border-left:2px solid #4FA894;
  border-radius:0 4px 4px 0;font-size:11.5px;color:#2A4459}}
.sev-head{{display:flex;align-items:center;gap:8px;font-size:13px;font-weight:700;
  margin:22px 0 9px}}
.sev-head .dot{{width:9px;height:9px;border-radius:50%}}
.sev-head .cnt{{font-size:11px;font-weight:600;color:#6B7F94;background:#f0f3f7;
  padding:1px 8px;border-radius:20px}}
.empty{{color:#8595A6;font-style:italic;padding:14px 0}}
a{{color:#3D8A79}}
footer{{padding:20px 40px;background:#f6f8fa;font-size:11px;color:#8595A6}}
@media print{{
  body{{background:#fff;padding:0;font-size:11px}}
  .page{{box-shadow:none;max-width:none}}
  section{{padding:18px 26px;page-break-inside:avoid}}
  .sev-head,tr{{page-break-inside:avoid}}
}}
</style></head><body><div class="page">

<header>
  <div class="brand">
    <div class="mark">
      <svg viewBox="0 0 32 32" aria-label="Athena"><path fill="currentColor" fill-rule="evenodd" d="M16 2.2C9 2.2 3.4 7.9 3.4 14.8v10.9c0 1.9 1.6 3.5 3.5 3.5h1.8c1.9 0 3.5-1.6 3.5-3.5v-3.1c0-.5.4-.9.9-.9h5.8c.5 0 .9.4.9.9v3.1c0 1.9 1.6 3.5 3.5 3.5h1.8c1.9 0 3.5-1.6 3.5-3.5V14.8C28.6 7.9 23 2.2 16 2.2ZM14 11.6H9.2c-.7 0-1.2.5-1.2 1.2v2.6c0 .7.5 1.2 1.2 1.2H14c.7 0 1.2-.5 1.2-1.2v-2.6c0-.7-.5-1.2-1.2-1.2ZM22.8 11.6H18c-.7 0-1.2.5-1.2 1.2v2.6c0 .7.5 1.2 1.2 1.2h4.8c.7 0 1.2-.5 1.2-1.2v-2.6c0-.7-.5-1.2-1.2-1.2Z"/></svg>
    </div>
    <div><div class="t">ATHENA</div>
    <div class="s">Automated security assessment</div></div>
  </div>
  <h1>Security Assessment Report</h1>
  <div class="meta">{_esc(scope)} &nbsp;·&nbsp; Generated {generated.strftime('%d %B %Y at %H:%M UTC')}</div>
  <div class="verdict">{_esc(verdict)}</div>
</header>

<section>
  <h2>Executive Summary</h2>
  <div class="grid">
    <div class="score">
      <div class="n">{worst}</div><div class="d">/ 100 risk</div><div class="b">{band}</div>
    </div>
    <div>
      <div class="sev-grid">{sev_rows}</div>
      <p style="margin-top:14px;color:#5A6D80;font-size:12.5px">
        {len(products)} product(s) in scope &nbsp;·&nbsp; {total_open} open finding(s) &nbsp;·&nbsp;
        {len(quarantined)} quarantined &nbsp;·&nbsp; {len(blocked)} deploy-blocked
      </p>
    </div>
  </div>
</section>

<section>
  <h2>Products in Scope</h2>
  <table><thead><tr><th>Product</th><th>Environment</th><th>Language</th>
    <th class="num">Risk</th><th>Status</th></tr></thead>
  <tbody>{prod_rows}</tbody></table>
</section>

<section>
  <h2>Findings</h2>
  {findings_html}
</section>

<section>
  <h2>Automated Actions</h2>
  <table><thead><tr><th>When</th><th>Product</th><th>Action</th>
    <th>Detail</th><th>Trigger</th></tr></thead>
  <tbody>{action_rows}</tbody></table>
</section>

<footer>
  Generated by Athena on {generated.strftime('%Y-%m-%d %H:%M:%S UTC')}.
  Findings reflect data held in the Athena database at generation time and cover only
  the checks the configured agents perform.
</footer>

</div></body></html>"""


def save(product_id=None) -> str:
    """Generate the report and write it to reports/. Returns the file path.

    When scoped to one product, a copy also lands in that product's own
    directory (db.product_dir()/reports/) — its private archive, separate
    from the shared listing everyone's reports pass through. The shared copy
    stays the source /api/reports lists from, so existing links keep working;
    this is additive, not a move.
    """
    os.makedirs(REPORT_DIR, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    name = f"athena-report-{product_id or 'all'}-{stamp}.html"
    path = os.path.join(REPORT_DIR, name)
    html = build_html(product_id)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(html)

    if product_id:
        import db
        product_copy = os.path.join(db.product_dir(product_id), "reports", name)
        with open(product_copy, "w", encoding="utf-8") as fh:
            fh.write(html)

    return path


def _selftest():
    """Smallest check that fails if rendering or escaping breaks."""
    db.init_db()
    out = build_html()
    assert out.startswith("<!DOCTYPE html>"), "missing doctype"
    assert "Executive Summary" in out, "summary section missing"
    assert "</html>" in out, "truncated output"
    # XSS guard: a product name with markup must not survive as live HTML
    db.upsert_product("xss-probe", "<script>alert(1)</script>", environment="dev")
    try:
        assert "<script>alert(1)</script>" not in build_html(), "product name not escaped"
    finally:
        db.delete_product("xss-probe")
    print("report selftest OK")


if __name__ == "__main__":
    _selftest()
    print("wrote", save())
