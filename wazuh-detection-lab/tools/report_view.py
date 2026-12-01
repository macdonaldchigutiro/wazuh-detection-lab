"""Printable incident report generated only from local simulation/SQLite evidence.

Browser: Print -> Save as PDF. Never exposed outside localhost.
"""
from __future__ import annotations

from html import escape
import json
from pathlib import Path


def h(v):
    return escape(str(v if v is not None else ""), quote=True)


def render_report(incident, results_path: Path):
    case = None
    if results_path.exists():
        data = json.loads(results_path.read_text(encoding="utf-8"))
        case = next((c for c in data.get("versions", {}).get("v2", {}).get("cases", [])
                     if c.get("id") == incident["case_id"]), None)

    alerts = case.get("alerts", []) if case else []
    evidence = case.get("events", []) if case else []
    attacks = sorted({str(a.get("mitre")) for a in alerts if a.get("mitre")})
    rows = [
        ("Incident", incident["id"]),
        ("Detection case", incident["case_id"]),
        ("Title", incident["title"]),
        ("Severity", incident["severity"]),
        ("Priority", incident.get("priority", "P3")),
        ("Status", incident["status"]),
        ("Assigned analyst (current)", incident["assignee"] or "Unassigned"),
        ("Case created (UTC)", incident["created_at"]),
        ("Last updated (UTC)", incident["updated_at"]),
    ]
    summary = incident.get("summary") or "No case summary recorded."
    response_notes = incident.get("resolution_note") or "Not recorded."
    closure_reason = incident.get("closure_reason") or "Not recorded."
    reopen_reason = incident.get("reopen_reason") or "Not recorded."
    details = "".join("<div class='field'><dt>"+h(k)+"</dt><dd>"+h(v)+"</dd></div>" for k,v in rows)
    alarm_rows = "".join(
        "<tr><td>"+h(a.get("rule"))+"</td><td>"+h(a.get("level"))+"</td><td>"+
        h(a.get("desc"))+"</td><td>"+h(a.get("user"))+"</td><td>"+
        h(a.get("ip"))+"</td><td>"+h(a.get("mitre"))+"</td></tr>"
        for a in alerts
    ) or "<tr><td colspan='6'>No alerts recorded in the current simulation dataset.</td></tr>"
    finding_rows = "".join(
        "<article class='entry'><div class='entry-top'><strong>Finding #"+h(f.get("id"))+
        " · "+h(f.get("verdict"))+"</strong><time>"+h(f.get("created_at"))+
        "</time></div><div class='by'>Analyst: "+h(f.get("analyst"))+
        " · linked evidence IDs: "+h(", ".join(map(str, f.get("evidence_refs", []))) or "none")+
        "</div><p>"+h(f.get("narrative"))+"</p></article>"
        for f in incident.get("findings", [])
    ) or "<p>No analyst findings recorded.</p>"
    linked_rows = "".join(
        "<tr><td>#"+h(a.get("id"))+"</td><td>"+h(a.get("alert_time"))+
        "</td><td>"+h(a.get("rule_id"))+" (level "+h(a.get("rule_level"))+
        ")</td><td>"+h(a.get("description"))+"</td><td>"+h(a.get("source_ip"))+
        "</td><td>"+h(a.get("origin"))+"</td><td>"+h(a.get("justification"))+
        "</td></tr>" for a in incident.get("linked_imported_alerts", [])
    ) or "<tr><td colspan='7'>No imported alerts linked by an analyst.</td></tr>"
    evidence_rows = "".join(
        "<tr><td>"+h(e.get("id"))+"</td><td>"+h(e.get("filename"))+
        "</td><td>"+h(e.get("kind"))+"</td><td>"+h(e.get("source_ip"))+
        "</td><td>"+h(e.get("event_id"))+"</td><td><code>"+h(e.get("sha256"))+
        "</code></td></tr>" for e in incident.get("evidence", [])
    ) or "<tr><td colspan='6'>No registered evidence.</td></tr>"
    activity_rows = "".join(
        "<article class='entry'><div class='entry-top'><strong>"+h(a["action"])+"</strong><time>"+
        h(a["recorded_at"])+"</time></div><div class='by'>Recorded actor: "+
        h(a["actor"])+"</div><p>"+h(a["detail"])+"</p></article>"
        for a in incident.get("activity", [])
    ) or "<p>No case activity has been recorded.</p>"
    attack_tags = "".join("<span class='tag'>"+h(t)+"</span>" for t in attacks) or "Not recorded"
    case_description = h(case.get("desc") if case else "Detection scenario unavailable in current results.")
    metrics = ("<span><b>"+h(len(evidence))+"</b> simulated event timestamps</span>"
               "<span><b>"+h(len(alerts))+"</b> simulated alerts</span>")
    html = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Incident Report — """ + h(incident["id"]) + """</title>
<style>
*{box-sizing:border-box}body{margin:0;background:#e8eef6;color:#182e49;font:14px/1.6 "Segoe UI",Arial,sans-serif}
.toolbar{padding:15px 24px;background:#0d2745;color:white;display:flex;align-items:center;justify-content:space-between;gap:16px;flex-wrap:wrap}
.toolbar strong{font-size:15px}.toolbar button{background:#d6f1e9;color:#0d443a;border:0;border-radius:8px;padding:10px 17px;font:inherit;font-weight:800;cursor:pointer}
.sheet{max-width:960px;min-height:1050px;margin:22px auto;background:white;padding:45px 52px;box-shadow:0 8px 30px #12284820}
.eyebrow{font-size:12px;letter-spacing:1.8px;color:#356d90;font-weight:800}
h1{font-size:30px;color:#102b4a;margin:4px 0}h2{font-size:17px;color:#143b62;margin:28px 0 11px;border-bottom:2px solid #d9e6f2;padding-bottom:7px}
.muted{color:#607690;font-size:12px}.notice{font-weight:800;color:#81540c;background:#fff4db;padding:9px 13px;border:1px solid #f1dbab;border-radius:9px;margin:16px 0}
.fields{display:grid;grid-template-columns:1fr 1fr;gap:12px}.field{min-width:0;border-bottom:1px solid #e4edf5;padding:5px 0}
dt{font-size:11px;font-weight:800;color:#667b93;text-transform:uppercase}dd{margin:3px 0 0;font-weight:700;overflow-wrap:anywhere}
table{width:100%;border-collapse:collapse;font-size:11px;table-layout:fixed}th,td{border:1px solid #dbe5ef;padding:8px;text-align:left;vertical-align:top;overflow-wrap:anywhere}th{background:#edf4fa;color:#1c466b}
.tag{display:inline-block;border:1px solid #c6dbe9;background:#eff7fb;color:#164e76;padding:4px 7px;margin:3px 5px 3px 0;border-radius:7px;font-weight:800}
.entry{padding:12px 0;border-bottom:1px solid #e0e8f2;break-inside:avoid}.entry-top{display:flex;justify-content:space-between;gap:14px}.entry time,.by{color:#647995;font-size:11px}.entry p{white-space:pre-wrap;overflow-wrap:anywhere;margin:5px 0 0}
.metrics{display:flex;gap:18px;flex-wrap:wrap;background:#f1f6fc;padding:12px;border-radius:9px}
footer{border-top:1px solid #d8e4ef;padding-top:10px;margin-top:30px;font-size:11px;color:#667b91}
@media(max-width:650px){.sheet{margin:0;padding:22px}.fields{grid-template-columns:1fr}.entry-top{display:block}}
@media print{@page{size:A4;margin:16mm}body{background:white;font-size:11px;-webkit-print-color-adjust:exact;print-color-adjust:exact}.toolbar{display:none}.sheet{margin:0;min-height:0;max-width:none;padding:0;box-shadow:none}h1{font-size:25px}h2{break-after:avoid}table{font-size:9px}th,td{padding:5px}.field,.entry{break-inside:avoid}}
</style></head><body>
<div class="toolbar"><strong>Wazuh SOC Lab · Printable incident report</strong><button onclick="window.print()">Print / Save as PDF</button></div>
<main class="sheet">
<div class="eyebrow">WAZUH SOC LAB · INVESTIGATION REPORT</div>
<h1>""" + h(incident["id"]) + """</h1>
<div class="muted">Generated from locally saved SQLite incidents and simulated detection data</div>
<p class="notice">SIMULATION ONLY · Not a live Wazuh detection or verified real-world compromise</p>
<h2>Incident overview</h2><dl class="fields">""" + details + """</dl>
<h2>Case summary</h2><p>""" + h(summary) + """</p>
<h2>Response outcome</h2><p><strong>Resolution notes:</strong> """ + h(response_notes) + """</p>
<p><strong>Closure reason:</strong> """ + h(closure_reason) + """</p>
<p><strong>Most recent reopen reason:</strong> """ + h(reopen_reason) + """</p>
<h2>Detection evidence (simulation)</h2><p>""" + case_description + """</p>
<div class="metrics">""" + metrics + """</div>
<p><strong>MITRE ATT&amp;CK mappings:</strong> """ + attack_tags + """</p>
<table><thead><tr><th>Rule</th><th>Level</th><th>Detection</th><th>User</th><th>Source IP</th><th>MITRE</th></tr></thead><tbody>""" + alarm_rows + """</tbody></table>
<h2>Registered evidence &amp; SHA-256 fingerprints</h2>
<p class="muted">Fingerprints are recorded at evidence registration. Verify stored bytes in Case Management before relying on their integrity.</p>
<table><thead><tr><th>ID</th><th>Name</th><th>Type</th><th>Source IP</th><th>Event ID</th><th>SHA-256</th></tr></thead><tbody>""" + evidence_rows + """</tbody></table>
<h2>Analyst-linked imported alerts (unverified)</h2>
<p>These alerts came from offline JSON imports, not authenticated manager telemetry. Links were explicitly created by an analyst and do not establish independent event authenticity.</p>
<table><thead><tr><th>Alert ID</th><th>Time UTC</th><th>Rule</th><th>Description</th><th>Source IP</th><th>Origin</th><th>Link justification</th></tr></thead><tbody>""" + linked_rows + """</tbody></table>
<h2>Analyst investigation findings</h2>""" + finding_rows + """
<h2>Investigation activity &amp; analyst notes</h2>""" + activity_rows + """
<h2>Recommended analyst follow-up</h2><p>Verify the identity, investigate relevant authentication and session records, validate alert fidelity, and document containment or closure decisions. This is generic analyst guidance, not an action already performed.</p>
<footer>This report reflects the SQLite case and v2 simulation results available at generation time. Historic audit actors may be recorded as “Local analyst”; current assignment does not verify who performed earlier actions. Generated on demand for portfolio demonstration.</footer>
</main></body></html>"""
    return html.encode("utf-8")
