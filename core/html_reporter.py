"""
PRIVACY SHIELD™ — HTML Report Generator v2.0
Rich, styled, branded HTML exports for all report types
NEATLABS™
"""

from datetime import datetime
from typing import List, Optional


# ─────────────────────────────────────────────────────────────────────────────
# SHARED CSS
# ─────────────────────────────────────────────────────────────────────────────

_CSS = """
<style>
:root {
  --bg:      #04080F;
  --bg2:     #080E18;
  --bg3:     #0C1525;
  --bg4:     #101E30;
  --border:  #1A3050;
  --cyan:    #00C8FF;
  --green:   #00FF88;
  --red:     #FF2244;
  --amber:   #FFAA00;
  --purple:  #7755FF;
  --text:    #C0D0E0;
  --text2:   #8090A0;
  --dim:     #405060;
  --white:   #E8F0F8;
}
*, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }
body {
  background: var(--bg);
  color: var(--text);
  font-family: 'Consolas', 'Courier New', monospace;
  font-size: 13px;
  line-height: 1.65;
  -webkit-font-smoothing: antialiased;
}
a { color: var(--cyan); text-decoration: none; }
a:hover { text-decoration: underline; }

/* ── PAGE HEADER ── */
.page-header {
  background: var(--bg2);
  border-bottom: 2px solid var(--cyan);
  padding: 22px 40px;
  display: flex;
  align-items: center;
  justify-content: space-between;
  position: sticky; top: 0; z-index: 100;
}
.logo { display: flex; align-items: center; gap: 14px; }
.logo-shield { font-size: 38px; }
.logo-text h1 {
  font-size: 20px; font-weight: bold; color: var(--white);
  letter-spacing: 3px; text-transform: uppercase;
}
.logo-text h2 {
  font-size: 10px; color: var(--cyan);
  letter-spacing: 4px; text-transform: uppercase; margin-top: 2px;
}
.report-meta { text-align: right; }
.report-type {
  font-size: 14px; font-weight: bold; color: var(--white);
  letter-spacing: 2px; text-transform: uppercase; margin-bottom: 4px;
}
.report-date { font-size: 11px; color: var(--text2); }

/* ── CONTAINER ── */
.container { max-width: 1200px; margin: 0 auto; padding: 32px 40px; }

/* ── STAT GRID ── */
.stat-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
  gap: 16px;
  margin-bottom: 28px;
}
.stat-card {
  background: var(--bg2);
  border: 1px solid var(--border);
  border-top: 3px solid var(--cyan);
  border-radius: 4px;
  padding: 20px 18px;
  text-align: center;
}
.stat-card.red   { border-top-color: var(--red); }
.stat-card.amber { border-top-color: var(--amber); }
.stat-card.green { border-top-color: var(--green); }
.stat-card.purple{ border-top-color: var(--purple); }
.stat-value {
  font-size: 36px; font-weight: bold; color: var(--cyan);
  line-height: 1; margin-bottom: 6px;
}
.stat-card.red   .stat-value { color: var(--red); }
.stat-card.amber .stat-value { color: var(--amber); }
.stat-card.green .stat-value { color: var(--green); }
.stat-card.purple .stat-value { color: var(--purple); }
.stat-label {
  font-size: 10px; color: var(--text2);
  letter-spacing: 2px; text-transform: uppercase;
}

/* ── SCORE SECTION ── */
.score-section {
  background: var(--bg2);
  border: 1px solid var(--border);
  border-radius: 4px;
  padding: 28px 32px;
  margin-bottom: 28px;
  display: flex;
  align-items: center;
  gap: 36px;
}
.score-ring {
  width: 130px; height: 130px; flex-shrink: 0;
  border-radius: 50%;
  border: 6px solid var(--cyan);
  display: flex; flex-direction: column;
  align-items: center; justify-content: center;
  background: var(--bg3);
  position: relative;
}
.score-ring.poor   { border-color: var(--red); }
.score-ring.fair   { border-color: var(--amber); }
.score-ring.good   { border-color: #88CC00; }
.score-ring.great  { border-color: var(--green); }
.score-num {
  font-size: 42px; font-weight: bold; color: var(--cyan);
  line-height: 1;
}
.score-ring.poor  .score-num { color: var(--red); }
.score-ring.fair  .score-num { color: var(--amber); }
.score-ring.good  .score-num { color: #88CC00; }
.score-ring.great .score-num { color: var(--green); }
.score-slash { font-size: 11px; color: var(--text2); margin-top: 2px; }
.score-info h3 { font-size: 20px; color: var(--white); margin-bottom: 8px; }
.score-info p  { color: var(--text2); font-size: 12px; line-height: 1.7; max-width: 600px; }
.progress-grid { flex: 1; }
.progress-row  {
  display: flex; align-items: center;
  gap: 12px; margin-bottom: 10px;
}
.progress-lbl  { width: 160px; font-size: 11px; color: var(--text2); flex-shrink: 0; }
.progress-bar  {
  flex: 1; height: 8px; background: var(--bg4);
  border-radius: 4px; overflow: hidden;
}
.progress-fill { height: 100%; border-radius: 4px; }
.progress-val  { width: 36px; text-align: right; font-size: 11px; font-weight: bold; }

/* ── SECTION ── */
.section {
  background: var(--bg2);
  border: 1px solid var(--border);
  border-radius: 4px;
  margin-bottom: 24px;
  overflow: hidden;
}
.section-hdr {
  background: var(--bg3);
  border-bottom: 1px solid var(--border);
  padding: 13px 20px;
  display: flex;
  align-items: center;
  justify-content: space-between;
}
.section-title {
  font-size: 12px; font-weight: bold;
  color: var(--cyan); letter-spacing: 2px; text-transform: uppercase;
}
.section-count {
  font-size: 11px; color: var(--text2);
  background: var(--bg4);
  padding: 2px 10px; border-radius: 10px;
}
.section-body { padding: 20px; }

/* ── TABLES ── */
table { width: 100%; border-collapse: collapse; font-size: 12px; }
thead th {
  background: var(--bg3);
  color: var(--cyan);
  padding: 10px 14px;
  text-align: left;
  font-size: 10px; font-weight: bold;
  letter-spacing: 1.5px; text-transform: uppercase;
  border-bottom: 1px solid var(--border);
}
tbody td {
  padding: 9px 14px;
  border-bottom: 1px solid var(--border);
  color: var(--text);
  vertical-align: middle;
}
tbody tr:last-child td { border-bottom: none; }
tbody tr:hover td { background: var(--bg3); }
.col-mono { font-family: 'Consolas', monospace; font-size: 11px; color: var(--text2); }

/* ── BADGES ── */
.badge {
  display: inline-block; padding: 2px 9px;
  border-radius: 3px; font-size: 10px;
  font-weight: bold; letter-spacing: 0.5px;
  text-transform: uppercase;
}
.badge-critical { background: rgba(255,34,68,.18);  color: #FF2244; border: 1px solid rgba(255,34,68,.4); }
.badge-high     { background: rgba(255,170,0,.18); color: #FFAA00; border: 1px solid rgba(255,170,0,.4); }
.badge-medium   { background: rgba(0,200,255,.18); color: #00C8FF; border: 1px solid rgba(0,200,255,.4); }
.badge-low      { background: rgba(0,255,136,.15); color: #00FF88; border: 1px solid rgba(0,255,136,.3); }
.badge-safe     { background: rgba(0,255,136,.15); color: #00FF88; border: 1px solid rgba(0,255,136,.3); }
.badge-sent     { background: rgba(0,255,136,.15); color: #00FF88; border: 1px solid rgba(0,255,136,.3); }
.badge-unknown  { background: rgba(64,80,96,.4);   color: #8090A0; border: 1px solid rgba(64,80,96,.6); }

/* ── THREAT ITEMS ── */
.threat-item {
  border-left: 3px solid var(--border);
  padding: 12px 16px;
  margin-bottom: 8px;
  background: var(--bg3);
  border-radius: 0 4px 4px 0;
}
.threat-item.critical { border-left-color: var(--red);   background: rgba(255,34,68,.05); }
.threat-item.warning  { border-left-color: var(--amber); background: rgba(255,170,0,.05); }
.threat-item.info     { border-left-color: var(--cyan);  background: rgba(0,200,255,.04); }
.threat-title  { font-weight: bold; font-size: 13px; margin-bottom: 3px; }
.threat-detail { font-size: 11px; color: var(--text2); }
.threat-meta   { font-size: 10px; color: var(--dim); margin-top: 4px; }

/* ── AI SECTION ── */
.ai-analysis {
  background: var(--bg3);
  border: 1px solid var(--border);
  border-left: 3px solid var(--purple);
  border-radius: 4px;
  padding: 20px 24px;
  font-size: 13px;
  line-height: 1.75;
  white-space: pre-wrap;
  color: var(--text);
}
.ai-label {
  font-size: 10px; color: var(--purple);
  letter-spacing: 2px; text-transform: uppercase;
  margin-bottom: 12px; font-weight: bold;
}

/* ── INFO CALLOUT ── */
.callout {
  padding: 14px 18px;
  border-radius: 4px;
  font-size: 12px;
  margin-bottom: 16px;
  border-left: 3px solid var(--amber);
  background: rgba(255,170,0,.06);
  color: var(--text);
}
.callout.info   { border-left-color: var(--cyan);  background: rgba(0,200,255,.05); }
.callout.danger { border-left-color: var(--red);   background: rgba(255,34,68,.05); }
.callout.good   { border-left-color: var(--green); background: rgba(0,255,136,.05); }

/* ── FOOTER ── */
.page-footer {
  background: var(--bg2);
  border-top: 1px solid var(--border);
  padding: 18px 40px;
  display: flex;
  align-items: center;
  justify-content: space-between;
  font-size: 11px;
  color: var(--dim);
  margin-top: 40px;
}
.footer-brand { font-weight: bold; color: var(--text2); letter-spacing: 1px; }

/* ── PRINT ── */
@media print {
  body { background: #fff; color: #111; font-size: 11px; }
  .page-header { background: #f4f4f4; border-bottom: 2px solid #333; position: static; }
  .section { border: 1px solid #ccc; page-break-inside: avoid; }
  .section-hdr { background: #f0f0f0; }
  .section-title { color: #333; }
  thead th { background: #e8e8e8; color: #333; border-color: #ccc; }
  tbody td { color: #333; border-color: #ddd; }
  .page-footer { background: #f4f4f4; }
  .threat-item { background: #f8f8f8; }
  .score-ring { border-color: #333; }
  .score-num { color: #111; }
}
</style>
"""

# ─────────────────────────────────────────────────────────────────────────────
# HELPERS
# ─────────────────────────────────────────────────────────────────────────────

def _esc(s) -> str:
    return str(s).replace("&","&amp;").replace("<","&lt;").replace(">","&gt;").replace('"',"&quot;")

def _badge(level: str) -> str:
    l = level.lower()
    return f'<span class="badge badge-{l}">{_esc(level.upper())}</span>'

def _score_class(score: int) -> str:
    if score >= 80: return "great"
    if score >= 65: return "good"
    if score >= 45: return "fair"
    return "poor"

def _score_label(score: int) -> str:
    if score >= 80: return "STRONG PRIVACY POSTURE"
    if score >= 65: return "MODERATE — IMPROVEMENTS NEEDED"
    if score >= 45: return "WEAK — SIGNIFICANT RISKS PRESENT"
    return "CRITICAL — IMMEDIATE ACTION REQUIRED"

def _bar(value: int, color: str) -> str:
    return (
        f'<div class="progress-bar">'
        f'<div class="progress-fill" style="width:{value}%;background:{color}"></div>'
        f'</div>'
    )

def _header(report_type: str) -> str:
    now = datetime.now().strftime("%B %d, %Y  %H:%M:%S")
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>PRIVACY SHIELD™ — {_esc(report_type)}</title>
{_CSS}
</head>
<body>
<header class="page-header">
  <div class="logo">
    <div class="logo-shield">🛡️</div>
    <div class="logo-text">
      <h1>PRIVACY SHIELD™</h1>
      <h2>AI-Powered Personal Privacy Firewall &nbsp;|&nbsp; NEATLABS™</h2>
    </div>
  </div>
  <div class="report-meta">
    <div class="report-type">{_esc(report_type)}</div>
    <div class="report-date">Generated: {_esc(now)}</div>
  </div>
</header>
<div class="container">
"""

def _footer(report_type: str) -> str:
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    return f"""</div>
<footer class="page-footer">
  <span class="footer-brand">PRIVACY SHIELD™ &nbsp;|&nbsp; NEATLABS™</span>
  <span>{_esc(report_type)} &nbsp;·&nbsp; {_esc(now)}</span>
  <span>Python · customtkinter · psutil · OpenAI GPT-4.1-nano · HaveIBeenPwned</span>
</footer>
</body>
</html>"""


# ─────────────────────────────────────────────────────────────────────────────
# REPORT GENERATORS
# ─────────────────────────────────────────────────────────────────────────────

def full_assessment_report(score_data: dict, connections: list, processes: list,
                            startup_items: list, threats: list, broker_manager,
                            ai_summary: str = "", user_name: str = "") -> str:
    """Complete privacy assessment — the flagship report"""
    html  = _header("FULL PRIVACY ASSESSMENT")
    score = score_data.get("score", 0)
    sc    = _score_class(score)
    sl    = _score_label(score)
    now   = datetime.now().strftime("%A, %B %d, %Y")

    # ── Stats row ──
    critical_t = sum(1 for t in threats if t.severity == "critical")
    warning_t  = sum(1 for t in threats if t.severity == "warning")
    susp_conns = sum(1 for c in connections if c.is_suspicious)
    brokers_all = broker_manager.get_all() if broker_manager else []
    critical_b  = sum(1 for b in brokers_all if b.risk_level == "critical")

    html += f"""
<div class="stat-grid">
  <div class="stat-card">
    <div class="stat-value" style="color:{'#FF2244' if score<50 else '#FFAA00' if score<70 else '#00FF88'}">{score}</div>
    <div class="stat-label">Privacy Score / 100</div>
  </div>
  <div class="stat-card red">
    <div class="stat-value">{critical_t}</div>
    <div class="stat-label">Critical Threats</div>
  </div>
  <div class="stat-card amber">
    <div class="stat-value">{warning_t}</div>
    <div class="stat-label">Warnings</div>
  </div>
  <div class="stat-card amber">
    <div class="stat-value">{susp_conns}</div>
    <div class="stat-label">Suspicious Connections</div>
  </div>
  <div class="stat-card red">
    <div class="stat-value">{critical_b}</div>
    <div class="stat-label">Critical Broker Exposures</div>
  </div>
  <div class="stat-card green">
    <div class="stat-value">{len(connections)}</div>
    <div class="stat-label">Total Connections</div>
  </div>
</div>
"""

    # ── Score section ──
    nd = score_data.get("network_score", 50)
    pd = score_data.get("process_score", 50)
    bd = score_data.get("breach_score",  50)
    brd= score_data.get("broker_score",  50)
    html += f"""
<div class="score-section">
  <div class="score-ring {sc}">
    <div class="score-num">{score}</div>
    <div class="score-slash">/ 100</div>
  </div>
  <div>
    <h3>{sl}</h3>
    <p style="margin-top:6px;color:var(--text2);">Assessment for {_esc(user_name or 'this system')} &nbsp;·&nbsp; {_esc(now)}</p>
    <div style="margin-top:16px;display:flex;flex-direction:column;gap:8px;">
      <div class="progress-row">
        <div class="progress-lbl">Network Privacy</div>
        {_bar(nd,'#00C8FF')}
        <div class="progress-val" style="color:#00C8FF">{nd}</div>
      </div>
      <div class="progress-row">
        <div class="progress-lbl">Process Security</div>
        {_bar(pd,'#FFAA00')}
        <div class="progress-val" style="color:#FFAA00">{pd}</div>
      </div>
      <div class="progress-row">
        <div class="progress-lbl">Breach Exposure</div>
        {_bar(bd,'#FF2244')}
        <div class="progress-val" style="color:#FF2244">{bd}</div>
      </div>
      <div class="progress-row">
        <div class="progress-lbl">Data Broker Risk</div>
        {_bar(brd,'#7755FF')}
        <div class="progress-val" style="color:#7755FF">{brd}</div>
      </div>
    </div>
  </div>
</div>
"""

    # ── AI Summary (if provided) ──
    if ai_summary:
        html += f"""
<div class="section">
  <div class="section-hdr"><span class="section-title">🧠 &nbsp;AI Privacy Analysis</span></div>
  <div class="section-body">
    <div class="ai-label">GPT-4.1-NANO ASSESSMENT &nbsp;·&nbsp; NEATLABS™ PRIVACY SHIELD</div>
    <div class="ai-analysis">{_esc(ai_summary)}</div>
  </div>
</div>
"""

    # ── Score deductions ──
    deds = score_data.get("deductions", [])
    if deds:
        ded_rows = "\n".join(f"<tr><td>{_esc(d)}</td></tr>" for d in deds)
        html += f"""
<div class="section">
  <div class="section-hdr"><span class="section-title">📉 &nbsp;Score Deductions</span>
    <span class="section-count">{len(deds)} factors</span></div>
  <div class="section-body">
    <table><thead><tr><th>Deduction Reason</th></tr></thead>
    <tbody>{ded_rows}</tbody></table>
  </div>
</div>
"""

    # ── Threats ──
    if threats:
        threat_html = ""
        for t in sorted(threats, key=lambda x: {"critical":0,"warning":1,"info":2}.get(x.severity,3)):
            threat_html += f"""
<div class="threat-item {t.severity}">
  <div class="threat-title">{_esc(t.title)}</div>
  <div class="threat-detail">{_esc(t.detail or '—')}</div>
  <div class="threat-meta">{_esc(t.source)} &nbsp;·&nbsp; {t.timestamp.strftime('%H:%M:%S')} &nbsp;·&nbsp; {_badge(t.severity)}</div>
</div>"""
        html += f"""
<div class="section">
  <div class="section-hdr"><span class="section-title">⚡ &nbsp;Threat Intelligence Log</span>
    <span class="section-count">{len(threats)} events</span></div>
  <div class="section-body">{threat_html}</div>
</div>
"""

    # ── Suspicious connections ──
    susp = [c for c in connections if c.is_suspicious]
    if susp:
        rows = ""
        for c in susp:
            rows += f"""<tr>
<td>{_esc(c.process)}</td>
<td class="col-mono">{_esc(c.remote_host[:40])}</td>
<td class="col-mono">{_esc(c.remote_addr)}</td>
<td>{_badge(c.threat_type or 'unknown')}</td>
<td style="color:var(--text2);font-size:11px">{_esc(c.reason or '—')}</td>
</tr>"""
        html += f"""
<div class="section">
  <div class="section-hdr"><span class="section-title">🌐 &nbsp;Suspicious Network Connections</span>
    <span class="section-count">{len(susp)} of {len(connections)} total</span></div>
  <div class="section-body">
    <table><thead><tr>
      <th>Process</th><th>Remote Host</th><th>IP:Port</th><th>Type</th><th>Detail</th>
    </tr></thead><tbody>{rows}</tbody></table>
  </div>
</div>
"""

    # ── High-risk processes ──
    risky_procs = [p for p in processes if p.risk_level in ("critical","high")]
    if risky_procs:
        rows = ""
        for p in risky_procs:
            rows += f"""<tr>
<td>{_esc(p.name)}</td>
<td class="col-mono">{p.pid}</td>
<td>{_badge(p.risk_level)}</td>
<td style="font-size:11px">{_esc(', '.join(p.permissions[:5]) or '—')}</td>
<td class="col-mono">{p.conn_count}</td>
<td class="col-mono">{p.memory_mb:.0f} MB</td>
<td class="col-mono">{p.cpu_percent:.1f}%</td>
</tr>"""
        html += f"""
<div class="section">
  <div class="section-hdr"><span class="section-title">🔑 &nbsp;High-Risk Processes</span>
    <span class="section-count">{len(risky_procs)} flagged</span></div>
  <div class="section-body">
    <table><thead><tr>
      <th>Process</th><th>PID</th><th>Risk</th><th>Permissions</th>
      <th>Connections</th><th>Memory</th><th>CPU</th>
    </tr></thead><tbody>{rows}</tbody></table>
  </div>
</div>
"""

    # ── Startup items ──
    risky_startup = [s for s in startup_items if s.risk_level != "low"]
    if risky_startup:
        rows = ""
        for s in risky_startup:
            rows += f"""<tr>
<td>{_esc(s.name)}</td>
<td>{_badge(s.risk_level)}</td>
<td>{_esc(s.hive)}</td>
<td style="font-size:11px">{_esc(s.reason or '—')}</td>
<td class="col-mono" style="word-break:break-all;font-size:10px">{_esc(s.path[:80])}</td>
</tr>"""
        html += f"""
<div class="section">
  <div class="section-hdr"><span class="section-title">🚀 &nbsp;Startup & Persistence</span>
    <span class="section-count">{len(risky_startup)} flagged of {len(startup_items)}</span></div>
  <div class="section-body">
    <table><thead><tr>
      <th>Name</th><th>Risk</th><th>Registry Hive</th><th>Reason</th><th>Path</th>
    </tr></thead><tbody>{rows}</tbody></table>
  </div>
</div>
"""

    # ── Data brokers summary ──
    if brokers_all:
        sent    = sum(1 for b in brokers_all if b.optout_sent)
        pending = len(brokers_all) - sent
        html += f"""
<div class="section">
  <div class="section-hdr"><span class="section-title">🗃️ &nbsp;Data Broker Exposure</span>
    <span class="section-count">{len(brokers_all)} brokers tracked</span></div>
  <div class="section-body">
    <div class="stat-grid" style="margin-bottom:16px">
      <div class="stat-card red"><div class="stat-value">{critical_b}</div><div class="stat-label">Critical Risk</div></div>
      <div class="stat-card amber"><div class="stat-value">{pending}</div><div class="stat-label">Opt-Outs Pending</div></div>
      <div class="stat-card green"><div class="stat-value">{sent}</div><div class="stat-label">Opt-Outs Sent</div></div>
    </div>
    <div class="callout">See the <strong>DATA BROKER EXPOSURE REPORT</strong> for the complete broker-by-broker breakdown and opt-out status.</div>
  </div>
</div>
"""

    html += _footer("FULL PRIVACY ASSESSMENT")
    return html


def network_report(connections: list, dns_info: list, wifi_profiles: list,
                   listening_ports: list) -> str:
    """Deep-dive network intelligence report"""
    html  = _header("NETWORK INTELLIGENCE REPORT")
    susp  = [c for c in connections if c.is_suspicious]
    total = len(connections)

    html += f"""
<div class="stat-grid">
  <div class="stat-card"><div class="stat-value">{total}</div><div class="stat-label">Total Connections</div></div>
  <div class="stat-card red"><div class="stat-value">{len(susp)}</div><div class="stat-label">Suspicious</div></div>
  <div class="stat-card amber"><div class="stat-value">{len(listening_ports)}</div><div class="stat-label">Listening Ports</div></div>
  <div class="stat-card"><div class="stat-value">{len(wifi_profiles)}</div><div class="stat-label">Wi-Fi Profiles</div></div>
  <div class="stat-card"><div class="stat-value">{len(dns_info)}</div><div class="stat-label">DNS Servers</div></div>
</div>
"""

    # All connections
    if connections:
        rows = ""
        for c in sorted(connections, key=lambda x: (0 if x.is_suspicious else 1)):
            risk_col = "var(--red)" if c.is_suspicious else "var(--dim)"
            rows += f"""<tr>
<td style="color:{risk_col}">{_esc(c.process)}</td>
<td class="col-mono">{_esc(c.remote_host[:38])}</td>
<td class="col-mono">{_esc(c.remote_addr)}</td>
<td>{_esc(c.status)}</td>
<td>{_badge(c.threat_type) if c.threat_type else '<span style="color:var(--dim)">—</span>'}</td>
<td style="font-size:11px;color:var(--text2)">{_esc(c.reason or '—')}</td>
</tr>"""
        html += f"""
<div class="section">
  <div class="section-hdr"><span class="section-title">🌐 &nbsp;All Active Connections</span>
    <span class="section-count">{total} connections · {len(susp)} suspicious</span></div>
  <div class="section-body">
    <table><thead><tr>
      <th>Process</th><th>Remote Host</th><th>IP:Port</th>
      <th>Status</th><th>Threat Type</th><th>Detail</th>
    </tr></thead><tbody>{rows}</tbody></table>
  </div>
</div>
"""

    # DNS
    if dns_info:
        rows = ""
        for d in dns_info:
            rows += f"""<tr>
<td class="col-mono">{_esc(d.get('ip','?'))}</td>
<td>{_esc(d.get('name','?'))}</td>
<td>{_badge(d.get('risk','unknown'))}</td>
<td style="font-size:11px">{_esc(d.get('note','—'))}</td>
</tr>"""
        html += f"""
<div class="section">
  <div class="section-hdr"><span class="section-title">🔍 &nbsp;DNS Configuration</span></div>
  <div class="section-body">
    <div class="callout info">Recommended: 1.1.1.1 (Cloudflare) or 9.9.9.9 (Quad9) — no-log, privacy-respecting DNS resolvers.</div>
    <table><thead><tr><th>DNS Server IP</th><th>Provider</th><th>Privacy</th><th>Note</th></tr></thead>
    <tbody>{rows}</tbody></table>
  </div>
</div>
"""

    # Listening ports
    HIGH_RISK = {23, 445, 3389, 5900, 6379, 27017}
    if listening_ports:
        rows = ""
        for p in sorted(listening_ports, key=lambda x: (0 if x.get("port") in HIGH_RISK else 1)):
            risk = "critical" if p.get("port") in HIGH_RISK else ("high" if p.get("ip")=="0.0.0.0" else "low")
            rows += f"""<tr>
<td class="col-mono" style="font-weight:bold">{p.get('port','?')}</td>
<td class="col-mono">{_esc(p.get('ip','?'))}</td>
<td>{_esc(p.get('process','?'))}</td>
<td>{_badge(risk)}</td>
</tr>"""
        html += f"""
<div class="section">
  <div class="section-hdr"><span class="section-title">📡 &nbsp;Listening Ports</span>
    <span class="section-count">{len(listening_ports)} open</span></div>
  <div class="section-body">
    <table><thead><tr><th>Port</th><th>Bound IP</th><th>Process</th><th>Risk</th></tr></thead>
    <tbody>{rows}</tbody></table>
  </div>
</div>
"""

    # Wi-Fi profiles
    if wifi_profiles:
        rows = ""
        for p in wifi_profiles:
            risk = p.get("risk","unknown")
            detail = f"Auth: {p.get('auth','?')} · Cipher: {p.get('cipher','?')}"
            if p.get("password_visible"):
                detail += " · ⚠ Password visible"
            rows += f"""<tr>
<td>{_esc(p.get('ssid','?'))}</td>
<td>{_badge(risk)}</td>
<td style="font-size:11px">{_esc(detail)}</td>
</tr>"""
        html += f"""
<div class="section">
  <div class="section-hdr"><span class="section-title">📶 &nbsp;Saved Wi-Fi Profiles</span>
    <span class="section-count">{len(wifi_profiles)} profiles</span></div>
  <div class="section-body">
    <div class="callout">Saved Wi-Fi passwords are readable by any admin-level process. Remove unused profiles with: <code>netsh wlan delete profile name="SSID"</code></div>
    <table><thead><tr><th>SSID</th><th>Risk</th><th>Security Details</th></tr></thead>
    <tbody>{rows}</tbody></table>
  </div>
</div>
"""

    html += _footer("NETWORK INTELLIGENCE REPORT")
    return html


def broker_report(broker_manager, user_name: str = "", user_email: str = "") -> str:
    """Complete data broker exposure and opt-out report"""
    html    = _header("DATA BROKER EXPOSURE REPORT")
    brokers = broker_manager.get_all() if broker_manager else []
    sent    = sum(1 for b in brokers if b.optout_sent)
    pending = sum(1 for b in brokers if not b.optout_sent)
    critical= sum(1 for b in brokers if b.risk_level == "critical")

    html += f"""
<div class="stat-grid">
  <div class="stat-card"><div class="stat-value">{len(brokers)}</div><div class="stat-label">Brokers Tracked</div></div>
  <div class="stat-card red"><div class="stat-value">{critical}</div><div class="stat-label">Critical Risk</div></div>
  <div class="stat-card amber"><div class="stat-value">{pending}</div><div class="stat-label">Opt-Outs Pending</div></div>
  <div class="stat-card green"><div class="stat-value">{sent}</div><div class="stat-label">Opt-Outs Sent</div></div>
</div>
"""

    if user_name or user_email:
        html += f"""
<div class="callout info">
  <strong>Subject:</strong> {_esc(user_name or '—')} &nbsp;|&nbsp;
  <strong>Email:</strong> {_esc(user_email or '—')} &nbsp;|&nbsp;
  <strong>Report Date:</strong> {datetime.now().strftime('%B %d, %Y')}
</div>
"""

    html += """
<div class="callout">
  Under <strong>CCPA</strong> (California), <strong>GDPR</strong> (EU/UK), and similar state privacy laws,
  you have the right to opt out of data broker sales and to request deletion of your records.
  Opt-outs typically take 45–90 days to process. Re-submit annually as brokers re-acquire data.
</div>
"""

    if brokers:
        rows = ""
        for b in sorted(brokers, key=lambda x: {"critical":0,"high":1,"medium":2,"low":3}.get(x.risk_level,4)):
            data_str = ", ".join(b.data_types[:5])
            if len(b.data_types) > 5:
                data_str += f" +{len(b.data_types)-5} more"
            status_badge = '<span class="badge badge-sent">✅ SENT</span>' if b.optout_sent else _badge(b.status or "pending")
            rows += f"""<tr>
<td style="font-weight:bold">{_esc(b.name)}</td>
<td>{_badge(b.risk_level)}</td>
<td style="font-size:11px">{_esc(data_str)}</td>
<td style="font-size:11px">{_esc(', '.join(b.compliance))}</td>
<td>{status_badge}</td>
<td><a href="{_esc(b.optout_url)}" target="_blank" style="font-size:11px">Opt-Out Page ↗</a></td>
</tr>"""

        html += f"""
<div class="section">
  <div class="section-hdr"><span class="section-title">🗃️ &nbsp;Complete Broker Database</span>
    <span class="section-count">{len(brokers)} brokers</span></div>
  <div class="section-body">
    <table><thead><tr>
      <th>Broker Name</th><th>Risk</th><th>Data They Hold</th>
      <th>Privacy Laws</th><th>Opt-Out Status</th><th>Action</th>
    </tr></thead><tbody>{rows}</tbody></table>
  </div>
</div>
"""

    html += _footer("DATA BROKER EXPOSURE REPORT")
    return html


def threat_brief(threats: list, score: int) -> str:
    """Threat intelligence brief — styled like an actual TI report"""
    html = _header("THREAT INTELLIGENCE BRIEF")
    now  = datetime.now()

    critical = [t for t in threats if t.severity == "critical"]
    warnings = [t for t in threats if t.severity == "warning"]
    info_ev  = [t for t in threats if t.severity == "info"]

    # Category breakdown
    cats = {}
    for t in threats:
        cats[t.category] = cats.get(t.category, 0) + 1

    html += f"""
<div class="stat-grid">
  <div class="stat-card"><div class="stat-value">{len(threats)}</div><div class="stat-label">Total Events</div></div>
  <div class="stat-card red"><div class="stat-value">{len(critical)}</div><div class="stat-label">Critical</div></div>
  <div class="stat-card amber"><div class="stat-value">{len(warnings)}</div><div class="stat-label">Warnings</div></div>
  <div class="stat-card"><div class="stat-value">{len(info_ev)}</div><div class="stat-label">Info</div></div>
  <div class="stat-card" style="border-top-color:{'#FF2244' if score<50 else '#FFAA00' if score<70 else '#00FF88'}">
    <div class="stat-value" style="color:{'#FF2244' if score<50 else '#FFAA00' if score<70 else '#00FF88'}">{score}</div>
    <div class="stat-label">Privacy Score</div>
  </div>
</div>
"""

    # TLP header
    html += f"""
<div class="callout info">
  <strong>TLP:WHITE</strong> &nbsp;·&nbsp;
  Classification: UNCLASSIFIED &nbsp;·&nbsp;
  Source: PRIVACY SHIELD™ NEATLABS™ &nbsp;·&nbsp;
  Date: {now.strftime('%Y-%m-%d %H:%M:%S UTC')}
</div>
"""

    # Category breakdown
    if cats:
        cat_bars = "".join(
            f'<div class="progress-row"><div class="progress-lbl">{_esc(k.title())}</div>'
            f'{_bar(min(100, v*10),"#00C8FF")}'
            f'<div class="progress-val" style="color:#00C8FF">{v}</div></div>'
            for k, v in sorted(cats.items(), key=lambda x: -x[1])
        )
        html += f"""
<div class="section">
  <div class="section-hdr"><span class="section-title">📊 &nbsp;Event Category Breakdown</span></div>
  <div class="section-body">{cat_bars}</div>
</div>
"""

    # Threats by severity
    for sev, evts, color in [
        ("CRITICAL", critical, "var(--red)"),
        ("WARNING",  warnings, "var(--amber)"),
        ("INFO",     info_ev,  "var(--cyan)"),
    ]:
        if not evts:
            continue
        items = "".join(f"""
<div class="threat-item {sev.lower()}">
  <div class="threat-title">{_esc(t.title)}</div>
  <div class="threat-detail">{_esc(t.detail or '—')}</div>
  <div class="threat-meta">
    Source: {_esc(t.source)} &nbsp;·&nbsp;
    Category: {_esc(t.category)} &nbsp;·&nbsp;
    Time: {t.timestamp.strftime('%H:%M:%S')}
  </div>
</div>""" for t in evts)
        html += f"""
<div class="section">
  <div class="section-hdr">
    <span class="section-title" style="color:{color}">{'🔴' if sev=='CRITICAL' else '🟡' if sev=='WARNING' else '🔵'} &nbsp;{sev} EVENTS</span>
    <span class="section-count">{len(evts)} events</span>
  </div>
  <div class="section-body">{items}</div>
</div>
"""

    html += _footer("THREAT INTELLIGENCE BRIEF")
    return html


def executive_summary(score_data: dict, threats: list, connections: list,
                      broker_manager, user_name: str = "") -> str:
    """Executive one-page summary — clean, high-level"""
    html  = _header("EXECUTIVE PRIVACY SUMMARY")
    score = score_data.get("score", 0)
    sc    = _score_class(score)
    sl    = _score_label(score)
    now   = datetime.now().strftime("%B %d, %Y")

    critical_t = sum(1 for t in threats if t.severity == "critical")
    susp_c     = sum(1 for c in connections if c.is_suspicious)
    brokers    = broker_manager.get_all() if broker_manager else []
    critical_b = sum(1 for b in brokers if b.risk_level == "critical")
    sent_b     = sum(1 for b in brokers if b.optout_sent)

    # Risk level callout
    risk_msg = {
        "great": ("good","✅ Privacy posture is STRONG. Continue monitoring and maintain opt-out status."),
        "good":  ("info","ℹ️ Privacy posture is MODERATE. Address the flagged issues to improve your score."),
        "fair":  ("warning","⚠️ Privacy posture is WEAK. Significant risks detected. Immediate action recommended."),
        "poor":  ("danger","🔴 Privacy posture is CRITICAL. You are actively exposed. Take action now."),
    }.get(sc, ("info","Review findings below."))

    html += f"""
<div class="score-section">
  <div class="score-ring {sc}">
    <div class="score-num">{score}</div>
    <div class="score-slash">/ 100</div>
  </div>
  <div>
    <h3>{sl}</h3>
    <p style="color:var(--text2);margin-top:6px">
      Assessment for: <strong>{_esc(user_name or 'this system')}</strong> &nbsp;·&nbsp; {_esc(now)}
    </p>
  </div>
</div>

<div class="callout {risk_msg[0]}">{risk_msg[1]}</div>

<div class="stat-grid">
  <div class="stat-card red"><div class="stat-value">{critical_t}</div><div class="stat-label">Critical Threats</div></div>
  <div class="stat-card amber"><div class="stat-value">{susp_c}</div><div class="stat-label">Suspicious Connections</div></div>
  <div class="stat-card red"><div class="stat-value">{critical_b}</div><div class="stat-label">Critical Broker Risks</div></div>
  <div class="stat-card green"><div class="stat-value">{sent_b}/{len(brokers)}</div><div class="stat-label">Opt-Outs Completed</div></div>
</div>
"""

    # Top critical threats
    crits = [t for t in threats if t.severity == "critical"][:5]
    if crits:
        rows = "".join(f"""<tr>
<td>{_esc(t.title)}</td>
<td>{_badge('critical')}</td>
<td style="font-size:11px">{_esc(t.source)}</td>
<td style="font-size:11px">{_esc(t.detail or '—')}</td>
</tr>""" for t in crits)
        html += f"""
<div class="section">
  <div class="section-hdr"><span class="section-title">⚡ &nbsp;Top Priority Items</span></div>
  <div class="section-body">
    <table><thead><tr><th>Issue</th><th>Severity</th><th>Source</th><th>Detail</th></tr></thead>
    <tbody>{rows}</tbody></table>
  </div>
</div>
"""

    # Score breakdown
    nd = score_data.get("network_score", 50)
    pd = score_data.get("process_score", 50)
    bd = score_data.get("breach_score",  50)
    brd= score_data.get("broker_score",  50)

    html += f"""
<div class="section">
  <div class="section-hdr"><span class="section-title">📊 &nbsp;Privacy Score Breakdown</span></div>
  <div class="section-body">
    <div class="progress-row"><div class="progress-lbl">Network Privacy</div>{_bar(nd,'#00C8FF')}<div class="progress-val" style="color:#00C8FF">{nd}</div></div>
    <div class="progress-row"><div class="progress-lbl">Process Security</div>{_bar(pd,'#FFAA00')}<div class="progress-val" style="color:#FFAA00">{pd}</div></div>
    <div class="progress-row"><div class="progress-lbl">Breach Exposure</div>{_bar(bd,'#FF2244')}<div class="progress-val" style="color:#FF2244">{bd}</div></div>
    <div class="progress-row"><div class="progress-lbl">Data Broker Risk</div>{_bar(brd,'#7755FF')}<div class="progress-val" style="color:#7755FF">{brd}</div></div>
  </div>
</div>
"""

    html += _footer("EXECUTIVE PRIVACY SUMMARY")
    return html
