"""
NetProbe — Report Generator
Exports scan results to JSON, HTML (styled), and CSV formats.
"""

import json
import csv
import os
from datetime import datetime


class ReportGenerator:
    def __init__(self, results: dict):
        self.results   = results
        self.target    = results.get("target", {})
        self.ip        = self.target.get("ip", "unknown")
        self.timestamp = results.get("timestamp", datetime.now().strftime("%Y-%m-%d_%H-%M-%S"))
        self.safe_ts   = self.timestamp.replace(" ", "_").replace(":", "-")
        self.outdir    = "reports"
        os.makedirs(self.outdir, exist_ok=True)

    def save(self, fmt: str = "all") -> list:
        saved = []
        if fmt in ("json", "all"): saved.append(self._save_json())
        if fmt in ("html", "all"): saved.append(self._save_html())
        if fmt in ("csv",  "all"): saved.append(self._save_csv())
        return [s for s in saved if s]

    # ─── JSON ─────────────────────────────────────────────────────────────────

    def _save_json(self) -> str:
        path = os.path.join(self.outdir, f"netprobe_{self.ip}_{self.safe_ts}.json")
        with open(path, "w", encoding="utf-8") as f:
            json.dump(self.results, f, indent=2, default=str)
        return path

    # ─── CSV ──────────────────────────────────────────────────────────────────

    def _save_csv(self) -> str:
        path = os.path.join(self.outdir, f"netprobe_{self.ip}_{self.safe_ts}.csv")
        rows = []

        # Flatten TCP results
        for r in self.results.get("tcp", []):
            if r["state"] == "open":
                svc = self.results.get("services", {}).get(r["port"], {})
                rows.append({
                    "Type": "TCP", "Port": r["port"], "State": r["state"],
                    "Service": r["service"],
                    "Product": svc.get("product","") if svc else "",
                    "Version": svc.get("version","") if svc else "",
                    "Banner":  r.get("banner",""),
                })

        for r in self.results.get("udp", []):
            if r["state"] != "closed":
                rows.append({
                    "Type": "UDP", "Port": r["port"], "State": r["state"],
                    "Service": r["service"], "Product": "", "Version": "", "Banner": "",
                })

        if not rows:
            rows.append({"Type": "N/A", "Port": "N/A", "State": "No open ports",
                         "Service":"","Product":"","Version":"","Banner":""})

        with open(path, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=["Type","Port","State","Service","Product","Version","Banner"])
            writer.writeheader()
            writer.writerows(rows)
        return path

    # ─── HTML ─────────────────────────────────────────────────────────────────

    def _save_html(self) -> str:
        path = os.path.join(self.outdir, f"netprobe_{self.ip}_{self.safe_ts}.html")
        html = self._build_html()
        with open(path, "w", encoding="utf-8") as f:
            f.write(html)
        return path

    def _build_waf_matches_html(self, fw: dict) -> str:
        """Build scored WAF matches table for HTML report."""
        matches = fw.get("waf_matches", [])
        if not matches:
            return ""
        rows = ""
        for m in matches:
            conf  = m.get("confidence","?")
            score = m.get("score",0)
            mx    = m.get("max",1)
            pct   = int(score / mx * 100) if mx else 0
            bar_w = pct
            col   = "#ef4444" if conf=="HIGH" else "#f59e0b" if conf=="MEDIUM" else "#64748b"
            matched = ", ".join(m.get("matches",[])[:4])
            rows += f"""<tr>
              <td><strong>{m['name']}</strong></td>
              <td>
                <div style="background:rgba(255,255,255,0.05);border-radius:3px;height:6px;width:120px;overflow:hidden">
                  <div style="background:{col};height:100%;width:{bar_w}%"></div>
                </div>
                <span style="font-size:11px;color:{col}">{score}/{mx} checks</span>
              </td>
              <td style="color:{col};font-weight:700">{conf}</td>
              <td class="dim" style="font-size:11px">{matched}</td>
            </tr>"""
        return f"""
        <div style="margin-top:16px">
          <div style="font-size:11px;color:var(--dim);text-transform:uppercase;letter-spacing:1px;margin-bottom:8px">WAF Signature Scores</div>
          <table>
            <tr><th>WAF / CDN</th><th>Score</th><th>Confidence</th><th>Matched Indicators</th></tr>
            {rows}
          </table>
        </div>"""

    def _build_tech_html(self, tech_data: dict) -> str:
        """Build HTML for technology stack section."""
        if not tech_data or not tech_data.get("technologies"):
            return '<p class="dim">No technologies detected or tech scan was skipped.</p>'

        by_cat = tech_data.get("by_category", {})
        url    = tech_data.get("url","")
        server = tech_data.get("server","")
        powered = tech_data.get("powered_by","")
        total  = len(tech_data.get("technologies",{}))

        CAT_COLORS = {
            "Web Server":"#38bdf8", "CDN":"#818cf8", "Cache":"#6366f1",
            "Hosting":"#a78bfa", "CMS":"#f59e0b", "E-Commerce":"#fb923c",
            "Website Builder":"#f472b6", "Framework":"#34d399", "Language":"#4ade80",
            "JS Framework":"#22d3ee", "JS Library":"#67e8f9", "CSS Framework":"#86efac",
            "API":"#fde68a", "Database":"#fca5a5", "Security":"#f87171",
            "SSL":"#6ee7b7", "Analytics":"#94a3b8", "Marketing":"#c4b5fd",
            "Chat":"#fdba74", "Security Risk":"#ef4444",
        }

        html = f'<p style="color:var(--dim);margin-bottom:16px">Scanned: <strong style="color:var(--accent)">{url}</strong> — {total} technologies detected</p>'
        html += '<div style="display:flex;gap:8px;flex-wrap:wrap;margin-bottom:20px">'
        html += f'<div class="fw-badge" style="color:#38bdf8;border-color:#38bdf8">Server: {server or "N/A"}</div>'
        if powered:
            html += f'<div class="fw-badge" style="color:#a78bfa;border-color:#a78bfa">Powered By: {powered}</div>'
        html += '</div>'

        CATEGORY_ORDER = [
            "Web Server","CDN","Cache","Hosting","CMS","E-Commerce","Website Builder",
            "Framework","Language","JS Framework","JS Library","CSS Framework",
            "API","Database","Security","Security Risk","SSL",
            "Analytics","Marketing","Chat",
        ]

        for cat in CATEGORY_ORDER:
            if cat not in by_cat:
                continue
            items  = by_cat[cat]
            color  = CAT_COLORS.get(cat, "#94a3b8")
            html  += f'<div style="margin-bottom:12px">'
            html  += f'<div style="font-size:11px;text-transform:uppercase;letter-spacing:1px;color:{color};margin-bottom:6px;font-family:JetBrains Mono,monospace">{cat}</div>'
            html  += '<div style="display:flex;gap:8px;flex-wrap:wrap">'
            for item in items:
                name = item["name"]
                ver  = f" v{item['version']}" if item.get("version") else ""
                html += f'<span style="background:rgba(255,255,255,0.05);border:1px solid {color}33;color:{color};padding:4px 12px;border-radius:20px;font-size:12px;font-family:JetBrains Mono,monospace">{name}{ver}</span>'
            html += '</div></div>'

        return html


        r    = self.results
        tgt  = r.get("target", {})
        ping = r.get("ping", {})
        host = r.get("host", {})
        geo  = host.get("geolocation") or {}
        dns  = r.get("dns", {})
        tcp  = r.get("tcp", [])
        udp  = r.get("udp", [])
        http = r.get("http", {})
        ssl  = r.get("ssl", {})
        fw   = r.get("firewall", {})
        subs = r.get("subdomains", {})
        svcs = r.get("services", {})
        vulns= r.get("vuln", {})
        trace= r.get("traceroute", [])
        whois_data  = r.get("whois", {})
        tech_data   = r.get("tech_stack", {})
        timing_data = r.get("timing", {})

        open_tcp = [x for x in tcp if x["state"] == "open"]
        open_udp = [x for x in udp if x["state"] != "closed"]

        # Severity badge helper
        def badge(text, color):
            return f'<span class="badge" style="background:{color}">{text}</span>'

        def sev_color(s):
            s = str(s).upper()
            return ("#e74c3c" if s == "CRITICAL" else "#e67e22" if s == "HIGH"
                    else "#f1c40f" if s == "MEDIUM" else "#27ae60")

        # ── TCP rows ──
        tcp_rows = ""
        for p in open_tcp:
            svc = svcs.get(p["port"], {})
            pv  = f"{svc.get('product','')} {svc.get('version','')}".strip() if svc else ""
            vuln_count = len(vulns.get(str(p["port"]), []))
            vc = f'<span style="color:#e74c3c;font-weight:700">{vuln_count} CVE{"s" if vuln_count!=1 else ""}</span>' if vuln_count else ""
            tcp_rows += f"""
            <tr>
              <td><strong>{p['port']}</strong></td>
              <td><span class="badge open">OPEN</span></td>
              <td>{p['service']}</td>
              <td>{pv}</td>
              <td class="dim">{p.get('banner','')[:60]}</td>
              <td>{vc}</td>
            </tr>"""

        # ── UDP rows ──
        udp_rows = ""
        for p in open_udp:
            udp_rows += f"""
            <tr>
              <td><strong>{p['port']}</strong></td>
              <td><span class="badge filtered">{p['state'].upper()}</span></td>
              <td>{p['service']}</td>
              <td colspan="3"></td>
            </tr>"""

        # ── DNS rows ──
        dns_rows = ""
        for rtype, records in dns.items():
            for rec in (records or []):
                dns_rows += f"<tr><td><strong>{rtype}</strong></td><td>{rec}</td></tr>"

        # ── SSL cards ──
        ssl_cards = ""
        for port, cert in ssl.items():
            days = cert.get("days_remaining")
            exp  = cert.get("expired", False)
            exp_color = "#e74c3c" if exp else ("#e67e22" if days and days < 30 else "#27ae60")
            exp_text  = f"EXPIRED ({abs(days)} days ago)" if exp else f"{days} days remaining"
            ssl_cards += f"""
            <div class="ssl-card">
              <h4>Port {port} — {cert.get('protocol','N/A')}</h4>
              <table class="inner-table">
                <tr><td>Common Name</td><td>{cert.get('subject',{}).get('commonName','N/A')}</td></tr>
                <tr><td>Organization</td><td>{cert.get('subject',{}).get('organizationName','N/A')}</td></tr>
                <tr><td>Issuer</td><td>{cert.get('issuer',{}).get('organizationName','N/A')}</td></tr>
                <tr><td>Valid Until</td><td>{cert.get('not_after','N/A')}</td></tr>
                <tr><td>Validity</td><td style="color:{exp_color};font-weight:700">{exp_text}</td></tr>
                <tr><td>Cipher</td><td>{cert.get('cipher','N/A')}</td></tr>
                <tr><td>SANs</td><td>{', '.join(cert.get('san',[])[:5])}</td></tr>
              </table>
            </div>"""

        # ── HTTP endpoint cards ──
        http_cards = ""
        for ep, data in http.items():
            sec = data.get("security_headers", {})
            sec_rows = ""
            for hdr, val in sec.items():
                ok = val != "MISSING"
                sec_rows += f"""<tr>
                  <td>{'✔' if ok else '✘'}</td>
                  <td>{hdr}</td>
                  <td style="color:{'#27ae60' if ok else '#e74c3c'}">{val[:60] if ok else 'MISSING'}</td>
                </tr>"""
            http_cards += f"""
            <div class="http-card">
              <h4>{data.get('url','')}</h4>
              <p>Status: <strong>{data.get('status','')} {data.get('reason','')}</strong> |
                 Server: <strong>{data.get('server','N/A')}</strong></p>
              <table class="inner-table">
                <tr><th></th><th>Header</th><th>Value</th></tr>
                {sec_rows}
              </table>
            </div>"""

        # ── Subdomains ──
        sub_rows = ""
        for fqdn, ip_addr in subs.items():
            sub_rows += f"<tr><td>{fqdn}</td><td>{ip_addr}</td></tr>"

        # ── Traceroute ──
        trace_rows = ""
        for hop in trace:
            timeout = hop.get("ip") == "*"
            trace_rows += f"""<tr {'class="dim"' if timeout else ''}>
              <td>{hop['hop']}</td>
              <td>{hop.get('ip','*')}</td>
              <td>{hop.get('rtt','* * *')}</td>
              <td>{hop.get('hostname','')}</td>
            </tr>"""

        # ── CVE section ──
        cve_html = ""
        for port, cve_list in vulns.items():
            cve_html += f"<h4>Port {port}</h4>"
            for cve in cve_list:
                sc = sev_color(cve.get("severity",""))
                cve_html += f"""
                <div class="cve-item">
                  <span class="badge" style="background:{sc}">{cve['id']}</span>
                  <span style="margin-left:8px;color:{sc};font-weight:700">
                    Score: {cve['score']} ({cve['severity']})
                  </span>
                  <p class="dim">{cve['desc']}</p>
                </div>"""

        # ── Ping bar ──
        avg_rtt = ping.get("avg_ms")
        rtt_bar = ""
        if avg_rtt is not None:
            pct = min(100, avg_rtt / 5)
            col = "#27ae60" if avg_rtt < 80 else "#e67e22" if avg_rtt < 200 else "#e74c3c"
            rtt_bar = f"""
            <div class="rtt-bar-wrap">
              <div class="rtt-bar" style="width:{pct}%;background:{col}"></div>
            </div>
            <p style="color:{col};font-weight:700;margin:4px 0">{avg_rtt:.1f} ms average</p>"""

        reach_color = "#27ae60" if ping.get("reachable") else "#e74c3c"
        reach_text  = "REACHABLE" if ping.get("reachable") else "UNREACHABLE"

        return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>NetProbe Report — {tgt.get('ip','')}</title>
<style>
  @import url('https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;700&family=Inter:wght@400;600;700;900&display=swap');
  :root {{
    --bg: #0a0e1a; --surface: #111827; --surface2: #1a2235;
    --border: #1e2d45; --text: #e2e8f0; --dim: #64748b;
    --accent: #38bdf8; --green: #22c55e; --red: #ef4444;
    --yellow: #f59e0b; --purple: #a78bfa;
  }}
  * {{ box-sizing: border-box; margin: 0; padding: 0; }}
  body {{ background: var(--bg); color: var(--text); font-family: 'Inter', sans-serif;
          font-size: 14px; line-height: 1.6; }}
  .header {{
    background: linear-gradient(135deg, #0f172a 0%, #1e293b 50%, #0f172a 100%);
    border-bottom: 1px solid var(--border);
    padding: 40px 48px;
    position: relative; overflow: hidden;
  }}
  .header::before {{
    content: ''; position: absolute; top: -50%; left: -20%;
    width: 600px; height: 600px;
    background: radial-gradient(circle, rgba(56,189,248,0.08) 0%, transparent 70%);
    pointer-events: none;
  }}
  .header-title {{
    font-family: 'JetBrains Mono', monospace;
    font-size: 32px; font-weight: 700; color: var(--accent);
    letter-spacing: -1px;
  }}
  .header-sub {{ color: var(--dim); font-size: 13px; margin-top: 4px; }}
  .header-meta {{
    display: flex; gap: 32px; margin-top: 24px; flex-wrap: wrap;
  }}
  .meta-item {{ display: flex; flex-direction: column; gap: 2px; }}
  .meta-label {{ font-size: 11px; text-transform: uppercase; letter-spacing: 1px; color: var(--dim); }}
  .meta-value {{ font-family: 'JetBrains Mono', monospace; font-size: 15px; color: var(--text); font-weight: 700; }}
  .container {{ max-width: 1200px; margin: 0 auto; padding: 32px 24px; }}
  .stats-grid {{ display: grid; grid-template-columns: repeat(auto-fill, minmax(180px, 1fr)); gap: 16px; margin-bottom: 40px; }}
  .stat-card {{
    background: var(--surface); border: 1px solid var(--border);
    border-radius: 12px; padding: 20px;
    display: flex; flex-direction: column; gap: 8px;
    transition: border-color 0.2s;
  }}
  .stat-card:hover {{ border-color: var(--accent); }}
  .stat-num {{ font-family: 'JetBrains Mono', monospace; font-size: 32px; font-weight: 700; }}
  .stat-label {{ font-size: 12px; color: var(--dim); text-transform: uppercase; letter-spacing: 0.5px; }}
  .section {{
    background: var(--surface); border: 1px solid var(--border);
    border-radius: 12px; margin-bottom: 24px; overflow: hidden;
  }}
  .section-header {{
    padding: 16px 24px; border-bottom: 1px solid var(--border);
    display: flex; align-items: center; gap: 10px;
    background: var(--surface2);
  }}
  .section-title {{
    font-family: 'JetBrains Mono', monospace; font-size: 13px;
    font-weight: 700; color: var(--accent); text-transform: uppercase; letter-spacing: 1px;
  }}
  .section-body {{ padding: 24px; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
  th {{ text-align: left; padding: 8px 12px; color: var(--dim);
       font-size: 11px; text-transform: uppercase; letter-spacing: 0.5px;
       border-bottom: 1px solid var(--border); }}
  td {{ padding: 9px 12px; border-bottom: 1px solid rgba(30,45,69,0.5);
       font-family: 'JetBrains Mono', monospace; }}
  tr:last-child td {{ border-bottom: none; }}
  tr:hover td {{ background: rgba(56,189,248,0.04); }}
  .badge {{ display: inline-block; padding: 2px 8px; border-radius: 4px;
            font-size: 11px; font-weight: 700; letter-spacing: 0.5px; color: #fff; }}
  .badge.open     {{ background: #16a34a; }}
  .badge.filtered {{ background: #b45309; }}
  .badge.closed   {{ background: #991b1b; }}
  .dim {{ color: var(--dim); }}
  .grid-2 {{ display: grid; grid-template-columns: 1fr 1fr; gap: 24px; }}
  .info-table td:first-child {{ color: var(--dim); width: 180px; }}
  .info-table td:last-child {{ font-weight: 600; }}
  .ssl-card, .http-card, .cve-item {{
    background: var(--surface2); border: 1px solid var(--border);
    border-radius: 8px; padding: 16px; margin-bottom: 12px;
  }}
  .ssl-card h4, .http-card h4 {{
    font-family: 'JetBrains Mono', monospace; color: var(--accent);
    margin-bottom: 12px; font-size: 13px;
  }}
  .inner-table td {{ padding: 5px 10px; border: none; }}
  .inner-table td:first-child {{ color: var(--dim); width: 160px; font-size: 12px; }}
  .rtt-bar-wrap {{
    background: var(--surface2); border-radius: 4px; height: 8px;
    overflow: hidden; margin: 8px 0;
  }}
  .rtt-bar {{ height: 100%; border-radius: 4px; transition: width 1s; }}
  .ping-grid {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 16px; }}
  .ping-item {{ text-align: center; }}
  .ping-val {{
    font-family: 'JetBrains Mono', monospace; font-size: 22px;
    font-weight: 700; color: var(--accent);
  }}
  .ping-lbl {{ font-size: 11px; color: var(--dim); text-transform: uppercase; }}
  .fw-row {{ display: flex; gap: 24px; flex-wrap: wrap; margin-bottom: 16px; }}
  .fw-badge {{
    padding: 8px 20px; border-radius: 8px; font-weight: 700;
    font-size: 13px; border: 1px solid;
  }}
  .evidence-list {{ list-style: none; }}
  .evidence-list li {{ padding: 4px 0; color: var(--dim); font-size: 13px; }}
  .evidence-list li::before {{ content: '●'; color: var(--accent); margin-right: 8px; }}
  footer {{
    text-align: center; padding: 32px; color: var(--dim); font-size: 12px;
    border-top: 1px solid var(--border); margin-top: 16px;
  }}
  @media (max-width: 700px) {{
    .grid-2 {{ grid-template-columns: 1fr; }}
    .ping-grid {{ grid-template-columns: repeat(2,1fr); }}
    .header {{ padding: 24px; }}
  }}
</style>
</head>
<body>

<div class="header">
  <div class="header-title">⬡ NETPROBE SCAN REPORT</div>
  <div class="header-sub">Professional Network Security Analysis</div>
  <div class="header-meta">
    <div class="meta-item">
      <span class="meta-label">Target</span>
      <span class="meta-value">{tgt.get('original','N/A')}</span>
    </div>
    <div class="meta-item">
      <span class="meta-label">IP Address</span>
      <span class="meta-value">{tgt.get('ip','N/A')}</span>
    </div>
    <div class="meta-item">
      <span class="meta-label">Hostname</span>
      <span class="meta-value">{tgt.get('hostname','N/A')}</span>
    </div>
    <div class="meta-item">
      <span class="meta-label">Scan Time</span>
      <span class="meta-value">{r.get('timestamp','N/A')}</span>
    </div>
  </div>
</div>

<div class="container">

  <!-- Stats Grid -->
  <div class="stats-grid">
    <div class="stat-card">
      <span class="stat-num" style="color:{'var(--green)' if ping.get('reachable') else 'var(--red)'}">{reach_text}</span>
      <span class="stat-label">Ping Status</span>
    </div>
    <div class="stat-card">
      <span class="stat-num" style="color:var(--green)">{len(open_tcp)}</span>
      <span class="stat-label">Open TCP Ports</span>
    </div>
    <div class="stat-card">
      <span class="stat-num" style="color:var(--yellow)">{len(open_udp)}</span>
      <span class="stat-label">Open UDP Ports</span>
    </div>
    <div class="stat-card">
      <span class="stat-num" style="color:var(--accent)">{len(subs)}</span>
      <span class="stat-label">Subdomains Found</span>
    </div>
    <div class="stat-card">
      <span class="stat-num" style="color:{'var(--red)' if fw.get('waf_detected') else 'var(--green)'}">{fw.get('waf_name','None') or 'None'}</span>
      <span class="stat-label">WAF Detected</span>
    </div>
    <div class="stat-card">
      <span class="stat-num" style="color:var(--purple)">{sum(len(v) for v in vulns.values())}</span>
      <span class="stat-label">CVEs Found</span>
    </div>
    <div class="stat-card">
      <span class="stat-num" style="color:var(--accent)">{len(tech_data.get('technologies',{}))}</span>
      <span class="stat-label">Technologies Found</span>
    </div>
    <div class="stat-card">
      <span class="stat-num" style="color:var(--accent)">T{timing_data.get('level','?')}</span>
      <span class="stat-label">Stealth Level — {timing_data.get('name','N/A')}</span>
    </div>
  </div>

  <!-- Ping -->
  <div class="section">
    <div class="section-header"><span class="section-title">🏓 Ping Test</span></div>
    <div class="section-body">
      {rtt_bar}
      <div class="ping-grid" style="margin-top:16px">
        <div class="ping-item">
          <div class="ping-val">{ping.get('sent','N/A')}</div>
          <div class="ping-lbl">Sent</div>
        </div>
        <div class="ping-item">
          <div class="ping-val" style="color:var(--green)">{ping.get('received','N/A')}</div>
          <div class="ping-lbl">Received</div>
        </div>
        <div class="ping-item">
          <div class="ping-val" style="color:var(--red)">{ping.get('lost','N/A')}</div>
          <div class="ping-lbl">Lost</div>
        </div>
        <div class="ping-item">
          <div class="ping-val">{ping.get('ttl','N/A')}</div>
          <div class="ping-lbl">TTL</div>
        </div>
      </div>
    </div>
  </div>

  <!-- Host Discovery -->
  <div class="grid-2">
    <div class="section">
      <div class="section-header"><span class="section-title">🌐 Host Info</span></div>
      <div class="section-body">
        <table class="info-table">
          <tr><td>IP Address</td><td>{tgt.get('ip','N/A')}</td></tr>
          <tr><td>Hostname</td><td>{tgt.get('hostname','N/A')}</td></tr>
          <tr><td>Reverse DNS</td><td>{host.get('reverse_dns','N/A')}</td></tr>
          <tr><td>OS Guess</td><td>{host.get('os_guess','N/A')}</td></tr>
          <tr><td>Country</td><td>{geo.get('country','N/A')}</td></tr>
          <tr><td>City</td><td>{geo.get('city','N/A')}</td></tr>
          <tr><td>ISP</td><td>{geo.get('isp','N/A')}</td></tr>
          <tr><td>AS Number</td><td>{geo.get('as','N/A')}</td></tr>
          <tr><td>Timezone</td><td>{geo.get('timezone','N/A')}</td></tr>
        </table>
      </div>
    </div>
    <div class="section">
      <div class="section-header"><span class="section-title">🔤 DNS Records</span></div>
      <div class="section-body">
        <table>
          <tr><th>Type</th><th>Record</th></tr>
          {dns_rows or '<tr><td colspan="2" class="dim">No DNS records found</td></tr>'}
        </table>
      </div>
    </div>
  </div>

  <!-- TCP Ports -->
  <div class="section">
    <div class="section-header"><span class="section-title">🔌 TCP Port Scan — {len(open_tcp)} Open</span></div>
    <div class="section-body">
      <table>
        <tr><th>Port</th><th>State</th><th>Service</th><th>Version</th><th>Banner</th><th>CVEs</th></tr>
        {tcp_rows or '<tr><td colspan="6" class="dim">No open TCP ports found</td></tr>'}
      </table>
    </div>
  </div>

  <!-- UDP Ports -->
  <div class="section">
    <div class="section-header"><span class="section-title">📡 UDP Port Scan — {len(open_udp)} Open/Filtered</span></div>
    <div class="section-body">
      <table>
        <tr><th>Port</th><th>State</th><th>Service</th></tr>
        {udp_rows or '<tr><td colspan="3" class="dim">No open UDP ports found</td></tr>'}
      </table>
    </div>
  </div>

  <!-- HTTP -->
  <div class="section">
    <div class="section-header"><span class="section-title">🌍 HTTP / HTTPS Analysis</span></div>
    <div class="section-body">
      {http_cards or '<p class="dim">No HTTP endpoints analyzed</p>'}
    </div>
  </div>

  <!-- SSL -->
  <div class="section">
    <div class="section-header"><span class="section-title">🔐 SSL / TLS Certificates</span></div>
    <div class="section-body">
      {ssl_cards or '<p class="dim">No SSL certificates found</p>'}
    </div>
  </div>

  <!-- Firewall -->
  <div class="section">
    <div class="section-header"><span class="section-title">&#128737;&#65039; Firewall, WAF &amp; CDN Detection</span></div>
    <div class="section-body">
      <div class="fw-row">
        <div class="fw-badge" style="color:{'#ef4444' if fw.get('firewall_detected') else '#22c55e'};border-color:{'#ef4444' if fw.get('firewall_detected') else '#22c55e'}">
          {'⚠ Firewall: ' + (fw.get('firewall_type') or 'DETECTED').upper() if fw.get('firewall_detected') else '✔ No Firewall Detected'}
        </div>
        <div class="fw-badge" style="color:{'#f59e0b' if fw.get('waf_detected') else '#22c55e'};border-color:{'#f59e0b' if fw.get('waf_detected') else '#22c55e'}">
          {'⚠ WAF: ' + str(fw.get('waf_name','')) + ' (' + str(fw.get('waf_confidence','')) + ')' if fw.get('waf_detected') else '✔ No WAF Detected'}
        </div>
        <div class="fw-badge" style="color:{'#818cf8' if fw.get('cdn_detected') else '#22c55e'};border-color:{'#818cf8' if fw.get('cdn_detected') else '#22c55e'}">
          {'● CDN / Proxy Detected' if fw.get('cdn_detected') else '✔ No CDN Detected'}
        </div>
        <div class="fw-badge" style="color:#64748b;border-color:#64748b">
          Firewall Confidence: {fw.get('firewall_confidence','N/A')}
        </div>
      </div>

      {self._build_waf_matches_html(fw)}

      <div style="margin-top:16px">
        <div style="font-size:11px;color:var(--dim);text-transform:uppercase;letter-spacing:1px;margin-bottom:8px">Firewall Evidence</div>
        <ul class="evidence-list">
          {''.join(f"<li>{e}</li>" for e in fw.get('firewall_evidence',[])) or '<li class="dim">No firewall evidence collected</li>'}
        </ul>
      </div>

      {f'''<div style="margin-top:16px">
        <div style="font-size:11px;color:var(--dim);text-transform:uppercase;letter-spacing:1px;margin-bottom:8px">CDN / Proxy Evidence</div>
        <ul class="evidence-list">{"".join(f"<li>{e}</li>" for e in fw.get("cdn_evidence",[]))}</ul>
      </div>''' if fw.get('cdn_evidence') else ''}

      {f'''<div style="margin-top:16px">
        <div style="font-size:11px;color:var(--dim);text-transform:uppercase;letter-spacing:1px;margin-bottom:8px">Raw Packet Probes</div>
        <table><tr><th>Probe</th><th>Result</th></tr>
        {"".join(f"<tr><td>{p.get('probe','')}</td><td>{p.get('result','')}</td></tr>" for p in fw.get("packet_probes",[]))}
        </table>
      </div>''' if fw.get('packet_probes') else ''}

      {f'''<div style="margin-top:16px">
        <div style="font-size:11px;color:var(--dim);text-transform:uppercase;letter-spacing:1px;margin-bottom:8px">Nmap ACK Scan Results</div>
        <table><tr><th>Port</th><th>ACK State</th></tr>
        {"".join(f"<tr><td>{port}</td><td style='color:{'#22c55e' if st=='unfiltered' else '#f59e0b'}'>{st.upper()}</td></tr>" for port,st in fw.get('nmap_ack',{}).items())}
        </table>
      </div>''' if fw.get('nmap_ack') else ''}
    </div>
  </div>

  <!-- Subdomains -->
  <div class="section">
    <div class="section-header"><span class="section-title">🔍 Subdomain Enumeration — {len(subs)} Found</span></div>
    <div class="section-body">
      <table>
        <tr><th>Subdomain</th><th>IP Address</th></tr>
        {sub_rows or '<tr><td colspan="2" class="dim">No subdomains found</td></tr>'}
      </table>
    </div>
  </div>

  <!-- Traceroute -->
  <div class="section">
    <div class="section-header"><span class="section-title">🗺️ Traceroute — {len(trace)} Hops</span></div>
    <div class="section-body">
      <table>
        <tr><th>Hop</th><th>IP</th><th>RTT</th><th>Hostname</th></tr>
        {trace_rows or '<tr><td colspan="4" class="dim">No traceroute data</td></tr>'}
      </table>
    </div>
  </div>

  <!-- CVEs -->
  {f'''<div class="section">
    <div class="section-header"><span class="section-title">&#9888;&#65039; CVE Vulnerabilities — {sum(len(v) for v in vulns.values())} Found</span></div>
    <div class="section-body">{cve_html}</div>
  </div>''' if vulns else ''}

  <!-- WHOIS -->
  <div class="section">
    <div class="section-header"><span class="section-title">&#128269; WHOIS Lookup</span></div>
    <div class="section-body">
      <div class="grid-2">
        <div>
          <h4 style="color:var(--accent);font-family:'JetBrains Mono',monospace;font-size:12px;margin-bottom:12px">DOMAIN INFO</h4>
          <table class="info-table">
            <tr><td>Domain</td><td>{whois_data.get('domain',{}).get('domain_name','N/A')}</td></tr>
            <tr><td>Registrar</td><td>{whois_data.get('domain',{}).get('registrar','N/A')}</td></tr>
            <tr><td>Created</td><td>{whois_data.get('domain',{}).get('created','N/A')}</td></tr>
            <tr><td>Expires</td><td>{whois_data.get('domain',{}).get('expires','N/A')}</td></tr>
            <tr><td>Domain Age</td><td style="color:var(--accent)">{whois_data.get('domain',{}).get('domain_age','N/A')}</td></tr>
            <tr><td>Days Until Expiry</td><td style="color:{'#ef4444' if (whois_data.get('domain',{}).get('days_until_expiry') or 999) < 30 else '#22c55e'}">{whois_data.get('domain',{}).get('days_until_expiry','N/A')}</td></tr>
            <tr><td>DNSSEC</td><td>{whois_data.get('domain',{}).get('dnssec','N/A')}</td></tr>
            <tr><td>Registrant Org</td><td>{whois_data.get('domain',{}).get('registrant_org','Redacted')}</td></tr>
            <tr><td>Registrant Country</td><td>{whois_data.get('domain',{}).get('registrant_country','N/A')}</td></tr>
            <tr><td>Abuse Email</td><td>{whois_data.get('domain',{}).get('abuse_email','N/A')}</td></tr>
          </table>
        </div>
        <div>
          <h4 style="color:var(--accent);font-family:'JetBrains Mono',monospace;font-size:12px;margin-bottom:12px">IP NETWORK (RDAP)</h4>
          <table class="info-table">
            <tr><td>Network Name</td><td>{whois_data.get('ip',{}).get('name','N/A')}</td></tr>
            <tr><td>Handle</td><td>{whois_data.get('ip',{}).get('handle','N/A')}</td></tr>
            <tr><td>CIDR Block</td><td>{whois_data.get('ip',{}).get('cidr','N/A')}</td></tr>
            <tr><td>Organization</td><td>{whois_data.get('ip',{}).get('org','N/A')}</td></tr>
            <tr><td>Country</td><td>{whois_data.get('ip',{}).get('country','N/A')}</td></tr>
            <tr><td>Type</td><td>{whois_data.get('ip',{}).get('type','N/A')}</td></tr>
            <tr><td>Abuse Contact</td><td>{whois_data.get('ip',{}).get('abuse_email','N/A')}</td></tr>
          </table>
        </div>
      </div>
    </div>
  </div>

  <!-- Tech Stack -->
  <div class="section">
    <div class="section-header"><span class="section-title">&#129302; Technology Stack Detection</span></div>
    <div class="section-body">
      {self._build_tech_html(tech_data)}
    </div>
  </div>

  <!-- Stealth / Timing -->
  <div class="section">
    <div class="section-header"><span class="section-title">&#128272; Scan Timing Profile</span></div>
    <div class="section-body">
      <table class="info-table">
        <tr><td>Level</td><td style="color:var(--accent);font-weight:700">T{timing_data.get('level','N/A')} — {timing_data.get('name','N/A')}</td></tr>
        <tr><td>Description</td><td>{timing_data.get('description','N/A')}</td></tr>
      </table>
    </div>
  </div>

</div>

<footer>
  Generated by <strong>NetProbe v3.0</strong> — Professional Network Scanner |
  {r.get('timestamp','N/A')} |
  <a href="https://github.com/vamanparmar/netprobe" style="color:var(--accent)">GitHub</a>
</footer>

</body>
</html>"""
