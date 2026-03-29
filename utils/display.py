"""NetProbe — Terminal Display Utilities"""

from colorama import Fore, Back, Style

C = {
    "BANNER":   Fore.CYAN + Style.BRIGHT,
    "HEADER":   Fore.BLUE + Style.BRIGHT,
    "SUCCESS":  Fore.GREEN + Style.BRIGHT,
    "WARNING":  Fore.YELLOW + Style.BRIGHT,
    "ERROR":    Fore.RED + Style.BRIGHT,
    "INFO":     Fore.WHITE,
    "DIM":      Fore.WHITE + Style.DIM,
    "ACCENT":   Fore.MAGENTA + Style.BRIGHT,
    "LABEL":    Fore.CYAN,
    "VALUE":    Fore.WHITE + Style.BRIGHT,
    "OPEN":     Fore.GREEN + Style.BRIGHT,
    "CLOSED":   Fore.RED,
    "FILTERED": Fore.YELLOW,
    "RESET":    Style.RESET_ALL,
}

STATUS_ICONS = {
    "open":     (C["OPEN"],    "  [OPEN]     "),
    "closed":   (C["CLOSED"],  "  [CLOSED]   "),
    "filtered": (C["FILTERED"],"  [FILTERED] "),
    "info":     (C["INFO"],    "  [INFO]     "),
    "warn":     (C["WARNING"], "  [WARN]     "),
    "error":    (C["ERROR"],   "  [ERROR]    "),
    "ok":       (C["SUCCESS"], "  [  OK  ]   "),
}

def status(state, msg):
    color, icon = STATUS_ICONS.get(state, (C["INFO"], "  [?]     "))
    print(color + icon + C["VALUE"] + msg)

def divider():
    print(C["DIM"] + "─" * 70)

def section(title):
    width = 68
    pad = (width - len(title) - 4) // 2
    print(C["HEADER"] + "\n╔" + "═" * width + "╗")
    print("║" + " " * pad + f"  {title}  " + " " * (width - pad - len(title) - 4) + "║")
    print("╚" + "═" * width + "╝")

def print_banner():
    print(C["BANNER"] + """
╔══════════════════════════════════════════════════════════════════════╗
║                                                                      ║
║    ███╗   ██╗███████╗████████╗██████╗ ██████╗  ██████╗ ██████╗       ║
║    ████╗  ██║██╔════╝╚══██╔══╝██╔══██╗██╔══██╗██╔═══██╗██╔══██╗      ║
║    ██╔██╗ ██║█████╗     ██║   ██████╔╝██████╔╝██║   ██║██████╔╝      ║
║    ██║╚██╗██║██╔══╝     ██║   ██╔═══╝ ██╔══██╗██║   ██║██╔══██╗      ║
║    ██║ ╚████║███████╗   ██║   ██║     ██║  ██║╚██████╔╝██████╔╝      ║
║    ╚═╝  ╚═══╝╚══════╝   ╚═╝   ╚═╝     ╚═╝  ╚═╝ ╚═════╝ ╚═════╝       ║
║                                                                      ║
║     Professional Network Scanner v3.0  |  github.com/netprobe        ║
║  TCP·UDP·HTTP·SSL·DNS·CVE·WHOIS·TechStack·Firewall·Stealth Mode      ║
╚══════════════════════════════════════════════════════════════════════╝
""")


def print_summary(results: dict):
    from utils.display import section, divider, C, status

    r    = results
    tgt  = r.get("target", {})
    ping = r.get("ping", {})
    tcp  = r.get("tcp", [])
    udp  = r.get("udp", [])
    fw   = r.get("firewall", {})
    svcs = r.get("services", {})
    subs = r.get("subdomains", {})
    vulns= r.get("vuln", {})
    ssl  = r.get("ssl", {})
    whois_data = r.get("whois", {})
    tech_data  = r.get("tech_stack", {})
    timing     = r.get("timing", {})

    open_tcp  = [x for x in tcp if x["state"] == "open"]
    open_udp  = [x for x in udp if x["state"] != "closed"]
    total_cve = sum(len(v) for v in vulns.values())
    tech_count= len(tech_data.get("technologies", {}))

    section("FINAL SCAN SUMMARY")

    print(C["VALUE"] + f"  Target IP      : {tgt.get('ip','N/A')}")
    print(C["VALUE"] + f"  Hostname       : {tgt.get('hostname','N/A')}")
    print(C["VALUE"] + f"  Scan Time      : {r.get('timestamp','N/A')}")
    if timing:
        print(C["ACCENT"] + f"  Stealth Mode   : T{timing.get('level','?')} — {timing.get('name','N/A')}")
    divider()

    def row(label, value, color=None):
        color = color or C["VALUE"]
        print(C["LABEL"] + f"  {label:<30}" + color + str(value))

    row("Ping",           "REACHABLE" if ping.get("reachable") else "UNREACHABLE",
        C["SUCCESS"] if ping.get("reachable") else C["ERROR"])
    row("Avg RTT",        f"{ping.get('avg_ms','N/A')} ms" if ping.get('avg_ms') else "N/A")
    row("Open TCP Ports", len(open_tcp),  C["SUCCESS"])
    row("Open UDP Ports", len(open_udp),  C["FILTERED"])
    row("Subdomains Found",len(subs),     C["ACCENT"])
    row("Services ID'd",  len(svcs))
    row("Technologies",   tech_count,     C["ACCENT"] if tech_count else C["DIM"])
    row("CVEs Found",     total_cve,      C["ERROR"] if total_cve else C["SUCCESS"])
    row("Firewall",     (f"DETECTED [{fw.get('firewall_type','').upper()}]  Confidence: {fw.get('firewall_confidence','?')}"
                         if fw.get("firewall_detected") else "Not detected"),
        C["WARNING"] if fw.get("firewall_detected") else C["SUCCESS"])
    row("WAF",          (f"{fw.get('waf_name','?')}  Confidence: {fw.get('waf_confidence','?')}"
                         if fw.get("waf_detected") else "Not detected"),
        C["WARNING"] if fw.get("waf_detected") else C["SUCCESS"])
    row("CDN / Proxy",  "Detected" if fw.get("cdn_detected") else "Not detected",
        C["ACCENT"] if fw.get("cdn_detected") else C["SUCCESS"])

    # WHOIS highlights
    domain_info = whois_data.get("domain", {})
    if domain_info:
        days = domain_info.get("days_until_expiry")
        age  = domain_info.get("domain_age","")
        reg  = domain_info.get("registrar","")
        if age:  row("Domain Age",     age,  C["ACCENT"])
        if reg:  row("Registrar",      reg[:45])
        if days is not None:
            if days < 0:
                row("Domain Expiry", f"EXPIRED {abs(days)} days ago!", C["ERROR"])
            elif days < 30:
                row("Domain Expiry", f"EXPIRING SOON — {days} days!", C["WARNING"])
            else:
                row("Domain Expiry", f"{days} days remaining",         C["SUCCESS"])

    # SSL cert summary
    for port, cert in ssl.items():
        days = cert.get("days_remaining")
        exp  = cert.get("expired", False)
        row(f"SSL Port {port}",
            "EXPIRED" if exp else f"{days} days left",
            C["ERROR"] if exp else C["WARNING"] if days and days < 30 else C["SUCCESS"])

    # Tech stack highlights
    if tech_data.get("technologies"):
        print(C["ACCENT"] + "\n  Detected Technologies:")
        by_cat = tech_data.get("by_category", {})
        for cat, items in list(by_cat.items())[:6]:
            names = ", ".join(i["name"] + (f" v{i['version']}" if i.get("version") else "")
                              for i in items)
            print(C["DIM"] + f"  ● {cat:<20}" + C["VALUE"] + names[:50])

    if open_tcp:
        print(C["ACCENT"] + "\n  Open TCP Ports:")
        for p in open_tcp:
            svc = svcs.get(p["port"], {})
            ver = f"{svc.get('product','')} {svc.get('version','')}".strip() if svc else ""
            print(C["OPEN"]  + f"  ● {p['port']:<8}" +
                  C["VALUE"] + f"{p['service']:<20}" +
                  C["DIM"]   + ver[:35])

    print(C["BANNER"] + "\n╔══════════════════════════════════════╗")
    print(                "║  Scan Complete  —  NetProbe v3.0     ║")
    print(                "╚══════════════════════════════════════╝\n")
