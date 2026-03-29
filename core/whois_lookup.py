"""
NetProbe — WHOIS Lookup Module
Retrieves domain registration info, registrar, dates,
nameservers, and contact details via WHOIS protocol.
"""

import socket
import re
import time
from datetime import datetime

import requests

from utils.display import C, status, divider, section


# ─── WHOIS Server Map (TLD → WHOIS server) ────────────────────────────────────

WHOIS_SERVERS = {
    "com":   "whois.verisign-grs.com",
    "net":   "whois.verisign-grs.com",
    "org":   "whois.pir.org",
    "info":  "whois.afilias.net",
    "io":    "whois.iana.org",
    "co":    "whois.nic.co",
    "us":    "whois.nic.us",
    "uk":    "whois.nic.uk",
    "de":    "whois.denic.de",
    "fr":    "whois.afnic.fr",
    "nl":    "whois.sidn.nl",
    "eu":    "whois.eu",
    "au":    "whois.auda.org.au",
    "ca":    "whois.cira.ca",
    "jp":    "whois.jprs.jp",
    "cn":    "whois.cnnic.cn",
    "in":    "whois.registry.in",
    "br":    "whois.registro.br",
    "ru":    "whois.tcinet.ru",
    "biz":   "whois.biz",
    "app":   "whois.nic.google",
    "dev":   "whois.nic.google",
    "xyz":   "whois.nic.xyz",
    "tech":  "whois.nic.tech",
    "gov":   "whois.dotgov.gov",
    "edu":   "whois.educause.edu",
    "mil":   "whois.nic.mil",
    "int":   "whois.iana.org",
    "arpa":  "whois.iana.org",
    # fallback
    "__default__": "whois.iana.org",
}

# ─── Field Parsers ────────────────────────────────────────────────────────────

FIELD_PATTERNS = {
    "domain_name":      [r"Domain Name:\s*(.+)", r"domain:\s*(.+)"],
    "registrar":        [r"Registrar:\s*(.+)", r"registrar:\s*(.+)", r"Registrar Name:\s*(.+)"],
    "registrar_url":    [r"Registrar URL:\s*(.+)", r"registrar-url:\s*(.+)"],
    "created":          [r"Creation Date:\s*(.+)", r"created:\s*(.+)", r"Registered on:\s*(.+)",
                         r"Registration Time:\s*(.+)", r"Domain Created:\s*(.+)"],
    "updated":          [r"Updated Date:\s*(.+)", r"last-modified:\s*(.+)", r"Last Updated on:\s*(.+)",
                         r"Last Modified:\s*(.+)"],
    "expires":          [r"Registry Expiry Date:\s*(.+)", r"Expiry Date:\s*(.+)",
                         r"Registrar Registration Expiration Date:\s*(.+)",
                         r"expiry-date:\s*(.+)", r"paid-till:\s*(.+)"],
    "status":           [r"Domain Status:\s*(.+)", r"status:\s*(.+)"],
    "name_servers":     [r"Name Server:\s*(.+)", r"nserver:\s*(.+)", r"Nameservers:\s*(.+)"],
    "registrant_name":  [r"Registrant Name:\s*(.+)", r"Registrant:\s*(.+)"],
    "registrant_org":   [r"Registrant Organization:\s*(.+)", r"org:\s*(.+)"],
    "registrant_country":[r"Registrant Country:\s*(.+)", r"country:\s*(.+)"],
    "registrant_email": [r"Registrant Email:\s*(.+)"],
    "admin_email":      [r"Admin Email:\s*(.+)"],
    "tech_email":       [r"Tech Email:\s*(.+)"],
    "dnssec":           [r"DNSSEC:\s*(.+)", r"dnssec:\s*(.+)"],
    "abuse_email":      [r"Abuse Contact Email:\s*(.+)", r"OrgAbuseEmail:\s*(.+)"],
}


def _parse_date(date_str: str):
    """Try to parse various WHOIS date formats."""
    date_str = date_str.strip().split("T")[0].split(" ")[0]
    formats  = ["%Y-%m-%d", "%d-%b-%Y", "%d/%m/%Y", "%Y/%m/%d",
                "%d.%m.%Y", "%Y.%m.%d", "%d-%m-%Y"]
    for fmt in formats:
        try:
            return datetime.strptime(date_str, fmt)
        except ValueError:
            continue
    return None


def _query_whois_server(domain: str, server: str, port: int = 43, timeout: float = 10.0) -> str:
    """Raw WHOIS TCP query."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            s.connect((server, port))
            query = f"{domain}\r\n"
            s.send(query.encode())
            response = b""
            while True:
                chunk = s.recv(4096)
                if not chunk:
                    break
                response += chunk
            return response.decode("utf-8", errors="replace")
    except Exception as e:
        return ""


def _extract_field(raw: str, patterns: list, multi: bool = False) -> list | str | None:
    """Extract one or multiple values from WHOIS raw text."""
    results = []
    for pattern in patterns:
        matches = re.findall(pattern, raw, re.IGNORECASE | re.MULTILINE)
        for m in matches:
            val = m.strip()
            if val and val.lower() not in ("not disclosed", "redacted for privacy",
                                            "data protected", "n/a", "none", ""):
                results.append(val)
    if not results:
        return [] if multi else None
    return list(dict.fromkeys(results)) if multi else results[0]  # deduplicate


def _get_tld(domain: str) -> str:
    """Extract TLD from domain."""
    parts = domain.lower().split(".")
    return parts[-1] if parts else "com"


def _get_whois_server(domain: str) -> str:
    tld = _get_tld(domain)
    return WHOIS_SERVERS.get(tld, WHOIS_SERVERS["__default__"])


def _compute_domain_age(created_str: str) -> str | None:
    """Compute domain age from creation date string."""
    if not created_str:
        return None
    dt = _parse_date(created_str)
    if not dt:
        return None
    delta = datetime.utcnow() - dt
    years  = delta.days // 365
    months = (delta.days % 365) // 30
    if years > 0:
        return f"{years} year{'s' if years != 1 else ''}, {months} month{'s' if months != 1 else ''}"
    return f"{months} month{'s' if months != 1 else ''}"


def _days_until_expiry(expiry_str: str) -> int | None:
    """Days until domain expires (negative = already expired)."""
    if not expiry_str:
        return None
    dt = _parse_date(expiry_str)
    if not dt:
        return None
    return (dt - datetime.utcnow()).days


# ─── IP WHOIS via RDAP ────────────────────────────────────────────────────────

def _ip_whois_rdap(ip: str) -> dict:
    """Use RDAP (modern WHOIS) for IP address lookups."""
    result = {}
    try:
        resp = requests.get(
            f"https://rdap.arin.net/registry/ip/{ip}",
            timeout=8,
            headers={"Accept": "application/json", "User-Agent": "NetProbe/3.0"}
        )
        if resp.status_code == 200:
            data  = resp.json()
            result["name"]    = data.get("name", "N/A")
            result["handle"]  = data.get("handle", "N/A")
            result["type"]    = data.get("type", "N/A")
            result["country"] = data.get("country", "N/A")

            # CIDR blocks
            cidr = data.get("cidr0_cidrs", [])
            if cidr:
                result["cidr"] = ", ".join(
                    f"{c.get('v4prefix','')}/{c.get('length','')}" for c in cidr[:3]
                )

            # Entities (org, abuse)
            for entity in data.get("entities", []):
                roles = entity.get("roles", [])
                vcard = entity.get("vcardArray", [None, []])
                if len(vcard) > 1:
                    for field in vcard[1]:
                        if len(field) >= 4:
                            if field[0] == "fn" and "registrant" in roles:
                                result["org"] = field[3]
                            if field[0] == "email" and "abuse" in roles:
                                result["abuse_email"] = field[3]

            # Remarks
            remarks = data.get("remarks", [])
            if remarks:
                desc_list = remarks[0].get("description", [])
                result["description"] = " ".join(desc_list[:2])

    except Exception as e:
        result["error"] = str(e)
    return result


# ─── MAIN WHOIS FUNCTION ──────────────────────────────────────────────────────

def run_whois(hostname: str, ip: str) -> dict:
    """
    Full WHOIS lookup for both domain and IP.
    Returns structured dict of all findings.
    """
    section("WHOIS LOOKUP")
    results = {"domain": {}, "ip": {}, "raw": ""}

    # ── Domain WHOIS ──────────────────────────────────────────────────────────
    if hostname:
        print(C["ACCENT"] + f"\n  ── Domain WHOIS: {hostname} ──\n")

        # Strip subdomains to get registrable domain
        parts = hostname.split(".")
        domain = ".".join(parts[-2:]) if len(parts) >= 2 else hostname

        server  = _get_whois_server(domain)
        print(C["DIM"] + f"  Querying: {server} for {domain}...")

        raw = _query_whois_server(domain, server)

        # Some registrars redirect to another whois server
        refer = re.search(r"refer:\s*(.+)", raw, re.IGNORECASE)
        if refer:
            ref_server = refer.group(1).strip()
            print(C["DIM"] + f"  Redirected to: {ref_server}")
            raw2 = _query_whois_server(domain, ref_server)
            if raw2:
                raw = raw2

        results["raw"] = raw

        d = {}

        # Extract all fields
        for field, patterns in FIELD_PATTERNS.items():
            multi = field in ("status", "name_servers")
            val   = _extract_field(raw, patterns, multi=multi)
            if val:
                d[field] = val

        results["domain"] = d

        # ── Print domain info ──
        def prow(label, val, color=None):
            if not val:
                return
            c = color or C["VALUE"]
            if isinstance(val, list):
                val = val[0] if len(val) == 1 else "\n                            ".join(str(v)[:70] for v in val[:5])
            print(C["LABEL"] + f"  {label:<28}" + c + str(val)[:80])

        prow("Domain",          d.get("domain_name"))
        prow("Registrar",       d.get("registrar"))
        prow("Registrar URL",   d.get("registrar_url"))
        prow("Created",         d.get("created"))
        prow("Updated",         d.get("updated"))
        prow("Expires",         d.get("expires"))

        # Domain age
        age = _compute_domain_age(d.get("created",""))
        if age:
            prow("Domain Age",  age, C["ACCENT"])

        # Expiry countdown
        days = _days_until_expiry(d.get("expires",""))
        if days is not None:
            if days < 0:
                prow("Expiry Status", f"EXPIRED {abs(days)} days ago", C["ERROR"])
            elif days < 30:
                prow("Expiry Status", f"EXPIRING SOON — {days} days left!", C["WARNING"])
            else:
                prow("Expiry Status", f"{days} days remaining", C["SUCCESS"])
            results["domain"]["days_until_expiry"] = days
            results["domain"]["domain_age"]        = age

        # Status
        statuses = d.get("status", [])
        if statuses:
            print(C["LABEL"] + f"  {'Domain Status':<28}" + C["DIM"])
            for s in (statuses if isinstance(statuses, list) else [statuses])[:4]:
                s_clean = s.split(" ")[0]  # strip URL from status
                s_color = (C["SUCCESS"] if "ok" in s_clean.lower() or "active" in s_clean.lower()
                           else C["WARNING"] if "hold" in s_clean.lower() or "lock" in s_clean.lower()
                           else C["ERROR"]   if "delete" in s_clean.lower() or "prohibited" in s_clean.lower()
                           else C["VALUE"])
                print(s_color + f"    ● {s_clean}")

        divider()

        # Registrant (often redacted in GDPR regions)
        print(C["ACCENT"] + "  ── Registrant Info ──")
        prow("Name",            d.get("registrant_name"))
        prow("Organization",    d.get("registrant_org"))
        prow("Country",         d.get("registrant_country"))
        prow("Registrant Email",d.get("registrant_email"))
        prow("Admin Email",     d.get("admin_email"))
        prow("Abuse Email",     d.get("abuse_email"))

        if not any(d.get(k) for k in ("registrant_name","registrant_org","registrant_email")):
            status("warn", "Registrant info redacted (GDPR / Privacy Protection)")

        divider()

        # Name servers
        ns_list = d.get("name_servers", [])
        if ns_list:
            print(C["ACCENT"] + "  ── Name Servers ──")
            seen = set()
            for ns in (ns_list if isinstance(ns_list, list) else [ns_list]):
                ns_clean = ns.strip().lower()
                if ns_clean and ns_clean not in seen:
                    seen.add(ns_clean)
                    print(C["VALUE"] + f"    ● {ns_clean}")

        prow("DNSSEC",          d.get("dnssec"))

        if not raw:
            status("warn", f"Could not reach WHOIS server: {server}")

    else:
        status("warn", "No hostname — skipping domain WHOIS")

    # ── IP WHOIS (RDAP) ───────────────────────────────────────────────────────
    print(C["ACCENT"] + f"\n  ── IP WHOIS (RDAP): {ip} ──\n")
    ip_data = _ip_whois_rdap(ip)
    results["ip"] = ip_data

    if ip_data and not ip_data.get("error"):
        for label, key in [
            ("Network Name",   "name"),
            ("Handle",         "handle"),
            ("Type",           "type"),
            ("CIDR Block",     "cidr"),
            ("Organization",   "org"),
            ("Country",        "country"),
            ("Description",    "description"),
            ("Abuse Contact",  "abuse_email"),
        ]:
            val = ip_data.get(key)
            if val:
                print(C["LABEL"] + f"  {label:<28}" + C["VALUE"] + str(val)[:80])
    else:
        status("warn", f"IP RDAP lookup failed: {ip_data.get('error','Unknown')}")

    return results
