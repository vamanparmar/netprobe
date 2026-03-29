"""
NetProbe — Core Scanner Engine v3.0
All scan modules: ping, host, DNS, traceroute, TCP, UDP,
HTTP, SSL, services, firewall, subdomains, CVE lookup.
Now with stealth timing integration.
"""

import socket
import subprocess
import platform
import re
import ssl
import json
import time
import threading
import random
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed

import requests
from tqdm import tqdm
from colorama import Fore, Style

from core.constants import (
    PORT_SERVICES, BANNER_PORTS, HTTP_PORTS, HTTPS_PORTS,
    WAF_SIGNATURES, SECURITY_HEADERS, COMMON_SUBDOMAINS
)
from core.stealth import StealthController
from utils.display import C, status, divider, section

# Optional imports
try:
    import nmap
    NMAP_AVAILABLE = True
except ImportError:
    NMAP_AVAILABLE = False

try:
    from scapy.all import IP, ICMP, TCP, UDP, sr1, conf as scapy_conf
    scapy_conf.verb = 0
    SCAPY_AVAILABLE = True
except Exception:
    SCAPY_AVAILABLE = False

try:
    import dns.resolver
    import dns.reversename
    DNS_AVAILABLE = True
except ImportError:
    DNS_AVAILABLE = False


class NetworkScanner:
    def __init__(self, ip: str, hostname: str, timeout: float = 1.5,
                 max_threads: int = 100, timing_level: int = 4):
        self.ip          = ip
        self.hostname    = hostname
        self.stealth     = StealthController(timing_level)
        # Override timeout/threads with stealth profile values
        self.timeout     = self.stealth.timeout
        self.max_threads = self.stealth.max_threads
        # Print stealth mode info
        print(C["ACCENT"] + f"\n  ⚙  Timing Mode : {self.stealth.summary()}\n")

    # ─── PING TEST ────────────────────────────────────────────────────────────

    def ping_test(self, count: int = 4) -> dict:
        section("PING TEST")
        result = {
            "reachable": False, "sent": count, "received": 0,
            "lost": 0, "min_ms": None, "max_ms": None, "avg_ms": None, "ttl": None,
        }
        os_name = platform.system().lower()
        cmd = (["ping", "-n", str(count), self.ip] if os_name == "windows"
               else ["ping", "-c", str(count), "-W", "2", self.ip])

        print(C["INFO"] + f"  Target  : {C['VALUE']}{self.ip}")
        print(C["INFO"] + f"  Packets : {C['VALUE']}{count}\n")

        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
            out  = proc.stdout + proc.stderr

            recv = re.search(r'(\d+) received|Received = (\d+)', out, re.I)
            if recv:
                result["received"] = int(recv.group(1) or recv.group(2))
                result["reachable"] = result["received"] > 0
                result["lost"] = count - result["received"]

            rtt = re.search(
                r'min/avg/max[^=]*=\s*([\d.]+)/([\d.]+)/([\d.]+)|'
                r'Minimum = ([\d.]+)ms.*Average = ([\d.]+)ms.*Maximum = ([\d.]+)ms', out
            )
            if rtt:
                g = rtt.groups()
                if g[0]: result["min_ms"], result["avg_ms"], result["max_ms"] = float(g[0]), float(g[1]), float(g[2])
                elif g[3]: result["min_ms"], result["avg_ms"], result["max_ms"] = float(g[3]), float(g[4]), float(g[5])

            ttl = re.search(r'ttl=(\d+)|TTL=(\d+)', out, re.I)
            if ttl: result["ttl"] = int(ttl.group(1) or ttl.group(2))

            s = "ok" if result["reachable"] else "error"
            status(s, f"Host {'REACHABLE' if result['reachable'] else 'UNREACHABLE'}")
            print(C["LABEL"] + f"\n  {'Sent':<20}{C['VALUE']}{result['sent']}")
            print(C["LABEL"] + f"  {'Received':<20}{C['VALUE']}{result['received']}")
            print(C["LABEL"] + f"  {'Lost':<20}{C['VALUE']}{result['lost']} ({result['lost']/count*100:.0f}%)")

            if result["ttl"]:
                ttl_v = result["ttl"]
                os_hint = ("Linux/Unix/macOS" if ttl_v <= 64 else
                           "Windows" if ttl_v <= 128 else "Network Device")
                print(C["LABEL"] + f"  {'TTL':<20}{C['VALUE']}{ttl_v} → OS Hint: {os_hint}")

            if result["avg_ms"] is not None:
                print(C["LABEL"] + f"  {'RTT Min':<20}{C['VALUE']}{result['min_ms']:.2f} ms")
                print(C["LABEL"] + f"  {'RTT Avg':<20}{C['VALUE']}{result['avg_ms']:.2f} ms")
                print(C["LABEL"] + f"  {'RTT Max':<20}{C['VALUE']}{result['max_ms']:.2f} ms")
                avg = result["avg_ms"]
                q = (C["SUCCESS"]+"Excellent" if avg < 20 else
                     C["SUCCESS"]+"Good"      if avg < 80 else
                     C["WARNING"]+"Moderate"  if avg < 200 else
                     C["ERROR"]+"High Latency")
                print(C["LABEL"] + f"  {'Quality':<20}" + q)
        except Exception as e:
            status("error", f"Ping failed: {e}")

        return result

    # ─── HOST DISCOVERY ───────────────────────────────────────────────────────

    def host_discovery(self) -> dict:
        section("HOST DISCOVERY & OS FINGERPRINTING")
        info = {"ip": self.ip, "hostname": self.hostname, "reverse_dns": None,
                "geolocation": None, "os_guess": None}

        try:
            rdns = socket.gethostbyaddr(self.ip)[0]
            info["reverse_dns"] = rdns
            status("ok", f"Reverse DNS  : {rdns}")
        except Exception:
            status("warn", "Reverse DNS  : Not found")

        print(C["LABEL"] + f"\n  {'IP Address':<24}{C['VALUE']}{self.ip}")
        print(C["LABEL"] + f"  {'Hostname':<24}{C['VALUE']}{self.hostname or 'N/A'}")

        try:
            resp = requests.get(f"http://ip-api.com/json/{self.ip}", timeout=5)
            if resp.status_code == 200:
                geo = resp.json()
                if geo.get("status") == "success":
                    info["geolocation"] = geo
                    for label, key in [("Country","country"),("Region","regionName"),
                                       ("City","city"),("ISP","isp"),("AS","as"),
                                       ("Timezone","timezone")]:
                        val = geo.get(key, "N/A")
                        print(C["LABEL"] + f"  {label:<24}{C['VALUE']}{val}")
                    lat, lon = geo.get("lat"), geo.get("lon")
                    if lat and lon:
                        print(C["LABEL"] + f"  {'Coordinates':<24}{C['VALUE']}{lat}, {lon}")
        except Exception:
            status("warn", "Geolocation unavailable")

        if NMAP_AVAILABLE:
            try:
                nm = nmap.PortScanner()
                nm.scan(self.ip, arguments="-O --osscan-guess -T4 --host-timeout 10s")
                if self.ip in nm.all_hosts():
                    osmatch = nm[self.ip].get("osmatch", [])
                    if osmatch:
                        best = osmatch[0]
                        info["os_guess"] = best["name"]
                        print(C["LABEL"] + f"\n  {'OS Fingerprint':<24}{C['VALUE']}{best['name']} ({best['accuracy']}%)")
            except Exception:
                pass

        if not info["os_guess"]:
            status("info", "OS Detection requires nmap + admin/root")

        return info

    # ─── DNS LOOKUP ───────────────────────────────────────────────────────────

    def dns_lookup(self) -> dict:
        section("DNS RECORD LOOKUP")
        records = {}

        if not self.hostname:
            status("warn", "No hostname — skipping DNS lookup")
            return records

        record_types = ["A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA"]

        if DNS_AVAILABLE:
            resolver = dns.resolver.Resolver()
            resolver.timeout = 3
            resolver.lifetime = 5
            for rtype in record_types:
                try:
                    answers = resolver.resolve(self.hostname, rtype)
                    records[rtype] = [str(r) for r in answers]
                    print(C["ACCENT"] + f"\n  ── {rtype} Records ──")
                    for r in records[rtype]:
                        print(C["VALUE"] + f"  {r}")
                except Exception:
                    records[rtype] = []
        else:
            # Fallback: socket for A record only
            try:
                addrs = socket.getaddrinfo(self.hostname, None)
                records["A"] = list({a[4][0] for a in addrs})
                print(C["ACCENT"] + "\n  ── A Records ──")
                for r in records["A"]:
                    print(C["VALUE"] + f"  {r}")
                status("warn", "Install dnspython for full DNS lookup")
            except Exception:
                status("error", "DNS lookup failed")

        return records

    # ─── TRACEROUTE ───────────────────────────────────────────────────────────

    def traceroute(self, max_hops: int = 20) -> list:
        section("TRACEROUTE")
        hops = []
        os_name = platform.system().lower()

        if os_name == "windows":
            cmd = ["tracert", "-h", str(max_hops), "-w", "1000", self.ip]
        else:
            cmd = ["traceroute", "-m", str(max_hops), "-w", "2", self.ip]

        print(C["INFO"] + f"  Tracing route to {self.ip} (max {max_hops} hops)...\n")
        print(C["LABEL"] + f"  {'HOP':<6}{'RTT':<14}{'IP ADDRESS':<20}{'HOSTNAME'}")
        divider()

        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
            lines = proc.stdout.splitlines()

            hop_num = 0
            for line in lines:
                # Windows pattern
                m_win = re.match(r'\s*(\d+)\s+([\d<\s*ms]+)\s+([\d.]+)', line)
                # Unix pattern
                m_unix = re.match(r'\s*(\d+)\s+(.+?)\s+\(([\d.]+)\)\s+([\d.]+\s*ms)', line)
                m_timeout = re.match(r'\s*(\d+)\s+\*\s+\*\s+\*', line)

                if m_win:
                    hop_num = int(m_win.group(1))
                    rtt_str = m_win.group(2).strip()
                    ip_addr = m_win.group(3)
                    try:
                        hostname = socket.gethostbyaddr(ip_addr)[0]
                    except Exception:
                        hostname = ""
                    hops.append({"hop": hop_num, "ip": ip_addr, "rtt": rtt_str, "hostname": hostname})
                    print(C["VALUE"] + f"  {hop_num:<6}{rtt_str:<14}{ip_addr:<20}" + C["DIM"] + hostname)

                elif m_unix:
                    hop_num = int(m_unix.group(1))
                    ip_addr = m_unix.group(3)
                    rtt_str = m_unix.group(4).strip()
                    hostname = m_unix.group(2).strip()
                    hops.append({"hop": hop_num, "ip": ip_addr, "rtt": rtt_str, "hostname": hostname})
                    print(C["VALUE"] + f"  {hop_num:<6}{rtt_str:<14}{ip_addr:<20}" + C["DIM"] + hostname)

                elif m_timeout:
                    hop_num = int(m_timeout.group(1))
                    hops.append({"hop": hop_num, "ip": "*", "rtt": "* * *", "hostname": ""})
                    print(C["FILTERED"] + f"  {hop_num:<6}{'* * *':<14}{'Request timed out':<20}")

        except FileNotFoundError:
            status("warn", "traceroute/tracert not found on this system")
        except subprocess.TimeoutExpired:
            status("warn", "Traceroute timed out")
        except Exception as e:
            status("error", f"Traceroute error: {e}")

        print(C["INFO"] + f"\n  Total hops recorded: {len(hops)}")
        return hops

    # ─── TCP SCAN ─────────────────────────────────────────────────────────────

    def _scan_tcp_port(self, port: int) -> dict:
        result = {"port": port, "state": "closed",
                  "service": self._get_service(port), "banner": ""}
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(self.timeout)
                if s.connect_ex((self.ip, port)) == 0:
                    result["state"] = "open"
                    if port in BANNER_PORTS:
                        result["banner"] = self._grab_banner(port)
        except socket.timeout:
            result["state"] = "filtered"
        except Exception:
            result["state"] = "closed"
        return result

    def tcp_scan(self, ports: list) -> list:
        section("TCP PORT SCAN")
        # Apply stealth port ordering (randomized for T1-T3)
        ordered_ports = self.stealth.get_ports_order(ports)
        print(C["INFO"] + f"  Scanning {len(ordered_ports)} TCP ports on {self.ip}...")
        if self.stealth.level <= 2:
            print(C["WARNING"] + f"  [Stealth T{self.stealth.level}] Port order randomized. Low thread count. Delays active.\n")
        else:
            print()

        results = []
        with ThreadPoolExecutor(max_workers=self.max_threads) as ex:
            futures = {ex.submit(self._scan_tcp_port, p): p for p in ordered_ports}
            pbar = tqdm(as_completed(futures), total=len(ordered_ports),
                       bar_format="  {l_bar}{bar}| {n_fmt}/{total_fmt} ports",
                       colour="cyan")
            for f in pbar:
                results.append(f.result())
                # Apply per-port delay for stealth modes T1 and T2
                if self.stealth.level <= 2:
                    self.stealth.port_delay()

        results.sort(key=lambda x: x["port"])

        open_r    = [r for r in results if r["state"] == "open"]
        filtered_r= [r for r in results if r["state"] == "filtered"]

        print(C["LABEL"] + f"\n  {'PORT':<8}{'STATE':<12}{'SERVICE':<22}{'BANNER'}")
        divider()

        for r in open_r:
            banner = (r["banner"][:45] + "...") if len(r["banner"]) > 45 else r["banner"]
            print(C["OPEN"]  + f"  {r['port']:<8}" +
                  C["SUCCESS"]+ f"{'OPEN':<12}" +
                  C["VALUE"]  + f"{r['service']:<22}" +
                  C["DIM"]    + banner)

        for r in filtered_r[:10]:
            print(C["FILTERED"] + f"  {r['port']:<8}{'FILTERED':<12}" +
                  C["DIM"]      + f"{r['service']:<22}")
        if len(filtered_r) > 10:
            print(C["DIM"] + f"  ... and {len(filtered_r)-10} more filtered ports")

        divider()
        print(C["INFO"] + f"\n  Open: {C['SUCCESS']}{len(open_r)}{C['INFO']}  "
                        f"Filtered: {C['FILTERED']}{len(filtered_r)}{C['INFO']}  "
                        f"Closed: {C['CLOSED']}{len(results)-len(open_r)-len(filtered_r)}")
        return results

    # ─── UDP SCAN ─────────────────────────────────────────────────────────────

    def _scan_udp_port(self, port: int) -> dict:
        result = {"port": port, "state": "open|filtered",
                  "service": self._get_service(port, "udp")}
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.settimeout(2.0)
                s.sendto(b"\x00" * 4, (self.ip, port))
                try:
                    s.recvfrom(1024)
                    result["state"] = "open"
                except socket.timeout:
                    result["state"] = "open|filtered"
        except Exception:
            result["state"] = "closed"
        return result

    def udp_scan(self, ports: list) -> list:
        section("UDP PORT SCAN")
        print(C["WARNING"] + "  [!] UDP scanning is less reliable without root/admin.\n")
        print(C["LABEL"]   + f"  {'PORT':<8}{'STATE':<20}{'SERVICE'}")
        divider()

        results = []
        with ThreadPoolExecutor(max_workers=30) as ex:
            futures = {ex.submit(self._scan_udp_port, p): p for p in ports}
            for f in as_completed(futures):
                results.append(f.result())

        results.sort(key=lambda x: x["port"])
        open_count = 0
        for r in results:
            if r["state"] != "closed":
                open_count += 1
                c = C["OPEN"] if r["state"] == "open" else C["FILTERED"]
                print(c + f"  {r['port']:<8}{r['state']:<20}" + C["VALUE"] + r["service"])

        if open_count == 0:
            status("warn", "No open UDP ports detected")
        else:
            divider()
            print(C["INFO"] + f"\n  Open/Filtered UDP: {C['FILTERED']}{open_count}")
        return results

    # ─── HTTP ANALYSIS ────────────────────────────────────────────────────────

    def http_analysis(self, tcp_results: list) -> dict:
        section("HTTP / HTTPS ANALYSIS")
        open_ports = {r["port"] for r in tcp_results if r["state"] == "open"}
        targets = [(("https" if p in [443, 8443] else "http"), p)
                   for p in HTTP_PORTS if p in open_ports]
        if not targets:
            targets = [("http", 80), ("https", 443)]

        all_results = {}
        for proto, port in targets:
            url = (f"{proto}://{self.hostname}:{port}"
                   if port not in [80, 443] else f"{proto}://{self.hostname}")
            print(C["ACCENT"] + f"\n  → {url}")
            # Apply stealth delay between HTTP probes
            if self.stealth.level <= 3:
                self.stealth.sleep()
            try:
                # Use stealth headers (rotated UA for T1-T3, fixed for T4-T5)
                hdrs = self.stealth.get_headers(rotate_ua=(self.stealth.level <= 3))
                resp = requests.get(url, timeout=self.stealth.http_timeout,
                                    verify=False, allow_redirects=True, headers=hdrs)
                r = {
                    "url": url, "status": resp.status_code,
                    "reason": resp.reason, "final_url": resp.url,
                    "server": resp.headers.get("Server", "Not disclosed"),
                    "headers": dict(resp.headers),
                    "security_headers": {},
                    "cookies": [],
                }
                status("ok", f"HTTP {resp.status_code} — {resp.reason}")
                print(C["LABEL"] + f"  {'Final URL':<26}{C['VALUE']}{resp.url}")
                print(C["LABEL"] + f"  {'Server':<26}{C['VALUE']}{resp.headers.get('Server','Not disclosed')}")
                print(C["LABEL"] + f"  {'X-Powered-By':<26}{C['VALUE']}{resp.headers.get('X-Powered-By','Not disclosed')}")
                print(C["LABEL"] + f"  {'Content-Type':<26}{C['VALUE']}{resp.headers.get('Content-Type','N/A')}")

                # Security headers
                print(C["ACCENT"] + "\n  ── Security Headers ──")
                for hdr, label in SECURITY_HEADERS.items():
                    val = resp.headers.get(hdr)
                    r["security_headers"][hdr] = val or "MISSING"
                    if val:
                        print(C["SUCCESS"] + f"  ✔  {label:<30}" + C["DIM"] + val[:55])
                    else:
                        print(C["ERROR"]   + f"  ✘  {label:<30}" + C["DIM"] + "MISSING")

                # Cookies
                if resp.cookies:
                    print(C["ACCENT"] + "\n  ── Cookies ──")
                    for ck in resp.cookies:
                        flags = []
                        if ck.secure: flags.append("Secure")
                        if ck.has_nonstandard_attr("HttpOnly"): flags.append("HttpOnly")
                        r["cookies"].append({"name": ck.name, "flags": flags})
                        print(C["LABEL"] + f"  {ck.name:<26}" + C["DIM"] + (", ".join(flags) or "No flags"))

                all_results[f"{proto}:{port}"] = r
            except requests.exceptions.SSLError:
                status("warn", f"SSL error on {url}")
            except requests.exceptions.ConnectionError:
                status("closed", f"Cannot connect to {url}")
            except Exception as e:
                status("error", f"{url} — {e}")

        return all_results

    # ─── SSL INSPECTOR ────────────────────────────────────────────────────────

    def ssl_inspector(self, tcp_results: list) -> dict:
        section("SSL / TLS CERTIFICATE INSPECTOR")
        open_ports = {r["port"] for r in tcp_results if r["state"] == "open"}
        ssl_ports  = [p for p in HTTPS_PORTS if p in open_ports]
        if not ssl_ports:
            ssl_ports = [443]

        results = {}
        for port in ssl_ports:
            print(C["ACCENT"] + f"\n  → Checking {self.hostname}:{port}")
            try:
                ctx = ssl.create_default_context()
                ctx.check_hostname = False
                ctx.verify_mode    = ssl.CERT_NONE
                with ctx.wrap_socket(
                    socket.create_connection((self.ip, port), timeout=5),
                    server_hostname=self.hostname
                ) as ssock:
                    cert  = ssock.getpeercert()
                    info  = ssock.cipher()
                    proto = ssock.version()

                    # Parse dates
                    not_before_str = cert.get("notBefore", "")
                    not_after_str  = cert.get("notAfter", "")
                    fmt = "%b %d %H:%M:%S %Y %Z"
                    try:
                        not_before = datetime.strptime(not_before_str, fmt)
                        not_after  = datetime.strptime(not_after_str,  fmt)
                        days_left  = (not_after - datetime.utcnow()).days
                        expired    = days_left < 0
                    except Exception:
                        not_before = not_after = None
                        days_left  = None
                        expired    = False

                    # Subject / Issuer
                    subject = dict(x[0] for x in cert.get("subject", []))
                    issuer  = dict(x[0] for x in cert.get("issuer",  []))
                    sans    = []
                    for ext in cert.get("subjectAltName", []):
                        if ext[0] == "DNS": sans.append(ext[1])

                    result = {
                        "port": port, "protocol": proto,
                        "cipher": info[0] if info else "Unknown",
                        "subject": subject, "issuer": issuer,
                        "not_before": str(not_before), "not_after": str(not_after),
                        "days_remaining": days_left, "expired": expired,
                        "san": sans, "serial": cert.get("serialNumber",""),
                    }
                    results[str(port)] = result

                    exp_status = "error" if expired else ("warn" if days_left and days_left < 30 else "ok")
                    exp_msg    = f"EXPIRED {abs(days_left)} days ago" if expired else f"{days_left} days remaining"

                    status(exp_status, exp_msg)
                    print(C["LABEL"] + f"  {'Protocol':<24}{C['VALUE']}{proto}")
                    print(C["LABEL"] + f"  {'Cipher Suite':<24}{C['VALUE']}{info[0] if info else 'N/A'}")
                    print(C["LABEL"] + f"  {'Common Name':<24}{C['VALUE']}{subject.get('commonName','N/A')}")
                    print(C["LABEL"] + f"  {'Organization':<24}{C['VALUE']}{subject.get('organizationName','N/A')}")
                    print(C["LABEL"] + f"  {'Issuer':<24}{C['VALUE']}{issuer.get('organizationName','N/A')}")
                    print(C["LABEL"] + f"  {'Valid From':<24}{C['VALUE']}{not_before}")
                    print(C["LABEL"] + f"  {'Valid Until':<24}{C['VALUE']}{not_after}")
                    print(C["LABEL"] + f"  {'Serial Number':<24}{C['VALUE']}{cert.get('serialNumber','N/A')}")
                    if sans:
                        print(C["LABEL"] + f"  {'SANs':<24}{C['VALUE']}{', '.join(sans[:5])}")

            except ConnectionRefusedError:
                status("closed", f"Port {port} not open")
            except Exception as e:
                status("error", f"SSL error on port {port}: {e}")

        return results

    # ─── SERVICE DETECTION ────────────────────────────────────────────────────

    def service_detection(self, tcp_results: list) -> dict:
        section("SERVICE & VERSION DETECTION")
        open_ports = [r for r in tcp_results if r["state"] == "open"]
        services   = {}

        if not open_ports:
            status("warn", "No open ports for service detection")
            return services

        if NMAP_AVAILABLE:
            port_str = ",".join(str(r["port"]) for r in open_ports)
            try:
                nm = nmap.PortScanner()
                print(C["INFO"] + f"  Running nmap -sV on {len(open_ports)} open ports...\n")
                nm.scan(self.ip, ports=port_str,
                        arguments="-sV --version-intensity 5 -T4 --host-timeout 30s")
                if self.ip in nm.all_hosts():
                    for proto in nm[self.ip].all_protocols():
                        for port in nm[self.ip][proto].keys():
                            p = nm[self.ip][proto][port]
                            services[port] = {
                                "name": p.get("name",""),
                                "product": p.get("product",""),
                                "version": p.get("version",""),
                                "extrainfo": p.get("extrainfo",""),
                                "cpe": p.get("cpe",""),
                            }
            except Exception as e:
                status("warn", f"nmap sV failed: {e}")

        print(C["LABEL"] + f"  {'PORT':<8}{'SERVICE':<16}{'PRODUCT / VERSION'}")
        divider()
        for port, svc in sorted(services.items()):
            pv = f"{svc['product']} {svc['version']}".strip() or "Not identified"
            ex = f" ({svc['extrainfo']})" if svc["extrainfo"] else ""
            print(C["OPEN"]  + f"  {port:<8}" +
                  C["VALUE"] + f"{svc['name']:<16}" +
                  C["DIM"]   + pv + ex)
            if svc["cpe"]:
                print(C["DIM"] + f"  {'':8}CPE: {svc['cpe']}")

        # Fallback: banner info
        if not services:
            print(C["LABEL"] + f"  {'PORT':<8}{'SERVICE':<20}{'BANNER'}")
            divider()
            for r in open_ports:
                banner = r.get("banner","") or "—"
                print(C["OPEN"]  + f"  {r['port']:<8}" +
                      C["VALUE"] + f"{r['service']:<20}" +
                      C["DIM"]   + banner[:50])

        return services

    # ─── FIREWALL & WAF DETECTION (Professional Multi-Method Engine) ─────────

    def firewall_detection(self, tcp_results: list) -> dict:
        from core.constants import WAF_SIGNATURES, CDN_HEADERS
        section("FIREWALL & WAF DETECTION")

        result = {
            "firewall_detected":  False,
            "firewall_type":      None,   # stateless / stateful / unknown
            "firewall_confidence":"LOW",
            "waf_detected":       False,
            "waf_name":           None,
            "waf_confidence":     None,
            "cdn_detected":       False,
            "cdn_name":           None,
            "waf_matches":        [],     # all WAFs matched with scores
            "firewall_evidence":  [],
            "waf_evidence":       [],
            "cdn_evidence":       [],
            "filtered_ports":     [],
            "nmap_ack":           {},
            "packet_probes":      [],
        }

        filtered  = [r for r in tcp_results if r["state"] == "filtered"]
        open_list = [r for r in tcp_results if r["state"] == "open"]
        closed_list=[r for r in tcp_results if r["state"] == "closed"]
        open_set  = {r["port"] for r in open_list}
        result["filtered_ports"] = [r["port"] for r in filtered]

        # ── METHOD 1: Port State Analysis ────────────────────────────────────
        print(C["ACCENT"] + "\n  ── Method 1: Port State Analysis ──")
        total_scanned = len(tcp_results)
        filt_pct      = (len(filtered) / total_scanned * 100) if total_scanned else 0

        if len(filtered) >= 3:
            result["firewall_detected"] = True
            confidence = "HIGH" if filt_pct > 50 else "MEDIUM" if filt_pct > 20 else "LOW"
            result["firewall_confidence"] = confidence
            ev = f"{len(filtered)}/{total_scanned} ports FILTERED ({filt_pct:.0f}%) — firewall dropping packets"
            result["firewall_evidence"].append(ev)
            print(C["WARNING"] + f"  ⚠  {ev}")
        elif len(closed_list) == total_scanned:
            ev = "All ports returned RST — likely no packet-filtering firewall on scanned ports"
            result["firewall_evidence"].append(ev)
            print(C["SUCCESS"] + f"  ✔  {ev}")
        else:
            ev = f"Mixed states: {len(open_list)} open, {len(filtered)} filtered, {len(closed_list)} closed"
            result["firewall_evidence"].append(ev)
            print(C["INFO"] + f"  ●  {ev}")

        # ── METHOD 2: Nmap ACK Scan (stateful vs stateless) ──────────────────
        print(C["ACCENT"] + "\n  ── Method 2: Nmap ACK Scan (Firewall Type) ──")
        if NMAP_AVAILABLE:
            try:
                nm = nmap.PortScanner()
                # Probe a mix of known-open + likely-closed ports
                probe_ports = list(open_set)[:3] + [9998, 9999, 19999]
                port_str    = ",".join(str(p) for p in probe_ports[:6])
                nm.scan(self.ip, ports=port_str,
                        arguments="-sA -T4 --host-timeout 15s --max-retries 2")

                if self.ip in nm.all_hosts():
                    ack_results = {}
                    for proto in nm[self.ip].all_protocols():
                        for port in nm[self.ip][proto].keys():
                            st = nm[self.ip][proto][port]["state"]
                            ack_results[port] = st

                    result["nmap_ack"] = ack_results
                    unfiltered = [p for p,s in ack_results.items() if s == "unfiltered"]
                    ack_filtered= [p for p,s in ack_results.items() if s == "filtered"]

                    for port, st in sorted(ack_results.items()):
                        icon  = "✔" if st == "unfiltered" else "✘"
                        color = C["SUCCESS"] if st == "unfiltered" else C["FILTERED"]
                        print(color + f"  {icon}  Port {port:<8} ACK → {st.upper()}")

                    if ack_filtered:
                        result["firewall_detected"] = True
                        result["firewall_type"]     = "stateful"
                        result["firewall_confidence"]= "HIGH"
                        ev = f"ACK scan: {len(ack_filtered)} port(s) filtered → STATEFUL firewall confirmed"
                        result["firewall_evidence"].append(ev)
                        print(C["ERROR"] + f"\n  ⚠  {ev}")
                    elif unfiltered:
                        result["firewall_type"] = "stateless_or_none"
                        ev = f"ACK scan: {len(unfiltered)} port(s) unfiltered → Stateless/no firewall on these ports"
                        result["firewall_evidence"].append(ev)
                        print(C["SUCCESS"] + f"  ✔  {ev}")
                else:
                    print(C["DIM"] + "  Host not in nmap results (may be blocking probes)")
            except Exception as e:
                print(C["DIM"] + f"  Nmap ACK scan failed: {e}")
        else:
            print(C["DIM"] + "  [nmap not available — install nmap for ACK scan]")

        # ── METHOD 3: Raw Packet Probes (Scapy) ──────────────────────────────
        print(C["ACCENT"] + "\n  ── Method 3: Raw Packet Probes (TCP Flags) ──")
        if SCAPY_AVAILABLE:
            probe_configs = [
                ("SYN → closed port 9999",  9999, "S",  "RST/ACK expected (no firewall)"),
                ("ACK → closed port 9999",  9999, "A",  "RST=stateless, DROP=stateful"),
                ("FIN → closed port 9999",  9999, "F",  "RST=stateless, DROP=stateful"),
                ("NULL → closed port 9999", 9999, "",   "RST=stateless, DROP=stateful"),
                ("XMAS → closed port 9999", 9999, "FPU","RST=stateless, DROP=stateful"),
            ]
            stateful_drops   = 0
            stateless_resets = 0

            for desc, dport, flags, note in probe_configs:
                try:
                    pkt  = IP(dst=self.ip)/TCP(dport=dport, flags=flags, sport=random.randint(1024,65535))
                    resp = sr1(pkt, timeout=2, verbose=0)

                    if resp is None:
                        outcome = "DROP (no response)"
                        stateful_drops += 1
                        color = C["WARNING"]
                    elif resp.haslayer(TCP):
                        fl = resp[TCP].flags
                        if fl & 0x04:  # RST
                            outcome = "RST received"
                            stateless_resets += 1
                            color = C["SUCCESS"]
                        elif fl & 0x12:  # SYN-ACK
                            outcome = "SYN-ACK (port open?)"
                            color = C["ACCENT"]
                        else:
                            outcome = f"TCP flags=0x{fl:02x}"
                            color = C["DIM"]
                    elif resp.haslayer("ICMP"):
                        ic = resp["ICMP"]
                        outcome = f"ICMP type={ic.type} code={ic.code} (admin prohibited)"
                        stateful_drops += 1
                        color = C["ERROR"]
                    else:
                        outcome = "Unknown response"
                        color = C["DIM"]

                    probe_rec = {"probe": desc, "result": outcome}
                    result["packet_probes"].append(probe_rec)
                    print(color + f"  {'':2}{desc:<35} → {outcome}")

                except Exception as ex:
                    print(C["DIM"] + f"  {'':2}{desc:<35} → Error: {ex}")

            # Interpret results
            print()
            if stateful_drops >= 2 and stateless_resets == 0:
                result["firewall_detected"] = True
                result["firewall_type"]     = "stateful"
                result["firewall_confidence"]= "HIGH"
                ev = f"Packet probes: {stateful_drops} drops, {stateless_resets} RSTs → Stateful firewall"
                result["firewall_evidence"].append(ev)
                print(C["ERROR"] + f"  ⚠  {ev}")
            elif stateless_resets >= 3 and stateful_drops == 0:
                result["firewall_type"] = "stateless_or_none"
                ev = f"Packet probes: {stateless_resets} RSTs, 0 drops → No stateful firewall detected"
                result["firewall_evidence"].append(ev)
                print(C["SUCCESS"] + f"  ✔  {ev}")
            elif stateful_drops >= 1:
                result["firewall_detected"] = True
                if not result["firewall_type"]:
                    result["firewall_type"] = "stateful (partial)"
                ev = f"Packet probes: mixed — {stateful_drops} drops, {stateless_resets} RSTs"
                result["firewall_evidence"].append(ev)
                print(C["WARNING"] + f"  ⚠  {ev}")
        else:
            print(C["DIM"] + "  [Scapy not available — run as Administrator/root for raw probes]")

        # ── METHOD 4: WAF Detection (Multi-Probe, Scored) ────────────────────
        print(C["ACCENT"] + "\n  ── Method 4: WAF Detection (Multi-Probe) ──")

        # Build list of URLs to probe
        http_targets = []
        for port in [443, 80, 8443, 8080, 8000]:
            if port in open_set:
                proto = "https" if port in [443, 8443] else "http"
                base  = self.hostname or self.ip
                url   = f"{proto}://{base}" if port in [80,443] else f"{proto}://{base}:{port}"
                http_targets.append((url, port))
        if not http_targets:
            base = self.hostname or self.ip
            http_targets = [(f"https://{base}", 443), (f"http://{base}", 80)]

        def waf_score_response(resp) -> dict:
            """Score all WAF signatures against one HTTP response. Returns {waf: score}."""
            headers_lc  = {k.lower(): v for k, v in resp.headers.items()}
            headers_str = str(headers_lc).lower()
            cookies_str = " ".join(resp.cookies.keys()).lower()
            body        = resp.text[:100_000].lower()
            status_code = resp.status_code
            scores      = {}

            for waf_name, waf_info in WAF_SIGNATURES.items():
                score = 0
                matched_checks = []
                for chk in waf_info["checks"]:
                    kind = chk[0]
                    hit  = False

                    if kind == "header_key":
                        hit = chk[1].lower() in headers_lc
                    elif kind == "header_val":
                        hit = chk[2].lower() in headers_lc.get(chk[1].lower(), "").lower()
                    elif kind == "cookie":
                        hit = chk[1].lower() in cookies_str
                    elif kind == "body":
                        hit = chk[1].lower() in body
                    elif kind == "status_code":
                        hit = status_code == chk[1]
                    elif kind == "server":
                        hit = chk[1].lower() in headers_lc.get("server","").lower()

                    if hit:
                        score += 1
                        matched_checks.append(f"{kind}:{chk[1] if len(chk)>1 else ''}")

                if score > 0:
                    scores[waf_name] = {
                        "score":      score,
                        "max":        len(waf_info["checks"]),
                        "confidence": waf_info["confidence"],
                        "matches":    matched_checks,
                    }
            return scores

        # Also send a malicious-looking payload to trigger WAF block pages
        waf_payloads = [
            ("Normal",    "Mozilla/5.0 Chrome/120.0"),
            ("SQLi probe","Mozilla/5.0' OR '1'='1"),
            ("XSS probe", "Mozilla/5.0 <script>alert(1)</script>"),
            ("Scanner UA","sqlmap/1.0"),
        ]

        all_scores   = {}
        cdn_found    = []
        raw_evidences= []

        for url, port in http_targets[:2]:  # probe up to 2 endpoints
            for ua_label, ua in waf_payloads[:2]:  # normal + SQLi probe
                try:
                    hdrs = {
                        "User-Agent":      ua,
                        "Accept":          "text/html,*/*",
                        "Accept-Language": "en-US,en;q=0.9",
                        "Accept-Encoding": "gzip, deflate",
                    }
                    resp = requests.get(url, headers=hdrs, timeout=6,
                                        verify=False, allow_redirects=True)
                    scores = waf_score_response(resp)

                    # Accumulate scores across probes
                    for waf, info in scores.items():
                        if waf not in all_scores:
                            all_scores[waf] = info.copy()
                        else:
                            all_scores[waf]["score"] += info["score"]
                            all_scores[waf]["matches"] = list(
                                set(all_scores[waf]["matches"] + info["matches"])
                            )

                    # CDN detection
                    for hdr in CDN_HEADERS:
                        val = resp.headers.get(hdr, "")
                        if val:
                            cdn_found.append(f"{hdr}: {val[:60]}")

                    # Raw evidence
                    srv = resp.headers.get("Server","")
                    if srv:
                        raw_evidences.append(f"Server: {srv}")
                    powered = resp.headers.get("X-Powered-By","")
                    if powered:
                        raw_evidences.append(f"X-Powered-By: {powered}")
                    via = resp.headers.get("Via","")
                    if via:
                        raw_evidences.append(f"Via: {via}")

                except requests.exceptions.ConnectionError:
                    pass
                except Exception:
                    pass

        # ── Display WAF Results ───────────────────────────────────────────────
        if all_scores:
            # Sort by score descending
            sorted_wafs = sorted(all_scores.items(), key=lambda x: x[1]["score"], reverse=True)
            best_waf, best_info = sorted_wafs[0]

            # Require at least 2 matching checks for a confident detection
            if best_info["score"] >= 2:
                result["waf_detected"]   = True
                result["waf_name"]       = best_waf
                result["waf_confidence"] = best_info["confidence"]
            elif best_info["score"] == 1:
                result["waf_detected"]   = True
                result["waf_name"]       = best_waf
                result["waf_confidence"] = "LOW"

            result["waf_matches"] = [
                {
                    "name":       waf,
                    "score":      info["score"],
                    "max":        info["max"],
                    "confidence": info["confidence"],
                    "matches":    info["matches"][:5],
                }
                for waf, info in sorted_wafs[:5]
            ]

            print(C["LABEL"] + f"\n  {'WAF / CDN':<30}{'SCORE':<10}{'CONFIDENCE':<14}{'MATCHED INDICATORS'}")
            divider()
            for waf, info in sorted_wafs[:8]:
                pct   = info["score"] / info["max"] * 100 if info["max"] else 0
                conf  = info["confidence"]
                c_col = C["ERROR"] if conf=="HIGH" else C["WARNING"] if conf=="MEDIUM" else C["DIM"]
                bar   = "█" * info["score"] + "░" * (info["max"] - info["score"])
                score_str = f"{info['score']}/{info['max']} {bar[:10]}"
                match_str = ", ".join(info["matches"][:3])
                print(c_col + f"  {waf:<30}" + C["VALUE"] + f"{score_str:<22}" +
                      c_col + f"{conf:<14}" + C["DIM"] + match_str[:35])

        else:
            print(C["SUCCESS"] + "  ✔  No WAF signatures matched across all probes")

        # ── CDN Detection ─────────────────────────────────────────────────────
        print(C["ACCENT"] + "\n  ── CDN / Proxy Detection ──")
        if cdn_found:
            result["cdn_detected"] = True
            seen = list(dict.fromkeys(cdn_found))[:8]
            for ev in seen:
                result["cdn_evidence"].append(ev)
                print(C["ACCENT"] + f"  ●  {ev}")
        else:
            print(C["SUCCESS"] + "  ✔  No CDN headers detected")

        # ── Raw Evidence ──────────────────────────────────────────────────────
        for ev in list(dict.fromkeys(raw_evidences))[:5]:
            result["waf_evidence"].append(ev)

        # ── Final Verdict ─────────────────────────────────────────────────────
        print(C["ACCENT"] + "\n  ── Final Verdict ──\n")

        # Firewall verdict
        if result["firewall_detected"]:
            fw_type = result.get("firewall_type") or "unknown"
            conf    = result.get("firewall_confidence","?")
            print(C["ERROR"]   + f"  ⚠  FIREWALL     : DETECTED  [{fw_type.upper()}]  Confidence: {conf}")
        else:
            print(C["SUCCESS"] + f"  ✔  FIREWALL     : NOT DETECTED on scanned ports")

        # WAF verdict
        if result["waf_detected"]:
            conf = result.get("waf_confidence","?")
            col  = C["ERROR"] if conf=="HIGH" else C["WARNING"]
            print(col         + f"  ⚠  WAF          : {result['waf_name']}  Confidence: {conf}")
        else:
            print(C["SUCCESS"] + f"  ✔  WAF          : NOT DETECTED")

        # CDN verdict
        if result["cdn_detected"]:
            print(C["ACCENT"]  + f"  ●  CDN / PROXY  : DETECTED")
        else:
            print(C["SUCCESS"] + f"  ✔  CDN / PROXY  : NOT DETECTED")

        # All firewall evidence summary
        if result["firewall_evidence"]:
            print(C["DIM"] + "\n  Firewall evidence:")
            for ev in result["firewall_evidence"]:
                print(C["DIM"] + f"    · {ev}")

        return result

    # ─── SUBDOMAIN ENUMERATION ────────────────────────────────────────────────

    def subdomain_enum(self) -> dict:
        section("SUBDOMAIN ENUMERATION")
        found = {}

        if not self.hostname:
            status("warn", "No hostname — skipping")
            return found

        # Strip any subdomain to get base domain
        parts = self.hostname.split(".")
        base  = ".".join(parts[-2:]) if len(parts) >= 2 else self.hostname

        print(C["INFO"] + f"  Base domain: {base}")
        print(C["INFO"] + f"  Testing {len(COMMON_SUBDOMAINS)} common subdomains...\n")

        def check_sub(sub):
            fqdn = f"{sub}.{base}"
            try:
                ip = socket.gethostbyname(fqdn)
                return fqdn, ip
            except Exception:
                return None, None

        print(C["LABEL"] + f"  {'SUBDOMAIN':<40}{'IP ADDRESS'}")
        divider()

        with ThreadPoolExecutor(max_workers=50) as ex:
            futures = {ex.submit(check_sub, s): s for s in COMMON_SUBDOMAINS}
            for f in as_completed(futures):
                fqdn, ip = f.result()
                if fqdn and ip:
                    found[fqdn] = ip
                    print(C["SUCCESS"] + f"  {fqdn:<40}" + C["VALUE"] + ip)

        if not found:
            status("warn", "No subdomains discovered")
        else:
            print(C["INFO"] + f"\n  Found: {C['SUCCESS']}{len(found)} subdomains")

        return found

    # ─── CVE LOOKUP ───────────────────────────────────────────────────────────

    def cve_lookup(self, services: dict) -> dict:
        section("CVE VULNERABILITY LOOKUP")
        vulns = {}

        if not services:
            status("warn", "No services detected — skipping CVE lookup")
            return vulns

        print(C["INFO"] + "  Querying NIST NVD for known vulnerabilities...\n")

        for port, svc in services.items():
            product = svc.get("product", "").strip()
            version = svc.get("version", "").strip()
            if not product:
                continue

            query = f"{product} {version}".strip()
            print(C["ACCENT"] + f"\n  → {query} (port {port})")
            try:
                resp = requests.get(
                    "https://services.nvd.nist.gov/rest/json/cves/2.0",
                    params={"keywordSearch": query, "resultsPerPage": 5},
                    timeout=8,
                    headers={"User-Agent": "NetProbe/2.0"}
                )
                if resp.status_code == 200:
                    data  = resp.json()
                    items = data.get("vulnerabilities", [])
                    if items:
                        vulns[str(port)] = []
                        for item in items:
                            cve  = item.get("cve", {})
                            cid  = cve.get("id", "N/A")
                            desc = cve.get("descriptions", [{}])[0].get("value","N/A")[:120]
                            metrics = cve.get("metrics", {})
                            score = "N/A"
                            severity = "N/A"
                            for key in ["cvssMetricV31","cvssMetricV30","cvssMetricV2"]:
                                if key in metrics and metrics[key]:
                                    score    = metrics[key][0].get("cvssData",{}).get("baseScore","N/A")
                                    severity = metrics[key][0].get("cvssData",{}).get("baseSeverity","N/A")
                                    break
                            vulns[str(port)].append({"id": cid, "score": score,
                                                     "severity": severity, "desc": desc})
                            sev_color = (C["ERROR"]   if str(severity).upper() in ["CRITICAL","HIGH"] else
                                        C["WARNING"] if str(severity).upper() == "MEDIUM" else C["DIM"])
                            print(sev_color + f"  [{cid}] Score:{score} ({severity})")
                            print(C["DIM"]  + f"  {desc}\n")
                    else:
                        status("ok", f"No known CVEs found for {query}")
                else:
                    status("warn", f"NVD API returned {resp.status_code}")
            except Exception as e:
                status("error", f"CVE lookup failed for {query}: {e}")

            time.sleep(0.5)  # Rate limiting

        return vulns

    # ─── HELPERS ──────────────────────────────────────────────────────────────

    def _get_service(self, port: int, proto: str = "tcp") -> str:
        if port in PORT_SERVICES:
            return PORT_SERVICES[port]
        try:
            return socket.getservbyport(port, proto)
        except Exception:
            return "Unknown"

    def _grab_banner(self, port: int, timeout: float = 3.0) -> str:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(timeout)
                s.connect((self.ip, port))
                if port in [80, 8080, 8000]:
                    s.send(b"HEAD / HTTP/1.0\r\nHost: target\r\n\r\n")
                elif port in [443, 8443]:
                    return "SSL/TLS"
                else:
                    s.send(b"\r\n")
                data = s.recv(1024).decode("utf-8", errors="replace").strip()
                for line in data.splitlines():
                    line = line.strip()
                    if line:
                        return line[:100]
        except Exception:
            pass
        return ""
