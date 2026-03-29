<div align="center">

```
███╗   ██╗███████╗████████╗██████╗ ██████╗  ██████╗ ██████╗ 
████╗  ██║██╔════╝╚══██╔══╝██╔══██╗██╔══██╗██╔═══██╗██╔══██╗
██╔██╗ ██║█████╗     ██║   ██████╔╝██████╔╝██║   ██║██████╔╝
██║╚██╗██║██╔══╝     ██║   ██╔═══╝ ██╔══██╗██║   ██║██╔══██╗
██║ ╚████║███████╗   ██║   ██║     ██║  ██║╚██████╔╝██████╔╝
╚═╝  ╚═══╝╚══════╝   ╚═╝   ╚═╝     ╚═╝  ╚═╝ ╚═════╝ ╚═════╝ 
```

### 🔍 Professional Network Reconnaissance & Security Scanner

<br/>

[![Python](https://img.shields.io/badge/Python-3.8%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://python.org)
[![Version](https://img.shields.io/badge/Version-3.0-00D26A?style=for-the-badge&logo=github&logoColor=white)](https://github.com/yourusername/netprobe/releases)
[![License](https://img.shields.io/badge/License-MIT-F7B731?style=for-the-badge)](LICENSE)
[![Platform](https://img.shields.io/badge/Platform-Windows%20%7C%20Linux%20%7C%20macOS-9B59B6?style=for-the-badge&logo=linux&logoColor=white)](https://github.com/yourusername/netprobe)
[![Stars](https://img.shields.io/github/stars/yourusername/netprobe?style=for-the-badge&logo=github&color=FF6B6B)](https://github.com/yourusername/netprobe/stargazers)

<br/>

**NetProbe** is a powerful, all-in-one Python network scanner built for security professionals,  
penetration testers, and developers who need accurate, deep network intelligence — fast.

<br/>

[🚀 Quick Start](#-quick-start) · [📖 Features](#-features) · [🖥️ Usage](#️-usage) · [📊 Reports](#-reports) · [🤝 Contribute](#-contributing)

---

</div>

<br/>

## ⚡ What Makes NetProbe Different?

<table>
<tr>
<td width="50%">

### 🎯 Deep Accuracy
- **4-method firewall engine** — Port analysis + ACK scan + raw packet probes + WAF scoring
- **21 WAF signatures** with confidence scoring, not just string matching
- **Scored detection** — every WAF ranked by matched indicators

</td>
<td width="50%">

### 🕵️ Built-in Stealth
- **5 timing levels** from Paranoid (T1) to Insane (T5)
- **Port order randomization** to evade pattern detection
- **User-Agent rotation** across 10 real browser fingerprints

</td>
</tr>
<tr>
<td>

### 🔬 Full Recon Stack
- WHOIS + IP RDAP, DNS (7 record types), Traceroute
- SSL/TLS certificate inspector with expiry alerts
- CVE lookup via NIST NVD API

</td>
<td>

### 📊 Beautiful Reports
- **Dark-themed HTML** report with every scan module
- **JSON** for automation and scripting
- **CSV** for spreadsheet analysis

</td>
</tr>
</table>

<br/>

---

## 📖 Features

<details open>
<summary><b>🔌 Network Scanning</b></summary>
<br/>

| Module | Details |
|--------|---------|
| 🏓 **Ping Test** | ICMP ping with min/avg/max RTT, packet loss %, jitter, TTL-based OS hinting, latency quality rating |
| 🔌 **TCP Port Scan** | Parallel scan up to 200 threads, banner grabbing, OPEN / CLOSED / FILTERED state detection |
| 📡 **UDP Port Scan** | Common UDP services — DNS (53), NTP (123), SNMP (161), DHCP (67/68), TFTP (69) and more |
| 🗺️ **Traceroute** | Full network path tracing with hop-by-hop RTT, hostnames, and timeout detection |

</details>

<details open>
<summary><b>🛡️ Firewall & WAF Detection (4-Method Engine)</b></summary>
<br/>

> The most thorough open-source firewall detection available in a Python tool.

**Method 1 — Port State Analysis**
- Calculates filtered port percentage across all scanned ports
- Assigns confidence level: LOW / MEDIUM / HIGH

**Method 2 — Nmap ACK Scan**
- Distinguishes **stateful** vs **stateless** firewalls
- Probes open ports + decoy closed ports with ACK packets
- `FILTERED` ACK response = stateful firewall confirmed

**Method 3 — Raw Packet Probes (Scapy)**
- Sends SYN, ACK, FIN, NULL, XMAS probes to closed ports
- Counts drops vs RST responses to confirm firewall type
- Detects ICMP "admin prohibited" = hardware firewall

**Method 4 — WAF Detection (21 Signatures, Scored)**

| WAF | WAF | WAF |
|-----|-----|-----|
| ☁️ Cloudflare | 🛡️ AWS WAF / CloudFront | 🔒 Akamai |
| 🏢 Imperva / Incapsula | ⚙️ F5 BIG-IP ASM | 🧱 Sucuri |
| 🔥 Barracuda | 🔧 ModSecurity | 🏰 Fortinet FortiWeb |
| 🌐 Palo Alto PAN-OS | 📝 Wordfence | ⚡ Fastly |
| 🎯 Varnish Cache | 🔑 Nginx + naxsi | 🛡️ Reblaze |
| 🌏 Alibaba Cloud Shield | 🚀 Huawei Cloud WAF | 📦 StackPath |
| 🔗 Edgio / Limelight | 🛡️ DDoS-Guard | 📡 Radware AppWall |

Each WAF is scored across multiple typed checks (header keys, header values, cookies, body patterns, status codes) — not just a simple string search.

</details>

<details>
<summary><b>🌐 Host Intelligence</b></summary>
<br/>

| Module | Details |
|--------|---------|
| 🌐 **Host Discovery** | Reverse DNS, IP geolocation (country/city/ISP/AS/timezone/coordinates), OS fingerprinting |
| 🔤 **DNS Lookup** | A, AAAA, MX, NS, TXT, CNAME, SOA records via dnspython |
| 🔍 **WHOIS Lookup** | Domain registrar, creation/expiry/update dates, domain age, days-until-expiry alert, registrant info, nameservers, DNSSEC, IP RDAP via ARIN |
| 🔍 **Subdomain Enum** | 50+ common subdomains tested in parallel |

</details>

<details>
<summary><b>🌍 Web Analysis</b></summary>
<br/>

| Module | Details |
|--------|---------|
| 🌍 **HTTP Analysis** | Full header dump, 9-point security header audit (HSTS/CSP/XFO/XCO/COOP/CORP), cookie flag analysis, redirect chain |
| 🔐 **SSL Inspector** | Certificate validity, expiry countdown, cipher suite, TLS version, SANs, issuer, serial number |
| 🤖 **Tech Stack Detection** | 60+ signatures across 18 categories — CMS, frameworks, CDNs, analytics, JS libraries, hosting platforms |
| 🔎 **Service Detection** | nmap `-sV` version fingerprinting on all open ports with CPE identification |

</details>

<details>
<summary><b>⚠️ Vulnerability Analysis</b></summary>
<br/>

| Module | Details |
|--------|---------|
| ⚠️ **CVE Lookup** | NIST NVD API v2.0 — matched against detected service versions with CVSS scores and severity |

</details>

<details>
<summary><b>🕵️ Stealth Mode</b></summary>
<br/>

| Level | Name | Threads | Delay | Port Order | User-Agent | Best For |
|-------|------|---------|-------|-----------|-----------|---------|
| `T1` | 🕵️ Paranoid | 1 | 3–10s random | Randomized | Rotated | Evading IDS/IPS |
| `T2` | 🐢 Sneaky | 5 | 0.5–2.5s random | Randomized | Rotated | Low-profile recon |
| `T3` | 🚶 Polite | 20 | 0.1–0.5s | Randomized | Rotated | Balanced scanning |
| `T4` | 🚀 Aggressive | 100 | None | Sequential | Fixed | Default fast scan |
| `T5` | 💥 Insane | 200 | None | Sequential | Fixed | Maximum speed |

</details>

<br/>

---

## 🚀 Quick Start

### Prerequisites

```
Python 3.8+
nmap (optional, for OS detection & service versions)
```

### Installation

```bash
# Clone the repository
git clone https://github.com/yourusername/netprobe.git
cd netprobe

# Install dependencies (auto-installs on first run too)
pip install -r requirements.txt
```

### Run It

```bash
python netprobe.py
```

That's it. Dependencies install automatically on first run.

<br/>

---

## 🖥️ Usage

### Interactive Mode *(Recommended for beginners)*
```bash
python netprobe.py
```
Guided menu — enter target, choose depth, timing, and output format.

<br/>

### CLI Mode

```bash
# Standard scan
python netprobe.py -t scanme.nmap.org

# Stealth scan — Paranoid mode
python netprobe.py -t 192.168.1.1 -T 1

# Full port scan (1-1024) + HTML report only
python netprobe.py -t example.com -p 3 --output html

# Maximum speed — skip slow modules
python netprobe.py -t target.com -T 5 --no-udp --no-vuln --no-whois

# Custom ports
python netprobe.py -t target.com --ports 22,80,443,3306,5432,6379,27017

# Scan multiple targets from file
python netprobe.py -f targets.txt -T 2 --output all
```

<br/>

### All CLI Flags

```
╔══════════════════════════════════════════════════════════════════╗
║                    NetProbe v3.0  — CLI Reference                ║
╚══════════════════════════════════════════════════════════════════╝

  TARGET
  -t, --target      IP address, hostname, or full URL
  -f, --file        Path to file with targets (one per line, # = comment)

  SCAN CONTROL
  -p, --depth       1 = Quick (top 50)   2 = Normal   3 = Full (1-1024)   4 = Custom
  --ports           Custom port list: 22,80,443  or range: 1-1000

  STEALTH / TIMING
  -T, --timing      1=Paranoid  2=Sneaky  3=Polite  4=Aggressive  5=Insane

  OUTPUT
  --output          json | html | csv | all     (default: all)

  SKIP MODULES
  --no-udp          Skip UDP scan
  --no-vuln         Skip CVE / NVD lookup
  --no-whois        Skip WHOIS lookup
  --no-tech         Skip tech stack detection

  INFO
  --version         Show version and exit
```

<br/>

---

## 📊 Reports

Every scan auto-saves 3 report formats to the `reports/` folder:

```
reports/
└── netprobe_93.184.216.34_2025-01-15_14-30-22.html   ← Open in browser
└── netprobe_93.184.216.34_2025-01-15_14-30-22.json   ← For scripting
└── netprobe_93.184.216.34_2025-01-15_14-30-22.csv    ← For spreadsheets
```

### HTML Report Includes
- 📊 Executive summary dashboard with stat cards
- 🏓 Ping RTT bar chart
- 🔌 TCP/UDP port tables with service versions and CVE counts
- 🌐 Host info + geolocation
- 🔤 DNS records
- 🌍 HTTP security header audit (pass/fail per header)
- 🔐 SSL certificate details
- 🛡️ Firewall verdict + WAF score chart + packet probe table
- 🔍 WHOIS domain & IP info
- 🤖 Technology stack detection with category badges
- 🔍 Subdomain enumeration results
- 🗺️ Traceroute hop table
- ⚠️ CVE findings with CVSS scores
- 🕵️ Scan timing/stealth profile used

<br/>

---

## 📁 Project Structure

```
netprobe/
│
├── 📄 netprobe.py               ← Entry point — run this
├── 📄 requirements.txt          ← pip dependencies
├── 📄 targets.txt               ← Example multi-target file
├── 📄 LICENSE
├── 📄 README.md
├── 📄 .gitignore
│
├── 📂 core/
│   ├── 🔬 scanner.py            ← All 12 scan modules
│   ├── 📊 reporter.py           ← HTML / JSON / CSV generator
│   ├── 📋 constants.py          ← Port maps, 21 WAF signatures, CDN headers
│   ├── 🔍 whois_lookup.py       ← WHOIS raw socket + IP RDAP
│   ├── 🤖 tech_detect.py        ← 60+ technology fingerprints
│   ├── 🕵️ stealth.py            ← T1–T5 timing profiles + UA rotation
│   └── ⚙️  dependency_manager.py ← Auto pip install on first run
│
├── 📂 utils/
│   ├── 🎨 display.py            ← Terminal colors, banner, summary printer
│   └── 🌐 resolver.py           ← Target → IP resolution
│
└── 📂 reports/                  ← Auto-created. All scan outputs saved here.
```

<br/>

---

## 🧪 Tested Against

```
scanme.nmap.org     — nmap's official test target (safe & legal to scan)
192.168.x.x         — local network devices
localhost           — your own machine
```

> ⚠️ **Always get written permission before scanning any system you don't own.**

<br/>

---

## ⚡ Pro Tips

```bash
# Best for stealthy recon — mimics a regular browser
python netprobe.py -t target.com -T 1 --no-vuln

# Best for quick asset discovery on your own network
python netprobe.py -t 192.168.1.1 -T 5 --no-udp --no-whois --no-tech

# Best for full professional pentest report
sudo python netprobe.py -t target.com -T 3 -p 3 --output all

# Best for CI/CD pipeline port check
python netprobe.py -t myapp.com --ports 80,443,8080 -T 5 --output json
```

| 💡 Tip | Details |
|--------|---------|
| **Run as root/admin** | Unlocks Scapy raw probes, OS detection, UDP accuracy |
| **Install nmap** | Enables `-sV` service detection + OS fingerprinting |
| **Use T1 for stealth** | Randomizes everything, 1 thread, 10s delays — very hard to detect |
| **Use T5 for speed** | 200 threads, no delays — scan 1000 ports in seconds |
| **Legal practice target** | `scanme.nmap.org` — officially provided by nmap |

<br/>

---

## 📦 Dependencies

| Package | Purpose |
|---------|---------|
| `requests` | HTTP analysis, geolocation, CVE API, WHOIS fallback |
| `colorama` | Cross-platform terminal colors |
| `python-nmap` | OS detection, service version scanning, ACK scan |
| `tqdm` | Live progress bar during port scans |
| `dnspython` | Full DNS record enumeration |
| `scapy` | Raw packet probes for advanced firewall detection |
| `urllib3` | HTTP connection management |

All dependencies install automatically on first run via `dependency_manager.py`.

<br/>

---

## 🗺️ Roadmap

- [ ] 📧 Email security audit (SPF / DKIM / DMARC)
- [ ] 🌐 ARP scan for full LAN host discovery
- [ ] 📱 MAC address resolution on local networks  
- [ ] 🔔 Desktop notification on scan completion
- [ ] 🐳 Docker container support
- [ ] 📈 Scan history comparison (diff between two scans)
- [ ] 🖱️ Interactive arrow-key menu (curses/rich)

<br/>

---

## 🤝 Contributing

Contributions are welcome and appreciated!

```bash
# 1. Fork the repo
# 2. Create your feature branch
git checkout -b feature/amazing-feature

# 3. Commit your changes
git commit -m "Add amazing feature"

# 4. Push to your fork
git push origin feature/amazing-feature

# 5. Open a Pull Request
```

Please open an **issue** first for major changes so we can discuss the direction.

<br/>

---

## ⚠️ Legal Disclaimer

```
This tool is provided for educational and authorized security testing purposes only.

Only scan systems you own or have EXPLICIT WRITTEN PERMISSION to test.
Unauthorized port scanning or network reconnaissance may be illegal
in your country or jurisdiction.

The authors and contributors assume NO liability for any misuse,
damage, or legal consequences arising from the use of this tool.

USE RESPONSIBLY.
```

<br/>

---

## 📄 License

```
MIT License — Copyright (c) 2025 NetProbe

Permission is hereby granted, free of charge, to any person obtaining
a copy of this software to use, copy, modify, merge, and distribute,
subject to the conditions in the LICENSE file.
```

See [LICENSE](LICENSE) for full details.

<br/>

---

<div align="center">

**Made with 🔥 by a security enthusiast**

*If NetProbe helped you — drop a ⭐ on GitHub. It means a lot!*

<br/>

[![GitHub stars](https://img.shields.io/github/stars/yourusername/netprobe?style=social)](https://github.com/yourusername/netprobe)
[![GitHub forks](https://img.shields.io/github/forks/yourusername/netprobe?style=social)](https://github.com/yourusername/netprobe/fork)

</div>
