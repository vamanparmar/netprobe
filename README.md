# ⬡ NetProbe — Professional Network Scanner v3.0

> A powerful, modular Python network scanner for security reconnaissance, infrastructure analysis, and penetration testing.

![Python](https://img.shields.io/badge/Python-3.8%2B-blue?style=flat-square&logo=python)
![Version](https://img.shields.io/badge/Version-3.0-brightgreen?style=flat-square)
![License](https://img.shields.io/badge/License-MIT-green?style=flat-square)
![Platform](https://img.shields.io/badge/Platform-Windows%20%7C%20Linux%20%7C%20macOS-lightgrey?style=flat-square)

---

## ✨ Features

| Module | Description |
|---|---|
| 🏓 **Ping Test** | ICMP ping with RTT stats, packet loss %, TTL-based OS hinting, latency quality |
| 🌐 **Host Discovery** | Reverse DNS, IP geolocation (country/city/ISP/ASN/timezone), OS fingerprinting |
| 🔤 **DNS Lookup** | A, AAAA, MX, NS, TXT, CNAME, SOA record enumeration |
| 🗺️ **Traceroute** | Full hop-by-hop network path with hostnames and RTT |
| 🔌 **TCP Port Scan** | High-speed parallel scan with banner grabbing |
| 📡 **UDP Port Scan** | Common UDP services detection (DNS, NTP, SNMP, DHCP…) |
| 🌍 **HTTP Analysis** | Headers, security audit (HSTS/CSP/XFO/XSS), cookies, redirects |
| 🔐 **SSL Inspector** | Certificate validity, expiry countdown, cipher suite, SANs |
| 🔎 **Service Detection** | nmap -sV version fingerprinting on all open ports |
| 🛡️ **Firewall & WAF** | Stateful firewall + WAF fingerprinting (Cloudflare, Akamai, AWS, etc.) |
| 🔍 **Subdomain Enum** | 50+ common subdomains brute-forced in parallel |
| ⚠️ **CVE Lookup** | NIST NVD API integration — match services to real CVEs |
| 🔍 **WHOIS Lookup** ⭐ NEW | Domain registrar, creation/expiry dates, age, nameservers, IP RDAP |
| 🤖 **Tech Stack Detection** ⭐ NEW | 60+ signatures: CMS, frameworks, CDN, analytics, JS libs, hosting |
| 🕵️ **Stealth Mode** ⭐ NEW | 5 timing levels T1–T5: Paranoid → Insane with UA rotation + delays |
| 📊 **Reports** | Dark-themed HTML, JSON, CSV auto-saved to `reports/` folder |
| 🖥️ **CLI + Interactive** | Full argparse CLI flags and guided interactive menu |
| 🎯 **Multi-Target** | Scan a list of IPs/hosts from a `.txt` file |

---

## 🆕 What's New in v3.0

### 1. 🔍 WHOIS Lookup
- Raw socket WHOIS queries (no external API needed)
- Domain: registrar, created/updated/expires dates, domain age, days-until-expiry alert
- Registrant info (name, org, country, email — when not GDPR-redacted)
- Nameservers and DNSSEC status
- IP Network: RDAP lookup via ARIN — CIDR block, org, country, abuse contact
- Auto-redirects to TLD-specific WHOIS servers (50+ TLDs mapped)

### 2. 🤖 Technology Stack Detection
- 60+ technology signatures across 18 categories
- Detects: Apache/Nginx/IIS, WordPress/Drupal/Joomla/Magento/Shopify
- Detects: PHP/ASP.NET/Django/Laravel/Rails/Express/Next.js/Nuxt.js
- Detects: React/Vue/Angular/jQuery/Bootstrap/Tailwind
- Detects: Cloudflare/AWS/Fastly/Akamai/Netlify/Vercel/Heroku
- Detects: Google Analytics/GTM/Facebook Pixel/Hotjar/HubSpot
- Flags `.env` exposure as a critical security risk
- Checks robots.txt, sitemap.xml, and common admin paths

### 3. 🕵️ Stealth Mode (5 Timing Levels)
| Level | Name | Threads | Delay | Use Case |
|---|---|---|---|---|
| T1 | Paranoid 🕵️ | 1 | 3–10s | Max stealth, evades IDS/IPS |
| T2 | Sneaky 🐢 | 5 | 0.5–2.5s | Low profile, randomized |
| T3 | Polite 🚶 | 20 | 0.1–0.5s | Balanced, target-friendly |
| T4 | Aggressive 🚀 | 100 | None | Fast (default) |
| T5 | Insane 💥 | 200 | None | Maximum speed |

Additional stealth features:
- **Port order randomization** for T1–T3 (harder to detect in logs)
- **User-Agent rotation** (10 real browser UAs) for T1–T3
- **Per-request delays** with jitter for T1–T2

---

## 📦 Installation

### Prerequisites
- Python 3.8+
- [nmap](https://nmap.org/download.html) installed on your system *(optional but recommended)*

### Install

```bash
# Clone the repo
git clone https://github.com/yourusername/netprobe.git
cd netprobe

# Install Python dependencies
pip install -r requirements.txt
```

---

## 🚀 Usage

### Interactive Mode
```bash
python netprobe.py
```

### CLI Mode
```bash
# Normal scan (default T4)
python netprobe.py -t scanme.nmap.org

# Stealth scan — Paranoid mode, HTML report only
python netprobe.py -t 192.168.1.1 -T 1 --output html

# Fast full scan — Insane mode, skip CVE lookup
python netprobe.py -t example.com -T 5 -p 3 --no-vuln

# Custom ports
python netprobe.py -t target.com --ports 22,80,443,8080,3306

# Multi-target file
python netprobe.py -f targets.txt -T 2 --output all

# Skip specific modules for speed
python netprobe.py -t target.com --no-udp --no-whois --no-tech
```

### All CLI Flags
```
  -t, --target      Target IP, hostname, or URL
  -f, --file        File with list of targets (one per line)
  -p, --depth       Port scan depth: 1=Quick 2=Normal 3=Full(1-1024) 4=Custom
  -T, --timing      Stealth level: 1=Paranoid 2=Sneaky 3=Polite 4=Aggressive 5=Insane
  --ports           Custom ports: 22,80,443 or 1-1000
  --output          Report format: json | html | csv | all (default: all)
  --no-udp          Skip UDP scan
  --no-vuln         Skip CVE lookup
  --no-whois        Skip WHOIS lookup
  --no-tech         Skip tech stack detection
  --version         Show version
```

---

## 📁 Project Structure

```
netprobe/
├── netprobe.py                  ← Main entry point (RUN THIS)
├── requirements.txt
├── targets.txt                  ← Multi-target example file
├── LICENSE
├── README.md
├── .gitignore
│
├── core/
│   ├── scanner.py               ← All scan modules (TCP/UDP/HTTP/SSL/etc.)
│   ├── reporter.py              ← HTML / JSON / CSV report generator
│   ├── constants.py             ← Port maps, WAF signatures, subdomains
│   ├── whois_lookup.py          ← WHOIS + IP RDAP lookup      ⭐ NEW
│   ├── tech_detect.py           ← 60+ tech stack signatures   ⭐ NEW
│   ├── stealth.py               ← Timing profiles T1–T5       ⭐ NEW
│   └── dependency_manager.py    ← Auto-installs pip packages
│
├── utils/
│   ├── display.py               ← Terminal colors, banner, summary
│   └── resolver.py              ← Target hostname/IP resolution
│
└── reports/                     ← Auto-created scan output folder
    ├── netprobe_x.x.x.x_TIMESTAMP.html
    ├── netprobe_x.x.x.x_TIMESTAMP.json
    └── netprobe_x.x.x.x_TIMESTAMP.csv
```

---

## 📊 Report Output

After every scan NetProbe auto-saves to `reports/`:

| Format | Contents |
|---|---|
| **HTML** | Full dark-themed report with all sections including WHOIS, tech stack, stealth level |
| **JSON** | Complete structured scan data for scripting/integration |
| **CSV** | Port/service spreadsheet for quick analysis |

---

## ⚡ Tips

| Tip | Detail |
|---|---|
| **Run as Admin/Root** | Needed for OS fingerprinting, Scapy probes, raw sockets |
| **Install nmap** | Enables service version detection and OS fingerprinting |
| **Legal test target** | `scanme.nmap.org` — provided by nmap team for safe practice |
| **Stealth recon** | Use `-T 1` or `-T 2` to avoid triggering IDS/IPS alerts |
| **Fast CI/CD check** | Use `-T 5 --no-vuln --no-whois` for rapid port checks |

---

## ⚠️ Legal Disclaimer

> **Only scan systems you own or have explicit written permission to test.**  
> Unauthorized network scanning may be illegal in your jurisdiction.  
> The authors assume no liability for misuse of this tool.

---

## 🤝 Contributing

Pull requests are welcome! Please open an issue first to discuss major changes.

---

## 📄 License

[MIT](LICENSE) © 2025 NetProbe
