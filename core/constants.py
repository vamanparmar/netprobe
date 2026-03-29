# ─── NetProbe Constants ───────────────────────────────────────────────────────

PORT_SERVICES = {
    20: "FTP-Data", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP",
    53: "DNS", 67: "DHCP-Server", 68: "DHCP-Client", 69: "TFTP",
    80: "HTTP", 88: "Kerberos", 110: "POP3", 111: "RPC", 119: "NNTP",
    123: "NTP", 135: "MS-RPC", 137: "NetBIOS-NS", 138: "NetBIOS-DGM",
    139: "NetBIOS-SSN", 143: "IMAP", 161: "SNMP", 162: "SNMP-Trap",
    179: "BGP", 194: "IRC", 389: "LDAP", 443: "HTTPS", 445: "SMB",
    465: "SMTPS", 500: "IKE/IPSec", 514: "Syslog", 515: "LPD/LPR",
    587: "SMTP-Submission", 593: "HTTP-RPC", 631: "IPP/CUPS",
    636: "LDAPS", 873: "rsync", 902: "VMware", 993: "IMAPS",
    995: "POP3S", 1080: "SOCKS", 1194: "OpenVPN", 1433: "MSSQL",
    1521: "Oracle-DB", 1723: "PPTP", 2049: "NFS", 2181: "Zookeeper",
    2375: "Docker", 2376: "Docker-TLS", 3000: "Node/Grafana",
    3306: "MySQL", 3389: "RDP", 3690: "SVN", 4444: "Metasploit",
    5000: "Flask/UPnP", 5432: "PostgreSQL", 5672: "RabbitMQ",
    5900: "VNC", 5985: "WinRM-HTTP", 5986: "WinRM-HTTPS",
    6379: "Redis", 6443: "Kubernetes-API", 7001: "WebLogic",
    8000: "HTTP-Alt", 8080: "HTTP-Proxy", 8443: "HTTPS-Alt",
    8888: "Jupyter", 9000: "PHP-FPM", 9200: "Elasticsearch",
    9300: "Elasticsearch-Cluster", 11211: "Memcached",
    27017: "MongoDB", 27018: "MongoDB-Shard",
    50000: "SAP", 50070: "Hadoop-NameNode",
}

COMMON_TCP_PORTS = [
    21, 22, 23, 25, 53, 80, 88, 110, 111, 123, 135, 137,
    139, 143, 161, 389, 443, 445, 465, 500, 514, 587, 631, 636,
    873, 993, 995, 1080, 1194, 1433, 1521, 1723, 2049, 2375,
    2376, 3000, 3306, 3389, 3690, 4444, 5000, 5432, 5672, 5900,
    5985, 5986, 6379, 6443, 7001, 8000, 8080, 8443, 8888, 9000,
    9200, 9300, 11211, 27017, 27018, 50000, 50070,
]

COMMON_UDP_PORTS = [
    53, 67, 68, 69, 123, 137, 138, 161, 162, 500, 514, 1194, 4500, 5353,
]

HTTP_PORTS  = [80, 8080, 8000, 8888, 443, 8443, 3000, 5000]
HTTPS_PORTS = [443, 8443]
BANNER_PORTS = [21, 22, 23, 25, 80, 110, 143, 443, 3306, 5432, 6379, 27017]

COMMON_SUBDOMAINS = [
    "www", "mail", "ftp", "smtp", "pop", "imap", "webmail", "admin",
    "portal", "api", "dev", "staging", "test", "qa", "cdn", "static",
    "assets", "blog", "shop", "store", "app", "mobile", "m", "vpn",
    "remote", "git", "gitlab", "jenkins", "jira", "confluence", "wiki",
    "docs", "support", "help", "status", "monitor", "dashboard", "panel",
    "login", "auth", "sso", "id", "ns1", "ns2", "mx", "mx1", "mx2",
]

# ─── WAF Detection Signatures ────────────────────────────────────────────────
# Each entry: list of (source, pattern) where source is:
#   "header_key"   → header name must exist
#   "header_val"   → header value contains pattern
#   "cookie"       → cookie name contains pattern
#   "body"         → response body contains pattern
#   "status_code"  → HTTP status code matches (int)
#   "server"       → Server header contains pattern

WAF_SIGNATURES = {
    "Cloudflare": {
        "confidence": "HIGH",
        "checks": [
            ("header_key",  "cf-ray"),
            ("header_key",  "cf-cache-status"),
            ("header_key",  "cf-request-id"),
            ("header_val",  "server", "cloudflare"),
            ("cookie",      "cf_clearance"),
            ("cookie",      "__cf_bm"),
            ("cookie",      "__cfduid"),
            ("body",        "Attention Required! | Cloudflare"),
            ("body",        "cdn-cgi/challenge-platform"),
            ("body",        "Ray ID:"),
        ]
    },
    "AWS WAF / CloudFront": {
        "confidence": "HIGH",
        "checks": [
            ("header_key",  "x-amz-cf-id"),
            ("header_key",  "x-amz-cf-pop"),
            ("header_val",  "via", "cloudfront"),
            ("header_val",  "server", "awselb"),
            ("header_val",  "server", "amazons3"),
            ("body",        "Request blocked by AWS WAF"),
            ("body",        "x-amzn-requestid"),
        ]
    },
    "Akamai": {
        "confidence": "HIGH",
        "checks": [
            ("header_key",  "x-akamai-transformed"),
            ("header_key",  "x-check-cacheable"),
            ("header_key",  "akamai-origin-hop"),
            ("header_val",  "server", "akamaiGHost"),
            ("header_val",  "server", "akamai"),
            ("body",        "Access Denied | Akamai"),
            ("body",        "Reference #"),
        ]
    },
    "Imperva / Incapsula": {
        "confidence": "HIGH",
        "checks": [
            ("header_key",  "x-iinfo"),
            ("header_key",  "x-cdn"),
            ("cookie",      "incap_ses"),
            ("cookie",      "visid_incap"),
            ("cookie",      "nlbi_"),
            ("body",        "incapsula incident id"),
            ("body",        "_Incapsula_Resource"),
            ("status_code", 403),
        ]
    },
    "F5 BIG-IP ASM": {
        "confidence": "HIGH",
        "checks": [
            ("cookie",      "TS"),
            ("cookie",      "BIGipServer"),
            ("header_val",  "server", "bigip"),
            ("header_key",  "x-wa-info"),
            ("header_key",  "x-cnection"),
            ("body",        "The requested URL was rejected. Please consult with your administrator."),
            ("body",        "Your support ID is"),
        ]
    },
    "Sucuri": {
        "confidence": "HIGH",
        "checks": [
            ("header_key",  "x-sucuri-id"),
            ("header_key",  "x-sucuri-cache"),
            ("body",        "Sucuri WebSite Firewall"),
            ("body",        "sucuri.net"),
            ("body",        "Access Denied - Sucuri Website Firewall"),
        ]
    },
    "Barracuda WAF": {
        "confidence": "HIGH",
        "checks": [
            ("cookie",      "barra_counter_session"),
            ("cookie",      "BNI__BARRACUDA_LB_COOKIE"),
            ("body",        "You have been blocked"),
            ("body",        "barracuda"),
            ("header_val",  "server", "barracuda"),
        ]
    },
    "ModSecurity": {
        "confidence": "MEDIUM",
        "checks": [
            ("body",        "This error was generated by Mod_Security"),
            ("body",        "ModSecurity Action"),
            ("body",        "mod_security"),
            ("body",        "NOYB"),
            ("header_val",  "server", "mod_security"),
        ]
    },
    "Fortinet FortiWeb": {
        "confidence": "HIGH",
        "checks": [
            ("cookie",      "FORTIWAFSID"),
            ("body",        "Application blocked"),
            ("body",        "FortiWeb"),
            ("header_val",  "server", "fortiweb"),
        ]
    },
    "Palo Alto PAN-OS": {
        "confidence": "HIGH",
        "checks": [
            ("body",        "has been blocked in accordance with company policy"),
            ("body",        "Palo Alto"),
            ("header_val",  "server", "pan-application"),
        ]
    },
    "Wordfence": {
        "confidence": "HIGH",
        "checks": [
            ("body",        "Generated by Wordfence"),
            ("body",        "Wordfence"),
            ("body",        "Your access to this site has been limited by the site owner"),
        ]
    },
    "Fastly": {
        "confidence": "HIGH",
        "checks": [
            ("header_key",  "x-fastly-request-id"),
            ("header_key",  "fastly-restarts"),
            ("header_val",  "via", "varnish"),
            ("header_val",  "server", "varnish"),
        ]
    },
    "Varnish Cache": {
        "confidence": "MEDIUM",
        "checks": [
            ("header_key",  "x-varnish"),
            ("header_val",  "via", "varnish"),
            ("header_val",  "age", ""),
        ]
    },
    "Nginx + naxsi": {
        "confidence": "MEDIUM",
        "checks": [
            ("body",        "This URL has been blocked"),
            ("body",        "naxsi"),
            ("header_val",  "server", "nginx"),
        ]
    },
    "Reblaze": {
        "confidence": "HIGH",
        "checks": [
            ("cookie",      "rbzid"),
            ("header_val",  "server", "reblaze"),
            ("body",        "reblaze"),
        ]
    },
    "Alibaba Cloud Shield": {
        "confidence": "HIGH",
        "checks": [
            ("header_val",  "server", "alicdn"),
            ("body",        "error-page.aliyuncs.com"),
            ("header_key",  "ali-swift-global-savetime"),
        ]
    },
    "Huawei Cloud WAF": {
        "confidence": "HIGH",
        "checks": [
            ("body",        "Huawei Cloud"),
            ("header_val",  "server", "huaweicloud"),
        ]
    },
    "StackPath / MaxCDN": {
        "confidence": "MEDIUM",
        "checks": [
            ("header_key",  "x-sp-url"),
            ("header_key",  "x-hw"),
            ("body",        "stackpath"),
        ]
    },
    "Edgio / Limelight": {
        "confidence": "MEDIUM",
        "checks": [
            ("header_key",  "x-ec-custom-error"),
            ("header_val",  "server", "limelight"),
            ("header_val",  "server", "edgio"),
        ]
    },
    "DDoS-Guard": {
        "confidence": "HIGH",
        "checks": [
            ("header_val",  "server", "ddos-guard"),
            ("body",        "ddos-guard.com"),
            ("cookie",      "__ddg1"),
            ("cookie",      "__ddg2"),
        ]
    },
    "Radware AppWall": {
        "confidence": "HIGH",
        "checks": [
            ("header_key",  "x-sl-compstate"),
            ("cookie",      "rdwr"),
            ("body",        "Unauthorized Activity"),
        ]
    },
}

# ─── Firewall Behavioral Checks ───────────────────────────────────────────────
# Used by the advanced firewall detection engine

FIREWALL_EVASION_PROBES = [
    # (description, port, flags_hex, expected_response)
    ("SYN to closed port",      9999, 0x02, "RST"),    # normal: RST/ACK
    ("SYN to open port",          80, 0x02, "SYN-ACK"),# normal: SYN-ACK
    ("ACK to closed port",      9999, 0x10, "RST"),    # stateless FW: RST; stateful: drop
    ("FIN to closed port",      9999, 0x01, "RST"),    # stateless FW: RST; stateful: drop
    ("XMAS to closed port",     9999, 0x29, "RST"),    # stateless FW: RST; stateful: drop
    ("NULL to closed port",     9999, 0x00, "RST"),    # stateless FW: RST; stateful: drop
]

CDN_HEADERS = [
    "x-cache", "x-cache-hits", "cf-cache-status", "x-varnish",
    "x-fastly-request-id", "x-amz-cf-id", "x-akamai-transformed",
    "x-check-cacheable", "via", "x-cdn", "x-served-by",
    "x-timer", "surrogate-key", "age",
]

SECURITY_HEADERS = {
    "Strict-Transport-Security": "HSTS",
    "Content-Security-Policy":   "CSP",
    "X-Frame-Options":           "Clickjacking Protection",
    "X-Content-Type-Options":    "MIME Sniffing Protection",
    "X-XSS-Protection":          "XSS Filter",
    "Referrer-Policy":           "Referrer Policy",
    "Permissions-Policy":        "Permissions Policy",
    "Cross-Origin-Opener-Policy":"COOP",
    "Cross-Origin-Resource-Policy":"CORP",
}
