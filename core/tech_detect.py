"""
NetProbe — Technology Stack Detection Module
Fingerprints web technologies: CMS, frameworks, web servers,
CDN, analytics, programming languages, JS libraries, databases.
"""

import re
import requests
import urllib3
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

from utils.display import C, status, divider, section


# ─── Technology Signatures ────────────────────────────────────────────────────
# Format: "Name": {"category": ..., "checks": [{"type": ..., "pattern": ...}]}
# Types: "header", "header_value", "cookie", "body", "meta", "script", "path"

TECH_SIGNATURES = {

    # ── Web Servers ───────────────────────────────────────────────────────────
    "Apache":        {"cat":"Web Server",  "checks":[{"t":"header","k":"Server","p":r"Apache"}]},
    "Nginx":         {"cat":"Web Server",  "checks":[{"t":"header","k":"Server","p":r"nginx"}]},
    "IIS":           {"cat":"Web Server",  "checks":[{"t":"header","k":"Server","p":r"IIS|Microsoft-IIS"}]},
    "LiteSpeed":     {"cat":"Web Server",  "checks":[{"t":"header","k":"Server","p":r"LiteSpeed"}]},
    "Caddy":         {"cat":"Web Server",  "checks":[{"t":"header","k":"Server","p":r"Caddy"}]},
    "OpenResty":     {"cat":"Web Server",  "checks":[{"t":"header","k":"Server","p":r"openresty"}]},
    "Gunicorn":      {"cat":"Web Server",  "checks":[{"t":"header","k":"Server","p":r"gunicorn"}]},
    "Tomcat":        {"cat":"Web Server",  "checks":[{"t":"header","k":"Server","p":r"Tomcat|Apache-Coyote"}]},
    "Jetty":         {"cat":"Web Server",  "checks":[{"t":"header","k":"Server","p":r"Jetty"}]},

    # ── CDN / Proxy ───────────────────────────────────────────────────────────
    "Cloudflare":    {"cat":"CDN",         "checks":[{"t":"header","k":"CF-Ray","p":r".+"},
                                                      {"t":"header","k":"Server","p":r"cloudflare"}]},
    "Fastly":        {"cat":"CDN",         "checks":[{"t":"header","k":"X-Fastly-Request-ID","p":r".+"}]},
    "Akamai":        {"cat":"CDN",         "checks":[{"t":"header","k":"X-Akamai-Transformed","p":r".+"},
                                                      {"t":"header","k":"Server","p":r"AkamaiGHost"}]},
    "Amazon CloudFront":{"cat":"CDN",      "checks":[{"t":"header","k":"X-Amz-Cf-Id","p":r".+"},
                                                      {"t":"header","k":"Via","p":r"CloudFront"}]},
    "Varnish":       {"cat":"Cache",       "checks":[{"t":"header","k":"X-Varnish","p":r".+"},
                                                      {"t":"header","k":"Via","p":r"varnish"}]},
    "Squid":         {"cat":"Cache",       "checks":[{"t":"header","k":"Via","p":r"squid"}]},

    # ── CMS ───────────────────────────────────────────────────────────────────
    "WordPress":     {"cat":"CMS",         "checks":[{"t":"body","p":r"/wp-content/|/wp-includes/|wp-json"},
                                                      {"t":"meta","p":r'name=["\']generator["\'][^>]*WordPress'},
                                                      {"t":"cookie","p":r"wordpress_|wp-settings"}]},
    "Drupal":        {"cat":"CMS",         "checks":[{"t":"body","p":r"/sites/default/files|drupal\.js|Drupal\.settings"},
                                                      {"t":"header","k":"X-Generator","p":r"Drupal"},
                                                      {"t":"meta","p":r'name=["\']Generator["\'][^>]*Drupal'}]},
    "Joomla":        {"cat":"CMS",         "checks":[{"t":"body","p":r"/media/jui/|Joomla!|/components/com_"},
                                                      {"t":"meta","p":r'name=["\']generator["\'][^>]*Joomla'}]},
    "Magento":       {"cat":"CMS",         "checks":[{"t":"body","p":r"Mage\.Cookies|/skin/frontend/|Magento"},
                                                      {"t":"cookie","p":r"frontend|PHPSESSID"}]},
    "Shopify":       {"cat":"E-Commerce",  "checks":[{"t":"body","p":r"cdn\.shopify\.com|Shopify\.theme"},
                                                      {"t":"header","k":"X-ShopId","p":r".+"}]},
    "WooCommerce":   {"cat":"E-Commerce",  "checks":[{"t":"body","p":r"woocommerce|wc-api|/wc/store"}]},
    "PrestaShop":    {"cat":"E-Commerce",  "checks":[{"t":"body","p":r"prestashop|/modules/|var prestashop"}]},
    "Ghost":         {"cat":"CMS",         "checks":[{"t":"header","k":"X-Powered-By","p":r"Ghost"},
                                                      {"t":"meta","p":r'name=["\']generator["\'][^>]*Ghost'}]},
    "Wix":           {"cat":"Website Builder","checks":[{"t":"body","p":r"wix\.com|_wixCssBundle|wixui"}]},
    "Squarespace":   {"cat":"Website Builder","checks":[{"t":"body","p":r"squarespace\.com|squarespace-cdn"}]},
    "Webflow":       {"cat":"Website Builder","checks":[{"t":"body","p":r"webflow\.com|\.webflow\.css"}]},

    # ── Frameworks / Languages ────────────────────────────────────────────────
    "PHP":           {"cat":"Language",    "checks":[{"t":"header","k":"X-Powered-By","p":r"PHP"},
                                                      {"t":"header","k":"Set-Cookie","p":r"PHPSESSID"}]},
    "ASP.NET":       {"cat":"Framework",   "checks":[{"t":"header","k":"X-Powered-By","p":r"ASP\.NET"},
                                                      {"t":"header","k":"X-AspNet-Version","p":r".+"},
                                                      {"t":"cookie","p":r"ASP\.NET_SessionId|\.ASPXAUTH"}]},
    "ASP.NET Core":  {"cat":"Framework",   "checks":[{"t":"header","k":"X-Powered-By","p":r"ASP\.NET"},
                                                      {"t":"header","k":"Server","p":r"Kestrel|Microsoft-IIS"}]},
    "Django":        {"cat":"Framework",   "checks":[{"t":"header","k":"X-Frame-Options","p":r"SAMEORIGIN"},
                                                      {"t":"cookie","p":r"csrftoken|sessionid"},
                                                      {"t":"body","p":r"csrfmiddlewaretoken"}]},
    "Laravel":       {"cat":"Framework",   "checks":[{"t":"cookie","p":r"laravel_session|XSRF-TOKEN"},
                                                      {"t":"header","k":"X-Powered-By","p":r"PHP"}]},
    "Ruby on Rails": {"cat":"Framework",   "checks":[{"t":"header","k":"X-Powered-By","p":r"Phusion Passenger"},
                                                      {"t":"cookie","p":r"_session_id|_rails_session"},
                                                      {"t":"header","k":"Server","p":r"Passenger"}]},
    "Express.js":    {"cat":"Framework",   "checks":[{"t":"header","k":"X-Powered-By","p":r"Express"}]},
    "Spring":        {"cat":"Framework",   "checks":[{"t":"body","p":r"spring-security|Spring Framework"},
                                                      {"t":"cookie","p":r"JSESSIONID"}]},
    "FastAPI":       {"cat":"Framework",   "checks":[{"t":"header","k":"Server","p":r"uvicorn"},
                                                      {"t":"body","p":r'"openapi":"3'}]},
    "Next.js":       {"cat":"Framework",   "checks":[{"t":"header","k":"X-Powered-By","p":r"Next\.js"},
                                                      {"t":"body","p":r"__NEXT_DATA__|/_next/static/"}]},
    "Nuxt.js":       {"cat":"Framework",   "checks":[{"t":"body","p":r"__NUXT__|/_nuxt/"}]},
    "Vue.js":        {"cat":"JS Framework","checks":[{"t":"body","p":r"vue\.min\.js|vue\.js|__vue__"}]},
    "React":         {"cat":"JS Framework","checks":[{"t":"body","p":r"react\.min\.js|react-dom|__REACT"}]},
    "Angular":       {"cat":"JS Framework","checks":[{"t":"body","p":r"angular\.min\.js|ng-version|@angular/core"}]},
    "jQuery":        {"cat":"JS Library",  "checks":[{"t":"body","p":r"jquery\.min\.js|jquery-\d|jQuery v"}]},
    "Bootstrap":     {"cat":"CSS Framework","checks":[{"t":"body","p":r"bootstrap\.min\.css|bootstrap\.min\.js"}]},
    "Tailwind CSS":  {"cat":"CSS Framework","checks":[{"t":"body","p":r"tailwind\.css|tailwindcss"}]},

    # ── Analytics / Marketing ─────────────────────────────────────────────────
    "Google Analytics":{"cat":"Analytics", "checks":[{"t":"body","p":r"google-analytics\.com/analytics|gtag\(|UA-\d+-\d+|G-[A-Z0-9]+"}]},
    "Google Tag Manager":{"cat":"Analytics","checks":[{"t":"body","p":r"googletagmanager\.com/gtm\.js|GTM-[A-Z0-9]+"}]},
    "Facebook Pixel": {"cat":"Analytics",  "checks":[{"t":"body","p":r"connect\.facebook\.net/.*fbevents|fbq\("}]},
    "Hotjar":        {"cat":"Analytics",   "checks":[{"t":"body","p":r"hotjar\.com|hjid"}]},
    "HubSpot":       {"cat":"Marketing",   "checks":[{"t":"body","p":r"js\.hs-scripts\.com|HubSpot"},
                                                      {"t":"cookie","p":r"hubspotutk|hsfp"}]},
    "Intercom":      {"cat":"Chat",        "checks":[{"t":"body","p":r"intercom\.io|Intercom\("}]},

    # ── Security / Auth ───────────────────────────────────────────────────────
    "reCAPTCHA":     {"cat":"Security",    "checks":[{"t":"body","p":r"google\.com/recaptcha|grecaptcha"}]},
    "hCaptcha":      {"cat":"Security",    "checks":[{"t":"body","p":r"hcaptcha\.com"}]},
    "Let's Encrypt": {"cat":"SSL",         "checks":[{"t":"body","p":r"Let's Encrypt"}]},

    # ── Databases / Backend ───────────────────────────────────────────────────
    "Elasticsearch": {"cat":"Database",    "checks":[{"t":"body","p":r'"tagline":\s*"You Know, for Search"'}]},
    "GraphQL":       {"cat":"API",         "checks":[{"t":"body","p":r'"__typename"|graphql|/graphql'}]},
    "Swagger/OpenAPI":{"cat":"API",        "checks":[{"t":"body","p":r'swagger-ui|"swagger":|"openapi":'}]},

    # ── Hosting Platforms ─────────────────────────────────────────────────────
    "Netlify":       {"cat":"Hosting",     "checks":[{"t":"header","k":"Server","p":r"Netlify"},
                                                      {"t":"header","k":"X-Nf-Request-Id","p":r".+"}]},
    "Vercel":        {"cat":"Hosting",     "checks":[{"t":"header","k":"X-Vercel-Id","p":r".+"},
                                                      {"t":"header","k":"Server","p":r"Vercel"}]},
    "GitHub Pages":  {"cat":"Hosting",     "checks":[{"t":"header","k":"Server","p":r"GitHub\.com"}]},
    "Heroku":        {"cat":"Hosting",     "checks":[{"t":"header","k":"Via","p":r"vegur"},
                                                      {"t":"header","k":"X-Request-Id","p":r".+"},
                                                      {"t":"header","k":"Server","p":r"cowboy"}]},
    "AWS S3":        {"cat":"Hosting",     "checks":[{"t":"header","k":"Server","p":r"AmazonS3"},
                                                      {"t":"header","k":"X-Amz-Request-Id","p":r".+"}]},
    "Azure":         {"cat":"Hosting",     "checks":[{"t":"header","k":"Server","p":r"Microsoft-Azure"},
                                                      {"t":"header","k":"X-Azure-Ref","p":r".+"}]},
}

# Category display order
CATEGORY_ORDER = [
    "Web Server", "CDN", "Cache", "Hosting",
    "CMS", "E-Commerce", "Website Builder",
    "Framework", "Language", "JS Framework", "JS Library", "CSS Framework",
    "API", "Database", "Security", "SSL",
    "Analytics", "Marketing", "Chat",
]


def _check_tech(name: str, sig: dict, headers: dict, body: str, cookies: str) -> tuple[bool, str]:
    """Check if a technology signature matches. Returns (matched, version)."""
    checks  = sig.get("checks", [])
    version = ""

    for chk in checks:
        t = chk.get("t")
        p = chk.get("p", "")

        if t == "header":
            key = chk.get("k","").lower()
            val = headers.get(key, "")
            m   = re.search(p, val, re.IGNORECASE)
            if m:
                # Try to extract version number
                ver = re.search(r'[\d]+\.[\d.]+', val)
                if ver:
                    version = ver.group(0)
                return True, version

        elif t == "header_value":
            key = chk.get("k","").lower()
            val = headers.get(key, "")
            if re.search(p, val, re.IGNORECASE):
                return True, version

        elif t == "cookie":
            if re.search(p, cookies, re.IGNORECASE):
                return True, version

        elif t == "body":
            if re.search(p, body, re.IGNORECASE):
                # Try to extract version from body
                ver_hint = re.search(
                    rf'{re.escape(name.split()[0])}[\s/v]*(\d+[\.\d]+)',
                    body, re.IGNORECASE
                )
                if ver_hint:
                    version = ver_hint.group(1)
                return True, version

        elif t == "meta":
            if re.search(p, body, re.IGNORECASE):
                # Extract version from meta generator tag
                meta_ver = re.search(
                    r'name=["\']generator["\'][^>]*content=["\'][^"\']*?([\d.]+)',
                    body, re.IGNORECASE
                )
                if meta_ver:
                    version = meta_ver.group(1)
                return True, version

    return False, ""


def _fetch_url_safely(url: str, timeout: float = 8.0) -> tuple | None:
    """Fetch a URL and return (headers_dict, body, cookies_str)."""
    try:
        resp = requests.get(
            url,
            timeout=timeout,
            verify=False,
            allow_redirects=True,
            headers={
                "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
                "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
                "Accept-Language": "en-US,en;q=0.5",
            }
        )
        headers = {k.lower(): v for k, v in resp.headers.items()}
        body    = resp.text[:150_000]  # 150 KB cap for performance
        cookies = " ".join(resp.cookies.keys())
        return headers, body, cookies
    except Exception:
        return None


def run_tech_stack_detection(hostname: str, ip: str, tcp_results: list) -> dict:
    """
    Full technology stack detection.
    Probes HTTP/HTTPS endpoints and returns categorized tech findings.
    """
    section("TECHNOLOGY STACK DETECTION")

    open_ports = {r["port"] for r in tcp_results if r["state"] == "open"}
    targets    = []

    # Build list of URLs to probe
    for port in [443, 80, 8443, 8080, 8000]:
        if port in open_ports:
            proto = "https" if port in [443, 8443] else "http"
            base  = hostname or ip
            url   = f"{proto}://{base}:{port}" if port not in [80, 443] else f"{proto}://{base}"
            targets.append(url)

    if not targets:
        targets = [f"https://{hostname or ip}", f"http://{hostname or ip}"]

    # Use first reachable URL
    fetch_result = None
    used_url     = None
    for url in targets:
        print(C["DIM"] + f"  Probing: {url}...")
        result = _fetch_url_safely(url)
        if result:
            fetch_result = result
            used_url     = url
            break

    if not fetch_result:
        status("error", "Could not reach any HTTP endpoint for tech detection")
        return {}

    headers, body, cookies = fetch_result
    status("ok", f"Fetched: {used_url} ({len(body):,} bytes)")

    # ── Run all signature checks ──────────────────────────────────────────────
    detected = {}  # name → {"cat": ..., "version": ...}

    for name, sig in TECH_SIGNATURES.items():
        matched, version = _check_tech(name, sig, headers, body, cookies)
        if matched:
            detected[name] = {"category": sig["cat"], "version": version}

    # ── Group by category ─────────────────────────────────────────────────────
    by_category = {}
    for name, info in detected.items():
        cat = info["category"]
        by_category.setdefault(cat, []).append((name, info["version"]))

    # ── Print results ─────────────────────────────────────────────────────────
    if not detected:
        status("warn", "No technologies detected (site may use custom stack)")
        return {}

    print(C["SUCCESS"] + f"\n  Detected {len(detected)} technologies:\n")

    # Print in category order
    for cat in CATEGORY_ORDER:
        if cat not in by_category:
            continue
        print(C["ACCENT"] + f"  ── {cat} ──")
        for name, version in sorted(by_category[cat]):
            ver_str = f"  v{version}" if version else ""
            # Color-code by category
            if cat == "Web Server":   color = C["OPEN"]
            elif cat in ("CMS","E-Commerce","Website Builder"): color = C["WARNING"]
            elif cat in ("Framework","Language","JS Framework"): color = C["ACCENT"]
            elif cat == "CDN":        color = C["INFO"]
            elif cat == "Security":   color = C["ERROR"]
            elif cat == "Analytics":  color = C["DIM"]
            else:                     color = C["VALUE"]

            print(color + f"    ✔  {name:<30}" + C["DIM"] + ver_str)
        print()

    # ── Print server & tech stack summary ─────────────────────────────────────
    divider()
    print(C["LABEL"] + f"  {'Server Header':<28}" + C["VALUE"] + headers.get("server","Not disclosed"))
    print(C["LABEL"] + f"  {'X-Powered-By':<28}" + C["VALUE"] + headers.get("x-powered-by","Not disclosed"))
    print(C["LABEL"] + f"  {'Content-Type':<28}" + C["VALUE"] + headers.get("content-type","N/A"))
    xgen = headers.get("x-generator","") or headers.get("x-drupal-cache","")
    if xgen:
        print(C["LABEL"] + f"  {'X-Generator':<28}" + C["VALUE"] + xgen)

    # ── robots.txt & sitemap ──────────────────────────────────────────────────
    base_url = used_url.rstrip("/")
    for path, label in [("/robots.txt", "robots.txt"), ("/sitemap.xml", "sitemap.xml"),
                        ("/wp-login.php", "WP Login"), ("/.env", ".env (EXPOSED!)")]:
        try:
            r2 = requests.get(f"{base_url}{path}", timeout=4, verify=False,
                              allow_redirects=False,
                              headers={"User-Agent": "Mozilla/5.0"})
            if r2.status_code == 200:
                if ".env" in path:
                    status("error", f"⚠  .env file is PUBLICLY ACCESSIBLE at {base_url}{path}")
                    detected[".env Exposed"] = {"category": "Security Risk", "version": ""}
                else:
                    print(C["SUCCESS"] + f"  ✔  {label:<26}" + C["DIM"] + f"Found ({r2.status_code})")
        except Exception:
            pass

    return {
        "url":         used_url,
        "technologies": detected,
        "by_category":  {k: [{"name": n, "version": v} for n, v in items]
                         for k, items in by_category.items()},
        "server":      headers.get("server",""),
        "powered_by":  headers.get("x-powered-by",""),
    }
