#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════════════════════╗
║            NETPROBE — Professional Network Scanner v3.0              ║
║  TCP|UDP|HTTP|SSL|DNS|CVE|Firewall|WHOIS|TechStack|Stealth Mode      ║
╚══════════════════════════════════════════════════════════════════════╝
GitHub : https://github.com/vamanparmar/netprobe
License: MIT
"""

import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from core.dependency_manager import check_dependencies
check_dependencies()

import argparse
from datetime import datetime
from colorama import Fore, Style, init
init(autoreset=True)

from core.scanner        import NetworkScanner
from core.reporter       import ReportGenerator
from core.whois_lookup   import run_whois
from core.tech_detect    import run_tech_stack_detection
from core.stealth        import TIMING_PROFILES, print_timing_menu
from utils.display       import print_banner, print_summary, section, C
from utils.resolver      import resolve_target


def parse_arguments():
    parser = argparse.ArgumentParser(
        prog="netprobe",
        description="NetProbe — Professional Network Scanner v3.0",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Timing Levels (-T):
  T1  Paranoid   Ultra-slow, max stealth, evades IDS/IPS
  T2  Sneaky     Slow with randomized delays
  T3  Polite     Moderate speed, target-friendly
  T4  Aggressive Fast (default)
  T5  Insane     Maximum speed, no delays

Examples:
  python netprobe.py -t scanme.nmap.org
  python netprobe.py -t 192.168.1.1 -T 1 --output html
  python netprobe.py -t example.com -T 5 --no-udp --no-vuln
  python netprobe.py -t google.com --ports 22,80,443,8080
  python netprobe.py -f targets.txt -T 2 --output all
        """
    )
    parser.add_argument("-t",  "--target",  help="Target IP, hostname, or URL")
    parser.add_argument("-f",  "--file",    help="File with list of targets (one per line)")
    parser.add_argument("-p",  "--depth",   type=int, choices=[1,2,3,4], default=2,
                        help="Port scan depth: 1=Quick 2=Normal 3=Full(1-1024) 4=Custom")
    parser.add_argument("-T",  "--timing",  type=int, choices=[1,2,3,4,5], default=4,
                        help="Timing/stealth: 1=Paranoid 2=Sneaky 3=Polite 4=Aggressive 5=Insane")
    parser.add_argument("--ports",          help="Custom ports: 22,80,443 or 1-1000")
    parser.add_argument("--output",         choices=["json","html","csv","all"], default="all",
                        help="Report format (default: all)")
    parser.add_argument("--no-udp",         action="store_true", help="Skip UDP scan")
    parser.add_argument("--no-vuln",        action="store_true", help="Skip CVE lookup")
    parser.add_argument("--no-whois",       action="store_true", help="Skip WHOIS lookup")
    parser.add_argument("--no-tech",        action="store_true", help="Skip tech stack detection")
    parser.add_argument("--version",        action="version",    version="NetProbe v3.0")
    return parser.parse_args()


def get_ports_from_depth(depth, custom=None):
    from core.constants import COMMON_TCP_PORTS, COMMON_UDP_PORTS
    if custom:
        ports = []
        for part in custom.split(","):
            part = part.strip()
            if "-" in part:
                s, e = part.split("-", 1)
                ports.extend(range(int(s.strip()), int(e.strip())+1))
            elif part.isdigit():
                ports.append(int(part))
        return ports, COMMON_UDP_PORTS
    if depth == 1: return COMMON_TCP_PORTS[:50], COMMON_UDP_PORTS
    if depth == 3: return list(range(1, 1025)), COMMON_UDP_PORTS
    if depth == 4:
        raw = input(C["ACCENT"] + "  Enter ports (e.g. 22,80,443 or 1-1000) > ").strip()
        return get_ports_from_depth(None, raw)[0], COMMON_UDP_PORTS
    return COMMON_TCP_PORTS, COMMON_UDP_PORTS


def interactive_mode():
    print_banner()
    print(C["INFO"] + "  Enter target IP, hostname, or URL.")
    print(C["DIM"]  + "  Examples: 192.168.1.1  |  scanme.nmap.org  |  https://example.com\n")
    target = input(C["ACCENT"] + "  Target > ").strip()
    if not target:
        print(C["ERROR"] + "  No target. Exiting."); sys.exit(1)

    print(C["INFO"] + "\n  Scan Depth:")
    print(C["DIM"]  + "  [1] Quick  - Top 50 ports")
    print(C["DIM"]  + "  [2] Normal - Common ports (default)")
    print(C["DIM"]  + "  [3] Full   - Ports 1-1024")
    print(C["DIM"]  + "  [4] Custom - Enter manually\n")
    depth = input(C["ACCENT"] + "  Depth [1/2/3/4] > ").strip() or "2"

    print_timing_menu()
    timing_raw = input(C["ACCENT"] + "  Timing [1-5] (default: 4) > ").strip() or "4"
    timing_raw = timing_raw.upper().replace("T","").strip()
    timing = int(timing_raw) if timing_raw.isdigit() else 4

    print(C["INFO"] + "\n  Output Format:")
    print(C["DIM"]  + "  [1] All (JSON + HTML + CSV)")
    print(C["DIM"]  + "  [2] HTML only")
    print(C["DIM"]  + "  [3] JSON only")
    print(C["DIM"]  + "  [4] CSV only\n")
    fmt_choice = input(C["ACCENT"] + "  Format [1/2/3/4] > ").strip() or "1"
    fmt = {"1":"all","2":"html","3":"json","4":"csv"}.get(fmt_choice, "all")
    return target, int(depth), timing, fmt


def scan_target(target_str, tcp_ports, udp_ports, opts):
    import urllib3
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

    skip_udp   = getattr(opts, "no_udp",   False)
    skip_vuln  = getattr(opts, "no_vuln",  False)
    skip_whois = getattr(opts, "no_whois", False)
    skip_tech  = getattr(opts, "no_tech",  False)
    timing     = getattr(opts, "timing",   4)
    output_fmt = getattr(opts, "output",   "all")

    target_info = resolve_target(target_str)
    if target_info["error"] or not target_info["ip"]:
        print(C["ERROR"] + f"\n  Cannot resolve '{target_str}': {target_info.get('error','Unknown')}")
        return None

    ip       = target_info["ip"]
    hostname = target_info["hostname"]
    tp       = TIMING_PROFILES[timing]

    print(C["SUCCESS"] + f"\n  Resolved    : {hostname} -> {ip}")
    print(C["DIM"]     + f"  Started     : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(C["ACCENT"]  + f"  Stealth     : T{timing} - {tp['emoji']} {tp['name']}  ({tp['description']})\n")

    scanner = NetworkScanner(ip=ip, hostname=hostname, timing_level=timing)

    results = {}
    results["target"]     = target_info
    results["timing"]     = {"level": timing, "name": tp["name"], "description": tp["description"]}
    results["ping"]       = scanner.ping_test()
    results["host"]       = scanner.host_discovery()
    results["dns"]        = scanner.dns_lookup()
    results["traceroute"] = scanner.traceroute()
    results["tcp"]        = scanner.tcp_scan(tcp_ports)
    results["udp"]        = scanner.udp_scan(udp_ports) if not skip_udp else []
    results["http"]       = scanner.http_analysis(results["tcp"])
    results["ssl"]        = scanner.ssl_inspector(results["tcp"])
    results["services"]   = scanner.service_detection(results["tcp"])
    results["firewall"]   = scanner.firewall_detection(results["tcp"])
    results["subdomains"] = scanner.subdomain_enum() if hostname else {}
    results["vuln"]       = scanner.cve_lookup(results["services"]) if not skip_vuln else {}

    # NEW: WHOIS
    results["whois"]      = run_whois(hostname, ip) if not skip_whois else {}

    # NEW: Tech Stack Detection
    results["tech_stack"] = run_tech_stack_detection(hostname, ip, results["tcp"]) if not skip_tech else {}

    results["timestamp"]  = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    print_summary(results)

    reporter = ReportGenerator(results)
    saved    = reporter.save(fmt=output_fmt)
    for path in saved:
        print(C["SUCCESS"] + f"  Report saved : {path}")

    return results


def main():
    args = parse_arguments()

    if args.file:
        print_banner()
        try:
            with open(args.file) as f:
                targets = [l.strip() for l in f if l.strip() and not l.startswith("#")]
        except FileNotFoundError:
            print(C["ERROR"] + f"  File not found: {args.file}"); sys.exit(1)
        print(C["INFO"] + f"  Loaded {len(targets)} targets from {args.file}\n")
        tcp_ports, udp_ports = get_ports_from_depth(args.depth, args.ports)
        for t in targets:
            print(C["BANNER"] + f"\n{'='*62}\n  Target: {t}\n{'='*62}")
            _confirm_and_scan(t, tcp_ports, udp_ports, args)
        return

    if args.target:
        print_banner()
        tcp_ports, udp_ports = get_ports_from_depth(args.depth, args.ports)
        _confirm_and_scan(args.target, tcp_ports, udp_ports, args)
        return

    target, depth, timing, fmt = interactive_mode()
    tcp_ports, udp_ports = get_ports_from_depth(depth)

    print()
    print(C["WARNING"] + "  Only scan systems you own or have permission to test.")
    confirm = input(C["ACCENT"] + "  Confirm authorization [y/N] > ").strip().lower()
    if confirm != "y":
        print(C["ERROR"] + "\n  Aborted.\n"); sys.exit(0)

    class Opts:
        no_udp=False; no_vuln=False; no_whois=False; no_tech=False; output=fmt
    Opts.timing = timing
    scan_target(target, tcp_ports, udp_ports, Opts())


def _confirm_and_scan(target, tcp_ports, udp_ports, args):
    print(C["WARNING"] + "  Only scan systems you own or have permission to test.")
    confirm = input(C["ACCENT"] + "  Confirm authorization [y/N] > ").strip().lower()
    if confirm != "y":
        print(C["ERROR"] + "  Skipping.\n"); return
    scan_target(target, tcp_ports, udp_ports, args)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print(Fore.RED + "\n\n  [!] Interrupted by user.\n")
        sys.exit(0)
