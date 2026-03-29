"""
NetProbe — Stealth Mode & Timing Profiles
Controls scan aggressiveness, delays, thread counts,
and user-agent rotation to evade IDS/IPS detection.

Timing Levels (inspired by nmap -T):
  T1 — Paranoid   : Very slow, max stealth, one port at a time
  T2 — Sneaky     : Slow, randomized delays, low thread count
  T3 — Polite     : Moderate speed, respects target resources
  T4 — Aggressive : Fast scan (default in most tools)
  T5 — Insane     : Maximum speed, no delay, all threads

"""

import random
import time
import string

# ─── Timing Profiles ──────────────────────────────────────────────────────────

TIMING_PROFILES = {
    1: {
        "name":          "Paranoid",
        "description":   "Ultra-slow, max stealth. One port at a time. Best for evading IDS/IPS.",
        "timeout":       5.0,
        "max_threads":   1,
        "delay_min":     3.0,    # seconds between probes
        "delay_max":     10.0,
        "http_timeout":  10.0,
        "randomize":     True,
        "color":         "green",
        "emoji":         "🕵️",
    },
    2: {
        "name":          "Sneaky",
        "description":   "Slow scan with randomized delays. Hard to detect in logs.",
        "timeout":       3.0,
        "max_threads":   5,
        "delay_min":     0.5,
        "delay_max":     2.5,
        "http_timeout":  8.0,
        "randomize":     True,
        "color":         "cyan",
        "emoji":         "🐢",
    },
    3: {
        "name":          "Polite",
        "description":   "Moderate speed. Polite to the target. Good balance of speed & stealth.",
        "timeout":       2.0,
        "max_threads":   20,
        "delay_min":     0.1,
        "delay_max":     0.5,
        "http_timeout":  6.0,
        "randomize":     True,
        "color":         "yellow",
        "emoji":         "🚶",
    },
    4: {
        "name":          "Aggressive",
        "description":   "Fast parallel scan. Default for most use cases.",
        "timeout":       1.5,
        "max_threads":   100,
        "delay_min":     0.0,
        "delay_max":     0.0,
        "http_timeout":  5.0,
        "randomize":     False,
        "color":         "orange",
        "emoji":         "🚀",
    },
    5: {
        "name":          "Insane",
        "description":   "Maximum speed. No delays. May trigger IDS/IPS alarms.",
        "timeout":       0.8,
        "max_threads":   200,
        "delay_min":     0.0,
        "delay_max":     0.0,
        "http_timeout":  3.0,
        "randomize":     False,
        "color":         "red",
        "emoji":         "💥",
    },
}

# ─── User-Agent Pool (rotation for HTTP requests) ─────────────────────────────

USER_AGENTS = [
    # Chrome
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/119.0.0.0 Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/118.0.0.0 Safari/537.36",
    # Firefox
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:109.0) Gecko/20100101 Firefox/120.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14.0; rv:109.0) Gecko/20100101 Firefox/119.0",
    "Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:109.0) Gecko/20100101 Firefox/118.0",
    # Safari
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Safari/605.1.15",
    # Edge
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36 Edg/120.0.0.0",
    # Mobile
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Mobile/15E148 Safari/604.1",
    "Mozilla/5.0 (Linux; Android 13; Pixel 7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Mobile Safari/537.36",
    # Generic bots (less suspicious than "NetProbe")
    "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
    "curl/7.88.1",
]

# ─── StealthController ────────────────────────────────────────────────────────

class StealthController:
    """
    Manages timing, delays, and request headers for stealth scanning.
    Plug into any scan loop to apply the chosen timing profile.
    """

    def __init__(self, timing_level: int = 4):
        level = max(1, min(5, timing_level))
        self.level   = level
        self.profile = TIMING_PROFILES[level]
        self._request_count = 0

    @property
    def timeout(self) -> float:
        return self.profile["timeout"]

    @property
    def max_threads(self) -> int:
        return self.profile["max_threads"]

    @property
    def http_timeout(self) -> float:
        return self.profile["http_timeout"]

    @property
    def name(self) -> str:
        return self.profile["name"]

    @property
    def randomize(self) -> bool:
        return self.profile["randomize"]

    def sleep(self):
        """Apply delay between probe attempts."""
        lo = self.profile["delay_min"]
        hi = self.profile["delay_max"]
        if hi > 0:
            delay = random.uniform(lo, hi)
            time.sleep(delay)

    def get_ports_order(self, ports: list) -> list:
        """Randomize port order for stealth levels 1-3."""
        if self.profile["randomize"] and self.level <= 3:
            ports = list(ports)
            random.shuffle(ports)
        return ports

    def get_headers(self, rotate_ua: bool = True) -> dict:
        """Get request headers with optional user-agent rotation."""
        ua = random.choice(USER_AGENTS) if rotate_ua and self.level <= 3 else USER_AGENTS[0]
        headers = {
            "User-Agent":      ua,
            "Accept":          "text/html,application/xhtml+xml,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.5",
            "Accept-Encoding": "gzip, deflate",
            "Connection":      "keep-alive",
        }
        # For paranoid mode, add some noise headers
        if self.level == 1:
            headers["Cache-Control"] = "no-cache"
            headers["Pragma"]        = "no-cache"
        return headers

    def port_delay(self):
        """
        Per-port delay. Called between individual port probes.
        Most impactful for low thread counts (T1/T2).
        """
        self.sleep()
        self._request_count += 1

    def summary(self) -> str:
        p = self.profile
        return (
            f"T{self.level} — {p['name']}  |  "
            f"Threads: {p['max_threads']}  |  "
            f"Timeout: {p['timeout']}s  |  "
            f"Delay: {p['delay_min']:.1f}–{p['delay_max']:.1f}s  |  "
            f"Randomize: {'Yes' if p['randomize'] else 'No'}"
        )


def get_profile(level: int) -> dict:
    """Return timing profile dict for a given level."""
    return TIMING_PROFILES.get(max(1, min(5, level)), TIMING_PROFILES[4])


def print_timing_menu():
    """Print the timing level selection menu."""
    from utils.display import C
    print(C["INFO"] + "\n  Stealth / Timing Mode:")
    for lvl, p in TIMING_PROFILES.items():
        tag = " ← default" if lvl == 4 else ""
        print(C["DIM"] + f"  [T{lvl}] {p['emoji']}  {p['name']:<12} — {p['description']}{tag}")
    print()
