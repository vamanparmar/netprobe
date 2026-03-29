"""Auto-installs missing Python dependencies."""

import subprocess
import sys

REQUIRED = [
    ("requests",    "requests"),
    ("colorama",    "colorama"),
    ("python-nmap", "nmap"),
    ("tqdm",        "tqdm"),
    ("dnspython",   "dns"),
    ("urllib3",     "urllib3"),
]

def check_dependencies():
    import importlib
    missing = []
    for pkg, imp in REQUIRED:
        try:
            importlib.import_module(imp)
        except ImportError:
            missing.append(pkg)

    if missing:
        print(f"[*] Installing missing packages: {', '.join(missing)}")
        subprocess.check_call(
            [sys.executable, "-m", "pip", "install"] + missing + ["-q"]
        )
        print("[*] Done.\n")

    # Scapy optional
    try:
        import importlib
        importlib.import_module("scapy")
    except ImportError:
        try:
            subprocess.check_call(
                [sys.executable, "-m", "pip", "install", "scapy", "-q"]
            )
        except Exception:
            pass
