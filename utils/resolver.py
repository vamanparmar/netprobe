"""NetProbe — Target Resolver"""

import socket
import re


def resolve_target(target: str) -> dict:
    """Resolve URL, hostname, or IP to structured info."""
    result = {"original": target, "ip": None, "hostname": None, "error": None}
    try:
        clean = re.sub(r'^https?://', '', target).split('/')[0].split(':')[0].strip()
        result["hostname"] = clean
        result["ip"]       = socket.gethostbyname(clean)
    except socket.gaierror as e:
        result["error"] = str(e)
    return result
