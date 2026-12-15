"""IP enrichment. Offline by design; swap in a real API where marked."""
import ipaddress

from .config import is_trusted_ip

DOC_RANGES = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]


def enrich_ip(ip, cfg):
    """Return context about an IP address.

    To use real threat intel, call AbuseIPDB / VirusTotal / MaxMind here and cache
    the result (rate limits!). The returned dict shape stays the same.
    """
    info = {"ip": ip, "scope": "unknown", "listed": False, "reputation": None, "note": ""}
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return info
    info["scope"] = "internal" if is_trusted_ip(ip, cfg) else "external"
    if any(addr in net for net in DOC_RANGES):
        info["note"] = "Documentation range (safe test data)"
    if ip in cfg.get("threat_intel", {}).get("known_bad_ips", []):
        info.update(listed=True, reputation=95, note="On local blocklist")
    return info
