"""Load configuration and rule metadata from YAML."""
import ipaddress
from pathlib import Path

import yaml

CONFIG_DIR = Path(__file__).resolve().parent.parent / "config"


def _load(path):
    with open(path, encoding="utf-8") as fh:
        return yaml.safe_load(fh)


def load_config(path=None):
    return _load(path or CONFIG_DIR / "config.yaml")


def load_meta(path=None):
    return _load(path or CONFIG_DIR / "mitre.yaml")


def is_trusted_ip(ip, cfg):
    """True if the IP belongs to one of the configured trusted networks."""
    try:
        addr = ipaddress.ip_address(ip)
    except (TypeError, ValueError):
        return False
    return any(addr in ipaddress.ip_network(n) for n in cfg["general"]["trusted_networks"])
