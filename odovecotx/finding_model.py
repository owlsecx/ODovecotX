from __future__ import annotations

from typing import Dict, List

from .colour_design_system import C, color

# ═══════════════════════════════════════════════════════════════
# FINDING MODEL
# ═══════════════════════════════════════════════════════════════


SEVERITIES: List[str] = ["critical", "high", "medium", "low", "info", "pass"]

_SEV_PENALTY: Dict[str, int] = {
    "critical": 40, "high": 20, "medium": 8, "low": 3, "info": 0, "pass": 0,
}

_SEV_COLOR: Dict[str, str] = {
    "critical": C.RED + C.BOLD, "high": C.RED, "medium": C.ORANGE,
    "low": C.YELLOW, "info": C.BLUE, "pass": C.GREEN,
}

_SEV_ICON: Dict[str, str] = {
    "critical": "[✘✘]", "high": "[✘]", "medium": "[!]",
    "low": "[~]", "info": "[i]", "pass": "[✔]",
}

_SEV_RANK: Dict[str, int] = {s: i for i, s in enumerate(reversed(SEVERITIES))}  # pass=0 … critical=5

_SARIF_LEVEL: Dict[str, str] = {
    "critical": "error", "high": "error", "medium": "warning",
    "low": "note", "info": "note", "pass": "none",
}

CATEGORIES: Dict[str, str] = {
    "auth":      "Authentication & Mechanisms",
    "passdb":    "passdb / userdb & Password Storage",
    "sql":       "SQL Backend (dovecot-sql.conf.ext)",
    "ldap":      "LDAP Backend (dovecot-ldap.conf.ext)",
    "tls":       "SSL / TLS",
    "listeners": "Listeners & Network Exposure",
    "services":  "Service Sockets & Process Isolation",
    "mail":      "Mail Storage & Privileges",
    "sieve":     "Sieve / Pigeonhole",
    "logging":   "Debug & Logging",
    "version":   "Version & Lifecycle",
    "perms":     "File Permissions",
    "parser":    "Configuration Hygiene",
}

COMPONENTS: Dict[str, str] = {
    "core": "dovecot.conf / conf.d", "passdb": "passdb / userdb files", "sql": "dovecot-sql.conf.ext",
    "ldap": "dovecot-ldap.conf.ext", "all": "Dovecot",
}

def sev_label(sev: str) -> str:
    return color(f"{_SEV_ICON.get(sev, '[?]')} {sev.upper():<8}", _SEV_COLOR.get(sev, C.WHITE))

def sev_at_least(sev: str, floor: str) -> bool:
    return _SEV_RANK.get(sev, 0) >= _SEV_RANK.get(floor, 0)
