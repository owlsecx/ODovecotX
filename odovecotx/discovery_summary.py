from __future__ import annotations

from .presence import path_is_dir, path_is_file
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .check_helpers import mechanisms, plaintext_allowed, protocols, ssl_mode
from .check_listeners import effective_listeners
from .config import CONFIG
from .config_parser import Doc, db_driver

# ═══════════════════════════════════════════════════════════════
# SUMMARY / DISCOVERY
# ═══════════════════════════════════════════════════════════════


# ── SUMMARY / DISCOVERY ─────────────────────────────────────────

def dovecot_summary(d: Doc) -> Dict[str, Any]:
    vt = d.version_t()
    mechs, explicit = mechanisms(d)
    mp, _k = d.first("ssl_min_protocol", "ssl_server_min_protocol")
    s: Dict[str, Any] = {"role": "Dovecot " + (".".join(str(x) for x in vt) if vt else "(version unknown)") +
                (" · doveconf export" if d.export else (" · full config" if d.complete else " · fragment")),
        "files": len(d.files), "settings": d.n_settings, "protocols": " ".join(protocols(d)) or "-",
        "ssl": ssl_mode(d) or "(unset)", "ssl_min_protocol": mp or "(default)",
        "plaintext_auth": "allowed" if plaintext_allowed(d) else "disabled",
        "auth_mechanisms": " ".join(mechs) + ("" if explicit else " (default)"),
        "passdb": ", ".join(db_driver(x) or "?" for x in d.dbs("passdb")) or "-",
        "userdb": ", ".join(db_driver(x) or "?" for x in d.dbs("userdb")) or "-",
        "listeners": len([l for l in effective_listeners(d) if l["port"]])}
    if d.ext_files:
        s["backends"] = ", ".join(k + ":" + Path(disp).name for k, _p, disp in d.ext_files)
    return s

_CANDIDATES: Tuple[str, ...] = ("etc/dovecot", "usr/local/etc/dovecot", "opt/dovecot/etc/dovecot", "etc/dovecot2",
                                 "usr/pkg/etc/dovecot", "opt/local/etc/dovecot")

def discover(root: Path, limit: Optional[int] = None) -> List[Path]:
    """Well-known Dovecot config dirs plus `doveconf -n` exports in common admin dirs (read-only)."""
    found = [root / c for c in _CANDIDATES if path_is_file(root / c / "dovecot.conf")]
    for sub in ("", "root", "srv", "var/backups", "etc/dovecot"):
        base = root / sub
        if path_is_dir(base):
            found += sorted(p for p in base.glob("doveconf*") if path_is_file(p) and p.suffix in (".txt", ".conf", ".out"))
    return found[: limit or int(CONFIG.get("max_files", 400))]
