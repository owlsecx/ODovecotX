from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
import ipaddress
import re
import stat

from .config import CONFIG

# ═══════════════════════════════════════════════════════════════
# PATH HELPERS (--root aware)
# ═══════════════════════════════════════════════════════════════


class Ctx:
    """Audit context: an optional filesystem root for offline image / tree audits."""

    def __init__(self, root: Optional[str] = None) -> None:
        self.root: Optional[Path] = Path(root).expanduser().resolve() if root else None

    def real(self, p: str, base: Optional[Path] = None) -> Path:
        """Map a path as seen by the server to a path on this machine."""
        p = (p or "").strip()
        if not p:
            return Path("")
        pp = Path(p)
        if pp.is_absolute():
            if self.root:
                return self.root / str(pp).lstrip("/")
            return pp
        if base is not None:
            return base / pp
        return Path.cwd() / pp

    def display(self, real_path: Path) -> str:
        """Present a real path in the target's own namespace."""
        if self.root:
            try:
                return "/" + str(real_path.resolve().relative_to(self.root))
            except (ValueError, OSError):
                return str(real_path)
        return str(real_path)

def file_mode(p: Path) -> Optional[int]:
    try:
        return stat.S_IMODE(p.stat().st_mode)
    except OSError:
        return None

def is_world_readable(p: Path) -> bool:
    m = file_mode(p)
    return m is not None and bool(m & stat.S_IROTH)

def is_group_readable(p: Path) -> bool:
    m = file_mode(p)
    return m is not None and bool(m & stat.S_IRGRP)

def is_world_writable(p: Path) -> bool:
    m = file_mode(p)
    return m is not None and bool(m & stat.S_IWOTH)

def is_group_writable(p: Path) -> bool:
    m = file_mode(p)
    return m is not None and bool(m & stat.S_IWGRP)

def mode_str(p: Path) -> str:
    m = file_mode(p)
    return "?" if m is None else oct(m)[2:].zfill(4)

def mask_secret(s: Any) -> str:
    s = "" if s is None else str(s)
    if CONFIG.get("show_secrets"):
        return s
    if not s:
        return "''"
    if "\n" in s or "BEGIN" in s:
        return "<" + str(len(s)) + " bytes, masked>"
    if len(s) <= 6:
        return "*" * len(s)
    return s[:2] + "*" * min(10, max(4, len(s) - 4)) + s[-2:]


def yes(v: Any) -> bool:
    return str(v or "").strip().strip("\"'").lower() in ("yes", "y", "true", "1", "on")

def no(v: Any) -> bool:
    return str(v or "").strip().strip("\"'").lower() in ("no", "n", "false", "0", "off")

def unquote(v: str) -> str:
    v = v.strip()
    if len(v) >= 2 and v[0] == v[-1] and v[0] in ("'", '"'):
        return v[1:-1]
    return v

_DUR_UNITS: Dict[str, float] = {
    "": 1, "s": 1, "sec": 1, "secs": 1, "second": 1, "seconds": 1, "ms": 0.001, "msec": 0.001, "msecs": 0.001,
    "milliseconds": 0.001, "m": 60, "min": 60, "mins": 60, "minute": 60, "minutes": 60, "h": 3600,
    "hour": 3600, "hours": 3600, "d": 86400, "day": 86400, "days": 86400, "w": 604800, "week": 604800,
    "weeks": 604800}

def dur_secs(v: Any) -> Optional[float]:
    """Parse a Dovecot time value ("2 secs", "0", "1h", "500 ms")."""
    s = str(v or "").strip().lower()
    if not s:
        return None
    if s in ("infinite", "unlimited"):
        return float("inf")
    m = re.fullmatch(r"(\d+(?:\.\d+)?)\s*([a-z]*)", s)
    if not m or m.group(2) not in _DUR_UNITS:
        return None
    return float(m.group(1)) * _DUR_UNITS[m.group(2)]

def to_int(v: Any, default: Optional[int] = None) -> Optional[int]:
    s = str(v or "").strip()
    try:
        return int(s, 0) if s.lower().startswith("0x") else int(s)
    except ValueError:
        return default

def parse_mode(v: Any) -> Optional[int]:
    s = str(v or "").strip()
    if not re.fullmatch(r"0?[0-7]{3,4}", s):
        return None
    return int(s, 8)

def ver_tuple(v: str) -> Tuple[int, ...]:
    out = []
    for p in re.findall(r"\d+", v or "")[:3]:
        out.append(int(p))
    return tuple(out)

def is_loopback(h: str) -> bool:
    h = h.strip().strip("[]").lower()
    if h in ("localhost", "localhost.localdomain", "ip6-localhost"):
        return True
    try:
        return ipaddress.ip_address(h).is_loopback
    except ValueError:
        return False

def listen_scope(addr: str) -> str:
    """'all' (wildcard), 'network' (specific non-loopback) or 'local'."""
    toks = [t for t in re.split(r"[\s,]+", (addr or "").strip()) if t]
    if not toks:
        return "local"
    if any(t in ("*", "::", "0.0.0.0", "[::]", "0:0:0:0:0:0:0:0") for t in toks):
        return "all"
    if any(not is_loopback(t) for t in toks):
        return "network"
    return "local"

def split_list(v: Any) -> List[str]:
    return [t for t in re.split(r"[\s,]+", str(v or "").strip()) if t]
