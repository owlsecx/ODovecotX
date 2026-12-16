from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
import base64
import binascii
import re

from .config_parser import Doc, Section
from .knowledge_base import _CRYPT_PREFIX, _DOVEADM_DOC_SECRETS, _FAST_SCHEMES, _PLAINTEXT_SCHEMES, _STRONG_SCHEMES, _WEAK_SCHEMES, _WEAK_SECRETS
from .path_helpers import is_group_readable, is_world_readable, mode_str, no, split_list, yes
from .rule_catalogue import finding

# ═══════════════════════════════════════════════════════════════
# CHECK HELPERS
# ═══════════════════════════════════════════════════════════════


# ── CHECK HELPERS ───────────────────────────────────────────────

FL = List[Dict[str, Any]]

def F(rid: str, d: Doc, sec: Optional[Section] = None, key: str = "", evidence: str = "",
      severity: Optional[str] = None, file: str = "", line: int = 0) -> Dict[str, Any]:
    if not file:
        if sec is not None and key:
            file, line = sec.loc(key)
        elif sec is not None:
            file, line = sec.file, sec.line
        elif key:
            file, line = d.loc(key)
    return finding(rid, evidence=evidence, file=file or d.display, line=line, severity=severity)

def ev(key: str, val: Any, sec: Optional[Section] = None) -> str:
    scope = "" if sec is None or sec.kind == "root" else " [" + sec.label() + "]"
    return key + " = " + str(val) + scope

def ssl_mode(d: Doc) -> str:
    v = d.g("ssl")
    if v is None:
        return "yes" if d.complete else ""
    return v.strip().lower()

def plaintext_allowed(d: Doc) -> bool:
    a = d.g("auth_allow_cleartext")
    if a is not None:
        return yes(a)
    return no(d.g("disable_plaintext_auth", "yes"))

def protocols(d: Doc) -> List[str]:
    v = d.g("protocols")
    if v is None:
        return ["imap", "pop3", "lmtp"] if d.complete else []
    return [t.lower() for t in split_list(v) if not t.startswith("$") and t.lower() != "none"]

def mechanisms(d: Doc) -> Tuple[List[str], bool]:
    v = d.g("auth_mechanisms")
    if v is None:
        return ["plain"], False
    return [t.lower() for t in split_list(v)], True

def scheme_class(s: str) -> str:
    s = (s or "").upper()
    if s in _PLAINTEXT_SCHEMES:
        return "plaintext"
    if s in _WEAK_SCHEMES:
        return "weak"
    if s in _FAST_SCHEMES:
        return "fast"
    if s in _STRONG_SCHEMES or s.startswith("ARGON2") or s.startswith("SCRAM"):
        return "strong"
    return "unknown"

def detect_scheme(pw: str, default: str) -> str:
    m = re.match(r"^\{([A-Za-z0-9.\-_]+)\}", pw)
    if m:
        s = m.group(1).upper()
        if s == "CRYPT":
            return detect_scheme(pw[m.end():], "CRYPT")
        return s.split(".")[0]
    d = (default or "CRYPT").upper()
    if d in ("CRYPT", "DES-CRYPT", "MD5-CRYPT", "SHA512-CRYPT", "SHA256-CRYPT", "BLF-CRYPT"):
        for pre, name in _CRYPT_PREFIX:
            if pw.startswith(pre):
                return name
        if re.fullmatch(r"[./0-9A-Za-z]{13}", pw):
            return "DES-CRYPT"
        return d if d != "CRYPT" else "CRYPT"
    for pre, name in _CRYPT_PREFIX[:-1]:
        if pw.startswith(pre) and d not in _PLAINTEXT_SCHEMES:
            return name
    return d

def weak_default_scheme(s: str) -> Optional[str]:
    c = scheme_class(s)
    if c == "plaintext":
        return "critical"
    if c == "weak":
        return "high"
    if c == "fast":
        return "medium"
    return None

def secret_weak(s: str, min_len: int) -> Optional[str]:
    if not s:
        return None
    low = s.lower()
    if low in _WEAK_SECRETS or low in _DOVEADM_DOC_SECRETS:
        return "dictionary / documentation value"
    if len(set(s)) <= 2:
        return "repeated characters"
    if len(s) < min_len:
        return "only " + str(len(s)) + " characters (< " + str(min_len) + ")"
    if re.fullmatch(r"[a-z]+\d{0,4}", s) and len(s) < 24:
        return "lowercase word pattern"
    return None

def _der_len(b: bytes, i: int) -> Tuple[int, int]:
    first = b[i]
    if first < 0x80:
        return i + 1, first
    n = first & 0x7F
    return i + 1 + n, int.from_bytes(b[i + 1:i + 1 + n], "big")

def dh_bits(p: Path) -> Optional[int]:
    """Bit length of the prime in a PEM 'DH PARAMETERS' block (stdlib DER walk)."""
    try:
        txt = p.read_text(encoding="ascii", errors="ignore")
    except OSError:
        return None
    m = re.search(r"-----BEGIN (?:X9\.42 )?DH PARAMETERS-----(.*?)-----END", txt, re.S)
    if not m:
        return None
    try:
        der = base64.b64decode("".join(m.group(1).split()))
        if not der or der[0] != 0x30:
            return None
        i, _ln = _der_len(der, 1)
        if der[i] != 0x02:
            return None
        j, ln = _der_len(der, i + 1)
        prime = der[j:j + ln].lstrip(b"\x00")
        return int.from_bytes(prime, "big").bit_length()
    except (binascii.Error, IndexError, ValueError):
        return None

def ref_path(v: str) -> Tuple[str, bool]:
    """('/path', True) for '<file' values; (value, False) otherwise."""
    s = (v or "").strip()
    if s.startswith("<"):
        return s[1:].strip(), True
    return s, False

def is_hidden(v: Optional[str]) -> bool:
    return v is None or v.strip() == "" or "hidden" in v.lower()

def perm_issue(p: Path) -> Optional[Tuple[str, str]]:
    if is_world_readable(p):
        return "high", "world-readable (" + mode_str(p) + ")"
    if is_group_readable(p):
        return "low", "group-readable (" + mode_str(p) + ")"
    return None
