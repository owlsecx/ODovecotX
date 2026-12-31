from __future__ import annotations

from .presence import path_is_dir
from typing import List, Tuple
import difflib
import re

from .check_helpers import F, FL, ev
from .config import CONFIG
from .config_parser import Doc, Section
from .knowledge_base import KNOWN_SETTINGS, _DANGEROUS_SIEVE, _SECURITY_SETTINGS, _SYSTEM_BIN_DIRS
from .path_helpers import is_group_writable, is_world_readable, is_world_writable, mode_str, split_list, to_int, yes
from .rule_catalogue import finding

# ═══════════════════════════════════════════════════════════════
# CHECKS — SIEVE / VERSION / HYGIENE / PERMISSIONS
# ═══════════════════════════════════════════════════════════════


# ── SIEVE / PIGEONHOLE ──────────────────────────────────────────

def _sieve_ext_tokens(d: Doc, key: str) -> List[Tuple[str, Section]]:
    """Enabled extensions for sieve_extensions / sieve_global_extensions (2.3 list or 2.4 block form)."""
    out: List[Tuple[str, Section]] = []
    for s in d.root.walk():
        if key in s.settings:
            for t in split_list(s.settings[key][0]):
                if t.startswith("-"):
                    continue
                out.append((t.lstrip("+").lower(), s))
        if s.kind == key:
            for k, (v, _f, _l) in s.settings.items():
                if yes(v):
                    out.append((k.lower(), s))
    return out

def check_sieve(d: Doc) -> FL:
    out: FL = []
    user = _sieve_ext_tokens(d, "sieve_extensions")
    glob_ = _sieve_ext_tokens(d, "sieve_global_extensions")
    bad_u = sorted({t for t, _s in user if t in _DANGEROUS_SIEVE})
    if bad_u:
        sec = next(s for t, s in user if t in _DANGEROUS_SIEVE)
        out.append(F("ODX-110", d, sec, "sieve_extensions" if sec.has("sieve_extensions") else "",
                     "sieve_extensions enables " + ", ".join(bad_u)))
    bad_g = sorted({t for t, _s in glob_ if t in _DANGEROUS_SIEVE})
    if bad_g:
        sec = next(s for t, s in glob_ if t in _DANGEROUS_SIEVE)
        out.append(F("ODX-111", d, sec, "sieve_global_extensions" if sec.has("sieve_global_extensions") else "",
                     "sieve_global_extensions enables " + ", ".join(bad_g)))
    ps = d.plugin_settings()
    for k in ("sieve_pipe_bin_dir", "sieve_execute_bin_dir", "sieve_filter_bin_dir"):
        if k not in ps:
            continue
        v, sec = ps[k]
        p = v.strip().rstrip("/") or "/"
        if p in _SYSTEM_BIN_DIRS:
            out.append(F("ODX-112", d, sec, k, k + " = " + v + " (system binary directory)"))
            continue
        rp = d.real(p, sec)
        if path_is_dir(rp) and CONFIG.get("check_perms", True) and (is_world_writable(rp) or is_group_writable(rp)):
            out.append(F("ODX-112", d, sec, k, k + " = " + v + " mode " + mode_str(rp),
                         severity="high" if is_world_writable(rp) else "medium"))
    if "sieve_max_redirects" in ps:
        v, sec = ps["sieve_max_redirects"]
        n = to_int(v)
        if n is not None and n > 10:
            out.append(F("ODX-113", d, sec, "sieve_max_redirects", ev("sieve_max_redirects", v)))
    return out

# ── VERSION / HYGIENE / PERMISSIONS ─────────────────────────────

def check_version(d: Doc) -> FL:
    out: FL = []
    vt = d.version_t()
    src = "doveconf -n header" if d.version else "dovecot_config_version"
    if vt:
        vs = ".".join(str(x) for x in vt)
        out.append(F("ODX-121", d, evidence="Dovecot " + vs + " (" + src + ")" + (" · OS " + d.os if d.os else "")))
        if vt[:2] <= (2, 2):
            out.append(F("ODX-120", d, evidence="Dovecot " + vs + " — 2.2 series EOL",
                         severity="low" if vt[:2] < (2, 2) else None))
    return out

def check_hygiene(d: Doc) -> FL:
    out: FL = []
    for msg, disp, ln in d.errors:
        out.append(finding("ODX-134", file=disp, line=ln, evidence=msg))
    for pat, disp, ln in d.missing_includes:
        out.append(finding("ODX-133", file=disp, line=ln, evidence="!include " + pat))
    for k, scope, disp, ln in d.dups:
        out.append(finding("ODX-135", file=disp, line=ln, evidence=k + " (" + scope + ")"))
    for s in d.root.walk():
        if s is not d.root and s.kind not in ("protocol", "local", "remote", "local_name"):
            continue
        for k in s.settings:
            if k in KNOWN_SETTINGS:
                continue
            cm = difflib.get_close_matches(k, sorted(_SECURITY_SETTINGS), 1, 0.85)
            if cm and cm[0] != k:
                f, ln = s.loc(k)
                out.append(finding("ODX-136", file=f, line=ln, evidence=k + " → did you mean " + cm[0] + "?"))
    return out

def _text_has_secret(text: str) -> bool:
    return bool(re.search(r"^\s*(doveadm_password|doveadm_api_key|ssl_key_password|ssl_server_key_password|"
                          r"imapc_password|auth_policy_hash_nonce|dnpass|mail_crypt_private_password)\s*=\s*\S",
                          text, re.M) or "PRIVATE KEY-----" in text or re.search(r"password=\S", text) is not None)

def check_perms(d: Doc) -> FL:
    out: FL = []
    if not CONFIG.get("check_perms", True):
        return out
    for disp, real in d.files.items():
        if is_world_writable(real):
            out.append(finding("ODX-131", file=disp, evidence="mode " + mode_str(real)))
        elif is_group_writable(real):
            out.append(finding("ODX-132", file=disp, evidence="mode " + mode_str(real)))
        if is_world_readable(real) and (disp in d.secret_files or _text_has_secret(d.texts.get(disp, ""))):
            out.append(finding("ODX-130", file=disp, evidence="mode " + mode_str(real) + " and holds secrets"))
    return out
