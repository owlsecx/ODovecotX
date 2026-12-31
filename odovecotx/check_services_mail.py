from __future__ import annotations

from .presence import path_is_dir
from typing import List
import re
import stat

from .check_helpers import F, FL, ev
from .config import CONFIG
from .config_parser import Doc, db_driver
from .knowledge_base import _LOGIN_SERVICES, _NO_ROOT_SERVICES, _ROOT_NEEDING_PASSDB
from .path_helpers import file_mode, is_world_writable, mode_str, no, parse_mode, to_int, yes

# ═══════════════════════════════════════════════════════════════
# CHECKS — SERVICES / PROCESS ISOLATION + MAIL STORAGE
# ═══════════════════════════════════════════════════════════════


# ── SERVICES / PROCESS ISOLATION ────────────────────────────────

def check_services(d: Doc) -> FL:
    out: FL = []
    drivers = {db_driver(s) for s in d.dbs("passdb")} | {db_driver(s) for s in d.dbs("userdb")}
    for svc in d.services():
        for ul in svc.sub("unix_listener") + svc.sub("fifo_listener"):
            m = parse_mode(ul.get("mode"))
            if m is None or not m & 0o006:
                continue
            e = "service " + svc.name + " unix_listener " + ul.name + " mode = " + str(ul.get("mode"))
            if svc.name in ("auth", "auth-worker") or ul.name.startswith("auth") or "auth" in ul.name:
                sev = "medium" if (ul.name.endswith("auth-client") or ul.name.endswith("/auth")) and not m & 0o002 else None
                out.append(F("ODX-090", d, ul, "mode", e, severity=sev))
        if svc.name in _LOGIN_SERVICES:
            ch = svc.settings.get("chroot")
            if ch is not None and ch[0].strip() == "":
                out.append(F("ODX-091", d, svc, "chroot", "service " + svc.name + " chroot = (empty)"))
            sc = svc.get("service_count")
            rc = svc.get("restart_request_count")
            hp = (sc is not None and sc.strip() == "0") or (rc is not None and rc.strip().lower() in ("0", "unlimited"))
            if hp and not svc.has("process_min_avail"):
                k = "service_count" if sc is not None else "restart_request_count"
                out.append(F("ODX-092", d, svc, k, "service " + svc.name + " " + k + " = " + str(svc.get(k)) +
                             " without process_min_avail"))
        u = (svc.get("user") or "").strip()
        if u == "root" and svc.name in _NO_ROOT_SERVICES:
            out.append(F("ODX-093", d, svc, "user", "service " + svc.name + " user = root"))
        if svc.name == "auth-worker" and u == "root" and drivers and not (drivers & _ROOT_NEEDING_PASSDB):
            out.append(F("ODX-095", d, svc, "user", "service auth-worker user = root; passdb/userdb drivers: " +
                         ", ".join(sorted(x for x in drivers if x))))
    lc = d.g("login_chroot")
    if lc is not None and no(lc):
        out.append(F("ODX-091", d, d.root, "login_chroot", ev("login_chroot", lc)))
    dlu = d.g("default_login_user")
    if dlu is not None and dlu.strip() in ("dovecot", "root", d.g("default_internal_user", "dovecot")):
        out.append(F("ODX-094", d, d.root, "default_login_user", ev("default_login_user", dlu),
                     severity="high" if dlu.strip() == "root" else None))
    return out

# ── MAIL STORAGE & PRIVILEGES ───────────────────────────────────

def mail_dirs(v: str) -> List[str]:
    """Static directory prefixes from a mail_location / mail_home / mail_path value."""
    out: List[str] = []
    s = v.strip()
    m = re.match(r"^([a-z0-9]+):(.*)$", s)
    rest = m.group(2) if m else s
    parts = rest.split(":")
    cands = [parts[0]] + [p.split("=", 1)[1] for p in parts[1:] if "=" in p]
    for c in cands:
        c = c.strip()
        if not c.startswith("/"):
            continue
        cut = len(c)
        for tok in ("%", "~", "$"):
            i = c.find(tok)
            if i >= 0:
                cut = min(cut, i)
        base = c[:cut]
        if cut < len(c):
            base = base.rsplit("/", 1)[0] if not base.endswith("/") else base.rstrip("/")
        base = base.rstrip("/") or "/"
        if base not in out:
            out.append(base)
    return out

def check_mail(d: Doc) -> FL:
    out: FL = []
    mpg = d.g("mail_privileged_group")
    if mpg is not None and mpg.strip() == "mail":
        out.append(F("ODX-100", d, d.root, "mail_privileged_group", ev("mail_privileged_group", mpg)))
    for k, rid0 in (("first_valid_uid", "ODX-101"), ("first_valid_gid", "ODX-102")):
        v = d.g(k)
        n = to_int(v)
        if n is None:
            continue
        if n == 0:
            out.append(F(rid0, d, d.root, k, ev(k, v)))
    for k, v, sec in d.all_settings({"mail_location", "mail_home", "mail_path", "mail_inbox_path",
                                     "mail_index_path", "mail_control_path"}):
        for base in mail_dirs(v):
            rp = d.real(base, sec)
            if path_is_dir(rp) and CONFIG.get("check_perms", True) and is_world_writable(rp):
                m = file_mode(rp) or 0
                sticky = bool(m & stat.S_ISVTX)
                out.append(F("ODX-103", d, sec, k, k + " base " + base + " mode " + mode_str(rp) +
                             (" (sticky)" if sticky else ""), severity="medium" if sticky else None))
    if yes(d.g("mail_full_filesystem_access")):
        out.append(F("ODX-105", d, d.root, "mail_full_filesystem_access", ev("mail_full_filesystem_access", "yes")))
    for v, sec in d.scoped("mail_debug"):
        if yes(v):
            out.append(F("ODX-104", d, sec, "mail_debug", ev("mail_debug", v, sec)))
    return out
