from __future__ import annotations

from pathlib import Path
import re

from .check_helpers import FL, perm_issue, weak_default_scheme
from .config import CONFIG
from .config_parser import Doc, parse_flat
from .knowledge_base import _PRIV_DB_USERS
from .path_helpers import is_group_writable, is_loopback, is_world_writable, mask_secret, mode_str, no, split_list, unquote, yes
from .rule_catalogue import finding

# ═══════════════════════════════════════════════════════════════
# CHECKS — SQL / LDAP backend ext files
# ═══════════════════════════════════════════════════════════════


# ── SQL / LDAP backend ext files ────────────────────────────────

_CONN_KV_RE = re.compile(r"([A-Za-z_]+)\s*=\s*(\"[^\"]*\"|'[^']*'|\S+)")

def check_sql_ext(d: Doc, real: Path, disp: str) -> FL:
    out: FL = []
    try:
        text = real.read_text(encoding="utf-8", errors="replace")
    except OSError as e:
        return [finding("ODX-139", file=disp, evidence=str(e))]
    sec = parse_flat(text, disp)
    drv = (sec.get("driver") or "").lower()
    conn = sec.get("connect") or ""
    cf_, cl = sec.loc("connect")
    kv = {k.lower(): unquote(v) for k, v in _CONN_KV_RE.findall(conn)}
    pw = kv.get("password", "")
    if pw:
        pi = perm_issue(real) if CONFIG.get("check_perms", True) else None
        if pi:
            out.append(finding("ODX-030", file=disp, line=cl, severity=pi[0],
                               evidence="connect password=" + mask_secret(pw) + "; file " + pi[1]))
        else:
            out.append(finding("ODX-031", file=disp, line=cl, evidence="connect password=" + mask_secret(pw) +
                               " (file " + mode_str(real) + ")"))
    hosts = split_list(kv.get("host", ""))
    remote = [h for h in hosts if not h.startswith("/") and not is_loopback(h)]
    if drv in ("mysql", "pgsql", "postgres", "postgresql") and remote:
        tls = False
        if drv == "mysql":
            tls = bool(kv.get("ssl_ca") or kv.get("ssl_ca_path") or kv.get("ssl_cert"))
            if no(kv.get("ssl_verify_server_cert")) and tls:
                out.append(finding("ODX-032", file=disp, line=cl, severity="low",
                                   evidence="mysql ssl_verify_server_cert=no to " + ",".join(remote)))
        else:
            tls = kv.get("sslmode", "prefer").lower() in ("require", "verify-ca", "verify-full")
        if not tls:
            out.append(finding("ODX-032", file=disp, line=cl, evidence=drv + " host=" + ",".join(remote) +
                               (" sslmode=" + kv["sslmode"] if "sslmode" in kv else " (no TLS parameters)")))
    user = kv.get("user", "").lower()
    if user in _PRIV_DB_USERS:
        out.append(finding("ODX-033", file=disp, line=cl, evidence="connect user=" + user))
    dps = sec.get("default_pass_scheme")
    if dps is not None:
        sv = weak_default_scheme(dps)
        if sv:
            out.append(finding("ODX-027", file=disp, line=sec.loc("default_pass_scheme")[1], severity=sv,
                               evidence="default_pass_scheme = " + dps))
    elif sec.get("password_query"):
        out.append(finding("ODX-027", file=disp, severity="medium",
                           evidence="default_pass_scheme unset (default MD5-CRYPT for entries without {SCHEME})"))
    if CONFIG.get("check_perms", True) and (is_world_writable(real) or is_group_writable(real)):
        out.append(finding("ODX-131" if is_world_writable(real) else "ODX-132", file=disp,
                           evidence="mode " + mode_str(real)))
    return out

def check_ldap_ext(d: Doc, real: Path, disp: str) -> FL:
    out: FL = []
    try:
        text = real.read_text(encoding="utf-8", errors="replace")
    except OSError as e:
        return [finding("ODX-139", file=disp, evidence=str(e))]
    sec = parse_flat(text, disp)
    uris = split_list(sec.get("uris", ""))
    hosts = split_list(sec.get("hosts", ""))
    targets = uris + ["ldap://" + h for h in hosts]
    starttls = yes(sec.get("tls"))
    plain = []
    for u in targets:
        lu = u.lower()
        if lu.startswith("ldaps://") or lu.startswith("ldapi://"):
            continue
        host = re.sub(r"^ldap://", "", lu).split("/")[0].rsplit(":", 1)[0] if lu.count(":") <= 2 else lu
        if not is_loopback(host.strip("[]")):
            plain.append(u)
    if plain and not starttls:
        k = "uris" if uris else "hosts"
        out.append(finding("ODX-040", file=disp, line=sec.loc(k)[1],
                           evidence=k + " = " + " ".join(plain) + ", tls = " + (sec.get("tls") or "no (default)")))
    trc = (sec.get("tls_require_cert") or "").lower()
    if trc in ("never", "allow"):
        out.append(finding("ODX-041", file=disp, line=sec.loc("tls_require_cert")[1],
                           evidence="tls_require_cert = " + trc))
    dnp = sec.get("dnpass") or ""
    if dnp:
        pi = perm_issue(real) if CONFIG.get("check_perms", True) else None
        if pi:
            out.append(finding("ODX-042", file=disp, line=sec.loc("dnpass")[1], severity=pi[0],
                               evidence="dnpass = " + mask_secret(dnp) + "; file " + pi[1]))
        else:
            out.append(finding("ODX-045", file=disp, line=sec.loc("dnpass")[1],
                               evidence="dnpass = " + mask_secret(dnp)))
    auth_bind = yes(sec.get("auth_bind"))
    pa = sec.get("pass_attrs")
    if not auth_bind and (pa is None or "userpassword" in pa.lower()):
        out.append(finding("ODX-044", file=disp, line=sec.loc("pass_attrs")[1] if pa else 0,
                           evidence="auth_bind = " + (sec.get("auth_bind") or "no (default)") + ", pass_attrs = " +
                           (pa if pa else "(default uid=user,userPassword=password)")))
        dps = sec.get("default_pass_scheme")
        if dps is not None and weak_default_scheme(dps):
            out.append(finding("ODX-027", file=disp, line=sec.loc("default_pass_scheme")[1],
                               severity=weak_default_scheme(dps), evidence="default_pass_scheme = " + dps))
    if CONFIG.get("check_perms", True) and (is_world_writable(real) or is_group_writable(real)):
        out.append(finding("ODX-131" if is_world_writable(real) else "ODX-132", file=disp,
                           evidence="mode " + mode_str(real)))
    return out
