from __future__ import annotations

from .check_helpers import F, FL, ev, mechanisms, plaintext_allowed, ssl_mode
from .config_parser import Doc, db_driver, db_info
from .path_helpers import dur_secs, listen_scope, no, yes

# ═══════════════════════════════════════════════════════════════
# CHECKS — AUTHENTICATION
# ═══════════════════════════════════════════════════════════════


# ── AUTHENTICATION ──────────────────────────────────────────────

def check_auth(d: Doc) -> FL:
    out: FL = []
    sslm = ssl_mode(d)
    # plaintext auth (global + filters)
    pt_global = plaintext_allowed(d)
    hits = [("disable_plaintext_auth", v, sec) for v, sec in d.scoped("disable_plaintext_auth")] + \
        [("auth_allow_cleartext", v, sec) for v, sec in d.scoped("auth_allow_cleartext")]
    flagged = False
    for k, v, sec in hits:
        bad = no(v) if k == "disable_plaintext_auth" else yes(v)
        if not bad:
            continue
        if sec.kind == "remote" and listen_scope(sec.name) == "local":
            continue
        out.append(F("ODX-001", d, sec, k, ev(k, v, sec)))
        flagged = True
    if not flagged and (d.complete or d.root.has("disable_plaintext_auth") or d.root.has("auth_allow_cleartext")):
        if not pt_global:
            k = "auth_allow_cleartext" if d.root.has("auth_allow_cleartext") else "disable_plaintext_auth"
            out.append(F("ODX-064", d, d.root if d.root.has(k) else None, k, ev(k, d.g(k, "yes (default)"))))
    mechs, explicit = mechanisms(d)
    if explicit or d.complete:
        mk = "auth_mechanisms"
        mv = d.g(mk, "plain (default)")
        if ("plain" in mechs or "login" in mechs) and sslm not in ("required", ""):
            out.append(F("ODX-002", d, d.root if explicit else None, mk, ev(mk, mv) + ", ssl = " + (sslm or "unset")))
        legacy = [m for m in mechs if m in ("cram-md5", "digest-md5")]
        if legacy:
            out.append(F("ODX-003", d, d.root, mk, ev(mk, mv)))
        if "anonymous" in mechs:
            out.append(F("ODX-004", d, d.root, mk, ev(mk, mv)))
    for v, sec in d.scoped("auth_verbose_passwords"):
        lv = v.lower()
        if lv in ("plain", "yes"):
            out.append(F("ODX-006", d, sec, "auth_verbose_passwords", ev("auth_verbose_passwords", v, sec)))
        elif lv.startswith("sha1"):
            out.append(F("ODX-006", d, sec, "auth_verbose_passwords", ev("auth_verbose_passwords", v, sec) +
                         " (hashed prefix — still guessable)", severity="low"))
    for v, sec in d.scoped("auth_debug_passwords"):
        if yes(v):
            out.append(F("ODX-007", d, sec, "auth_debug_passwords", ev("auth_debug_passwords", v, sec)))
    for v, sec in d.scoped("auth_debug"):
        if yes(v):
            out.append(F("ODX-008", d, sec, "auth_debug", ev("auth_debug", v, sec)))
    afd = d.g("auth_failure_delay")
    if afd is not None:
        s = dur_secs(afd)
        if s is not None and s < 1:
            out.append(F("ODX-009", d, d.root, "auth_failure_delay", ev("auth_failure_delay", afd)))
    if d.complete and not d.g("auth_policy_server_url"):
        out.append(F("ODX-010", d, evidence="auth_policy_server_url not set (only built-in auth penalty)"))
    if yes(d.g("auth_allow_weak_schemes")):
        out.append(F("ODX-014", d, d.root, "auth_allow_weak_schemes", ev("auth_allow_weak_schemes", "yes")))
    # master users
    sep = d.g("auth_master_user_separator")
    masters = [s for s in d.dbs("passdb") if yes(s.get("master")) or yes(db_info(s)["kv"].get("master"))]
    if sep or masters:
        evs = []
        if sep:
            evs.append("auth_master_user_separator = " + sep)
        if masters:
            evs.append(str(len(masters)) + " master passdb(s)")
        out.append(F("ODX-011", d, d.root if sep else masters[0], "auth_master_user_separator" if sep else "",
                     ", ".join(evs)))
    for s in masters:
        if "allow_nets" not in s.text_blob():
            out.append(F("ODX-012", d, s, "", "passdb " + (db_driver(s) or "?") + " master = yes without allow_nets"))
    return out
