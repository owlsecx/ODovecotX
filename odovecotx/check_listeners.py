from __future__ import annotations

from typing import Any, Dict, List, Optional, Set, Tuple
import ipaddress

from .check_helpers import F, FL, ev, is_hidden, plaintext_allowed, protocols, secret_weak, ssl_mode
from .config import CONFIG
from .config_parser import Doc
from .knowledge_base import _DEFAULT_PORTS
from .path_helpers import listen_scope, mask_secret, split_list, to_int, yes

# ═══════════════════════════════════════════════════════════════
# CHECKS — LISTENERS & NETWORK EXPOSURE
# ═══════════════════════════════════════════════════════════════


# ── LISTENERS & NETWORK EXPOSURE ────────────────────────────────

def effective_listeners(d: Doc) -> List[Dict[str, Any]]:
    """inet_listeners (explicit + implicit defaults when the full config is known)."""
    listen = d.g("listen", "*, ::") or "*, ::"
    out: List[Dict[str, Any]] = []
    seen: Set[Tuple[str, str]] = set()
    for svc in d.services():
        for li in svc.sub("inet_listener"):
            name = li.name or "?"
            port = to_int(li.get("port"), _DEFAULT_PORTS.get(name, -1))
            if svc.name == "doveadm" and li.get("port") is None and name != "http":
                port = to_int(d.g("doveadm_port"), 0)
            addr = li.get("address") or listen
            out.append({"service": svc.name, "name": name, "port": port, "address": addr,
                        "ssl": yes(li.get("ssl")), "sec": li, "implicit": False})
            seen.add((svc.name, name))
    if d.complete:
        protos = protocols(d)
        implicit = [("imap", "imap-login", "imap", 143, False), ("imap", "imap-login", "imaps", 993, True),
                    ("pop3", "pop3-login", "pop3", 110, False), ("pop3", "pop3-login", "pop3s", 995, True),
                    ("sieve", "managesieve-login", "sieve", 4190, False)]
        for proto, svc, name, port, ssl_ in implicit:
            if proto in protos and (svc, name) not in seen:
                out.append({"service": svc, "name": name, "port": port, "address": listen, "ssl": ssl_,
                            "sec": None, "implicit": True})
    return out

def _lev(l: Dict[str, Any]) -> str:
    return ("service " + l["service"] + " inet_listener " + l["name"] + " address=" + str(l["address"]).strip() +
            " port=" + str(l["port"]) + (" ssl=yes" if l["ssl"] else "") + (" (implicit default)" if l["implicit"] else ""))

def _lf(d: Doc, rid: str, l: Dict[str, Any], extra: str = "", severity: Optional[str] = None) -> Dict[str, Any]:
    sec = l["sec"]
    return F(rid, d, sec, "port" if sec is not None and sec.has("port") else "", _lev(l) + extra, severity=severity)

def check_listeners(d: Doc) -> FL:
    out: FL = []
    sslm = ssl_mode(d)
    pt = plaintext_allowed(d)
    for l in effective_listeners(d):
        if l["port"] is None or l["port"] == 0:
            continue
        scope = listen_scope(l["address"])
        svc, name = l["service"], l["name"]
        if svc == "imap-login" and name == "imap" and scope == "all" and sslm != "required" and not l["ssl"]:
            out.append(_lf(d, "ODX-070", l, ", global ssl = " + (sslm or "unset"), severity="high" if pt else None))
        elif svc == "pop3-login" and name == "pop3" and scope == "all" and sslm != "required" and not l["ssl"]:
            out.append(_lf(d, "ODX-071", l, ", global ssl = " + (sslm or "unset"), severity="high" if pt else None))
        elif svc == "lmtp" and scope != "local":
            out.append(_lf(d, "ODX-072", l, severity=None if scope == "all" else "medium"))
        elif svc == "doveadm":
            if name == "http":
                if scope != "local":
                    out.append(_lf(d, "ODX-075", l))
            elif scope != "local" and not l["ssl"]:
                out.append(_lf(d, "ODX-073", l))
        elif svc in ("stats", "old-stats") and scope != "local":
            out.append(_lf(d, "ODX-076", l))
    pw = d.g("doveadm_password")
    if pw is not None and not is_hidden(pw):
        d.secret_files.add(d.loc("doveadm_password")[0])
        why = secret_weak(pw, int(CONFIG.get("min_doveadm_pw_len", 16)))
        if why:
            out.append(F("ODX-074", d, d.root, "doveadm_password", "doveadm_password = " + mask_secret(pw) + " — " + why))
    for k in ("doveadm_api_key", "auth_policy_hash_nonce", "imapc_password"):
        if d.g(k) and not is_hidden(d.g(k)):
            d.secret_files.add(d.loc(k)[0])
    for k in ("login_trusted_networks", "haproxy_trusted_networks"):
        for v, sec in d.scoped(k):
            broad = []
            for t in split_list(v):
                try:
                    n = ipaddress.ip_network(t, strict=False)
                except ValueError:
                    continue
                if (n.version == 4 and n.prefixlen < 16) or (n.version == 6 and n.prefixlen < 48):
                    broad.append(t)
            if broad:
                sev = "critical" if any(b.endswith("/0") for b in broad) else None
                out.append(F("ODX-078", d, sec, k, k + " = " + " ".join(broad), severity=sev))
    for v, sec in d.scoped("imap_id_send"):
        toks = [t.lower().strip("\"'") for t in split_list(v)]
        if any(t in ("version", "os", "os-version") for t in toks):
            out.append(F("ODX-080", d, sec, "imap_id_send", ev("imap_id_send", v, sec)))
    return out
