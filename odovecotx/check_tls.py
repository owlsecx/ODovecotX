from __future__ import annotations

from .presence import path_exists, path_is_file
from typing import List
import re

from .check_helpers import F, FL, dh_bits, ev, is_hidden, perm_issue, ref_path, ssl_mode
from .config import CONFIG
from .config_parser import Doc
from .knowledge_base import _LEGACY_PROTOCOLS, _WEAK_CIPHER_RE, _WEAK_CIPHER_TOKENS
from .path_helpers import mask_secret, no, split_list

# ═══════════════════════════════════════════════════════════════
# CHECKS — SSL / TLS
# ═══════════════════════════════════════════════════════════════


# ── SSL / TLS ───────────────────────────────────────────────────

_KEY_SETTINGS = {"ssl_key", "ssl_alt_key", "ssl_server_key_file", "ssl_client_key", "ssl_client_key_file"}
_CERT_SETTINGS = {"ssl_cert", "ssl_alt_cert", "ssl_server_cert_file", "ssl_ca", "ssl_server_ca_file",
                  "ssl_client_cert", "ssl_client_cert_file", "ssl_client_ca_file"}

def weak_cipher_tokens(v: str) -> List[str]:
    toks = [t for t in re.split(r"[:\s,]+", v or "") if t]
    neg = {t[1:].split("@")[0].upper() for t in toks if t.startswith("!") or t.startswith("-")}
    bad: List[str] = []
    for t in toks:
        if t[0] in "!-":
            continue
        base = t.lstrip("+").split("@")[0]
        u = base.upper()
        if u in _WEAK_CIPHER_TOKENS or _WEAK_CIPHER_RE.search(base):
            bad.append(base)
        elif u in ("ALL", "COMPLEMENTOFALL", "COMPLEMENTOFDEFAULT"):
            missing = [x for x in ("ANULL", "ENULL", "EXPORT", "RC4", "3DES", "MD5") if x not in neg and
                       not (x == "ANULL" and "ADH" in neg) and not (x == "3DES" and "DES" in neg)]
            if missing:
                bad.append(base + " without !" + "/!".join(m.replace("ANULL", "aNULL").replace("ENULL", "eNULL")
                                                        for m in missing))
        elif u == "HIGH" and "ANULL" not in neg and "ADH" not in neg:
            bad.append("HIGH without !aNULL")
    return bad

def check_tls(d: Doc) -> FL:
    out: FL = []
    sslm = ssl_mode(d)
    for v, sec in d.scoped("ssl"):
        lv = v.lower()
        if lv == "no":
            out.append(F("ODX-050", d, sec, "ssl", ev("ssl", v, sec)))
        elif lv == "yes":
            out.append(F("ODX-051", d, sec, "ssl", ev("ssl", v, sec)))
    if not d.root.has("ssl") and d.complete:
        out.append(F("ODX-051", d, evidence="ssl not set (default yes = STARTTLS optional)"))
    minp, mk = d.first("ssl_min_protocol", "ssl_server_min_protocol")
    vt = d.version_t()
    weak_proto = False
    if minp is not None:
        if minp.strip().lower() in _LEGACY_PROTOCOLS:
            out.append(F("ODX-052", d, d.root, mk, ev(mk, minp)))
            weak_proto = True
    elif vt and vt[:2] == (2, 3) and (len(vt) < 3 or vt[2] < 15) and sslm != "no":
        out.append(F("ODX-052", d, evidence="ssl_min_protocol unset — default TLSv1 before Dovecot 2.3.15 (version " +
                     d.version + ")"))
        weak_proto = True
    sp = d.g("ssl_protocols")
    if sp is not None:
        toks = [t.lower() for t in split_list(sp)]
        neg = {t[1:] for t in toks if t.startswith("!")}
        pos = [t for t in toks if not t.startswith("!")]
        legacy = [t for t in pos if t in ("sslv2", "sslv3", "tlsv1", "tlsv1.1")]
        if legacy or not ({"tlsv1", "tlsv1.1"} <= neg or pos and all(t in ("tlsv1.2", "tlsv1.3") for t in pos)):
            out.append(F("ODX-052", d, d.root, "ssl_protocols", ev("ssl_protocols", sp)))
            weak_proto = True
    for v, sec in d.scoped("ssl_cipher_list"):
        bad = weak_cipher_tokens(v)
        if bad:
            out.append(F("ODX-053", d, sec, "ssl_cipher_list", "ssl_cipher_list contains " + ", ".join(bad[:5])))
    psc, pk = d.first("ssl_prefer_server_ciphers", "ssl_server_prefer_ciphers")
    if psc is not None and (no(psc) or psc.lower() == "client"):
        out.append(F("ODX-054", d, d.root, pk, ev(pk, psc)))
    elif psc is None and d.complete and sslm != "no" and (not vt or vt[:2] < (2, 4)):
        out.append(F("ODX-054", d, evidence="ssl_prefer_server_ciphers unset (default no)"))
    if sslm != "no" and (d.complete or d.root.has("ssl_dh") or d.root.has("ssl_server_dh_file")):
        dh, dk = d.first("ssl_dh", "ssl_server_dh_file")
        if is_hidden(dh) and dh:
            pass
        elif dh is None or not dh.strip():
            if d.complete and (not vt or vt >= (2, 3)):
                out.append(F("ODX-055", d, evidence="ssl_dh not set"))
        else:
            path, _isref = ref_path(dh)
            if "BEGIN DH PARAMETERS" in dh:
                pass
            else:
                rp = d.real(path, d.root)
                if not path_is_file(rp):
                    if d.local_files():
                        out.append(F("ODX-058", d, d.root, dk, dk + " → " + path + " not found"))
                else:
                    bits = dh_bits(rp)
                    mn = int(CONFIG.get("min_dh_bits", 2048))
                    if bits is not None and bits < mn:
                        out.append(F("ODX-056", d, d.root, dk, dk + " " + path + " = " + str(bits) + " bits"))
    # certificate / key material (any scope)
    for k, v, sec in d.all_settings(_KEY_SETTINGS | _CERT_SETTINGS):
        if is_hidden(v):
            continue
        if k in _KEY_SETTINGS and "PRIVATE KEY" in v:
            out.append(F("ODX-059", d, sec, k, k + " = <inline PEM, " + str(len(v)) + " bytes, masked>"))
            d.secret_files.add(sec.loc(k)[0])
            continue
        path, _isref = ref_path(v)
        if not path or path.startswith("$") or "%" in path:
            continue
        rp = d.real(path, sec)
        if not path_exists(rp):
            if d.local_files():
                out.append(F("ODX-058", d, sec, k, k + " → " + path + " not found"))
            continue
        if k in _KEY_SETTINGS and CONFIG.get("check_perms", True):
            pi = perm_issue(rp)
            if pi:
                out.append(F("ODX-057", d, sec, k, k + " " + path + " " + pi[1], severity=pi[0]))
    for k in ("ssl_key_password", "ssl_server_key_password"):
        for v, sec in d.scoped(k):
            if not is_hidden(v):
                out.append(F("ODX-060", d, sec, k, k + " = " + mask_secret(v)))
                d.secret_files.add(sec.loc(k)[0])
    for v, sec in d.scoped("ssl_client_require_valid_cert"):
        if no(v):
            out.append(F("ODX-061", d, sec, "ssl_client_require_valid_cert", ev("ssl_client_require_valid_cert", v, sec)))
    for k in ("imapc_ssl_verify", "submission_relay_ssl_verify"):
        if no(d.g(k)):
            out.append(F("ODX-061", d, d.root, k, ev(k, d.g(k))))
    if sslm == "required" and not weak_proto and not any(f["rule"] == "ODX-050" for f in out):
        if minp is not None or not vt or vt >= (2, 3, 15) or vt[:1] >= (3,):
            out.append(F("ODX-063", d, d.root, "ssl", "ssl = required, min protocol " + (minp or "TLSv1.2 (default)")))
    return out
