from __future__ import annotations

from .presence import path_is_file
from pathlib import Path
from typing import Dict, List, Set, Tuple
import glob
import re

from .check_helpers import F, FL, detect_scheme, scheme_class, weak_default_scheme
from .config import CONFIG
from .config_parser import Doc, Section, db_info
from .path_helpers import is_group_writable, is_world_readable, is_world_writable, mask_secret, mode_str, yes
from .rule_catalogue import finding

# ═══════════════════════════════════════════════════════════════
# CHECKS — passdb / userdb (passwd-file)
# ═══════════════════════════════════════════════════════════════


# ── passdb / userdb  — passwd-file analysis (hashes never printed) ────

def _expand_db_path(d: Doc, path: str, sec: Section) -> Tuple[List[Path], bool]:
    """Resolve a passwd-file path; %variables become globs. Returns (paths, templated)."""
    if not path:
        return [], False
    templ = "%" in path
    if templ:
        pat = re.sub(r"%\{[^}]*\}|%[A-Za-z]", "*", path)
        rp = d.real(pat, sec)
        return [Path(x) for x in sorted(glob.glob(str(rp)))[:50]], True
    return [d.real(path, sec)], False

def analyze_passwd_file(d: Doc, real: Path, role: str, default_scheme: str) -> FL:
    out: FL = []
    disp = d.ctx.display(real)
    try:
        text = real.read_text(encoding="utf-8", errors="replace")
    except OSError as e:
        return [finding("ODX-139", file=disp, evidence=str(e))]
    if CONFIG.get("check_perms", True):
        if is_world_writable(real) or is_group_writable(real):
            out.append(finding("ODX-025", file=disp, evidence=role + " file mode " + mode_str(real)))
        if is_world_readable(real) and role != "userdb":
            out.append(finding("ODX-024", file=disp, evidence=role + " file mode " + mode_str(real)))
    counts: Dict[str, int] = {}
    users_by_class: Dict[str, List[str]] = {}
    for ln, raw in enumerate(text.splitlines(), 1):
        st = raw.strip()
        if not st or st.startswith("#"):
            continue
        parts = st.split(":")
        user = parts[0]
        pw = parts[1] if len(parts) > 1 else ""
        uid = parts[2] if len(parts) > 2 else ""
        gid = parts[3] if len(parts) > 3 else ""
        shown = (user[:3] + "…") if len(user) > 3 else user
        if role != "userdb":
            if pw == "":
                out.append(finding("ODX-026", file=disp, line=ln, evidence="user " + shown + ": empty password field"))
            elif pw[:1] in ("*", "!") or pw in ("x", "{NONE}"):
                pass
            else:
                sch = detect_scheme(pw, default_scheme)
                counts[sch] = counts.get(sch, 0) + 1
                users_by_class.setdefault(scheme_class(sch), []).append(shown)
        if uid.strip() == "0" or gid.strip() == "0":
            out.append(finding("ODX-029", file=disp, line=ln, evidence="user " + shown + " uid=" + uid + " gid=" + gid))
    if counts:
        summ = ", ".join(k + "×" + str(v) for k, v in sorted(counts.items(), key=lambda x: -x[1]))
        for cls, rid in (("plaintext", "ODX-020"), ("weak", "ODX-021"), ("fast", "ODX-022")):
            if users_by_class.get(cls):
                u = users_by_class[cls]
                out.append(finding(rid, file=disp, evidence=str(len(u)) + " entr" + ("y" if len(u) == 1 else "ies") +
                                   " (" + ", ".join(u[:3]) + ("…" if len(u) > 3 else "") + ") — schemes: " + summ))
        if set(users_by_class) <= {"strong"}:
            out.append(finding("ODX-023", file=disp, evidence=summ))
    return out

def check_passdb(d: Doc) -> FL:
    out: FL = []
    seen: Set[str] = set()
    for kind in ("passdb", "userdb"):
        for sec in d.dbs(kind):
            info_ = db_info(sec)
            drv, kv = info_["driver"], info_["kv"]
            if kind == "passdb":
                if drv == "static":
                    pw = kv.get("password", sec.get("password", ""))
                    if pw:
                        out.append(F("ODX-015", d, sec, "args" if sec.has("args") else "password",
                                     "passdb static password=" + mask_secret(pw)))
                        d.secret_files.add(sec.loc("args")[0] if sec.has("args") else sec.file)
                blob = sec.text_blob().lower()
                if re.search(r"nopassword\s*=\s*(y|yes|1)\b", blob) or yes(sec.get("nopassword")):
                    restricted = "allow_nets" in blob
                    out.append(F("ODX-016", d, sec, "", "passdb " + (drv or "?") + " nopassword" +
                                 (" (allow_nets restricted)" if restricted else ""),
                                 severity="medium" if restricted else None))
                if drv == "passwd-file" and info_["scheme"]:
                    sv = weak_default_scheme(info_["scheme"])
                    if sv:
                        out.append(F("ODX-027", d, sec, "args" if sec.has("args") else "default_password_scheme",
                                     "passwd-file scheme=" + info_["scheme"], severity=sv))
                if re.search(r"ssl\s*=\s*any-cert", blob):
                    out.append(F("ODX-061", d, sec, "", "proxy ssl=any-cert in passdb fields"))
            if drv == "passwd-file" and CONFIG.get("check_passdb_files", True):
                paths, templ = _expand_db_path(d, info_["path"], sec)
                if not paths and d.local_files():
                    out.append(F("ODX-028", d, sec, "args" if sec.has("args") else "", kind + " passwd-file " +
                                 (info_["path"] or "(no path)") + (" — no file matches template" if templ else "")))
                for p in paths:
                    key = str(p) + "|" + kind
                    if not path_is_file(p):
                        if d.local_files():
                            out.append(F("ODX-028", d, sec, "args" if sec.has("args") else "",
                                         kind + " passwd-file " + d.ctx.display(p) + " not found"))
                        continue
                    if str(p) in {k.split("|")[0] for k in seen}:
                        continue
                    seen.add(key)
                    role = kind
                    # a file used by both passdb and userdb is analysed as passdb
                    for other in d.dbs("passdb"):
                        if db_info(other)["path"] == info_["path"]:
                            role = "passdb"
                    out.extend(analyze_passwd_file(d, p, role, info_["scheme"] or "CRYPT"))
            if drv in ("sql", "ldap"):
                path = info_["path"] or sec.get("args", "") or ""
                if path:
                    rp = d.real(path, sec)
                    tag = drv + "|" + str(rp)
                    if tag in seen:
                        continue
                    seen.add(tag)
                    if path_is_file(rp):
                        d.ext_files.append((drv, rp, d.ctx.display(rp)))
                    elif d.local_files():
                        out.append(F("ODX-028", d, sec, "args", kind + " " + drv + " args " + path + " not found"))
    # de-duplicate ext files
    uniq: Dict[str, Tuple[str, Path, str]] = {}
    for k, p, disp in d.ext_files:
        uniq.setdefault(str(p.resolve()), (k, p, disp))
    d.ext_files = list(uniq.values())
    return out
