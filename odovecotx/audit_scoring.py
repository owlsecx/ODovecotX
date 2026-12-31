from __future__ import annotations

from .presence import path_is_dir
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple
import time

from .identity_constants import __version__
from .check_auth import check_auth
from .check_backends import check_ldap_ext, check_sql_ext
from .check_listeners import check_listeners
from .check_passdb import analyze_passwd_file, check_passdb
from .check_services_mail import check_mail, check_services
from .check_sieve_misc import check_hygiene, check_perms, check_sieve, check_version
from .check_tls import check_tls
from .colour_design_system import C
from .config_parser import Doc
from .discovery_summary import dovecot_summary
from .finding_model import SEVERITIES, _SEV_PENALTY, _SEV_RANK, sev_at_least
from .path_helpers import Ctx
from .rule_catalogue import finding
from .ui_primitives import stamp

# ═══════════════════════════════════════════════════════════════
# AUDIT ORCHESTRATION & SCORING
# ═══════════════════════════════════════════════════════════════


def _letter(score: int) -> str:
    for th, g in ((95, "A+"), (85, "A"), (75, "B"), (60, "C"), (45, "D"), (30, "E")):
        if score >= th:
            return g
    return "F"

_GRADE_COLOR = {"A+": C.GREEN + C.BOLD, "A": C.GREEN, "B": C.GREEN, "C": C.YELLOW,
                "D": C.ORANGE, "E": C.RED, "F": C.RED + C.BOLD}

def grade_color(g: str) -> str:
    return _GRADE_COLOR.get(g, C.WHITE)

def compute_score(findings: List[Dict[str, Any]]) -> Dict[str, Any]:
    pen = 0
    per_rule: Dict[str, int] = {}
    counts = {s: 0 for s in SEVERITIES}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
        p = _SEV_PENALTY.get(f["severity"], 0)
        # diminishing returns for repeats of the same rule
        n = per_rule.get(f["rule"], 0)
        per_rule[f["rule"]] = n + 1
        pen += int(p / (1 + n))
    score = max(0, 100 - pen)
    g = _letter(score)
    if counts["critical"] and g not in ("E", "F"):
        g = "E"
    elif counts["high"] >= 3 and g in ("A+", "A", "B", "C"):
        g = "D"
    return {"score": score, "grade": g, "counts": counts}

def dedupe(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    seen: Set[Tuple[str, str, str, int]] = set()
    out = []
    for f in findings:
        k = (f["rule"], f["evidence"], f["file"], f["line"])
        if k in seen:
            continue
        seen.add(k)
        out.append(f)
    return out

def sort_findings(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    return sorted(findings, key=lambda f: (-_SEV_RANK.get(f["severity"], 0), f["rule"],
                                           f["file"], f["line"]))

def _safe_run(ff: List[Dict[str, Any]], fn: Any, display: str) -> None:
    try:
        ff.extend(fn())
    except Exception as e:  # never let one check kill the audit
        ff.append(finding("ODX-138", title="Internal check error", file=display, severity="info",
                          evidence=type(e).__name__ + ": " + str(e)))

_CHECKS: List[Tuple[str, Any]] = [
    ("auth", check_auth), ("passdb", check_passdb), ("tls", check_tls), ("listeners", check_listeners),
    ("services", check_services), ("mail", check_mail), ("sieve", check_sieve), ("version", check_version),
    ("hygiene", check_hygiene),
]

def audit_doc(d: Doc) -> Dict[str, Any]:
    t0 = time.time()
    if not d.texts and not d.read_errors and not d.ext_files:
        d.load()
    ff: List[Dict[str, Any]] = []
    for disp, e in d.read_errors:
        ff.append(finding("ODX-139", file=disp, evidence=e))
    summary: Dict[str, Any] = {}
    role = "Dovecot"
    if d.texts:
        for _name, fn in _CHECKS:
            _safe_run(ff, (lambda f=fn: f(d)), d.display)
        if not d.complete:
            ff.append(finding("ODX-140", file=d.display,
                              evidence="fragment: " + ", ".join(Path(x).name for x in list(d.texts)[:4])))
    for kind, real, disp in d.ext_files:
        fn2 = check_sql_ext if kind == "sql" else check_ldap_ext
        _safe_run(ff, (lambda f=fn2, r=real, ds=disp: f(d, r, ds)), disp)
    if d.texts:
        _safe_run(ff, lambda: check_perms(d), d.display)
        try:
            summary = dovecot_summary(d)
            role = summary.get("role", role)
        except Exception as e:
            ff.append(finding("ODX-138", file=d.display, evidence=type(e).__name__ + ": " + str(e)))
        ff.append(finding("ODX-137", file=d.display,
                          evidence=role + ", " + str(d.n_settings) + " settings, " + str(len(d.files)) + " file(s)"))
    elif d.ext_files:
        role = "Dovecot auth backend"
        summary = {"role": role, "backends": ", ".join(k + ":" + Path(ds).name for k, _p, ds in d.ext_files)}
        ff.append(finding("ODX-137", file=d.display, evidence=summary["backends"]))
    ff = sort_findings(dedupe(ff))
    return {
        "target": d.display, "path": str(d.inputs[0]) if d.inputs else d.display,
        "kind": "dovecot", "role": role, "summary": summary, "findings": ff,
        "score": compute_score(ff), "elapsed": round(time.time() - t0, 3),
        "timestamp": stamp(utc=True) + "Z",
    }

def audit_targets(targets: List[Path], ctx: Ctx, passwd: Optional[List[Path]] = None) -> Dict[str, Any]:
    """Each target (dovecot dir, dovecot.conf, doveconf export, fragment or ext file) → one report."""
    reports: List[Dict[str, Any]] = []
    for p in targets:
        disp = ctx.display(p) + ("/" if path_is_dir(p) else "")
        reports.append(audit_doc(Doc([p], ctx, disp).load()))
    for pf in passwd or []:
        d = Doc([], ctx, ctx.display(pf))
        ff = sort_findings(dedupe(analyze_passwd_file(d, pf, "passdb", "CRYPT")))
        ff.append(finding("ODX-137", file=d.display, evidence="standalone passwd-file"))
        reports.append({"target": d.display, "path": str(pf), "kind": "passwd-file", "role": "passwd-file",
                        "summary": {}, "findings": ff, "score": compute_score(ff), "elapsed": 0.0,
                        "timestamp": stamp(utc=True) + "Z"})
    allf = [f for r in reports for f in r["findings"]]
    return {"tool": "ODovecotX", "version": __version__, "generated": stamp(utc=True) + "Z",
            "root": str(ctx.root) if ctx.root else None, "reports": reports,
            "overall": compute_score(allf)}

def filter_min(result: Dict[str, Any], min_sev: str) -> Dict[str, Any]:
    if min_sev in ("info", "pass", ""):
        return result
    out = dict(result)
    out["reports"] = []
    for r in result["reports"]:
        r2 = dict(r)
        r2["findings"] = [f for f in r["findings"] if sev_at_least(f["severity"], min_sev)]
        out["reports"].append(r2)
    return out

def worst_severity(result: Dict[str, Any]) -> str:
    best = "pass"
    for r in result["reports"]:
        for f in r["findings"]:
            if _SEV_RANK.get(f["severity"], 0) > _SEV_RANK.get(best, 0):
                best = f["severity"]
    return best
