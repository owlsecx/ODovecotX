from __future__ import annotations

from .presence import path_is_dir, path_is_file
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple
import glob
import re

from .config import CONFIG
from .path_helpers import Ctx, unquote, ver_tuple

# ═══════════════════════════════════════════════════════════════
# DOVECOT CONFIG PARSER
# ═══════════════════════════════════════════════════════════════


class Section:
    """One configuration scope: the root, a filter (protocol / local / remote) or a block."""

    def __init__(self, kind: str, name: str = "", parent: Optional["Section"] = None,
                 file: str = "", line: int = 0) -> None:
        self.kind = kind
        self.name = name
        self.parent = parent
        self.file = file
        self.line = line
        self.settings: Dict[str, Tuple[str, str, int]] = {}
        self.order: List[Tuple[str, str, str, int]] = []
        self.children: List["Section"] = []

    def get(self, key: str, default: Optional[str] = None) -> Optional[str]:
        v = self.settings.get(key)
        return v[0] if v is not None else default

    def has(self, key: str) -> bool:
        return key in self.settings

    def loc(self, key: str) -> Tuple[str, int]:
        v = self.settings.get(key)
        return (v[1], v[2]) if v else (self.file, self.line)

    def sub(self, kind: str, name: Optional[str] = None) -> List["Section"]:
        return [c for c in self.children if c.kind == kind and (name is None or c.name == name)]

    def walk(self) -> Any:
        yield self
        for c in self.children:
            yield from c.walk()

    def label(self) -> str:
        parts: List[str] = []
        s: Optional[Section] = self
        while s is not None and s.kind != "root":
            parts.append((s.kind + " " + s.name).strip())
            s = s.parent
        return " > ".join(reversed(parts)) or "global"

    def in_kind(self, kind: str) -> Optional["Section"]:
        s = self.parent
        while s is not None:
            if s.kind == kind:
                return s
            s = s.parent
        return None

    def text_blob(self) -> str:
        """All values of this section and its children, for loose keyword searches."""
        out: List[str] = []
        for sec in self.walk():
            for k, (v, _f, _l) in sec.settings.items():
                out.append(k + "=" + v)
        return " ".join(out)

_HEADER_RE = re.compile(r"^#\s*(\d+\.\d+(?:\.\d+)*(?:\.\d+)?)\s*(?:\([0-9a-f]+\))?\s*:\s*(\S+)")
_OS_RE = re.compile(r"^#\s*OS:\s*(.+)$")
_KEY_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_\-./]*$")
_VAR_RE = re.compile(r"\$([A-Za-z_][A-Za-z0-9_]*)")

def split_segments(s: str) -> List[Tuple[str, str]]:
    """Split one logical line into ('open', header) / ('close', '') / ('set', text) segments.

    Braces inside an assignment value (e.g. %{home}, {PLAIN}pw) are kept literally."""
    out: List[Tuple[str, str]] = []
    buf = ""
    q: Optional[str] = None
    vdepth = 0
    for ch in s:
        if q:
            buf += ch
            if ch == q:
                q = None
            continue
        if ch in ("'", '"'):
            q = ch
            buf += ch
            continue
        if ch == "#" and (not buf.strip() or buf[-1:] in (" ", "\t")):
            break
        in_value = "=" in buf
        if ch == "{":
            if in_value:
                vdepth += 1
                buf += ch
                continue
            out.append(("open", buf.strip()))
            buf = ""
            continue
        if ch == "}":
            if in_value and vdepth > 0:
                vdepth -= 1
                buf += ch
                continue
            if buf.strip():
                out.append(("set", buf.strip()))
            out.append(("close", ""))
            buf = ""
            vdepth = 0
            continue
        buf += ch
    if buf.strip():
        out.append(("set", buf.strip()))
    return out

class Doc:
    """A Dovecot configuration tree loaded from one or more files (includes followed)."""

    def __init__(self, inputs: List[Path], ctx: Ctx, display: str) -> None:
        self.inputs = inputs
        self.ctx = ctx
        self.display = display
        self.root = Section("root")
        self.files: Dict[str, Path] = {}
        self.texts: Dict[str, str] = {}
        self.errors: List[Tuple[str, str, int]] = []
        self.read_errors: List[Tuple[str, str]] = []
        self.missing_includes: List[Tuple[str, str, int]] = []
        self.dups: List[Tuple[str, str, str, int]] = []
        self.version = ""
        self.os = ""
        self.export = False
        self.complete = False
        self.secret_files: Set[str] = set()
        self.ext_files: List[Tuple[str, Path, str]] = []   # (kind, real, display) stray sql / ldap ext files
        self.n_settings = 0

    # ── loading ──────────────────────────────────────────────
    def load(self) -> "Doc":
        for p in self.inputs:
            if path_is_dir(p):
                self._load_dir(p)
            else:
                kind = classify_file(p)
                if kind in ("sql", "ldap"):
                    self.ext_files.append((kind, p, self.ctx.display(p)))
                    continue
                if p.name == "dovecot.conf":
                    self.complete = True
                self.load_file(p, self.root, 0)
        if self.export:
            self.complete = True
        return self

    def _load_dir(self, d: Path) -> None:
        main = d / "dovecot.conf"
        if path_is_file(main):
            self.complete = True
            self.load_file(main, self.root, 0)
        else:
            frags = sorted(d.glob("*.conf")) + sorted((d / "conf.d").glob("*.conf")) if path_is_dir(d / "conf.d") \
                else sorted(d.glob("*.conf"))
            for f in frags[: int(CONFIG.get("max_files", 400))]:
                self.load_file(f, self.root, 0)
        loaded = {str(p.resolve()) for p in self.files.values()}
        for sub in (d, d / "conf.d"):
            if not path_is_dir(sub):
                continue
            for f in sorted(sub.glob("*.conf.ext")):
                k = classify_file(f)
                if k in ("sql", "ldap") and str(f.resolve()) not in loaded:
                    self.ext_files.append((k, f, self.ctx.display(f)))

    def load_file(self, real: Path, sec: Section, depth: int) -> None:
        disp = self.ctx.display(real)
        if disp in self.texts:
            return
        if depth > int(CONFIG.get("max_include_depth", 12)):
            self.errors.append(("include depth exceeded", disp, 0))
            return
        try:
            text = real.read_text(encoding="utf-8", errors="replace")
        except OSError as e:
            self.read_errors.append((disp, str(e)))
            return
        self.files[disp] = real
        self.texts[disp] = text
        self.parse_text(text, disp, real, sec, depth)

    def parse_text(self, text: str, disp: str, real: Path, start: Section, depth: int) -> None:
        stack: List[Section] = [start]
        seen_here: Dict[Tuple[int, str], int] = {}
        pending = ""
        pending_line = 0
        for ln, raw in enumerate(text.splitlines(), 1):
            if ln <= 6 and depth == 0:
                m = _HEADER_RE.match(raw.strip())
                if m and not self.version:
                    self.version = m.group(1)
                    self.export = True
                m2 = _OS_RE.match(raw.strip())
                if m2:
                    self.os = m2.group(1).strip()
                    self.export = True
            line = raw.rstrip("\r\n")
            if pending:
                line = pending + " " + line.strip()
            else:
                pending_line = ln
            if line.rstrip().endswith("\\"):
                pending = line.rstrip()[:-1]
                continue
            pending = ""
            st = line.strip()
            if not st or st.startswith("#"):
                continue
            lno = pending_line or ln
            st = re.sub(r"=\s*#\s*hidden\b.*$", "= <hidden>", st)
            if st.startswith("!include"):
                self._include(st, disp, real, stack[-1], lno, depth)
                continue
            for kind, seg in split_segments(st):
                if kind == "open":
                    parts = seg.split(None, 1)
                    if not parts:
                        self.errors.append(("section without a name", disp, lno))
                        parts = ["?"]
                    name = unquote(parts[1]) if len(parts) > 1 else ""
                    s = Section(parts[0], name, stack[-1], disp, lno)
                    stack[-1].children.append(s)
                    stack.append(s)
                elif kind == "close":
                    if len(stack) <= 1:
                        self.errors.append(("unexpected '}'", disp, lno))
                    else:
                        stack.pop()
                else:
                    self._assign(seg, disp, lno, stack[-1], seen_here)
        if len(stack) > 1:
            self.errors.append(("missing '}' for section '" + stack[-1].label() + "' opened at line " +
                                str(stack[-1].line), disp, stack[-1].line))

    def _assign(self, seg: str, disp: str, lno: int, sec: Section, seen: Dict[Tuple[int, str], int]) -> None:
        if "=" not in seg:
            self.errors.append(("cannot parse: " + seg[:60], disp, lno))
            return
        k, v = seg.split("=", 1)
        k = k.strip()
        v = unquote(v.strip())
        if not _KEY_RE.match(k):
            self.errors.append(("invalid setting name: " + k[:40], disp, lno))
            return
        refs_self = ("$" + k) in v
        if refs_self or _VAR_RE.search(v):
            v = _VAR_RE.sub(lambda m: self._lookup_var(m.group(1), sec), v).strip()
        sk = (id(sec), k)
        if sk in seen and not refs_self:
            self.dups.append((k, sec.label(), disp, lno))
        seen[sk] = lno
        sec.settings[k] = (v, disp, lno)
        sec.order.append((k, v, disp, lno))
        self.n_settings += 1

    def _lookup_var(self, name: str, sec: Section) -> str:
        s: Optional[Section] = sec
        while s is not None:
            if name in s.settings:
                return s.settings[name][0]
            s = s.parent
        return "$" + name if name not in ("default_internal_user", "default_login_user", "default_internal_group") \
            else {"default_internal_user": "dovecot", "default_login_user": "dovenull",
                  "default_internal_group": "dovecot"}[name]

    def _include(self, st: str, disp: str, real: Path, sec: Section, lno: int, depth: int) -> None:
        parts = st.split(None, 1)
        directive = parts[0]
        if len(parts) < 2:
            self.errors.append((directive + " without a path", disp, lno))
            return
        pat = unquote(parts[1].strip())
        target = self.ctx.real(pat, base=real.parent)
        if any(c in pat for c in "*?["):
            matches = sorted(glob.glob(str(target)))
            for m in matches[: int(CONFIG.get("max_files", 400))]:
                self.load_file(Path(m), sec, depth + 1)
            return
        if path_is_file(target):
            self.load_file(target, sec, depth + 1)
        elif directive == "!include":
            self.missing_includes.append((pat, disp, lno))

    # ── querying ─────────────────────────────────────────────
    def g(self, key: str, default: Optional[str] = None) -> Optional[str]:
        return self.root.get(key, default)

    def first(self, *keys: str) -> Tuple[Optional[str], str]:
        """First of several (renamed) settings that is set at global scope."""
        for k in keys:
            if self.root.has(k):
                return self.root.get(k), k
        return None, keys[0]

    def loc(self, key: str, sec: Optional[Section] = None) -> Tuple[str, int]:
        return (sec or self.root).loc(key)

    def scoped(self, key: str) -> List[Tuple[str, Section]]:
        """Global value plus overrides in protocol / local / remote / local_name filters."""
        out: List[Tuple[str, Section]] = []
        for s in self.root.walk():
            if s is not self.root and s.kind not in ("protocol", "local", "remote", "local_name"):
                continue
            if s is not self.root and s.in_kind("service"):
                continue
            if key in s.settings:
                out.append((s.settings[key][0], s))
        return out

    def all_settings(self, keys: Set[str]) -> List[Tuple[str, str, Section]]:
        out = []
        for s in self.root.walk():
            for k in keys:
                if k in s.settings:
                    out.append((k, s.settings[k][0], s))
        return out

    def services(self, name: Optional[str] = None) -> List[Section]:
        return [s for s in self.root.walk() if s.kind == "service" and (name is None or s.name == name)]

    def dbs(self, kind: str) -> List[Section]:
        return [s for s in self.root.walk() if s.kind == kind]

    def plugin_settings(self) -> Dict[str, Tuple[str, Section]]:
        out: Dict[str, Tuple[str, Section]] = {}
        for s in self.root.walk():
            if s.kind in ("plugin", "root", "protocol", "sieve_script") or s is self.root:
                for k, (v, _f, _l) in s.settings.items():
                    if k.startswith("sieve"):
                        out[k] = (v, s)
        return out

    def real(self, p: str, sec: Optional[Section] = None) -> Path:
        base = None
        f = (sec.file if sec else "") or (next(iter(self.files)) if self.files else "")
        if f and f in self.files:
            base = self.files[f].parent
        return self.ctx.real(p, base=base)

    def local_files(self) -> bool:
        """Referenced paths are meaningful (not a doveconf export copied from another host)."""
        return bool(self.ctx.root) or not self.export

    def version_t(self) -> Tuple[int, ...]:
        v = self.version or (self.g("dovecot_config_version") or "")
        return ver_tuple(v)

def classify_file(p: Path) -> str:
    n = p.name.lower()
    if n.endswith(".ext") and not n.startswith("auth-"):
        return "sql" if "sql" in n else ("ldap" if "ldap" in n else "core")
    return "core"

def parse_flat(text: str, disp: str) -> Section:
    """Parse a flat key = value file (dovecot-sql / dovecot-ldap ext)."""
    d = Doc([], Ctx(None), disp)
    d.parse_text(text, disp, Path(disp), d.root, 1)
    return d.root

def parse_db_args(args: str) -> Tuple[Dict[str, str], str]:
    kv: Dict[str, str] = {}
    path = ""
    for tok in re.findall(r"\"[^\"]*\"|'[^']*'|\S+", args or ""):
        t = unquote(tok)
        if "=" in t and not t.startswith("/") and re.match(r"^[A-Za-z_][\w\-]*=", t):
            k, v = t.split("=", 1)
            kv[k.lower()] = v
        else:
            path = t
    return kv, path

def db_driver(sec: Section) -> str:
    d = sec.get("driver")
    if d:
        return d.lower()
    if sec.name:
        return sec.name.split()[0].lower()
    return ""

def db_info(sec: Section) -> Dict[str, Any]:
    args = sec.get("args", "") or ""
    kv, path = parse_db_args(args)
    drv = db_driver(sec)
    path = path or sec.get("passwd_file_path", "") or ""
    scheme = kv.get("scheme") or sec.get("default_password_scheme") or ""
    return {"driver": drv, "args": args, "kv": kv, "path": path, "scheme": scheme}
