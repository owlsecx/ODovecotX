from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
import base64
import json
import os
import shutil
import tempfile
import textwrap

from .audit_scoring import audit_targets
from .config import CONFIG
from .exports import EXPORTERS
from .hardened_templates import HARDENED_TEMPLATES
from .path_helpers import Ctx, mask_secret
from .rendering import render_result
from .rule_catalogue import RULES
from .ui_primitives import err, info, ok, print_header, section

# ═══════════════════════════════════════════════════════════════
# DEMO / SELF-TEST
# ═══════════════════════════════════════════════════════════════


_DEMO_SECRETS: List[str] = [
    "Sql-Pa55-demo-123", "Ldap-Bind-demo-pw-42", "Pa55phrase-weak-demo", "Static-demo-pw", "alicepw123",
    "M4ster-demo-pw", "MIIDEMOKEYMATERIAL", "$1$saltsalt$qwertyuiopasdfghjklzx.", "W6ph5Mm5Pz8GgiULbPgzG37mj9g=",
    "abDEMOdes1234", "$argon2id$v=19$m=65536,t=3,p=1$c2FsdHNhbHQ$aGFzaGhhc2hoYXNoaGFzaA"]

_DEMO_MAIN = """# ODovecotX demo — deliberately insecure Dovecot 2.3 tree
protocols = imap pop3 lmtp sieve
listen = *, ::
login_greeting = Dovecot 2.3.4 (Debian) ready.
imap_id_send = name * version * os *
!include conf.d/*.conf
!include_try local.conf
!include conf.d/99-missing.conf
"""

_DEMO_AUTH = """disable_plaintext_auth = no
auth_mechanisms = plain login cram-md5 digest-md5 anonymous ntlm
auth_verbose_passwords = plain
auth_debug_passwords = yes
auth_debug = yes
auth_failure_delay = 0
auth_master_user_separator = *
auth_allow_weak_schemes = yes
!include auth-master.conf.ext
!include auth-passwdfile.conf.ext
!include auth-static.conf.ext
!include auth-sql.conf.ext
!include auth-ldap.conf.ext
"""

_DEMO_AUTH_EXT: Dict[str, str] = {
    "auth-master.conf.ext": """passdb {
  driver = passwd-file
  master = yes
  args = /etc/dovecot/master-users
}
""",
    "auth-passwdfile.conf.ext": """passdb {
  driver = passwd-file
  args = scheme=PLAIN username_format=%u /etc/dovecot/users
}
userdb {
  driver = passwd-file
  args = username_format=%u /etc/dovecot/users
}
userdb {
  driver = passwd-file
  args = /etc/dovecot/missing-users
}
""",
    "auth-static.conf.ext": """passdb {
  driver = static
  args = nopassword=y
}
passdb {
  driver = static
  args = password=Static-demo-pw
}
""",
    "auth-sql.conf.ext": """passdb {
  driver = sql
  args = /etc/dovecot/dovecot-sql.conf.ext
}
""",
    "auth-ldap.conf.ext": """passdb {
  driver = ldap
  args = /etc/dovecot/dovecot-ldap.conf.ext
}
""",
}

_DEMO_SSL = """ssl = yes
ssl_cert = </etc/dovecot/private/dovecot.pem
ssl_key = </etc/dovecot/private/dovecot.key
ssl_ca = </etc/dovecot/private/missing-ca.pem
ssl_min_protocol = TLSv1
ssl_cipher_list = ALL:RC4-SHA:DES-CBC3-SHA:EXPORT
ssl_prefer_server_ciphers = no
ssl_dh = </etc/dovecot/dh.pem
ssl_key_password = Pa55phrase-weak-demo
ssl_client_require_valid_cert = no
local_name mail2.example.com {
  ssl_alt_key = "-----BEGIN PRIVATE KEY----- MIIDEMOKEYMATERIAL -----END PRIVATE KEY-----"
}
"""

_DEMO_MASTER = """default_login_user = dovecot
doveadm_password = secret
login_trusted_networks = 0.0.0.0/0
haproxy_trusted_networks = 10.0.0.0/8
login_chroot = no
service imap-login {
  inet_listener imap { port = 143 }
  inet_listener imaps {
    port = 993
    ssl = yes
  }
  service_count = 0
  chroot =
  user = root
}
service pop3-login {
  inet_listener pop3 { address = 0.0.0.0 }
}
service lmtp {
  inet_listener lmtp {
    address = 0.0.0.0
    port = 24
  }
  user = root
}
service auth {
  unix_listener auth-userdb { mode = 0666 }
  unix_listener /var/spool/postfix/private/auth { mode = 0666 }
}
service auth-worker { user = root }
service doveadm {
  inet_listener { port = 12345 }
  inet_listener http { port = 8080 }
}
service stats {
  inet_listener http { port = 9900 }
  unix_listener stats-reader { mode = 0666 }
}
service managesieve-login {
  inet_listener sieve { port = 4190 }
}
"""

_DEMO_MAIL = """mail_location = maildir:/var/vmail/%d/%n
mail_privileged_group = mail
first_valid_uid = 0
first_valid_gid = 0
mail_debug = yes
mail_full_filesystem_access = yes
mail_debug = yes
"""

_DEMO_IMAP = """disable_plaintxt_auth = yes
"""

_DEMO_POP3 = """protocol pop3 {
  pop3_uidl_format = %08Xu%08Xv
"""

_DEMO_SIEVE = """plugin {
  sieve = file:~/sieve;active=~/.dovecot.sieve
  sieve_extensions = +vnd.dovecot.execute
  sieve_global_extensions = +vnd.dovecot.pipe
  sieve_pipe_bin_dir = /usr/bin
  sieve_execute_bin_dir = /etc/dovecot/sieve-bin
  sieve_max_redirects = 50
}
"""

_DEMO_SQL = """driver = pgsql
connect = host=db.example.net dbname=mail user=postgres password=Sql-Pa55-demo-123 sslmode=disable
default_pass_scheme = MD5
password_query = SELECT username AS user, password FROM mailbox WHERE username = '%u'
"""

_DEMO_LDAP = """uris = ldap://ldap.example.net
tls = no
tls_require_cert = never
dn = cn=dovecot,dc=example,dc=net
dnpass = Ldap-Bind-demo-pw-42
ldap_version = 2
auth_bind = no
pass_attrs = uid=user,userPassword=password
default_pass_scheme = CRYPT
"""

_DEMO_USERS = """# user:password:uid:gid:gecos:home:shell:extra
alice:{PLAIN}alicepw123:5000:5000::/var/vmail/alice::
bob:{MD5-CRYPT}$1$saltsalt$qwertyuiopasdfghjklzx.:5000:5000::/var/vmail/bob::
carol:abDEMOdes1234:5000:5000::/var/vmail/carol::
dave::5000:5000::/var/vmail/dave::
root:{SHA1}W6ph5Mm5Pz8GgiULbPgzG37mj9g=:0:0::/root::
erin:{SHA512}z4PhNX7vuL3xVChQ1m2AB9Yg5AULVxXcg/SpIdNs6c5H0NE8XYXysP+DGNKHfuwvY7kxvUdBeoGlODJ6+SfaPg==:5000:5000::/var/vmail/erin::
"""

_DEMO_MASTER_USERS = "admin:{PLAIN}M4ster-demo-pw\n"

_DEMO_EXPORT_22 = """# 2.2.36 (1f10bfa63): /etc/dovecot/dovecot.conf
# OS: Linux 3.10.0-1160.el7.x86_64 x86_64 CentOS Linux release 7.9.2009 (Core) xfs
auth_mechanisms = plain login
disable_plaintext_auth = no
first_valid_uid = 0
imap_id_send = name * version *
login_greeting = Dovecot 2.2.36 ready on CentOS
mail_location = mbox:~/mail:INBOX=/var/mail/%u
mail_privileged_group = mail
protocols = imap pop3
ssl = no
ssl_protocols = !SSLv2
"""

_DEMO_FRAGMENT = """# a lone conf.d fragment
auth_mechanisms = plain login
"""

_DEMO_EXPECT: Dict[str, List[Tuple[str, str]]] = {"/etc/dovecot/": [
        ("ODX-001", "disable_plaintext_auth = no"), ("ODX-002", "plain/login with ssl = yes"),
        ("ODX-003", "cram-md5 / digest-md5"), ("ODX-004", "anonymous mechanism"),
        ("ODX-006", "auth_verbose_passwords = plain"), ("ODX-007", "auth_debug_passwords"), ("ODX-008", "auth_debug"),
        ("ODX-009", "auth_failure_delay 0"), ("ODX-010", "no auth_policy"), ("ODX-011", "master users"),
        ("ODX-012", "master passdb without allow_nets"), ("ODX-014", "auth_allow_weak_schemes"),
        ("ODX-015", "static password"), ("ODX-016", "nopassword"), ("ODX-020", "{PLAIN} entries"),
        ("ODX-021", "MD5-CRYPT / DES / SHA1"), ("ODX-022", "{SHA512} fast hash"),
        ("ODX-024", "users file world-readable"), ("ODX-025", "users file world-writable"),
        ("ODX-026", "empty password"), ("ODX-027", "scheme=PLAIN"), ("ODX-028", "missing userdb file"),
        ("ODX-029", "uid 0 entry"), ("ODX-030", "SQL password + 0644"), ("ODX-032", "pgsql sslmode=disable"),
        ("ODX-033", "user=postgres"), ("ODX-040", "ldap:// tls=no"), ("ODX-041", "tls_require_cert never"),
        ("ODX-042", "dnpass + 0644"), ("ODX-044", "auth_bind no userPassword"), ("ODX-051", "ssl = yes"),
        ("ODX-052", "TLSv1"), ("ODX-053", "RC4 / 3DES / EXPORT"), ("ODX-054", "prefer client ciphers"),
        ("ODX-056", "1024-bit DH"), ("ODX-057", "key 0644"), ("ODX-058", "missing CA"), ("ODX-059", "inline key"),
        ("ODX-060", "ssl_key_password"), ("ODX-061", "ssl_client_require_valid_cert no"), ("ODX-070", "143 on *"),
        ("ODX-071", "110 on 0.0.0.0"), ("ODX-072", "LMTP TCP 0.0.0.0"), ("ODX-073", "doveadm TCP w/o TLS"),
        ("ODX-074", "doveadm_password secret"), ("ODX-075", "doveadm http"), ("ODX-076", "stats http 9900"),
        ("ODX-078", "0.0.0.0/0 trusted"), ("ODX-080", "imap_id_send version"), ("ODX-090", "auth-userdb 0666"),
        ("ODX-091", "chroot ="), ("ODX-092", "service_count 0"), ("ODX-093", "imap-login user root"),
        ("ODX-094", "default_login_user dovecot"), ("ODX-095", "auth-worker root"),
        ("ODX-100", "mail_privileged_group mail"), ("ODX-101", "first_valid_uid 0"), ("ODX-102", "first_valid_gid 0"),
        ("ODX-103", "/var/vmail 0777"), ("ODX-104", "mail_debug"), ("ODX-105", "mail_full_filesystem_access"),
        ("ODX-110", "user vnd.dovecot.execute"), ("ODX-111", "global vnd.dovecot.pipe"),
        ("ODX-112", "sieve bin /usr/bin"), ("ODX-113", "50 redirects"),
        ("ODX-130", "secrets 0644"), ("ODX-131", "10-auth.conf 0666"), ("ODX-132", "10-mail.conf 0664"),
        ("ODX-133", "missing !include"), ("ODX-134", "unclosed protocol pop3"), ("ODX-135", "duplicate mail_debug"),
        ("ODX-136", "disable_plaintxt_auth"),], "/doveconf-2.2.txt": [
        ("ODX-050", "ssl = no"), ("ODX-120", "Dovecot 2.2 EOL"), ("ODX-121", "version detected"),
        ("ODX-052", "ssl_protocols !SSLv2"), ("ODX-001", "plaintext auth"), ("ODX-070", "implicit 143"),
        ("ODX-071", "implicit 110"), ("ODX-080", "imap_id_send version"), ("ODX-100", "mail_privileged_group"),
        ("ODX-101", "first_valid_uid 0")],
    "/fragment/10-auth.conf": [("ODX-140", "fragment notice")],
}

_DEMO_EXPECT_PASS: List[str] = ["ODX-023", "ODX-063", "ODX-064"]

def _der_tlv(tag: int, body: bytes) -> bytes:
    n = len(body)
    if n < 0x80:
        enc = bytes([n])
    else:
        lb = n.to_bytes((n.bit_length() + 7) // 8, "big")
        enc = bytes([0x80 | len(lb)]) + lb
    return bytes([tag]) + enc + body

def _demo_dh_pem(bits: int) -> str:
    """Structurally valid PKCS#3 block with a random odd 'prime' (parsing test only)."""
    p = int.from_bytes(os.urandom(bits // 8), "big") | (1 << (bits - 1)) | 1
    pb = p.to_bytes(bits // 8, "big")
    if pb[0] & 0x80:
        pb = b"\x00" + pb
    der = _der_tlv(0x30, _der_tlv(0x02, pb) + _der_tlv(0x02, b"\x02"))
    b64 = base64.b64encode(der).decode()
    return "-----BEGIN DH PARAMETERS-----\n" + "\n".join(textwrap.wrap(b64, 64)) + "\n-----END DH PARAMETERS-----\n"

def _demo_write(p: Path, text: str, mode: int) -> Path:
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")
    os.chmod(p, mode)
    return p

def _demo_build(tmp: Path) -> Dict[str, Any]:
    w, h = tmp / "weak", tmp / "hard"
    e = w / "etc" / "dovecot"
    c = e / "conf.d"
    _demo_write(e / "dovecot.conf", _DEMO_MAIN, 0o644)
    _demo_write(c / "10-auth.conf", _DEMO_AUTH, 0o666)
    _demo_write(c / "10-ssl.conf", _DEMO_SSL, 0o644)
    _demo_write(c / "10-master.conf", _DEMO_MASTER, 0o644)
    _demo_write(c / "10-mail.conf", _DEMO_MAIL, 0o664)
    _demo_write(c / "20-imap.conf", _DEMO_IMAP, 0o644)
    _demo_write(c / "20-pop3.conf", _DEMO_POP3, 0o644)
    _demo_write(c / "90-sieve.conf", _DEMO_SIEVE, 0o644)
    for name, text in _DEMO_AUTH_EXT.items():
        _demo_write(c / name, text, 0o644)
    _demo_write(e / "dovecot-sql.conf.ext", _DEMO_SQL, 0o644)
    _demo_write(e / "dovecot-ldap.conf.ext", _DEMO_LDAP, 0o644)
    _demo_write(e / "users", _DEMO_USERS, 0o666)
    _demo_write(e / "master-users", _DEMO_MASTER_USERS, 0o640)
    _demo_write(e / "dh.pem", _demo_dh_pem(1024), 0o644)
    _demo_write(e / "private" / "dovecot.pem", "-----BEGIN CERTIFICATE-----\nDEMO\n-----END CERTIFICATE-----\n", 0o644)
    _demo_write(e / "private" / "dovecot.key", "DEMO PRIVATE KEY PLACEHOLDER\n", 0o644)
    (e / "sieve-bin").mkdir(parents=True, exist_ok=True)
    os.chmod(e / "sieve-bin", 0o777)
    (w / "var" / "vmail").mkdir(parents=True, exist_ok=True)
    os.chmod(w / "var" / "vmail", 0o777)
    exp = _demo_write(w / "doveconf-2.2.txt", _DEMO_EXPORT_22, 0o644)
    frag = _demo_write(w / "fragment" / "10-auth.conf", _DEMO_FRAGMENT, 0o644)
    # hardened
    he = h / "etc" / "dovecot"
    _demo_write(he / "dovecot.conf", HARDENED_TEMPLATES["dovecot"][1], 0o640)
    _demo_write(he / "users", "alice:{ARGON2ID}" + _DEMO_SECRETS[-1] + ":5000:5000::/var/vmail/alice::\n" +
                "bob:{SHA512-CRYPT}$6$rounds=5000$c2FsdA$DEMOHASHDEMOHASHDEMOHASH:5000:5000::/var/vmail/bob::\n", 0o640)
    _demo_write(he / "dh.pem", _demo_dh_pem(4096), 0o644)
    _demo_write(he / "tls" / "fullchain.pem", "-----BEGIN CERTIFICATE-----\nDEMO\n-----END CERTIFICATE-----\n", 0o644)
    _demo_write(he / "tls" / "privkey.pem", "DEMO PRIVATE KEY PLACEHOLDER\n", 0o600)
    (h / "var" / "vmail").mkdir(parents=True, exist_ok=True)
    os.chmod(h / "var" / "vmail", 0o750)
    return {"weak_root": w, "weak": [e, exp, frag], "hard_root": h, "hard": [he]}

def _demo_check(rep: Optional[Dict[str, Any]], expect: List[Tuple[str, str]], missed: List[str]) -> None:
    if rep is None:
        err("report missing"); missed.append("report")
        return
    got = {f["rule"] for f in rep["findings"]}
    for rid, why in expect:
        if rid in got:
            ok(rid + "  detected — " + why)
        else:
            err(rid + "  MISSED   — " + why)
            missed.append(rid)

def run_demo(verbose: bool = True) -> int:
    tmp = Path(tempfile.mkdtemp(prefix="odovecotx-demo-"))
    rc = 0
    try:
        os.chmod(tmp, 0o700)
        built = _demo_build(tmp)
        res_w = audit_targets(built["weak"], Ctx(str(built["weak_root"])))
        res_h = audit_targets(built["hard"], Ctx(str(built["hard_root"])))
        if verbose:
            render_result(res_w, verbose=False)
            render_result(res_h, verbose=False)
        print_header("Self-test verdict")
        missed: List[str] = []
        by = {r["target"]: r for r in res_w["reports"]}
        for key, exp in _DEMO_EXPECT.items():
            section("weak " + key)
            _demo_check(by.get(key), exp, missed)
        r = by.get("/etc/dovecot/")
        if r and r["score"]["grade"] not in ("E", "F"):
            err("weak tree graded " + r["score"]["grade"] + " (expected E/F)")
            missed.append("grade-weak")
        section("hardened dovecot.conf")
        for r in res_h["reports"]:
            bad = [f for f in r["findings"] if f["severity"] in ("critical", "high", "medium")]
            if bad:
                for f in bad:
                    err("hardened false positive: " + f["rule"] + " " + f["title"] + " [" + f["evidence"] + "]")
                missed.append("hardened-fp")
            else:
                ok("hardened config: no medium/high/critical findings (grade " + r["score"]["grade"] + ")")
            got = {f["rule"] for f in r["findings"]}
            for rid in _DEMO_EXPECT_PASS:
                if rid in got:
                    ok(rid + "  recognised — " + RULES[rid]["title"])
                else:
                    err(rid + "  not recognised — " + RULES[rid]["title"]); missed.append(rid + "-pass")
        section("exports & secret / hash masking")
        for fmt, (fn, _ext) in EXPORTERS.items():
            for label, res in (("weak", res_w), ("hard", res_h)):
                try:
                    txt = fn(res)
                    if fmt in ("json", "sarif"):
                        json.loads(txt)
                    if not CONFIG.get("show_secrets"):
                        leaked = [s for s in _DEMO_SECRETS if s in txt]
                        if leaked:
                            raise ValueError("secret leaked into export: " + mask_secret(leaked[0]))
                except Exception as ex:
                    err("export " + fmt + "/" + label + " failed: " + str(ex))
                    missed.append("export-" + fmt + "-" + label)
                    break
            else:
                ok("export " + fmt.upper().ljust(5) + " valid, no secret / hash leakage")
        print()
        if missed:
            err("Self-test FAILED: " + ", ".join(missed))
            rc = 3
        else:
            total = sum(len(v) for v in _DEMO_EXPECT.values())
            ok("Self-test passed — " + str(total) + " expected detections present, hardened set clean.")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
        info("Temporary demo files removed: " + str(tmp))
    return rc
