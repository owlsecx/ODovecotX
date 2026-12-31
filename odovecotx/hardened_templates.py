from __future__ import annotations

from typing import Dict, Optional, Tuple
import re
import textwrap

from .finding_model import CATEGORIES, COMPONENTS
from .rule_catalogue import RULES

# ═══════════════════════════════════════════════════════════════
# HARDENED TEMPLATES
# ═══════════════════════════════════════════════════════════════


HARDENED_TEMPLATES: Dict[str, Tuple[str, str]] = {
    "dovecot": ("dovecot-hardened.conf", """# ── ODovecotX hardened baseline — Dovecot 2.3.x (single-file dovecot.conf) ──
# chown root:dovecot /etc/dovecot/dovecot.conf && chmod 0640
protocols = imap lmtp sieve
listen = *, ::
# ── authentication ──
disable_plaintext_auth = yes
auth_mechanisms = plain login
auth_verbose = yes
auth_verbose_passwords = no
auth_debug = no
auth_debug_passwords = no
auth_failure_delay = 2 secs
auth_cache_size = 10M
auth_cache_ttl = 1 hour
auth_policy_server_url = http://127.0.0.1:8084/
# auth_policy_hash_nonce lives in a 0600 file:
!include_try /etc/dovecot/secrets.conf
# ── TLS ──
ssl = required
ssl_cert = </etc/dovecot/tls/fullchain.pem
ssl_key = </etc/dovecot/tls/privkey.pem
ssl_dh = </etc/dovecot/dh.pem
ssl_min_protocol = TLSv1.2
ssl_cipher_list = ECDHE+AESGCM:ECDHE+CHACHA20:DHE+AESGCM:!aNULL:!eNULL:!MD5:!DSS
ssl_prefer_server_ciphers = yes
# ── privileges / storage ──
default_login_user = dovenull
default_internal_user = dovecot
first_valid_uid = 5000
first_valid_gid = 5000
mail_location = maildir:/var/vmail/%d/%n/Maildir
mail_debug = no
mail_max_userip_connections = 10
login_trusted_networks = 127.0.0.1/32
imap_id_send = name *
# ── services ──
service imap-login {
  inet_listener imap { port = 0 }
  inet_listener imaps {
    port = 993
    ssl = yes
  }
  service_count = 1
  process_min_avail = 4
}
service lmtp {
  unix_listener /var/spool/postfix/private/dovecot-lmtp {
    mode = 0600
    user = postfix
    group = postfix
  }
}
service auth {
  unix_listener /var/spool/postfix/private/auth {
    mode = 0660
    user = postfix
    group = postfix
  }
  unix_listener auth-userdb {
    mode = 0600
    user = vmail
  }
  user = $default_internal_user
}
service auth-worker { user = $default_internal_user }
service stats {
  inet_listener http {
    address = 127.0.0.1
    port = 9900
  }
}
# ── databases ──  (hashes: doveadm pw -s ARGON2ID)
passdb {
  driver = passwd-file
  args = scheme=ARGON2ID username_format=%u /etc/dovecot/users
}
userdb {
  driver = static
  args = uid=vmail gid=vmail home=/var/vmail/%d/%n
}
protocol lmtp { mail_plugins = $mail_plugins sieve }
plugin {
  sieve = file:~/sieve;active=~/.dovecot.sieve
  sieve_max_redirects = 4
  # vnd.dovecot.pipe / execute only for admin scripts via sieve_global_extensions
}
"""),
    "sql": ("dovecot-sql.conf.ext", """# ── ODovecotX hardened baseline — dovecot-sql.conf.ext ──
# chown root:root && chmod 0600 (auth reads it before dropping privileges)
driver = pgsql
connect = host=db.internal dbname=mail user=dovecot_ro password=<from-secret-store> sslmode=verify-full sslrootcert=/etc/ssl/certs/db-ca.pem
default_pass_scheme = ARGON2ID
password_query = SELECT username AS user, password FROM mailbox WHERE username = '%u' AND active = true
user_query = SELECT '/var/vmail/' || maildir AS home, 5000 AS uid, 5000 AS gid FROM mailbox WHERE username = '%u'
iterate_query = SELECT username AS user FROM mailbox WHERE active = true
"""),
}

def template_text(which: str) -> str:
    if which in HARDENED_TEMPLATES:
        return HARDENED_TEMPLATES[which][1]
    return "\n".join(HARDENED_TEMPLATES[k][1] for k in ("dovecot", "sql"))

def explain_rule(rid: str) -> Optional[str]:
    rid = rid.strip().upper()
    if re.fullmatch(r"\d+", rid):
        rid = "ODX-" + rid.zfill(3)
    r = RULES.get(rid)
    if not r:
        return None
    L = [r["id"] + " — " + r["title"], "  severity    : " + r["severity"],
         "  category    : " + CATEGORIES.get(r["category"], r["category"]),
         "  component   : " + COMPONENTS.get(r["product"], r["product"]), "  CWE         : " + (r["cwe"] or "-"),
         "  ATT&CK      : " + (r["mitre"] or "-"), ""]
    L += ["  " + x for x in textwrap.wrap("Why: " + r["description"], 90)]
    L.append("")
    L += ["  " + x for x in textwrap.wrap("Fix: " + r["remediation"], 90)]
    return "\n".join(L)
