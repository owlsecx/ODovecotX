from __future__ import annotations

from typing import Any, Dict, Optional, Tuple

from .finding_model import _SEV_PENALTY

# ═══════════════════════════════════════════════════════════════
# RULE CATALOGUE  (id → metadata; CWE + MITRE ATT&CK mapping)
# ═══════════════════════════════════════════════════════════════


def _rule(rid: str, cat: str, sev: str, title: str, cwe: str, mitre: str,
          desc: str, fix: str, comp: str = "core") -> Tuple[str, Dict[str, str]]:
    return rid, {"id": rid, "category": cat, "severity": sev, "title": title,
                 "cwe": cwe, "mitre": mitre, "description": desc, "remediation": fix,
                 "product": comp}

RULES: Dict[str, Dict[str, str]] = dict([
    # ── authentication ────────────────────────────────────────
    _rule('ODX-001', 'auth', 'high', 'Plaintext authentication allowed over unencrypted connections', 'CWE-319', 'T1040',
          'disable_plaintext_auth = no (Dovecot 2.4: auth_allow_cleartext = yes) lets IMAP/POP3 clients send '
          'passwords with PLAIN/LOGIN/USER-PASS before STARTTLS, so anyone on the path can sniff credentials.',
          'Set disable_plaintext_auth = yes (2.4: auth_allow_cleartext = no) and ssl = required.'),
    _rule('ODX-002', 'auth', 'medium', 'PLAIN / LOGIN mechanisms offered while TLS is not mandatory', 'CWE-523', 'T1040',
          'auth_mechanisms contains plain or login and ssl is not "required"; clients that skip STARTTLS (or a '
          'STARTTLS-stripping attacker) can still be pushed into cleartext submission of credentials.',
          'Keep auth_mechanisms = plain login only together with ssl = required and disable_plaintext_auth = yes.'),
    _rule('ODX-003', 'auth', 'medium', 'Legacy CRAM-MD5 / DIGEST-MD5 mechanism enabled', 'CWE-327', 'T1110.002',
          'CRAM-MD5 and DIGEST-MD5 are obsolete (RFC 6331) and force the passdb to store plaintext-equivalent '
          'credentials (PLAIN / CRAM-MD5 scheme); a database leak is equivalent to a password leak.',
          'Remove cram-md5 / digest-md5 from auth_mechanisms, use PLAIN over TLS (or SCRAM-SHA-256 / OAUTHBEARER).'),
    _rule('ODX-004', 'auth', 'high', 'ANONYMOUS authentication mechanism enabled', 'CWE-306', 'T1078',
          'auth_mechanisms includes anonymous: any client can log in as auth_anonymous_username without credentials.',
          'Remove anonymous from auth_mechanisms unless this is a deliberate public archive.'),
    _rule('ODX-006', 'logging', 'high', 'auth_verbose_passwords logs passwords', 'CWE-532', 'T1552.001',
          'auth_verbose_passwords = plain/yes writes the password of every failed login into the log; mistyped '
          'passwords are often one character away from the real one, and log files are widely readable.',
          'Set auth_verbose_passwords = no (or at most sha1:6 for debugging).'),
    _rule('ODX-007', 'logging', 'high', 'auth_debug_passwords enabled', 'CWE-532', 'T1552.001',
          'auth_debug_passwords = yes logs submitted passwords and the password hashes returned by the passdb.',
          'Set auth_debug_passwords = no; never enable it in production.'),
    _rule('ODX-008', 'logging', 'low', 'auth_debug enabled', 'CWE-215', 'T1005',
          'auth_debug = yes produces very detailed authentication logs including user lookups and backend queries.',
          'Set auth_debug = no outside of short troubleshooting windows.'),
    _rule('ODX-009', 'auth', 'medium', 'auth_failure_delay disabled', 'CWE-307', 'T1110.001',
          'auth_failure_delay = 0 removes the per-failure tarpit, letting attackers run online password guessing at '
          'full speed.', 'Keep auth_failure_delay at 2 secs (default) or higher.'),
    _rule('ODX-010', 'auth', 'info', 'No brute-force protection (auth_policy / auth_penalty) configured', 'CWE-307', 'T1110',
          'No auth_policy_server_url is configured. Dovecot only applies the built-in IP-based auth penalty; with '
          'many source addresses password spraying is not throttled. Verify that fail2ban / weakforced or an '
          'equivalent control is in place.',
          'Deploy wforce / an auth policy server (auth_policy_server_url) or fail2ban on the dovecot auth log.'),
    _rule('ODX-011', 'auth', 'medium', 'Master users enabled', 'CWE-269', 'T1078.003',
          'auth_master_user_separator and / or a master = yes passdb is configured. Master users can log in as any '
          'mailbox; a single leaked master credential exposes every user.',
          'Restrict master users (pass = yes, per-IP allow_nets, strong ARGON2/BLF hashes, separate 0600 file) or '
          'remove them.'),
    _rule('ODX-012', 'auth', 'high', 'Master passdb without allow_nets / pass restriction', 'CWE-284', 'T1078.003',
          'A master passdb is configured without allow_nets restriction, so master impersonation logins are accepted '
          'from any network.', 'Add allow_nets=127.0.0.1/32,<admin net> to the master passdb or use doveadm instead.'),
    _rule('ODX-014', 'auth', 'medium', 'auth_allow_weak_schemes enabled', 'CWE-916', 'T1110.002',
          'Dovecot 2.4 refuses weak schemes (CRYPT, MD5, PLAIN-MD5, SHA1, LANMAN, NTLM ...) unless '
          'auth_allow_weak_schemes = yes; enabling it keeps legacy hashes working instead of forcing migration.',
          'Migrate hashes to ARGON2ID / BLF-CRYPT / SHA512-CRYPT and remove auth_allow_weak_schemes.'),
    _rule('ODX-015', 'passdb', 'high', 'static passdb with a fixed password', 'CWE-798', 'T1078.001',
          'driver = static with password= gives every user the same password stored in clear text in the config.',
          'Use a real passdb; reserve static for userdb or proxy setups with allow_nets.', 'passdb'),
    _rule('ODX-016', 'passdb', 'critical', 'passdb accepts logins without a password (nopassword)', 'CWE-306', 'T1078',
          'nopassword=y / nopassword = yes in a passdb lets any password succeed for every matching user.',
          'Remove nopassword; if needed restrict it with allow_nets=127.0.0.1/32 for a trusted proxy only.', 'passdb'),
    # ── passdb / password storage ─────────────────────────────
    _rule('ODX-020', 'passdb', 'critical', 'Passwords stored in cleartext / plaintext-equivalent scheme', 'CWE-256', 'T1552.001',
          'Entries use {PLAIN}, {CLEARTEXT}, {CRAM-MD5}, {DIGEST-MD5}, {PLAIN-TRUNC} or no scheme with a PLAIN '
          'default; anyone reading the file or database gets usable passwords for IMAP and (by reuse) other systems.',
          'Re-hash with `doveadm pw -s ARGON2ID` (or BLF-CRYPT / SHA512-CRYPT) and set default scheme accordingly.', 'passdb'),
    _rule('ODX-021', 'passdb', 'high', 'Weak password hash scheme (CRYPT / MD5 / SHA1)', 'CWE-916', 'T1110.002',
          'DES CRYPT, MD5-CRYPT, PLAIN-MD5, LDAP-MD5, SMD5, SHA / SHA1 / SSHA, LANMAN or NTLM hashes are cracked at '
          'billions of guesses per second on commodity GPUs.',
          'Migrate to ARGON2ID, BLF-CRYPT or SHA512-CRYPT (rounds >= 5000); force re-hash on next login.', 'passdb'),
    _rule('ODX-022', 'passdb', 'medium', 'Fast unsalted / single-round SHA-2 hash scheme', 'CWE-759', 'T1110.002',
          'SHA256 / SHA512 / SSHA256 / SSHA512 are a single fast hash iteration — far cheaper to brute-force than '
          'adaptive schemes.', 'Use ARGON2ID, BLF-CRYPT or SHA512-CRYPT.', 'passdb'),
    _rule('ODX-023', 'passdb', 'pass', 'Strong adaptive password hashing', '', '',
          'All detected passdb entries use ARGON2 / BLF-CRYPT / SHA512-CRYPT / SHA256-CRYPT / PBKDF2 / SCRAM.',
          '—', 'passdb'),
    _rule('ODX-024', 'passdb', 'high', 'passwd-file readable by all local users', 'CWE-732', 'T1003.008',
          'The passdb file holding password hashes is world-readable; any local user or compromised web app can copy '
          'the hashes for offline cracking.', 'chown root:dovecot and chmod 0640 (or 0600).', 'passdb'),
    _rule('ODX-025', 'passdb', 'critical', 'passwd-file writable by group / others', 'CWE-732', 'T1098',
          'The passdb / userdb file can be modified by non-root users who can add accounts, change passwords or set '
          'uid=0 / home=/ for any user.', 'chmod 0640, owner root.', 'passdb'),
    _rule('ODX-026', 'passdb', 'critical', 'passwd-file entry with empty password', 'CWE-258', 'T1078',
          'A user line has an empty password field; depending on the scheme this allows login with an empty password '
          'or a disabled account that is easily reactivated.',
          'Set a strong hashed password or remove / lock the entry.', 'passdb'),
    _rule('ODX-027', 'passdb', 'high', 'Default password scheme is weak', 'CWE-916', 'T1110.002',
          'scheme= (passwd-file args), default_pass_scheme (SQL / LDAP) or default_password_scheme is PLAIN, CRYPT, '
          'MD5 or SHA1; every entry without an explicit {SCHEME} prefix is interpreted with it.',
          'Set the default scheme to ARGON2ID / BLF-CRYPT / SHA512-CRYPT.', 'passdb'),
    _rule('ODX-028', 'passdb', 'low', 'Referenced passdb / userdb file missing', 'CWE-1286', '',
          'A passwd-file / args path does not exist (inside --root if given); authentication may fail or fall through'
          ' to another passdb.', 'Fix the path or remove the database stanza.', 'passdb'),
    _rule('ODX-029', 'passdb', 'high', 'passwd-file / userdb entry maps to uid or gid 0', 'CWE-250', 'T1548',
          'A user entry has uid 0 or gid 0; mail processes for that user run with root privileges (blocked only by '
          'first_valid_uid).', 'Use the vmail system user (e.g. 5000) for virtual users.', 'passdb'),
    # ── SQL ──────────────────────────────────────────────────
    _rule('ODX-030', 'sql', 'high', 'SQL connect password readable by other users', 'CWE-256', 'T1552.001',
          'dovecot-sql.conf.ext contains password= in the connect string and the file is group / world-readable. The '
          'database account usually reads every user password hash.',
          'chmod 0600 root:root (Dovecot auth reads it as root) and use a least-privilege SELECT-only DB account.', 'sql'),
    _rule('ODX-031', 'sql', 'info', 'SQL connect password stored in configuration', 'CWE-256', 'T1552.001',
          'The SQL password is stored in clear text (file permissions are restrictive).',
          'Keep the file at 0600.', 'sql'),
    _rule('ODX-032', 'sql', 'medium', 'SQL connection to a remote host without TLS', 'CWE-319', 'T1040',
          'The connect string targets a non-local host without ssl_ca / ssl_cert (MySQL) or with sslmode=disable / '
          'allow / prefer (PostgreSQL); password hashes and the DB credential cross the network unencrypted.',
          'MySQL: add ssl_ca=... ssl_verify_server_cert=yes; PostgreSQL: sslmode=verify-full sslrootcert=...', 'sql'),
    _rule('ODX-033', 'sql', 'medium', 'SQL connection uses an administrative database account', 'CWE-250', 'T1078',
          'user=root / postgres / sa / admin in connect: a compromise of the Dovecot auth process or the file gives '
          'full control of the database server.', 'Create a dedicated SELECT-only account for Dovecot.', 'sql'),
    # ── LDAP ─────────────────────────────────────────────────
    _rule('ODX-040', 'ldap', 'high', 'LDAP connection without TLS', 'CWE-319', 'T1040',
          'uris / hosts use ldap:// to a non-local server and tls = no (no STARTTLS): bind DN password and — with '
          'auth_bind — every user password travel in clear text.',
          'Use uris = ldaps://... or tls = yes; set tls_ca_cert_file.', 'ldap'),
    _rule('ODX-041', 'ldap', 'high', 'LDAP server certificate not verified', 'CWE-295', 'T1557',
          'tls_require_cert = never / allow accepts any certificate, allowing a man-in-the-middle to capture binds.',
          'Set tls_require_cert = hard (or demand) and tls_ca_cert_file.', 'ldap'),
    _rule('ODX-042', 'ldap', 'high', 'LDAP bind password (dnpass) readable by other users', 'CWE-256', 'T1552.001',
          'dovecot-ldap.conf.ext contains dnpass and is group / world-readable.',
          'chmod 0600 root:root; use a read-only service DN restricted by ACLs.', 'ldap'),
    _rule('ODX-044', 'ldap', 'medium', 'Dovecot reads userPassword hashes from LDAP', 'CWE-522', 'T1003',
          'auth_bind = no with pass_attrs / pass_attrs containing userPassword: the service DN must be able to read '
          'every password hash, which makes it a high-value credential.',
          'Prefer auth_bind = yes so passwords are verified by the directory itself.', 'ldap'),
    _rule('ODX-045', 'ldap', 'info', 'LDAP bind password stored in configuration', 'CWE-256', 'T1552.001',
          'dnpass is stored in clear text (file permissions are restrictive).', 'Keep the file at 0600.', 'ldap'),
    # ── SSL / TLS ────────────────────────────────────────────
    _rule('ODX-050', 'tls', 'critical', 'SSL/TLS disabled (ssl = no)', 'CWE-319', 'T1040',
          'With ssl = no IMAP / POP3 / ManageSieve sessions — credentials and mail content — are never encrypted.',
          'Set ssl = required with ssl_cert / ssl_key (2.4: ssl_server_cert_file / ssl_server_key_file).'),
    _rule('ODX-051', 'tls', 'medium', 'TLS optional (ssl = yes, not required)', 'CWE-319', 'T1557',
          'ssl = yes offers STARTTLS but does not require it; clients may continue unencrypted and STARTTLS can be '
          'stripped by an active attacker.', 'Set ssl = required (and disable plaintext listeners where possible).'),
    _rule('ODX-052', 'tls', 'high', 'Legacy TLS / SSL protocol allowed', 'CWE-327', 'T1600',
          'ssl_min_protocol (or ssl_protocols in 2.2) allows SSLv3, TLSv1.0 or TLSv1.1, which are deprecated (RFC '
          '8996) and vulnerable to downgrade / BEAST / POODLE-style attacks.',
          'Set ssl_min_protocol = TLSv1.2 (Dovecot 2.3+ default).'),
    _rule('ODX-053', 'tls', 'medium', 'Weak ssl_cipher_list', 'CWE-327', 'T1600',
          'ssl_cipher_list enables NULL, EXPORT, anonymous, RC4, DES / 3DES, MD5, or uses ALL / LOW / !-less strings '
          'that pull them in.',
          'Use e.g. ssl_cipher_list = ECDHE+AESGCM:ECDHE+CHACHA20:DHE+AESGCM:!aNULL:!MD5:!DSS (Mozilla intermediate).'),
    _rule('ODX-054', 'tls', 'low', 'Client cipher preference honoured', 'CWE-757', 'T1600',
          'ssl_prefer_server_ciphers = no lets the client choose the weakest suite it supports from the list.',
          'Set ssl_prefer_server_ciphers = yes.'),
    _rule('ODX-055', 'tls', 'low', 'ssl_dh parameters not configured', 'CWE-326', 'T1600',
          'Dovecot 2.3 needs ssl_dh for DHE cipher suites; without it DHE suites fail or legacy built-in parameters '
          'are used.', 'Generate `openssl dhparam 4096 > /etc/dovecot/dh.pem` and set ssl_dh = </etc/dovecot/dh.pem.'),
    _rule('ODX-056', 'tls', 'medium', 'Diffie-Hellman parameters smaller than 2048 bits', 'CWE-326', 'T1600',
          'The ssl_dh prime is below the configured minimum (default 2048 bits) — Logjam-class weakness.',
          'Regenerate with `openssl dhparam 3072` (or 4096).'),
    _rule('ODX-057', 'tls', 'high', 'TLS private key readable by other users', 'CWE-732', 'T1552.004',
          'The file referenced by ssl_key / ssl_server_key_file is group- or world-readable; anyone holding it can '
          'impersonate the mail server and decrypt non-PFS traffic.', 'chown root:root and chmod 0600 the key.'),
    _rule('ODX-058', 'tls', 'medium', 'Referenced TLS certificate / key / DH file missing', 'CWE-295', '',
          'An ssl_cert / ssl_key / ssl_ca / ssl_dh path does not exist (inside --root if given); Dovecot will refuse '
          'TLS or fail to start.', 'Fix the path or deploy the certificate material.'),
    _rule('ODX-059', 'tls', 'high', 'Private key embedded inline in the configuration', 'CWE-321', 'T1552.004',
          'ssl_key contains a PEM private key directly instead of a <file reference, so it inherits the (usually '
          'world-readable) permissions of the config file and leaks into backups and doveconf output.',
          'Move the key into a 0600 file and reference it with ssl_key = </path/key.pem.'),
    _rule('ODX-060', 'tls', 'medium', 'ssl_key_password stored in plaintext', 'CWE-256', 'T1552.001',
          'The passphrase protecting the TLS key is written into the configuration; the key protection is moot.',
          'Store the key unencrypted at 0600 or supply the passphrase with `dovecot -p` at start.'),
    _rule('ODX-061', 'tls', 'medium', 'Outgoing TLS certificate verification disabled', 'CWE-295', 'T1557',
          'ssl_client_require_valid_cert = no (2.4) / ssl_client_verify or proxy ssl=any-cert lets proxied / '
          'replicated connections trust any certificate.',
          'Configure ssl_client_ca_file / ssl_client_ca_dir and require valid certificates.'),
    _rule('ODX-063', 'tls', 'pass', 'TLS required with modern protocol floor', '', '',
          'ssl = required and the minimum protocol is TLSv1.2 or newer.', '—'),
    _rule('ODX-064', 'auth', 'pass', 'Cleartext authentication disabled', '', '',
          'disable_plaintext_auth = yes / auth_allow_cleartext = no.', '—'),
    # ── listeners / exposure ─────────────────────────────────
    _rule('ODX-070', 'listeners', 'medium', 'Plaintext IMAP listener (143) on all interfaces without mandatory TLS', 'CWE-319', 'T1040',
          'service imap-login inet_listener imap listens on 0.0.0.0 / :: / * and TLS is not required, so sessions on '
          'port 143 may proceed unencrypted.',
          'Set ssl = required (STARTTLS mandatory) or disable port 143 (port = 0) and use IMAPS 993 only.'),
    _rule('ODX-071', 'listeners', 'medium', 'Plaintext POP3 listener (110) on all interfaces without mandatory TLS', 'CWE-319', 'T1040',
          'service pop3-login inet_listener pop3 listens on all interfaces and TLS is not required.',
          'Set ssl = required or disable port 110 (port = 0) and use POP3S 995 only.'),
    _rule('ODX-072', 'listeners', 'high', 'LMTP exposed on a TCP network listener', 'CWE-306', 'T1566',
          'service lmtp has an inet_listener on 0.0.0.0 / a non-loopback address. LMTP is unauthenticated: anyone '
          'reaching it can inject mail directly into any mailbox, bypassing the MTA spam / DKIM / SPF filters.',
          'Use the unix_listener (private/dovecot-lmtp) for a local MTA or bind the TCP listener to the MTA host only'
          ' and firewall it.'),
    _rule('ODX-073', 'listeners', 'high', 'doveadm server reachable over the network without TLS', 'CWE-319', 'T1021',
          'service doveadm has an inet_listener (doveadm_port) without ssl = yes; doveadm_password and full mailbox '
          'contents (sync / backup) cross the network unencrypted.',
          'Set ssl = yes on the doveadm inet_listener and restrict it to replication peers.'),
    _rule('ODX-074', 'listeners', 'high', 'Weak or default doveadm_password', 'CWE-521', 'T1110.001',
          'doveadm_password is short, a dictionary word or a documentation example. It authorises every doveadm '
          'command over the network — reading / deleting any mailbox, running fetch / import.',
          'Use a random secret of 32+ characters (openssl rand -base64 32) stored in a 0600 include file.'),
    _rule('ODX-075', 'listeners', 'medium', 'doveadm HTTP API exposed', 'CWE-284', 'T1021',
          'service doveadm inet_listener http is enabled on a network address; the REST API accepts doveadm_api_key /'
          ' doveadm_password and controls all mailboxes.', 'Bind it to 127.0.0.1 and front it with TLS + ACLs.'),
    _rule('ODX-076', 'listeners', 'medium', 'Stats / metrics listener open on the network', 'CWE-200', 'T1082',
          'service stats / old-stats has an inet_listener (e.g. http 9900 for OpenMetrics) on a non-loopback address;'
          ' it leaks user names, IPs, session and command statistics without authentication.',
          'Bind the listener to 127.0.0.1 or a monitoring VLAN and firewall it.'),
    _rule('ODX-078', 'listeners', 'high', 'Overly broad login_trusted_networks / haproxy_trusted_networks', 'CWE-348', 'T1090',
          'Trusted networks may forward client IPs (IMAP ID / XCLIENT / PROXY protocol) and skip '
          'disable_plaintext_auth; 0.0.0.0/0, ::/0 or large ranges let any client spoof its source IP, evade auth '
          'penalties and log in in clear text.', 'Restrict to the exact proxy / webmail host addresses.'),
    _rule('ODX-080', 'listeners', 'low', 'imap_id_send discloses server version', 'CWE-200', 'T1592.002',
          'imap_id_send includes version / * so IMAP ID responses reveal the exact Dovecot release to unauthenticated'
          ' clients.', 'Set imap_id_send = name or leave it empty.'),
    # ── services / isolation ─────────────────────────────────
    _rule('ODX-090', 'services', 'high', 'Auth socket world-accessible (mode 0666)', 'CWE-732', 'T1110',
          'service auth unix_listener (auth-userdb, auth-client, auth-master, smtp-auth ...) has mode 0666 / 0777: '
          'any local process can query user databases or brute-force passwords without IMAP rate limits; auth-master '
          '/ auth-userdb reveal home dirs, uids and enable impersonation lookups.',
          'Use mode = 0600 (or 0660 with a dedicated group) and user/group = postfix only for the MTA socket.'),
    _rule('ODX-091', 'services', 'medium', 'Login process chroot disabled', 'CWE-653', 'T1068',
          'login_chroot = no / service *-login chroot = (empty) removes the filesystem jail around the pre-'
          'authentication process that parses untrusted network input.',
          'Keep chroot = login (default) for imap-login / pop3-login / submission-login / managesieve-login.'),
    _rule('ODX-092', 'services', 'low', 'Login service in high-performance mode without process_min_avail', 'CWE-653', 'T1068',
          'service_count = 0 (2.4: restart_request_count = unlimited) lets one login process handle many clients; a '
          'single compromise exposes other sessions. Without process_min_avail it also gives no capacity floor.',
          'Use service_count = 1 (high-security mode) or set process_min_avail = number of CPU cores.'),
    _rule('ODX-093', 'services', 'high', 'Dovecot service runs as root', 'CWE-250', 'T1068',
          'A login / imap / pop3 / lmtp / stats service sets user = root; a memory-safety bug becomes full root '
          'compromise.', 'Remove user = root; login services must use dovenull, others $default_internal_user.'),
    _rule('ODX-094', 'services', 'medium', 'Login processes share the dovecot internal user', 'CWE-653', 'T1068',
          'default_login_user is dovecot (or root) instead of the unprivileged dovenull account, so a compromised '
          'login process can read dovecot-owned files.', 'Set default_login_user = dovenull.'),
    _rule('ODX-095', 'services', 'medium', 'auth-worker / auth service without privilege separation', 'CWE-250', 'T1068',
          'service auth-worker sets user = root although the passdb does not need it (e.g. SQL / LDAP backends).',
          'Set service auth-worker { user = $default_internal_user }.'),
    # ── mail storage ─────────────────────────────────────────
    _rule('ODX-100', 'mail', 'medium', 'mail_privileged_group = mail', 'CWE-269', 'T1548',
          'Granting the "mail" group to every mail process (for mbox dotlocking in /var/mail) lets a compromised imap'
          " process read / modify every user's spool in /var/mail.",
          'Use per-user mailboxes in home or Maildir / sdbox; use mail_access_groups only when strictly necessary.'),
    _rule('ODX-101', 'mail', 'high', 'first_valid_uid allows root (0)', 'CWE-250', 'T1548',
          'first_valid_uid = 0 lets user lookups that return uid 0 spawn mail processes as root.',
          'Set first_valid_uid to the lowest real / vmail uid (500 / 1000 / 5000).'),
    _rule('ODX-102', 'mail', 'medium', 'first_valid_gid allows root group (0)', 'CWE-250', 'T1548',
          'first_valid_gid = 0 lets mail processes run with gid 0 (root group).', 'Set first_valid_gid to >= 1.'),
    _rule('ODX-103', 'mail', 'high', 'Mail storage directory world-writable', 'CWE-732', 'T1565.001',
          'A directory derived from mail_location / mail_home / mail_path is world-writable; local users can plant or'
          ' replace mailboxes, symlinks and index files.', 'chmod 0700 per-user dirs, 0755 (or 0770 vmail) base.'),
    _rule('ODX-104', 'logging', 'medium', 'mail_debug enabled', 'CWE-215', 'T1005',
          'mail_debug = yes logs mailbox paths, user lookups and plugin details for every session.',
          'Set mail_debug = no.'),
    _rule('ODX-105', 'mail', 'high', 'mail_full_filesystem_access enabled', 'CWE-22', 'T1083',
          'Clients may open any path as a mailbox ("~/../../etc"), reading arbitrary files with the user\'s '
          'privileges.', 'Set mail_full_filesystem_access = no.'),
    # ── sieve ────────────────────────────────────────────────
    _rule('ODX-110', 'sieve', 'high', 'User Sieve scripts may execute programs', 'CWE-78', 'T1059',
          'sieve_extensions enables vnd.dovecot.execute / vnd.dovecot.pipe / vnd.dovecot.filter for personal (user-'
          'uploaded) scripts: any mailbox owner can run programs from sieve_*_bin_dir with crafted arguments and mail'
          ' content as input.',
          'Allow these extensions only via sieve_global_extensions for admin-controlled scripts.'),
    _rule('ODX-111', 'sieve', 'medium', 'Global Sieve scripts may execute programs', 'CWE-78', 'T1059',
          'sieve_global_extensions grants +vnd.dovecot.pipe / execute / filter. Acceptable for admin scripts but the '
          'bin dirs must be locked down and scripts reviewed.',
          'Keep only the programs required in sieve_pipe_bin_dir (root-owned 0755) and audit sieve_before/after.'),
    _rule('ODX-112', 'sieve', 'high', 'Sieve program directory unsafe', 'CWE-427', 'T1574',
          'sieve_pipe_bin_dir / sieve_execute_bin_dir / sieve_filter_bin_dir is world-writable or a general system '
          'bin directory (/bin, /usr/bin ...), exposing every system binary to Sieve scripts.',
          'Point it at a dedicated root-owned 0755 directory containing only vetted wrappers.'),
    _rule('ODX-113', 'sieve', 'low', 'High sieve_max_redirects', 'CWE-770', 'T1114.003',
          'sieve_max_redirects above 10 lets a compromised account forward mail to many external addresses '
          '(exfiltration / spam).', 'Keep sieve_max_redirects at 4 (default) or lower.'),
    # ── version ──────────────────────────────────────────────
    _rule('ODX-120', 'version', 'info', 'End-of-life Dovecot release (2.2 or older)', 'CWE-1104', 'T1190',
          'The doveconf export / config indicates Dovecot 2.2 or older, which no longer receives security fixes.',
          'Upgrade to a supported 2.3.x / 2.4.x release and re-validate the configuration.'),
    _rule('ODX-121', 'version', 'info', 'Dovecot version detected', '', '',
          'Version taken from the doveconf -n header.', '—'),
    # ── perms / hygiene ──────────────────────────────────────
    _rule('ODX-130', 'perms', 'high', 'Configuration containing secrets is world-readable', 'CWE-538', 'T1552.001',
          'The file holds passwords / keys (doveadm_password, ssl_key_password, connect password, dnpass, inline '
          'keys) and is readable by every local user.',
          'chmod 0640 root:dovecot or 0600 and move secrets into an !include_try file.', 'all'),
    _rule('ODX-131', 'perms', 'critical', 'Configuration file world-writable', 'CWE-732', 'T1574',
          'Any local user can rewrite the Dovecot configuration (e.g. add a static passdb or a pipe Sieve extension) '
          'and gain root on reload.', 'chmod o-w, owner root.', 'all'),
    _rule('ODX-132', 'perms', 'medium', 'Configuration file group-writable', 'CWE-732', 'T1574',
          'Group members can modify the Dovecot configuration.', 'chmod g-w unless strictly required.', 'all'),
    _rule('ODX-133', 'parser', 'low', '!include target not found', 'CWE-1286', '',
          '!include points at a path that does not exist; Dovecot will refuse to start (or, for !include_try, '
          'silently skip intended settings).', 'Fix the path.'),
    _rule('ODX-134', 'parser', 'low', 'Syntax error', 'CWE-1286', '',
          'Unbalanced braces or an unparsable line; checks may be incomplete and doveconf will reject the file.',
          'Run `doveconf -n` and fix the reported error.', 'all'),
    _rule('ODX-135', 'parser', 'low', 'Duplicate setting', 'CWE-1286', '',
          'A setting is assigned more than once in the same scope; only the last value is effective.',
          'Remove the duplicate.', 'all'),
    _rule('ODX-136', 'parser', 'low', 'Unknown / misspelled security setting', 'CWE-1286', '',
          'The setting is not recognised but is very close to a security-relevant one, so the intended control is not'
          ' applied (doveconf would fail: Unknown setting).', 'Fix the spelling.'),
    _rule('ODX-137', 'parser', 'info', 'Configuration summary', '', '',
          'Parsed configuration overview.', '—', 'all'),
    _rule('ODX-138', 'parser', 'info', 'Internal check error', '', '',
          'A check raised an unexpected exception.', 'Report this to owlsec.org.', 'all'),
    _rule('ODX-139', 'parser', 'info', 'File could not be read', '', '',
          'I/O error reading a configuration file.', 'Check path and permissions.', 'all'),
    _rule('ODX-140', 'parser', 'info', 'Partial configuration — global checks limited', '', '',
          'Only a fragment (e.g. a single conf.d file) was audited; checks that depend on defaults or on settings in '
          'other files were skipped.', 'Audit the full /etc/dovecot directory or a `doveconf -n` export.', 'all'),
])

def finding(rule_id: str, detail: str = "", evidence: str = "", file: str = "",
            line: int = 0, severity: Optional[str] = None, title: Optional[str] = None
            ) -> Dict[str, Any]:
    r = RULES.get(rule_id, {"category": "parser", "severity": "info", "title": rule_id,
                            "cwe": "", "mitre": "", "remediation": "", "description": ""})
    sev = severity or r["severity"]
    if sev not in _SEV_PENALTY:
        sev = "info"
    return {
        "rule": rule_id, "category": r["category"], "severity": sev,
        "title": title or r["title"], "detail": detail or r["description"],
        "fix": r["remediation"], "cwe": r["cwe"], "mitre": r["mitre"],
        "evidence": evidence, "file": file, "line": int(line or 0),
    }
