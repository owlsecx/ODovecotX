from __future__ import annotations

from typing import Dict, List, Set, Tuple
import re

# ═══════════════════════════════════════════════════════════════
# KNOWLEDGE BASE
# ═══════════════════════════════════════════════════════════════


# Password schemes, classified by how cheaply a leaked database is turned into passwords.
_PLAINTEXT_SCHEMES: Set[str] = {
    "PLAIN", "CLEARTEXT", "CLEAR", "PLAIN-TRUNC", "PLAIN-BASE64", "PLAIN-HEX", "CRAM-MD5", "HMAC-MD5", "DIGEST-MD5"}
_WEAK_SCHEMES: Set[str] = {
    "CRYPT", "DES-CRYPT", "MD5", "MD5-CRYPT", "PLAIN-MD5", "LDAP-MD5", "SMD5", "SHA", "SHA1", "SSHA",
    "LANMAN", "NTLM", "RPA", "OTP", "SKEY", "MYSQL", "MD4"}
_FAST_SCHEMES: Set[str] = {"SHA256", "SHA512", "SSHA256", "SSHA512", "SHA224", "SHA384"}
_STRONG_SCHEMES: Set[str] = {
    "ARGON2I", "ARGON2ID", "ARGON2", "BLF-CRYPT", "BCRYPT", "SHA512-CRYPT", "SHA256-CRYPT", "PBKDF2",
    "SCRAM-SHA-1", "SCRAM-SHA-256", "YESCRYPT", "SCRYPT"}

_CRYPT_PREFIX: List[Tuple[str, str]] = [
    ("$argon2id$", "ARGON2ID"), ("$argon2i$", "ARGON2I"), ("$argon2", "ARGON2"), ("$2y$", "BLF-CRYPT"),
    ("$2b$", "BLF-CRYPT"), ("$2a$", "BLF-CRYPT"), ("$6$", "SHA512-CRYPT"), ("$5$", "SHA256-CRYPT"),
    ("$y$", "YESCRYPT"), ("$7$", "SCRYPT"), ("$1$", "MD5-CRYPT"), ("$apr1$", "MD5-CRYPT"),
    ("$3$", "NTLM"), ("_", "DES-CRYPT")]

_PRIV_DB_USERS: Set[str] = {"root", "postgres", "sa", "admin", "administrator", "mysql", "dba", "system", "sys"}

_WEAK_SECRETS: Set[str] = {
    "secret", "password", "passw0rd", "changeme", "change-me", "doveadm", "dovecot", "supersecret", "example",
    "test", "testing", "123456", "12345678", "admin", "s3cr3t", "replication", "replicator", "default",
    "qwerty", "letmein", "mypassword", "secretpassword", "mysecret", "foobar", "vmail", "mail"}

_DANGEROUS_SIEVE: Set[str] = {"vnd.dovecot.execute", "vnd.dovecot.pipe", "vnd.dovecot.filter"}

_SYSTEM_BIN_DIRS: Set[str] = {"/bin", "/usr/bin", "/sbin", "/usr/sbin", "/usr/local/bin", "/usr/local/sbin",
                              "/", "/usr", "/tmp", "/var/tmp"}

_LEGACY_PROTOCOLS: Set[str] = {"sslv2", "sslv3", "tlsv1", "tlsv1.0", "tls1", "tls1.0", "tlsv1.1", "tls1.1",
                               "any", "ssl3"}

_WEAK_CIPHER_TOKENS: Set[str] = {
    "NULL", "ENULL", "ANULL", "EXPORT", "EXP", "LOW", "MEDIUM", "RC4", "DES", "3DES", "MD5", "ADH", "AECDH",
    "SEED", "IDEA", "RC2", "PSK", "SRP", "KRB5"}
_WEAK_CIPHER_RE = re.compile(r"(^|-)(RC4|DES|NULL|EXP|EXPORT|ADH|AECDH|RC2|IDEA|SEED)(-|$)|MD5$", re.I)

_LOGIN_SERVICES: Set[str] = {"imap-login", "pop3-login", "submission-login", "managesieve-login",
                             "imap-urlauth-login"}
_NO_ROOT_SERVICES: Set[str] = _LOGIN_SERVICES | {"imap", "pop3", "lmtp", "stats", "anvil", "dict",
                                                 "dict-async", "managesieve", "submission", "imap-hibernate",
                                                 "imap-urlauth", "imap-urlauth-worker", "old-stats", "quota-status",
                                                 "director", "aggregator", "replicator"}
_ROOT_NEEDING_PASSDB: Set[str] = {"pam", "shadow", "passwd", "bsdauth", "checkpassword", "vpopmail"}

_DEFAULT_PORTS: Dict[str, int] = {"imap": 143, "imaps": 993, "pop3": 110, "pop3s": 995, "sieve": 4190,
                                  "submission": 587, "submissions": 465}

KNOWN_SETTINGS: Set[str] = set("""
auth_allow_cleartext auth_debug_passwords auth_failure_delay auth_master_user_separator auth_mechanisms
auth_policy_server_url auth_username_chars auth_verbose_passwords default_login_user disable_plaintext_auth
doveadm_password first_valid_gid first_valid_uid haproxy_trusted_networks login_trusted_networks mail_debug
mail_full_filesystem_access mail_privileged_group master_user_separator ssl ssl_cert ssl_cipher_list ssl_dh ssl_key
ssl_key_password ssl_min_protocol ssl_prefer_server_ciphers valid_chroot_dirs verbose_ssl
""".split())

_SECURITY_SETTINGS: Set[str] = KNOWN_SETTINGS
_DOVEADM_DOC_SECRETS: Set[str] = {"secretpassword", "secret", "supersecret", "mysecret"}
