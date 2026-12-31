# ODovecotX — Dovecot IMAP / POP3 Configuration Auditor
# Audits a Dovecot deployment off disk and read-only: a config parser
# resolves dovecot.conf and conf.d (sections, !include, settings), then
# checks authentication & mechanisms, passdb / userdb (passwd-file hash
# strength, never printing hashes), SQL / LDAP backend ext files,
# SSL/TLS (protocols, ciphers, DH), listeners & network exposure,
# services / process isolation, mail storage & privileges, Sieve /
# Pigeonhole, version hygiene, doveadm and file permissions. Maps
# findings to CWE and MITRE ATT&CK with a score, an A–F grade,
# hardened templates and TXT / MD / JSON / CSV / SARIF export.
# Standard library only.

__version__ = "2.0.0"
__author__  = "khaled.s.haddad"
__website__ = "owlsec.org"
__license__ = "GPL-3.0"
