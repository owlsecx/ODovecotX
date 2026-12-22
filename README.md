<h1 align="center">🦉 ODovecotX</h1>

<p align="center"><b>Dovecot IMAP / POP3 Configuration Auditor</b><br/>
dovecot.conf · conf.d · passdb / userdb · SQL / LDAP · auth · TLS · listeners · services · Sieve</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000" alt="Platform Linux"/>
  <img src="https://img.shields.io/badge/Category-OScan-0a0a0a?style=flat-square&labelColor=b30000" alt="Category OScan"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000" alt="License GPL-3.0-only"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000" alt="Python 3.8+"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000" alt="OwlSec Toolkit"/>
  <img src="https://img.shields.io/badge/Version-1.0-0a0a0a?style=flat-square&labelColor=b30000" alt="Version 1.0"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/ODovecotX/releases/tag/v1.0"><b>⬇️ Download v1.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Audit only mail servers you own or are explicitly permitted to assess. Unauthorised use is illegal.

## 📌 Overview

> 🔓 Fully open source (GNU GPL-3.0) · pure Python standard library · no runtime dependencies.

ODovecotX audits a Dovecot IMAP/POP3 deployment from its configuration on disk,
strictly read-only. A config parser resolves `dovecot.conf` and the `conf.d`
tree (sections, `!include`, settings), then checks run over the model:
authentication & mechanisms (plaintext, SASL), passdb / userdb (passwd-file hash
strength — hashes are never printed), SQL / LDAP backend ext files, SSL/TLS
(protocols, ciphers, DH params), listeners & network exposure, services /
process isolation, mail storage & privileges, Sieve / Pigeonhole, version
hygiene, doveadm and file permissions. Findings map to a CWE and a MITRE ATT&CK
technique, are scored into an A–F grade, and export as TXT / Markdown / JSON /
CSV / SARIF.

## 💭 Why I built this

Dovecot's config is a tree of includes and nested sections, and the dangerous
settings hide in it: `disable_plaintext_auth = no`, `ssl = no`, a passwd-file of
`{PLAIN}` hashes, TLS 1.0 still enabled, an imap listener wide open. I wanted one
offline tool that resolves the whole config the way Dovecot does, grades every
subsystem, and never leaks the password hashes it inspects.

## ✨ Features

- **Config parser** — `dovecot.conf` + `conf.d`, sections, `!include`, settings
- **Authentication** — plaintext auth, SASL mechanisms
- **passdb / userdb** — passwd-file **hash strength** (hashes never printed)
- **SQL / LDAP** backend ext files
- **SSL/TLS** — protocols, ciphers, DH parameter bits
- **Listeners** & network exposure, **services** / process isolation
- **Mail storage** & privileges, **Sieve / Pigeonhole**
- **Version hygiene**, doveadm, file **permissions**
- **Framework mapping** — CWE + MITRE ATT&CK, A–F grade
- `--root`-aware discovery
- **Exports** — TXT / Markdown / JSON / CSV / SARIF, `--fail-on` CI gate
- **Hardened templates** (`--template`), rule catalogue, **self-test** (`--demo`)
- Interactive menu-driven TUI and a full non-interactive CLI

## ⚙️ Requirements

- **Linux**
- Prebuilt binary: nothing else needed
- From source: Python 3.8+, standard library only

## 📥 Install

```bash
git clone https://github.com/owlsecx/ODovecotX.git
cd ODovecotX
pip install .          # installs the `ODovecotX` command
# or: python3 -m odovecotx
```

## 🚀 Usage

```bash
ODovecotX                                        # interactive menu
ODovecotX --demo                                 # insecure sample config
ODovecotX --conf /etc/dovecot/dovecot.conf       # audit a config
ODovecotX --passwd /etc/dovecot/users            # audit a passwd-file
ODovecotX --root ./rootfs --scan                 # audit an extracted tree
ODovecotX --conf dovecot.conf --format sarif -o out.sarif --fail-on high
ODovecotX --template | --explain ODX-001 | --list-rules | --version
```

## 🗂️ Project layout

A Python package (`odovecotx/`): `identity_constants`, `colour_design_system`,
`banner`, `ui_primitives`, `config`, `finding_model`, `rule_catalogue`,
`knowledge_base`, `path_helpers`, `config_parser`, `check_helpers`, the check
modules (`check_auth`, `check_passdb`, `check_backends`, `check_tls`,
`check_listeners`, `check_services_mail`, `check_sieve_misc`),
`discovery_summary`, `audit_scoring`, `rendering`, `exports`, `save_clipboard`,
`hardened_templates`, `demo_selftest`, `interactive_modules`, `main_menu`,
`cli_non_interactive_mode` and `entry_point`.

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/ODovecotX/issues).

See [TRUST.md](https://github.com/owlsecx/owl-os/blob/main/TRUST.md) for release verification and licensing information.

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC — [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
