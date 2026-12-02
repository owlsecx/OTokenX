<h1 align="center">🦉 OTokenX</h1>

<p align="center"><b>Windows Token / Privilege Analyzer</b><br/>
offline · dangerous privileges · impersonation · SID history · abuse paths</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-OAttack-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Go-1.22%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Version-1.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OTokenX/releases/tag/v1.0"><b>⬇️ Download v1.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Analyse only Windows token / privilege data from assessments you are authorised to run. Unauthorised use is illegal.

---

## 📌 Overview

> 🔓 **OTokenX is fully open source.** The complete source code is published in
> this repository under the GNU GPL-3.0. Nothing is hidden: read it, build it, audit it.

A Windows access token is a bundle of privileges, a logon SID, an integrity level and an impersonation level — and a handful of those privileges (`SeDebugPrivilege`, `SeImpersonatePrivilege`, `SeAssignPrimaryTokenPrivilege`, `SeBackupPrivilege`…) are the difference between a standard user and SYSTEM. OTokenX parses a token dump, a `whoami /priv` output or a privilege inventory, maps those dangerous privileges, flags impersonation / delegation levels and SID-history-injection indicators, and sketches the privilege-abuse paths (the "potato" family and friends) for a lab report — graded and tagged to MITRE ATT&CK T1134.

---

## 💭 Why I built this

Token and privilege abuse shows up as opaque dumps. I wanted an offline analyser that maps privileges, grades exposure and exports something I can hand to the client. That is OTokenX.

— Khaled.s.Haddad

---

## ✨ Features

- **Offline Windows token / privilege analysis**
- **Exposure grading** and privilege mapping
- Graph-friendly and SID helpers
- txt / md / json / SARIF reports
- Interactive menu, demo and built-in self-test
- Standard library only — one static binary, fully offline

---

## ⚙️ Requirements

- **Linux**
- From source: Go 1.22 or newer (standard library only)

---

## 📥 Install / Download

**Prebuilt Linux x86-64 binary** — download `OTokenX` from the
[v1.0 release](https://github.com/owlsecx/OTokenX/releases/tag/v1.0):

```bash
chmod +x OTokenX
./OTokenX
```

**From source:**

```bash
git clone https://github.com/owlsecx/OTokenX.git
cd OTokenX
go build -o OTokenX .
./OTokenX
# or install it into your Go bin directory:
go install github.com/owlsecx/OTokenX@latest
```

---

## 🚀 Usage

```bash
# interactive menu
otokenx

# analyse exported token data, SARIF out
otokenx --input data.txt --format sarif --output out.sarif

# synthetic walkthrough
otokenx --demo

# the built-in privilege reference catalog
otokenx --catalog
```

Run `OTokenX` with no flags for the interactive menu. `--help` lists every flag.

---

## 🗂️ Project layout

```
main.go      flags, entry point and usage
ui.go        colours, banner, prompts and tables
report.go    finding model, grading, histograms and txt/md/json/csv/sarif export
token.go     privilege catalog, token parsing (JSON / text / whoami) and analysis
sid.go       SID / RID parsing and privileged-RID lookup
ldif.go      LDIF / CSV ingest helpers
graph.go     a small graph for privilege-abuse path hints
mitre.go     ATT&CK (T1134 family) reference and tallies
howto.go     reference catalog, demo result and how-to sections
util.go      encoders, hashing, regex and parsing helpers
tui.go       interactive menu and actions
help.go      in-app help pages
selftest.go  built-in self-tests
```

---

## 🔍 Transparency

OTokenX is fully open source: the complete code is in this repository, so you can
read exactly what it does. **No telemetry, no analytics, no licence check-in.**
It uses only the Go standard library. Verify it yourself — read the source.

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)

---

## 🤝 Feedback

Found a bug or have an idea? Open an
[issue](https://github.com/owlsecx/OTokenX/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

OTokenX is part of the **OwlSec Toolkit**: 275+ original security and privacy
tools, shipped in [Owl OS](https://github.com/owlsecx/owl-os).

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0](LICENSE).
