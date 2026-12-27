<h1 align="center">🦉 OKDF</h1>

<p align="center"><b>PBKDF2 · HKDF Key-Derivation Playground</b><br/>
derive · verify · benchmark · storage strings · scriptable</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000" alt="Platform Linux"/>
  <img src="https://img.shields.io/badge/Category-OCipher-0a0a0a?style=flat-square&labelColor=b30000" alt="Category OCipher"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000" alt="License GPL-3.0-only"/>
  <img src="https://img.shields.io/badge/Go-1.22%2B-0a0a0a?style=flat-square&labelColor=b30000" alt="Go 1.22+"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000" alt="OwlSec Toolkit"/>
  <img src="https://img.shields.io/badge/Version-2.0.0-0a0a0a?style=flat-square&labelColor=b30000" alt="Version 2.0.0"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OKDF/releases/tag/v2.0.0"><b>⬇️ Download v2.0.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Derive and verify keys only for systems and credentials you are authorised to handle. Unauthorised use is illegal.

---

## 📌 Overview

> 🔓 **OKDF is fully open source.** The complete source code is published in
> this repository under the GNU GPL-3.0. Nothing is hidden: read it, build it, audit it.

A small, honest place to play with password-based and HMAC-based key derivation. Derive a key with **PBKDF2** or **HKDF**, verify a password against a `pbkdf2_sha256$...` storage string, and run a benchmark that tells you how many iterations your machine can afford for a given time budget. It's the tool you reach for when you need to understand — or sanity-check — a KDF, without wiring up a script.

---

## 💭 Why I built this

I kept reaching for throwaway scripts every time I needed to sanity-check a PBKDF2 string or expand a master secret with HKDF. I wanted one offline binary that speaks both KDFs, stores a verifyable string, and tells me how many iterations my machine can afford. That is OKDF.

— Khaled.s.Haddad

---

## ✨ Features

- **PBKDF2** — SHA-256 / SHA-512, configurable iterations, hex salt or random
- **HKDF** — expand IKM with info/salt into a fixed-length key
- **Verify** — check a password against a `pbkdf2_sha256$…` storage string
- **Wordlist audit** — `--verify STR --wordlist FILE` tries every candidate in a
  wordlist against a pbkdf2 storage string and reports the match (offline audit;
  exit 0 = found, 1 = exhausted, 2 = bad input)
- **Benchmark** — how many iterations your machine can afford for a time budget
- Interactive menu with notes on scrypt, Argon2id and bcrypt
- Scriptable quiet mode for pipelines
- Standard library only — one static binary, fully offline

---

## ⚙️ Requirements

- **Linux**
- From source: Go 1.22 or newer (standard library only)

---

## 📥 Install / Download

**Prebuilt Linux x86-64 binary** — download `OKDF` from the
[v2.0.0 release](https://github.com/owlsecx/OKDF/releases/tag/v2.0.0):

```bash
chmod +x OKDF
./OKDF
```

**From source:**

```bash
git clone https://github.com/owlsecx/OKDF.git
cd OKDF
go build -o OKDF .
./OKDF
# or install it into your Go bin directory:
go install github.com/owlsecx/OKDF@latest
```

---

## 🚀 Usage

```bash
# PBKDF2 at 600k iterations
OKDF --pbkdf2 --password hunter2 --iter 600000

# scriptable: fixed salt, hex value only
OKDF --pbkdf2 --password hunter2 --salt 0011223344556677 --quiet

# HKDF: expand a master secret into a 48-byte TLS-style key
OKDF --hkdf --ikm master-secret --info "tls key" --len 48

# verify a password against a stored PBKDF2 string
OKDF --verify 'pbkdf2_sha256$200000$...$...' --password hunter2

# offline audit: try a wordlist against a stored PBKDF2 string
OKDF --verify 'pbkdf2_sha256$200000$...$...' --wordlist rockyou.txt

# "how many iterations can I afford?"
OKDF --benchmark
```

Run `OKDF` with no flags for the interactive menu. `--help` lists every flag.

---

## 🗂️ Project layout

```
main.go      flags, entry point and the demo
ui.go        colours, banner, prompts and tables
kdf.go       PBKDF2 / HKDF primitives, salts and storage strings
ops.go       the per-mode handlers (derive / verify / benchmark / notes)
tui.go       interactive menu
help.go      in-app help pages
selftest.go  known-answer tests (RFC test vectors)
```

---

## 🔍 Transparency

OKDF is fully open source: the complete code is in this repository, so you can
read exactly what it does. **No telemetry, no analytics, no licence check-in.**
It uses only the Go standard library. Verify it yourself — read the source.

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)

---

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OKDF/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
