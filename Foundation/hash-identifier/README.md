# Hash Identifier

A Python CLI tool and module that inspects a string's structure to suggest likely hash algorithms, tokens, or encodings with ranked confidence and reasons.

> **Disclaimer:** Identifies **format candidates only**. It does **not** crack hashes or recover passwords.

---

## 1. Overview

* **Purpose:** Narrow down what format a hash or token string uses before running analysis or cracking tools (`hashcat`, `John the Ripper`).
* **How it works:** Evaluates prefixes, delimiters, character sets, and string lengths to return `HashCandidate` results (`algorithm`, `confidence`, `reason`).
* **Two ways to use it:**
  * Run directly from the terminal (single argument or interactive `Hash>` prompt).
  * Import `identify()` or `identify_hash()` into Python scripts or `pytest` tests.

---

## 2. Concept

* **Rule priority:** Checks most specific formats first and falls back to broader shape hints.
* **Confidence tiers:**
  * **High:** Self-describing or structured formats (Argon2, bcrypt, PBKDF2, Unix/Apache `crypt`, LDAP `{SCHEME}`, `NetNTLMv1`/`NetNTLMv2`, MySQL5 `*<40 uppercase hex>`).
  * **Medium:** Legacy fixed-shape patterns with overlap risk (such as 13-char `DES crypt`) or the first/most common match for a raw hex length.
  * **Low:** Additional candidates sharing the same hex length, generic `$<id>$...` PHC strings, or non-hash hints (`eyJ...` JWT-like prefix, Base64-like strings).
* **No match:** Returns an empty list for blank or unrecognized inputs.

---

## 3. Features

* **Standard library only:** Uses `argparse`, `re`, `sys`, `dataclasses`, and `typing`—no external packages needed.
* **Interactive & CLI modes:**
  * Pass a value on the command line or type directly at the `Hash>` prompt.
  * Type `help` to list supported formats.
  * Type `exit`, `quit`, or `q` (or press `Ctrl+D`) to exit.
* **Top-N filter:** Use `--top` or `-n` (positive integer, default `5`) to limit displayed candidates.
* **Explained matches:** Every candidate includes a `reason` describing why it matched.
* **Clean module API:** Exposes `HashCandidate`, `Confidence`, `identify`, and `identify_hash`.

---

## 4. Use Case

* **Incident & log triage:** Classify hashes in config files, auth dumps, `.htpasswd`, or shadow-style entries.
* **CTF & forensics:** Quickly spot hash formats—or catch non-hashes like JWTs and Base64 blobs early.
* **Development & testing:** Verify serialized hash formats and test fixtures.
* **Cryptography learning:** Compare self-describing hashes (`$2b$`, `$argon2id$`) against length-ambiguous hex digests (such as 32-char MD5 vs. NTLM).

---

## Supported Formats

* **Self-describing:** Argon2id, Argon2i, Argon2d, bcrypt, scrypt, Django PBKDF2, PBKDF2, Django bcrypt-SHA256, Django-style salted MD5, phpass, Drupal 7 (SHA-512), md5crypt, Apache apr1-MD5, sha256crypt, sha512crypt, yescrypt, scrypt (modular crypt format), LDAP SSHA-512, LDAP SSHA-256, LDAP salted SHA-1, LDAP salted MD5, LDAP SHA-1, LDAP MD5, LDAP crypt wrapper.
* **Structured:** NetNTLMv1, NetNTLMv2, MySQL5, DES crypt.
* **Raw hex candidates:** CRC-32 (checksum), MySQL 3.2.3, CRC-64, MD5, NTLM, MD4, RIPEMD-128, SHA-1, RIPEMD-160, Tiger-192, SHA-224, SHA3-224, SHA-256, SHA3-256, BLAKE2s-256, RIPEMD-256, RIPEMD-320, SHA-384, SHA3-384, SHA-512, SHA3-512, BLAKE2b-512, Whirlpool.
* **Shape hints (not hashes):** JWT and Base64-like data.

---

## Quick Start

* **Requirement:** Python 3.10+

* **Interactive mode:**

  ```bash
  python hash_identifier.py
  ```

* **Single hash (quote `$` strings in shells):**

  ```bash
  python hash_identifier.py '$2b$12$EixZaYVK1fsbw1ZfbX3OXePaWxn96p36WQoeG6Lruj3vjPGga31lW'
  ```

* **Limit output rows:**

  ```bash
  python hash_identifier.py 5f4dcc3b5aa765d61d8327deb882cf99 -n 2
  ```

* **Python import:**

  ```python
  from hash_identifier import identify, identify_hash

  print(identify_hash("5f4dcc3b5aa765d61d8327deb882cf99"))
  ```

---

## Notes & Limitations

* **Length overlap:** Identical hex lengths can come from different algorithms (for example, 64 hex chars can be SHA-256, SHA3-256, BLAKE2s-256, or RIPEMD-256).
* **Strict format rules:** Malformed or truncated structured hashes may fall back to generic PHC or no match.
* **Authorized use:** Only inspect data you own or are authorized to test.