Here is a complete `README.md` tailored to the exact script you shared (including the interactive `Hash>` loop, `help` command, `exit`/`quit`/`q` commands, `--top` / `-n` flag, `HashCandidate`, `identify()`, and `identify_hash()`).

```markdown
# Hash Identifier

A lightweight Python command-line utility and library module that inspects the **textual structure** of a string to suggest likely hash algorithms, authentication token formats, or encoding schemes—with ranked confidence scores and explanations.

> **Note:** This tool identifies **format candidates** only. It does **not** crack hashes, reverse cryptographic digests, or verify passwords.

---

## 1. Overview

When analyzing credentials, log entries, configuration files, or CTF challenges, an unknown string often appears without context (for example, a 64-character hex string or a `$2b$12$...` token). Tools such as `hashcat` or `John the Ripper` require knowing—or narrowing down—the format before running attacks or audits.

`hash_identifier.py` examines string syntax, prefixes, delimiters, character sets, and digest lengths to return ranked `HashCandidate` entries (`algorithm`, `confidence`, and `reason`). It can be run directly from the terminal (either with a single argument or in an interactive loop) or imported by other Python scripts and test suites.

---

## 2. Concept

Rather than brute-forcing or guessing plaintext values, the identifier evaluates a string's **shape** using deterministic rules ordered from highest specificity to lowest:

1. **Self-Describing / Structured Formats (`high` confidence):** Formats with explicit markers, version/cost parameters, field separators, or fixed structural layouts (such as Argon2, bcrypt, PBKDF2, Unix/Apache `crypt` variants, LDAP `{SCHEME}` markers, `NetNTLMv1`/`NetNTLMv2` challenge-response records, and MySQL5 `*<40 uppercase hex>`).
2. **Legacy Fixed-Shape Formats (`medium` confidence):** Patterns such as 13-character traditional `DES crypt` strings in `./0-9A-Za-z`, which match a known layout but can overlap with other strings.
3. **Raw Hexadecimal Length Matching (`medium` / `low` confidence):** Strings consisting solely of hex digits (`0-9`, `a-f`, `A-F`) map by total character count (for example, `32` chars = 128 bits, `40` chars = 160 bits, `64` chars = 256 bits, `128` chars = 512 bits). The first listed algorithm for a given length receives `medium` confidence as a common candidate, while additional possibilities at the same length receive `low` confidence because multiple algorithms share identical digest sizes.
4. **Generic PHC Fallback (`low` confidence):** Strings starting with `$<identifier>$...` (where `<identifier>` matches `[A-Za-z0-9_-]+`) that do not match a specific rule are reported generically by their identifier.
5. **Non-Hash Shape Hints (`low` confidence):** Strings starting with `eyJ` (often a Base64-encoded JSON header such as a JWT) or longer strings containing `+`, `/`, or `=` (Base64-like data) are flagged as non-hash hints rather than silently ignored.

---

## 3. Features

* **Zero External Dependencies:** Uses only the Python standard library (`argparse`, `re`, `sys`, `dataclasses`, `typing`).
* **Dual Usage Modes:**
  * **Single-shot CLI argument:** Pass a hash directly on the command line, then continue interactively or exit.
  * **Interactive prompt loop:** Type hashes one after another at the `Hash>` prompt; use `help` to list supported formats or `exit`, `quit`, or `q` to quit cleanly.
* **Result Limiting (`--top` / `-n`):** Cap the number of displayed candidates (defaults to `5`; enforces a positive integer).
* **Transparent Reasoning:** Every `HashCandidate` includes a `reason` string explaining why the rule matched.
* **Importable API:** Exposes `HashCandidate`, `Confidence`, `identify(raw_input)`, and `identify_hash(value)` for reuse in scripts or `pytest` unit tests.

---

## 4. Use Case

* **Security & Incident Triage:** Quickly classify unknown hashes found in configuration files, LDAP/auth dumps, or `.htpasswd` / shadow-style entries before choosing analysis or cracking tooling.
* **CTF & Forensics Practice:** Narrow down candidate algorithms on challenge strings and avoid wasting time on JWTs or Base64 blobs mistaken for hashes.
* **Developer & QA Workflows:** Sanity-check serialized password hashes or test fixtures during application development.
* **Learning Cryptography & Encoding:** See the practical difference between self-describing hash formats (like bcrypt or Argon2) and raw unlabelled hex digests (where length alone cannot distinguish MD5 from NTLM, or SHA-256 from SHA3-256).

---

## Supported Formats

* **Self-describing formats:** Argon2id, Argon2i, Argon2d, bcrypt, scrypt, Django PBKDF2, PBKDF2, Django bcrypt-SHA256, Django-style salted MD5, phpass, Drupal 7 (SHA-512), md5crypt, Apache apr1-MD5, sha256crypt, sha512crypt, yescrypt, scrypt (modular crypt format), LDAP SSHA-512, LDAP SSHA-256, LDAP salted SHA-1, LDAP salted MD5, LDAP SHA-1, LDAP MD5, LDAP crypt wrapper.
* **Structured formats:** NetNTLMv1, NetNTLMv2, MySQL5, DES crypt.
* **Raw hexadecimal candidates:** CRC-32 (checksum, not a cryptographic hash), MySQL 3.2.3, CRC-64, MD5, NTLM, MD4, RIPEMD-128, SHA-1, RIPEMD-160, Tiger-192, SHA-224, SHA3-224, SHA-256, SHA3-256, BLAKE2s-256, RIPEMD-256, RIPEMD-320, SHA-384, SHA3-384, SHA-512, SHA3-512, BLAKE2b-512, Whirlpool.
* **Shape hints (not hashes):** JWT and Base64-like data.

---

## Installation & Usage

### Requirements

* Python 3.10+ (uses `list[...]` / `tuple[...]` annotations, `Literal`, and `@dataclass(frozen=True, slots=True)`).

### Running from the Command Line

Start interactive mode:

```bash
python hash_identifier.py
```

Identify a single value passed as an argument:

```bash
python hash_identifier.py 5f4dcc3b5aa765d61d8327deb882cf99
```

> **Shell Tip:** Wrap strings containing `$` (such as bcrypt or `sha512crypt` hashes) in **single quotes** (`'...'`) so your shell does not treat `$...` as environment or shell variables:
>
> ```bash
> python hash_identifier.py '$2b$12$EixZaYVK1fsbw1ZfbX3OXePaWxn96p36WQoeG6Lruj3vjPGga31lW'
> ```

Limit displayed candidates with `--top` or `-n`:

```bash
python hash_identifier.py 5f4dcc3b5aa765d61d8327deb882cf99 --top 2
```

Inside the interactive `Hash>` prompt:

* Enter a string to inspect its candidates.
* Type `help` to print supported formats and notes.
* Type `exit`, `quit`, or `q` (or press `Ctrl+D` / `EOF`) to exit.

### Using as a Python Module

```python
from hash_identifier import identify, identify_hash

candidates = identify("2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824")
for c in candidates:
    print(c.algorithm, c.confidence, c.reason)

names = identify_hash("5f4dcc3b5aa765d61d8327deb882cf99")
print(names)  # ['MD5', 'NTLM', 'MD4', 'RIPEMD-128']
```

---

## Project Structure

```text
.
├── hash_identifier.py        # Core identification logic, regex rules, and CLI entry point
└── test_hash_identifier.py   # Unit tests (e.g., pytest) for format rules and edge cases
```

---

## Limitations & Accuracy Notes

* **Collisions by Length:** A 32-character hex string could be MD5, NTLM, MD4, or RIPEMD-128. Structural inspection alone cannot separate them without additional context.
* **Strict Format Patterns:** Regex rules for structured formats (such as exact payload lengths in `bcrypt`, `sha256crypt`, or `sha512crypt`) expect properly formed strings; truncated or malformed test strings may fall back to generic PHC or no-match results.
* **Authorized Use Only:** Use only on data you own or are explicitly authorized to analyze or test.

```