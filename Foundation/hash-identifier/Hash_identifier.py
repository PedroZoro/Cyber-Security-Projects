"""Identify likely hash formats from their textual representation."""

import argparse
import re
import sys
from dataclasses import dataclass
from typing import Literal


Confidence = Literal["high", "medium", "low"]


@dataclass(frozen=True, slots=True)
class HashCandidate:
    algorithm: str
    confidence: Confidence
    reason: str


_FORMAT_RULES = (
    (r"\$argon2id\$v=\d+\$m=\d+,t=\d+,p=\d+\$[^$]+\$[^$]+", "Argon2id", "recognized Argon2id encoding"),
    (r"\$argon2i\$v=\d+\$m=\d+,t=\d+,p=\d+\$[^$]+\$[^$]+", "Argon2i", "recognized Argon2i encoding"),
    (r"\$argon2d\$v=\d+\$m=\d+,t=\d+,p=\d+\$[^$]+\$[^$]+", "Argon2d", "recognized Argon2d encoding"),
    (r"\$2[abxy]\$\d{2}\$[./A-Za-z0-9]{53}", "bcrypt", "bcrypt version, cost, and payload format"),
    (r"\$scrypt\$ln=\d+,r=\d+,p=\d+\$[^$]+\$[^$]+", "scrypt", "scrypt parameterized encoding"),
    (r"pbkdf2_sha(?:1|256|512)\$\d+\$[^$]+\$[^$]+", "Django PBKDF2", "Django PBKDF2 encoding"),
    (r"pbkdf2-(?:sha1|sha256|sha512)\$\d+\$[^$]+\$[^$]+", "PBKDF2", "algorithm and iteration fields are present"),
    (r"bcrypt_sha256\$\d+\$[^$]+\$[^$]+", "Django bcrypt-SHA256", "Django bcrypt wrapper encoding"),
    (r"md5\$[^$]+\$[0-9a-fA-F]{32}", "Django-style salted MD5", "salt and 32-character MD5 field"),
    (r"\$[PH]\$[./0-9A-Za-z]{31}", "phpass", "phpass prefix and payload length"),
    (r"\$S\$[./0-9A-Za-z]{52}", "Drupal 7 (SHA-512)", "Drupal 7 password-hash format"),
    (r"\$1\$[^$]{1,8}\$[./0-9A-Za-z]{22}", "md5crypt", "Unix crypt MD5 encoding"),
    (r"\$apr1\$[^$]{1,8}\$[./0-9A-Za-z]{22}", "Apache apr1-MD5", "Apache htpasswd MD5 encoding"),
    (r"\$5\$(?:rounds=\d+\$)?[^$]{1,16}\$[./0-9A-Za-z]{43}", "sha256crypt", "Unix crypt SHA-256 encoding"),
    (r"\$6\$(?:rounds=\d+\$)?[^$]{1,16}\$[./0-9A-Za-z]{86}", "sha512crypt", "Unix crypt SHA-512 encoding"),
    (r"\$y\$[^$]+\$[^$]+\$[^$]+", "yescrypt", "yescrypt modular encoding"),
    (r"\$7\$[^$]+\$[^$]+", "scrypt (modular crypt format)", "modular crypt scrypt encoding"),
    (r"\{SSHA512\}[A-Za-z0-9+/]+={0,2}", "LDAP SSHA-512", "LDAP scheme marker"),
    (r"\{SSHA256\}[A-Za-z0-9+/]+={0,2}", "LDAP SSHA-256", "LDAP scheme marker"),
    (r"\{SSHA\}[A-Za-z0-9+/]+={0,2}", "LDAP salted SHA-1", "LDAP scheme marker"),
    (r"\{SMD5\}[A-Za-z0-9+/]+={0,2}", "LDAP salted MD5", "LDAP scheme marker"),
    (r"\{SHA\}[A-Za-z0-9+/]+={0,2}", "LDAP SHA-1", "LDAP scheme marker"),
    (r"\{MD5\}[A-Za-z0-9+/]+={0,2}", "LDAP MD5", "LDAP scheme marker"),
    (r"\{CRYPT\}.+", "LDAP crypt wrapper", "LDAP crypt scheme marker; wrapped algorithm varies"),
)

_HEX_LENGTH_RULES = {
    8: ("CRC-32 (checksum, not a cryptographic hash)",),
    16: ("MySQL 3.2.3", "CRC-64"),
    32: ("MD5", "NTLM", "MD4", "RIPEMD-128"),
    40: ("SHA-1", "RIPEMD-160"),
    48: ("Tiger-192",),
    56: ("SHA-224", "SHA3-224"),
    64: ("SHA-256", "SHA3-256", "BLAKE2s-256", "RIPEMD-256"),
    80: ("RIPEMD-320",),
    96: ("SHA-384", "SHA3-384"),
    128: ("SHA-512", "SHA3-512", "BLAKE2b-512", "Whirlpool"),
}

_HEX_RE = re.compile(r"[0-9a-fA-F]+\Z")
_MYSQL5_RE = re.compile(r"\*[0-9A-F]{40}\Z")
_DESCRYPT_RE = re.compile(r"[./0-9A-Za-z]{13}\Z")
_NETNTLMV1_RE = re.compile(
    r"[^:\s]*::[^:\s]*:[0-9a-fA-F]{48}:[0-9a-fA-F]{48}:[0-9a-fA-F]{16}\Z"
)
_NETNTLMV2_RE = re.compile(
    r"[^:\s]*::[^:\s]*:[0-9a-fA-F]{16}:[0-9a-fA-F]{32}:[0-9a-fA-F]{32,}\Z"
)


def identify(raw_input: str) -> list[HashCandidate]:
    """Return possible formats, ordered by confidence and likelihood."""
    text = raw_input.strip()
    if not text:
        return []

    for pattern, algorithm, reason in _FORMAT_RULES:
        if re.fullmatch(pattern, text):
            return [HashCandidate(algorithm, "high", reason)]

    if _NETNTLMV2_RE.fullmatch(text):
        return [HashCandidate("NetNTLMv2", "high", "challenge-response record structure")]
    if _NETNTLMV1_RE.fullmatch(text):
        return [HashCandidate("NetNTLMv1", "high", "challenge-response record structure")]
    if _MYSQL5_RE.fullmatch(text):
        return [HashCandidate("MySQL5", "high", "asterisk followed by 40 uppercase hexadecimal characters")]
    if _DESCRYPT_RE.fullmatch(text):
        return [HashCandidate("DES crypt", "medium", "13 characters in the traditional crypt alphabet")]

    if _HEX_RE.fullmatch(text):
        algorithms = _HEX_LENGTH_RULES.get(len(text), ())
        return [
            HashCandidate(
                algorithm,
                "medium" if index == 0 else "low",
                f"{len(text)} hexadecimal characters; "
                f"{'common candidate' if index == 0 else 'another possible algorithm'}",
            )
            for index, algorithm in enumerate(algorithms)
        ]

    if text.startswith("$"):
        parts = text[1:].split("$", 1)
        if len(parts) == 2 and parts[0] and re.fullmatch(r"[A-Za-z0-9_-]+", parts[0]):
            return [
                HashCandidate(
                    f"PHC-style string ({parts[0]})",
                    "low",
                    "generic algorithm marker; no specific format rule matched",
                )
            ]

    if text.startswith("eyJ"):
        return [
            HashCandidate("JWT (not a hash)", "low", "token-like Base64 prefix")
        ]
    if len(text) > 8 and any(character in text for character in "+/="):
        return [
            HashCandidate("Base64-like data (not necessarily a hash)", "low", "contains Base64-specific characters")
        ]
    return []


def identify_hash(value: str) -> list[str]:
    """Compatibility helper returning only algorithm names."""
    return [candidate.algorithm for candidate in identify(value)]


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Suggest hash formats from string structure; does not crack hashes."
    )
    parser.add_argument("hash", nargs="?", help="value to identify")
    parser.add_argument(
        "--top", "-n", type=int, default=5,
        help="maximum number of candidates to display (default: 5)",
    )
    return parser


def _print_banner() -> None:
    print("=" * 60)
    print(" HASH IDENTIFIER")
    print(" Identify likely hash formats | No cracking")
    print(" Type 'help' to list supported formats; 'exit' or 'q' to close.")
    print("=" * 60)


def _print_help() -> None:
    """List the formats and shape hints recognized by this identifier."""
    formatted = list(dict.fromkeys(rule[1] for rule in _FORMAT_RULES))
    special = ("NetNTLMv1", "NetNTLMv2", "MySQL5", "DES crypt")
    raw_hex = list(dict.fromkeys(
        algorithm
        for algorithms in _HEX_LENGTH_RULES.values()
        for algorithm in algorithms
    ))

    print("\nSupported hash formats:")
    print("  Self-describing formats: " + ", ".join(formatted))
    print("  Structured formats: " + ", ".join(special))
    print("  Raw hexadecimal candidates: " + ", ".join(raw_hex))
    print("  Other shape hints (not hashes): JWT and Base64-like data")
    print("  Unknown PHC-style strings are reported generically by their identifier.")
    print("  Raw hexadecimal results are guesses based on length; several algorithms overlap.")


def main() -> int:
    parser = _build_parser()
    args = parser.parse_args()
    if args.top < 1:
        parser.error("--top must be a positive integer")

    _print_banner()
    value = args.hash
    while True:
        if value is None:
            try:
                value = input("\nHash> ").strip()
            except EOFError:
                print("\nInput closed.")
                return 0

        if value.lower() in {"exit", "quit", "q"}:
            print("Goodbye.")
            return 0

        if value.lower() == "help":
            _print_help()
            value = None
            continue

        candidates = identify(value)
        if not candidates:
            print("No identification possible: the value did not match a supported format.")
        else:
            print(f"Candidates for: {value.strip()}")
            print(f"{'Algorithm':<36} {'Confidence':<10} Reason")
            print("-" * 100)
            for candidate in candidates[:args.top]:
                print(f"{candidate.algorithm:<36} {candidate.confidence:<10} {candidate.reason}")
            if candidates[0].confidence != "high":
                print("\nCandidates are based on shape only; the actual algorithm cannot always be determined.")
        value = None

if __name__ == "__main__":
    sys.exit(main())
