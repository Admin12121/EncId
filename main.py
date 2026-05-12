from __future__ import annotations

import argparse
import base64
import binascii
import bz2
import codecs
import gzip
import hashlib
import html
import json
import lzma
import math
import quopri
import re
import string
import sys
import urllib.parse
import zlib
from dataclasses import dataclass, asdict
from typing import Callable, Optional


# ----------------------------- scoring -----------------------------

PRINTABLE = set(bytes(string.printable, "ascii"))
TEXT_CHARS = set(bytes(string.ascii_letters + string.digits + string.punctuation + " \t\r\n", "ascii"))

FLAG_RE = re.compile(rb"(?i)(picoCTF|flag|ctf|softwarica|hack|secret|password|token|key|admin)")
FLAG_SHAPE_RE = re.compile(rb"[A-Za-z0-9_.:/@ -]{2,}\{[^{}\r\n]{3,}\}")

COMMON_WORDS = [
    b"the", b"and", b"you", b"that", b"have", b"with", b"this", b"from", b"not",
    b"flag", b"secret", b"password", b"token", b"picoCTF", b"CTF", b"softwarica",
    b"http", b"https", b"admin", b"user", b"login", b"true", b"false", b"null",
]


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = {}
    for b in data:
        counts[b] = counts.get(b, 0) + 1
    e = 0.0
    n = len(data)
    for c in counts.values():
        p = c / n
        e -= p * math.log2(p)
    return e


def printable_ratio(data: bytes) -> float:
    if not data:
        return 0.0
    return sum(b in PRINTABLE for b in data) / len(data)


def text_ratio(data: bytes) -> float:
    if not data:
        return 0.0
    return sum(b in TEXT_CHARS for b in data) / len(data)


def preview(data: bytes, limit: int = 220) -> str:
    try:
        s = data.decode("utf-8")
    except UnicodeDecodeError:
        s = data.decode("latin-1", errors="replace")
    s = s.replace("\r", "\\r").replace("\n", "\\n")
    if len(s) > limit:
        return s[:limit] + "..."
    return s


def is_good_text(data: bytes) -> bool:
    if not data:
        return False
    if FLAG_RE.search(data) or FLAG_SHAPE_RE.search(data):
        return True
    return printable_ratio(data) >= 0.85 and text_ratio(data) >= 0.75


def score_text(data: bytes) -> float:
    if not data:
        return -9999.0

    score = 0.0
    pr = printable_ratio(data)
    tr = text_ratio(data)
    e = entropy(data)

    score += pr * 55
    score += tr * 35

    lower = data.lower()
    for word in COMMON_WORDS:
        if word.lower() in lower:
            score += 12

    if FLAG_RE.search(data):
        score += 80
    if FLAG_SHAPE_RE.search(data):
        score += 200

    # Penalize many control bytes
    for b in data:
        if b < 32 and b not in (9, 10, 13):
            score -= 2.0

    # Normal human-readable text usually not entropy 7.9
    if 2.0 <= e <= 5.9:
        score += 18
    elif e > 7.0:
        score -= 25

    # Avoid empty or tiny accidental decodes
    if len(data) < 3:
        score -= 40

    return score


def looks_base64ish(s: str) -> bool:
    compact = re.sub(r"\s+", "", s)
    if len(compact) < 4:
        return False
    return bool(re.fullmatch(r"[A-Za-z0-9+/=_-]+", compact))


# ----------------------------- dataclasses -----------------------------

@dataclass
class Detection:
    type: str               # hash | encryption | encoding | compression | token | unknown
    name: str
    confidence: str         # low | medium | high
    reason: str


@dataclass
class Layer:
    index: int
    action: str
    input_preview: str
    output_preview: str
    output_score: float


@dataclass
class Candidate:
    data: bytes
    layers: list[Layer]
    score: float


# ----------------------------- base alphabets -----------------------------

BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
BASE62_ALPHABET = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"


def decode_base_n(s: str, alphabet: str) -> Optional[bytes]:
    compact = re.sub(r"\s+", "", s)
    if not compact or any(ch not in alphabet for ch in compact):
        return None
    if len(compact) < 4:
        return None

    num = 0
    base = len(alphabet)
    for ch in compact:
        num = num * base + alphabet.index(ch)

    if num == 0:
        out = b"\x00"
    else:
        out = num.to_bytes((num.bit_length() + 7) // 8, "big")

    # Preserve leading zeroes for base58 style.
    leading = len(compact) - len(compact.lstrip(alphabet[0]))
    out = b"\x00" * leading + out
    return out if out else None


# ----------------------------- decoders -----------------------------

def dec_hex(s: str) -> Optional[bytes]:
    compact = s.strip()
    # Accept \x41\x42, 0x41 0x42, colon-separated, space-separated, raw hex.
    if "\\x" in compact:
        hx = "".join(re.findall(r"\\x([0-9a-fA-F]{2})", compact))
    elif re.search(r"0x[0-9a-fA-F]{2}", compact):
        hx = "".join(re.findall(r"0x([0-9a-fA-F]{2})", compact))
    else:
        hx = re.sub(r"[\s:,_;\-]+", "", compact)

    if len(hx) < 2 or len(hx) % 2 != 0:
        return None
    if not re.fullmatch(r"[0-9a-fA-F]+", hx):
        return None
    try:
        return bytes.fromhex(hx)
    except Exception:
        return None


def dec_base64(s: str) -> Optional[bytes]:
    compact = re.sub(r"\s+", "", s.strip())
    if len(compact) < 4 or not looks_base64ish(compact):
        return None

    # avoid common false-positive tiny words
    if re.fullmatch(r"[A-Za-z]+", compact) and len(compact) < 12:
        return None

    for alt in (None, b"-_"):
        try:
            padded = compact + "=" * ((4 - len(compact) % 4) % 4)
            out = base64.b64decode(padded.encode(), altchars=alt, validate=False)
            if out:
                return out
        except Exception:
            pass
    return None


def dec_base32(s: str) -> Optional[bytes]:
    compact = re.sub(r"\s+", "", s.strip()).upper()
    if len(compact) < 8:
        return None
    if not re.fullmatch(r"[A-Z2-7=]+", compact):
        return None
    try:
        padded = compact + "=" * ((8 - len(compact) % 8) % 8)
        return base64.b32decode(padded)
    except Exception:
        return None


def dec_base16(s: str) -> Optional[bytes]:
    return dec_hex(s)


def dec_base85(s: str) -> Optional[bytes]:
    t = s.strip()
    if len(t) < 5:
        return None
    for name, fn in (("b85", base64.b85decode), ("a85", base64.a85decode)):
        try:
            out = fn(t.encode())
            if out:
                return out
        except Exception:
            pass
    return None


def dec_base58(s: str) -> Optional[bytes]:
    return decode_base_n(s.strip(), BASE58_ALPHABET)


def dec_base62(s: str) -> Optional[bytes]:
    return decode_base_n(s.strip(), BASE62_ALPHABET)


def dec_url(s: str) -> Optional[bytes]:
    if "%" not in s and "+" not in s:
        return None
    out = urllib.parse.unquote_plus(s)
    if out != s:
        return out.encode()
    return None


def dec_html(s: str) -> Optional[bytes]:
    if "&" not in s:
        return None
    out = html.unescape(s)
    if out != s:
        return out.encode()
    return None


def dec_unicode_escape(s: str) -> Optional[bytes]:
    if not any(x in s for x in ("\\x", "\\u", "\\U", "\\n", "\\t", "\\r")):
        return None
    try:
        out = codecs.decode(s, "unicode_escape")
        if out != s:
            return out.encode("utf-8", errors="replace")
    except Exception:
        return None
    return None


def dec_quoted_printable(s: str) -> Optional[bytes]:
    if "=" not in s:
        return None
    try:
        out = quopri.decodestring(s.encode())
        if out and out != s.encode():
            return out
    except Exception:
        pass
    return None


def dec_binary(s: str) -> Optional[bytes]:
    tokens = re.findall(r"[01]{8}", s)
    compact = re.sub(r"\s+", "", s.strip())
    if len(tokens) < 2:
        return None
    if "".join(tokens) != compact:
        return None
    try:
        return bytes(int(t, 2) for t in tokens)
    except Exception:
        return None


def dec_octal_chars(s: str) -> Optional[bytes]:
    # \160\151\143 or 160 151 143
    if "\\" in s:
        nums = re.findall(r"\\([0-7]{1,3})", s)
    else:
        nums = re.findall(r"\b[0-7]{2,3}\b", s)
        if len(nums) < 3:
            return None
    if len(nums) < 3:
        return None
    try:
        vals = [int(n, 8) for n in nums]
    except Exception:
        return None
    if any(v > 255 for v in vals):
        return None
    return bytes(vals)


def dec_decimal_chars(s: str) -> Optional[bytes]:
    nums = re.findall(r"-?\d+", s)
    if len(nums) < 3:
        return None
    # Avoid treating one large number as ASCII.
    if len(nums) == 1:
        return None
    vals = []
    for n in nums:
        x = int(n)
        if not 0 <= x <= 255:
            return None
        vals.append(x)
    return bytes(vals)


def dec_utf16le(s: str, raw: bytes) -> Optional[bytes]:
    if len(raw) < 4 or len(raw) % 2:
        return None
    try:
        out = raw.decode("utf-16le")
        if out and out.count("\x00") == 0 and out.encode() != raw:
            return out.encode()
    except Exception:
        return None
    return None


def dec_utf16be(s: str, raw: bytes) -> Optional[bytes]:
    if len(raw) < 4 or len(raw) % 2:
        return None
    try:
        out = raw.decode("utf-16be")
        if out and out.count("\x00") == 0 and out.encode() != raw:
            return out.encode()
    except Exception:
        return None
    return None


def dec_rot13(s: str) -> Optional[bytes]:
    if not re.search(r"[A-Za-z]", s):
        return None
    out = codecs.decode(s, "rot_13")
    if out != s:
        return out.encode()
    return None


def dec_rot47(s: str) -> Optional[bytes]:
    if not any(33 <= ord(c) <= 126 for c in s):
        return None
    out = []
    changed = False
    for ch in s:
        o = ord(ch)
        if 33 <= o <= 126:
            out.append(chr(33 + ((o - 33 + 47) % 94)))
            changed = True
        else:
            out.append(ch)
    if changed:
        return "".join(out).encode()
    return None


def caesar_shift(s: str, n: int) -> str:
    out = []
    for c in s:
        if "a" <= c <= "z":
            out.append(chr((ord(c) - 97 - n) % 26 + 97))
        elif "A" <= c <= "Z":
            out.append(chr((ord(c) - 65 - n) % 26 + 65))
        else:
            out.append(c)
    return "".join(out)


def dec_caesar_candidates(s: str) -> list[tuple[str, bytes]]:
    if not re.search(r"[A-Za-z]", s):
        return []
    original = score_text(s.encode())
    out = []
    for n in range(1, 26):
        t = caesar_shift(s, n)
        sc = score_text(t.encode())
        if sc > original + 18 or FLAG_RE.search(t.encode()) or FLAG_SHAPE_RE.search(t.encode()):
            out.append((f"caesar/rot-{n}", t.encode()))
    return out


def dec_atbash(s: str) -> Optional[bytes]:
    if not re.search(r"[A-Za-z]", s):
        return None
    out = []
    for c in s:
        if "a" <= c <= "z":
            out.append(chr(ord("z") - (ord(c) - ord("a"))))
        elif "A" <= c <= "Z":
            out.append(chr(ord("Z") - (ord(c) - ord("A"))))
        else:
            out.append(c)
    t = "".join(out)
    if t != s:
        return t.encode()
    return None


MORSE = {
    ".-":"A","-...":"B","-.-.":"C","-..":"D",".":"E","..-.":"F","--.":"G","....":"H","..":"I",
    ".---":"J","-.-":"K",".-..":"L","--":"M","-.":"N","---":"O",".--.":"P","--.-":"Q",".-.":"R",
    "...":"S","-":"T","..-":"U","...-":"V",".--":"W","-..-":"X","-.--":"Y","--..":"Z",
    "-----":"0",".----":"1","..---":"2","...--":"3","....-":"4",".....":"5","-....":"6","--...":"7",
    "---..":"8","----.":"9",".-.-.-":".","--..--":",","..--..":"?","-.-.--":"!","-....-":"-",
    "-..-.":"/",".--.-.":"@","-.--.":"(","-.--.-":")","---...":":","-.-.-.":";","-...-":"=",
    ".-.-.":"+","..--.-":"_",".----.":"'","-.-.--":"!"
}


def dec_morse(s: str) -> Optional[bytes]:
    t = s.strip()
    if not t or not re.fullmatch(r"[\s./|-]+", t):
        return None

    # Word separators: /, |, or 3+ spaces
    words = re.split(r"\s*(?:/|\|)\s*|\s{3,}", t)
    decoded_words = []
    used = False
    for word in words:
        chars = []
        for token in word.split():
            if token not in MORSE:
                return None
            chars.append(MORSE[token])
            used = True
        decoded_words.append("".join(chars))
    if used:
        return " ".join(decoded_words).encode()
    return None


def dec_bacon(s: str) -> Optional[bytes]:
    t = re.sub(r"[^abAB]", "", s)
    if len(t) < 10 or len(t) % 5 != 0:
        return None
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    chars = []
    for i in range(0, len(t), 5):
        chunk = t[i:i+5].lower()
        val = 0
        for c in chunk:
            val = val * 2 + (1 if c == "b" else 0)
        if val >= 26:
            return None
        chars.append(alphabet[val])
    return "".join(chars).encode()


def dec_gzip(raw: bytes) -> Optional[bytes]:
    if not raw.startswith(b"\x1f\x8b"):
        return None
    try:
        return gzip.decompress(raw)
    except Exception:
        return None


def dec_zlib(raw: bytes) -> Optional[bytes]:
    if len(raw) < 2:
        return None
    # common zlib headers: 78 01, 78 5e, 78 9c, 78 da
    if raw[:2] not in (b"\x78\x01", b"\x78\x5e", b"\x78\x9c", b"\x78\xda"):
        return None
    try:
        return zlib.decompress(raw)
    except Exception:
        return None


def dec_raw_deflate(raw: bytes) -> Optional[bytes]:
    if len(raw) < 8:
        return None
    try:
        out = zlib.decompress(raw, -zlib.MAX_WBITS)
        if out:
            return out
    except Exception:
        return None
    return None


def dec_bz2(raw: bytes) -> Optional[bytes]:
    if not raw.startswith(b"BZh"):
        return None
    try:
        return bz2.decompress(raw)
    except Exception:
        return None


def dec_xz(raw: bytes) -> Optional[bytes]:
    if not raw.startswith(b"\xfd7zXZ\x00"):
        return None
    try:
        return lzma.decompress(raw)
    except Exception:
        return None


def dec_reverse(s: str) -> Optional[bytes]:
    if len(s) < 6:
        return None
    r = s[::-1]
    # Only emit reverse when it makes a flag/text better.
    if score_text(r.encode()) > score_text(s.encode()) + 20 or FLAG_RE.search(r.encode()) or FLAG_SHAPE_RE.search(r.encode()):
        return r.encode()
    return None


STRING_DECODERS: list[tuple[str, Callable[[str], Optional[bytes]]]] = [
    ("url-percent", dec_url),
    ("html-entity", dec_html),
    ("unicode/js-escape", dec_unicode_escape),
    ("quoted-printable", dec_quoted_printable),
    ("hex/base16", dec_hex),
    ("base64/base64url", dec_base64),
    ("base32", dec_base32),
    ("base85/ascii85", dec_base85),
    ("base58", dec_base58),
    ("base62", dec_base62),
    ("binary-8bit", dec_binary),
    ("octal-charcodes", dec_octal_chars),
    ("decimal-charcodes", dec_decimal_chars),
    ("morse", dec_morse),
    ("baconian", dec_bacon),
    ("rot13", dec_rot13),
    ("rot47", dec_rot47),
    ("atbash", dec_atbash),
    ("reverse", dec_reverse),
]

BYTE_DECODERS: list[tuple[str, Callable[[bytes], Optional[bytes]]]] = [
    ("gzip", dec_gzip),
    ("zlib", dec_zlib),
    ("raw-deflate", dec_raw_deflate),
    ("bzip2", dec_bz2),
    ("xz/lzma", dec_xz),
]


# ----------------------------- hash/encryption identifiers -----------------------------

HASH_PATTERNS: list[tuple[str, re.Pattern, str]] = [
    ("MD5 / NTLM candidate", re.compile(r"^[a-fA-F0-9]{32}$"), "32 hex chars. Could be MD5, NTLM, or another 128-bit digest."),
    ("SHA1 / RIPEMD160 candidate", re.compile(r"^[a-fA-F0-9]{40}$"), "40 hex chars. Commonly SHA1."),
    ("SHA224 candidate", re.compile(r"^[a-fA-F0-9]{56}$"), "56 hex chars."),
    ("SHA256 candidate", re.compile(r"^[a-fA-F0-9]{64}$"), "64 hex chars."),
    ("SHA384 candidate", re.compile(r"^[a-fA-F0-9]{96}$"), "96 hex chars."),
    ("SHA512 candidate", re.compile(r"^[a-fA-F0-9]{128}$"), "128 hex chars."),
    ("bcrypt", re.compile(r"^\$2[aby]\$\d{2}\$[./A-Za-z0-9]{53}$"), "bcrypt modular crypt format."),
    ("argon2", re.compile(r"^\$argon2(?:id|i|d)\$"), "Argon2 PHC string format."),
    ("scrypt", re.compile(r"^\$scrypt\$"), "scrypt encoded hash format."),
    ("yescrypt", re.compile(r"^\$y\$"), "yescrypt hash format."),
    ("sha512crypt", re.compile(r"^\$6\$"), "Unix sha512crypt format."),
    ("sha256crypt", re.compile(r"^\$5\$"), "Unix sha256crypt format."),
    ("md5crypt", re.compile(r"^\$1\$"), "Unix md5crypt format."),
    ("Apache apr1", re.compile(r"^\$apr1\$"), "Apache apr1-md5 format."),
    ("phpass / WordPress", re.compile(r"^\$P\$[./A-Za-z0-9]{31}$|^\$H\$[./A-Za-z0-9]{31}$"), "phpass portable hash format."),
    ("MySQL5 SHA1 password hash", re.compile(r"^\*[a-fA-F0-9]{40}$"), "MySQL native password hash."),
    ("CRC32 candidate", re.compile(r"^[a-fA-F0-9]{8}$"), "8 hex chars. Could be CRC32/checksum."),
    ("Django PBKDF2", re.compile(r"^pbkdf2_sha(256|1)\$"), "Django password hash format."),
    ("JWT signature/hash-like token", re.compile(r"^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$"), "JWT/JWS compact token."),
]


def identify_hash(text: str) -> list[Detection]:
    t = text.strip()
    out = []
    for name, pat, reason in HASH_PATTERNS:
        if pat.search(t):
            conf = "high" if name not in ("MD5 / NTLM candidate", "CRC32 candidate") else "medium"
            out.append(Detection("hash", name, conf, reason + " Hashes are one-way; this tool does not crack them."))
    return out


def identify_crypto_or_tokens(text: str, raw: bytes) -> list[Detection]:
    t = text.strip()
    compact = re.sub(r"\s+", "", t)
    out: list[Detection] = []

    # Fernet token signature
    if compact.startswith("gAAAAA"):
        out.append(Detection(
            "encryption", "Fernet token", "high",
            "Starts with gAAAAA, the common Python cryptography Fernet token prefix. Needs Fernet key; not decoded."
        ))

    # OpenSSL salted format
    if raw.startswith(b"Salted__") or compact.startswith("U2FsdGVkX1"):
        out.append(Detection(
            "encryption", "OpenSSL salted ciphertext", "high",
            "Starts with Salted__ or base64 U2FsdGVkX1. Needs password/cipher; not decoded."
        ))

    # PGP / SSH / PEM
    if "-----BEGIN PGP MESSAGE-----" in t:
        out.append(Detection("encryption", "PGP encrypted message", "high", "ASCII armored PGP message. Needs private key/passphrase."))
    if re.search(r"-----BEGIN (RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----", t):
        out.append(Detection("key", "PEM private key", "high", "This is key material, not an encoded flag."))
    if re.search(r"-----BEGIN CERTIFICATE-----", t):
        out.append(Detection("certificate", "X.509 certificate", "high", "Certificate PEM block."))

    # JWT/JWE
    if re.fullmatch(r"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+", compact):
        out.append(Detection("token", "JWT/JWS", "high", "Three base64url parts: header.payload.signature. Header/payload can be decoded; signature is not decryption."))
    if re.fullmatch(r"[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]+){4}", compact):
        out.append(Detection("encryption", "JWE compact token", "high", "Five base64url parts. JWT encryption format; needs key."))

    # Ansible vault
    if compact.startswith("$ANSIBLE_VAULT;"):
        out.append(Detection("encryption", "Ansible Vault", "high", "Ansible Vault ciphertext. Needs vault password."))

    # Age encryption
    if t.startswith("age-encryption.org/"):
        out.append(Detection("encryption", "age encrypted file", "high", "Age encryption header. Needs identity/private key."))

    # minisign/signify
    if t.startswith("untrusted comment:") and "RWS" in t:
        out.append(Detection("signature", "minisign/signify signature", "medium", "Looks like a signature block, not encoded plaintext."))

    # Ethereum address/private-like
    if re.fullmatch(r"0x[a-fA-F0-9]{40}", compact):
        out.append(Detection("identifier", "Ethereum address", "medium", "0x + 40 hex chars. Address, not an encoding."))
    if re.fullmatch(r"0x[a-fA-F0-9]{64}", compact):
        out.append(Detection("key/hash", "32-byte hex value", "medium", "Could be SHA256, private key, or ciphertext depending on context."))

    # High entropy blobs
    if len(raw) >= 32 and entropy(raw) > 7.2 and printable_ratio(raw) < 0.40:
        out.append(Detection("encryption", "high-entropy binary blob", "low", "Random-looking bytes. Could be ciphertext/compressed data; needs context/key."))
    if len(compact) >= 64 and re.fullmatch(r"[A-Za-z0-9+/=_-]+", compact) and entropy(compact.encode()) > 5.0:
        out.append(Detection("encryption", "high-entropy base64-like blob", "low", "Could be encoded ciphertext or compressed data. Outer base64 may decode, but encryption needs key."))

    return out


def decode_jwt(text: str) -> Optional[dict]:
    compact = text.strip()
    if not re.fullmatch(r"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+", compact):
        return None

    def b64url(part: str) -> bytes:
        return base64.urlsafe_b64decode(part + "=" * ((4 - len(part) % 4) % 4))

    try:
        h, p, sig = compact.split(".")
        hr = b64url(h)
        pr = b64url(p)
        try:
            header = json.loads(hr.decode())
        except Exception:
            header = preview(hr, 500)
        try:
            payload = json.loads(pr.decode())
        except Exception:
            payload = preview(pr, 500)
        return {"header": header, "payload": payload, "signature": sig[:32] + "..."}
    except Exception:
        return None


def magic_identify(data: bytes) -> list[Detection]:
    out = []
    magic = [
        (b"\x89PNG\r\n\x1a\n", "file", "PNG image", "high"),
        (b"\xff\xd8\xff", "file", "JPEG image", "high"),
        (b"GIF87a", "file", "GIF image", "high"),
        (b"GIF89a", "file", "GIF image", "high"),
        (b"%PDF", "file", "PDF document", "high"),
        (b"PK\x03\x04", "archive", "ZIP/JAR/DOCX/XLSX/APK/XPI archive", "high"),
        (b"\x7fELF", "file", "ELF executable", "high"),
        (b"MZ", "file", "Windows PE executable", "medium"),
        (b"SQLite format 3\x00", "database", "SQLite database", "high"),
        (b"\x1f\x8b", "compression", "gzip", "high"),
        (b"BZh", "compression", "bzip2", "high"),
        (b"\xfd7zXZ\x00", "compression", "xz/lzma", "high"),
        (b"Salted__", "encryption", "OpenSSL salted ciphertext", "high"),
    ]
    for prefix, typ, name, conf in magic:
        if data.startswith(prefix):
            out.append(Detection(typ, name, conf, f"Magic bytes match {name}."))
    return out


# ----------------------------- recursive engine -----------------------------

def decoder_outputs(data: bytes) -> list[tuple[str, bytes]]:
    outputs: list[tuple[str, bytes]] = []

    # Byte decoders first for compressed binary output after base64/hex.
    for name, fn in BYTE_DECODERS:
        try:
            out = fn(data)
            if out and out != data:
                outputs.append((name, out))
        except Exception:
            pass

    # UTF-16 transforms
    try:
        for name, fn in (("utf-16le", dec_utf16le), ("utf-16be", dec_utf16be)):
            out = fn("", data)
            if out and out != data:
                outputs.append((name, out))
    except Exception:
        pass

    # String decoders
    s = data.decode("latin-1", errors="replace").strip()
    for name, fn in STRING_DECODERS:
        try:
            out = fn(s)
            if out and out != data:
                outputs.append((name, out))
        except Exception:
            pass

    for name, out in dec_caesar_candidates(s):
        if out and out != data:
            outputs.append((name, out))

    # Dedupe by bytes + op
    seen = set()
    deduped = []
    for name, out in outputs:
        if len(out) > 2_000_000:
            continue
        key = (name, out)
        if key in seen:
            continue
        seen.add(key)
        deduped.append((name, out))
    return deduped


def recursive_decode(raw: bytes, max_depth: int = 6, beam_size: int = 40) -> list[Candidate]:
    start = Candidate(raw, [], score_text(raw))
    beam = [start]
    finished = [start]
    seen_bytes = {raw}

    for _depth in range(max_depth):
        new: list[Candidate] = []
        for cand in beam:
            for op, out in decoder_outputs(cand.data):
                if out in seen_bytes:
                    continue
                seen_bytes.add(out)

                sc = score_text(out)
                layer = Layer(
                    index=len(cand.layers) + 1,
                    action=op,
                    input_preview=preview(cand.data),
                    output_preview=preview(out),
                    output_score=round(sc, 2),
                )
                new_cand = Candidate(out, cand.layers + [layer], sc)

                # Keep if promising or gives identifiable data.
                promising = (
                    sc > cand.score - 5
                    or is_good_text(out)
                    or bool(magic_identify(out))
                    or bool(identify_crypto_or_tokens(preview(out, 1000), out))
                    or bool(identify_hash(preview(out, 1000)))
                )
                if promising:
                    new.append(new_cand)
                    finished.append(new_cand)

        if not new:
            break
        new.sort(key=lambda c: c.score, reverse=True)
        beam = new[:beam_size]

    # Sort by flag/text score, but keep chains too.
    finished.sort(key=lambda c: (bool(FLAG_SHAPE_RE.search(c.data)), c.score, len(c.layers)), reverse=True)
    return finished


def classify_final(input_text: str, input_raw: bytes, best: Candidate) -> tuple[str, list[Detection], Optional[dict]]:
    # Detect on original and final, because outer encoding may hide hash/ciphertext.
    final_text = best.data.decode("latin-1", errors="replace").strip()

    detections = []
    detections.extend(magic_identify(input_raw))
    detections.extend(identify_hash(input_text))
    detections.extend(identify_crypto_or_tokens(input_text, input_raw))

    if best.layers:
        detections.extend(magic_identify(best.data))
        detections.extend(identify_hash(final_text))
        detections.extend(identify_crypto_or_tokens(final_text, best.data))

    # Dedupe detections
    seen = set()
    unique = []
    for d in detections:
        key = (d.type, d.name, d.reason)
        if key not in seen:
            seen.add(key)
            unique.append(d)
    detections = unique

    jwt = decode_jwt(input_text) or decode_jwt(final_text)

    # Decide top-level type
    if best.layers:
        # If final layer reveals encryption/hash, still say encoding -> encryption/hash in details.
        typ = "encode"
    elif any(d.type == "hash" for d in detections):
        typ = "hash"
    elif any(d.type == "encryption" for d in detections):
        typ = "encryption"
    elif any(d.type in ("file", "archive", "compression", "token", "certificate", "key", "signature") for d in detections):
        typ = "identifier"
    else:
        typ = "plain/unknown"

    return typ, detections, jwt


def output_text(result: dict, show_all: bool = False, explain: bool = False) -> None:
    print(f"type: {result['type']}")

    if result["detections"]:
        print("\nidentifier/verifier:")
        for d in result["detections"]:
            print(f"  - {d['type']} | {d['name']} | confidence={d['confidence']}")
            if explain:
                print(f"    {d['reason']}")

    if result.get("jwt"):
        print("\njwt decoded parts:")
        print(json.dumps(result["jwt"], indent=2, ensure_ascii=False))

    chain = result["best_chain"]
    if chain["layers"]:
        print("\ndecode sequence:")
        for l in chain["layers"]:
            print(f"  {l['index']} | {l['action']}")
            print(f"      => {l['output_preview']}")

    print("\nfinal:")
    print(chain["final_text"])

    if show_all and result["other_candidates"]:
        print("\nother candidate chains:")
        for idx, cand in enumerate(result["other_candidates"], 1):
            print(f"\n[{idx}] score={cand['score']} layers={len(cand['layers'])}")
            if cand["layers"]:
                print("    " + " -> ".join(l["action"] for l in cand["layers"]))
            print("    " + cand["final_text"])


def build_result(raw: bytes, args) -> dict:
    input_text = raw.decode("latin-1", errors="replace").strip()
    candidates = recursive_decode(raw, max_depth=args.max_depth, beam_size=args.beam_size)
    best = candidates[0]
    typ, detections, jwt = classify_final(input_text, raw, best)

    # If the original is a hash/encryption and decoding candidate is weak accidental, prefer original classification.
    if best.layers and best.score < score_text(raw) + 8 and not FLAG_SHAPE_RE.search(best.data):
        original_detections = identify_hash(input_text) + identify_crypto_or_tokens(input_text, raw) + magic_identify(raw)
        if original_detections:
            best = Candidate(raw, [], score_text(raw))
            typ, detections, jwt = classify_final(input_text, raw, best)

    def cand_to_dict(c: Candidate) -> dict:
        return {
            "score": round(c.score, 2),
            "layers": [asdict(l) for l in c.layers],
            "final_text": preview(c.data, 1500),
            "final_entropy": round(entropy(c.data), 3),
            "final_printable_ratio": round(printable_ratio(c.data), 3),
        }

    return {
        "tool": "encid",
        "type": typ,
        "input_preview": preview(raw, 500),
        "input_entropy": round(entropy(raw), 3),
        "detections": [asdict(d) for d in detections],
        "jwt": jwt,
        "best_chain": cand_to_dict(best),
        "other_candidates": [cand_to_dict(c) for c in candidates[1:8] if c.layers],
        "notes": [
            "Hashes are one-way: identified only, not cracked.",
            "Encryption/ciphertext is identified by signatures/structure only, not decrypted.",
            "Encodings/compressions are decoded recursively and tracked as layers.",
        ],
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        prog="encid",
        description="CTF encoding tracker, recursive decoder, hash/encryption identifier."
    )
    parser.add_argument("value", nargs="?", help="input string")
    parser.add_argument("-f", "--file", help="read raw input from file")
    parser.add_argument("-d", "--max-depth", type=int, default=8, help="max recursive decoding layers")
    parser.add_argument("--beam-size", type=int, default=50, help="candidate search width")
    parser.add_argument("--json", action="store_true", help="JSON output")
    parser.add_argument("--all", action="store_true", help="show other candidate chains")
    parser.add_argument("--explain", action="store_true", help="show reasons for identifiers")
    parser.add_argument("--self-test", action="store_true", help="run quick tests")
    args = parser.parse_args()

    if args.self_test:
        tests = [
            "cGljb0NURnt0ZXN0X2ZsYWd9",
            "7069636f4354467b6865785f746573747d",
            "uggcf%3A%2F%2Frknzcyr.pbz",
            "... --- ..-. - .-- .- .-. .. -.-. .-",
            "gAAAAABmfRjwFKUB-X3GBBqaN1tZYcPg5oLJVJ5XQHFogEgcRSxSis1e4qwicAKohmjqaD-QG8DIN5ie3uijCVAe3xiYmoEHlxATWUP3DC97R00Cgkw4f3HZKsP5xHewOqVPH8ap9FbE",
            "5d41402abc4b2a76b9719d911017c592",
        ]
        for t in tests:
            print("=" * 80)
            print("input:", t)
            res = build_result(t.encode(), args)
            output_text(res, show_all=False, explain=True)
        return 0

    if args.file:
        raw = open(args.file, "rb").read().strip()
    elif args.value is not None:
        raw = args.value.encode()
    else:
        raw = sys.stdin.buffer.read().strip()

    result = build_result(raw, args)

    if args.json:
        print(json.dumps(result, indent=2, ensure_ascii=False))
    else:
        output_text(result, show_all=args.all, explain=args.explain)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
