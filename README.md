# encid

![encid logo](assets/logo.svg)

`encid` is a fast terminal tool for CTF, cryptography, and forensics triage. It identifies likely hashes, ciphertext, file signatures, and encoded data, then recursively decodes safe layers while showing the exact chain and confidence for each step.

It is heuristic, not magic. Some byte strings are genuinely ambiguous, so encid reports confidence and evidence instead of pretending that MD5-shaped hex, random hex, ciphertext, and raw bytes are always distinguishable.

## Install

Development install with `uv`:

```bash
uv sync
uv run encid "SGVsbG8="
```

Install as a user tool from this checkout:

```bash
uv tool install -e .
encid "cGljb0NURnt0ZXN0X2ZsYWd9"
```

After publishing to PyPI:

```bash
uv tool install -U encid
```

The runtime is stdlib-only, which keeps packaging practical for Debian, Arch, Homebrew, Nix, and other distro channels.

## Distro Packaging Path

- PyPI/uv: publish the wheel and sdist from `uv build`; users install with `uv tool install -U encid`.
- Debian/Ubuntu: package the wheel with the `encid` console script and depend on `python3`.
- Arch: a `PKGBUILD` can build from the sdist with PEP 517 and install the generated wheel.
- Homebrew: a formula can use the sdist URL and expose the `encid` script from the Python virtualenv.

Because encid has no runtime dependencies, distro packages do not need vendored libraries.

## Usage

```bash
encid
encid open tui
encid "SGVsbG8="
encid "7069636f4354467b6865785f746573747d"
encid -f sample.bin
encid --json "gAAAAAB..."
encid --no-tui "SGVsbG8="
encid --all --explain "MULTI_LAYER_STRING"
encid --risky "CLASSICAL_OR_ESOLANG_CTF_TEXT"
```

When attached to a real terminal, `encid` opens the interactive TUI by default. Paste a value, wait for the processing view, inspect the result cards, then paste the next value. Use `--no-tui` for one-shot plain text output, and `--json` for machine-readable output.

TUI commands:

```text
/help      show commands
/bye       exit
/clear     clear the console
/risky     enable broader decoders
/safe      disable risky decoders
/all       toggle alternate chains
/explain   toggle reasons/evidence
/json      toggle JSON rendering inside the TUI
/depth N   set recursive decode depth
```

Quote inputs that contain shell metacharacters, especially password hashes with `$`:

```bash
encid '$2b$10$d/J7oricbiXeHkPdELJYLu6UXJ6vK98ftQImJOBpGY3G.lAVRvhW.'
```

Default mode favors lower false positives. `--risky` enables broader brute-force and highly overlapping decoders such as affine, rail fence, base36/base62/base91/base92, ROT47, and columnar transposition.

## Project Layout

```text
encid/
  encid.py          CLI, recursive engine, result builder
  tui.py            stdlib curses TUI renderer and prompt loop
  decoders/         decoding transforms and decoder registry
  identifiers/      hash, token, crypto, file, and encoding identifiers
  scoring/          entropy, text scoring, confidence ranking
  models.py         shared dataclasses
assets/
  logo.svg
tests/
```

`main.py` is kept as a compatibility wrapper for `python main.py ...`.

## Supported Decoder Families

- Hex/base16, binary, decimal charcodes, octal charcodes
- Base64/base64url, base32, base45, base58, base62, base36, base85/ascii85, base91, base92
- URL percent encoding, HTML entities, Unicode/JS escapes, quoted-printable
- gzip, zlib, raw deflate, bzip2, xz/lzma
- UTF-16LE/UTF-16BE
- Morse, Baconian, ROT13, ROT47, ROT5/ROT18, Caesar, Atbash
- Affine, rail fence, simple columnar transposition
- Brainfuck, Ook
- UUEncode, XXEncode, yEnc
- Braille byte patterns, emoji binary, whitespace binary, zero-width Unicode binary
- JWT header/payload decode

JSFuck, AAEncode, and JJEncode are identified, but encid does not execute JavaScript for safety.

## Identifiers

- Hash/KDF/key shapes: CRC/checksums, MD5/NTLM-sized values, SHA1, SHA2, SHA3, Keccak, BLAKE2-sized values, raw KDF output, raw keys, and ciphertext-like hex blobs
- Password hash formats: bcrypt, Argon2, scrypt, yescrypt, sha256crypt, sha512crypt, md5crypt, apr1, phpass, Django PBKDF2, LDAP SSHA, MySQL, NetNTLM, Kerberos, MSSQL, Oracle S: candidates
- Crypto/token formats: Fernet, OpenSSL salted, PGP, age, Ansible Vault, SOPS, JWT/JWS, JWE, PEM keys, certificates, signatures
- File/archive magic: PNG, JPEG, GIF, PDF, ZIP-derived formats, 7z, RAR, gzip, bzip2, xz, ELF, PE, SQLite, pcap, pcapng

## Confidence Model

Each decode attempt gets a structural confidence from the decoder, then scoring adjusts it using:

- strict alphabet and round-trip checks where possible
- printable/text ratio and UTF-8 validity
- entropy
- flag/secret-like patterns
- output improvement over the previous layer
- risk penalties for broad or brute-force transforms
- identifier evidence from decoded output

This does not remove ambiguity, but it makes false positives less likely and easier to audit.

## Current Limits

- Hashes are identified, not cracked.
- Encryption is identified by structure and entropy, not decrypted without keys.
- Raw hex cannot prove its algorithm by length alone. A 128-hex-character value may be SHA512, SHA3-512, BLAKE2b, scrypt/PBKDF output, key material, ciphertext, or random bytes.
- Morse code loses letter case. If Morse wraps Base64 or another case-sensitive encoding, encid can warn but cannot recover the original case without context.
- JS-based encodings are not evaluated.
- Deep file forensics is still future work: steganography, images, audio spectrograms, PCAP stream carving, PDFs, Office macros, nested archives, QR codes, and EXIF extraction are intentionally not deep-analyzed yet.
