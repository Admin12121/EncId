# encid

CTF encoding tracker + recursive decoder + hash/encryption identifier.

## Purpose

`encid` is **not** a hash cracker and **not** a decryptor.

It does:

1. Detect likely hashes.
2. Detect likely encryption/ciphertext/token formats.
3. Decode normal encodings recursively until readable plaintext.
4. Show the exact decode chain in sequence.

## Install

```bash
chmod +x encid
sudo mv encid /usr/local/bin/encid
```

## Usage

```bash
encid "SGVsbG8="
encid "cGljb0NURnt0ZXN0X2ZsYWd9"
encid --max-depth 10 "MULTI_LAYER_STRING"
encid -f data.txt
encid --json "..."
encid --all "..."
encid --explain "gAAAAAB..."
```

## Output format

```text
type: encode

decode sequence:
  1 | base64/base64url
      => picoCTF{test_flag}

final:
picoCTF{test_flag}
```

For hash:

```text
type: hash

identifier/verifier:
  - hash | SHA256 candidate | confidence=high
```

For encryption:

```text
type: encryption

identifier/verifier:
  - encryption | Fernet token | confidence=high
```

## Supported decoding families

- base64 / base64url
- base32
- base58
- base62
- base85 / ascii85
- hex / base16
- URL percent encoding
- HTML entities
- Unicode / JS escapes
- quoted-printable
- binary 8-bit ASCII
- decimal charcodes
- octal charcodes
- Morse
- Baconian
- ROT13
- ROT47
- Caesar/ROT candidates
- Atbash
- reverse text when it improves score
- gzip
- zlib
- raw deflate
- bzip2
- xz/lzma
- UTF-16LE / UTF-16BE
- JWT header/payload decode

## Hash identifiers

- MD5 / NTLM candidate
- SHA1
- SHA224
- SHA256
- SHA384
- SHA512
- CRC32 candidate
- bcrypt
- Argon2
- scrypt
- yescrypt
- sha512crypt
- sha256crypt
- md5crypt
- Apache apr1
- WordPress/phpass
- MySQL5 password hash
- Django PBKDF2

## Encryption/token identifiers

- Fernet token
- OpenSSL salted ciphertext
- PGP encrypted message
- JWE compact token
- JWT/JWS token
- Ansible Vault
- age encrypted file
- PEM private key
- X.509 certificate
- high-entropy binary/base64 blobs

## Important limitation

No identifier is perfect. CTF encodings can intentionally be weird. Use `--all` to see alternate decode chains when the best guess is wrong.
