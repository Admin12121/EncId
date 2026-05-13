# Arch Linux Packaging

This directory contains the `PKGBUILD` used to build an Arch Linux package for `encid`.

After publishing the PyPI sdist for a release:

```bash
cd packaging/arch
updpkgsums
makepkg --printsrcinfo > .SRCINFO
makepkg -si
```

For AUR submission, commit both `PKGBUILD` and `.SRCINFO` to the AUR package repository.

Runtime dependencies:

- `python`
- `python-bcrypt`
- `python-cryptography`

Build dependencies:

- `python-build`
- `python-installer`
- `python-hatchling`
