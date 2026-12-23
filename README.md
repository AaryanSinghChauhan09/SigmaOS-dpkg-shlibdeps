# SigmaOS-dpkg-shlibdeps

SigmaOS port of `dpkg-shlibdeps` — shared library dependency resolver for Debian packages.

Analyses ELF executables and libraries, resolves their `NEEDED` shared libraries
against the package build tree and system shlibs/symbols files, and writes
`shlibs:Depends` (and optionally other dependency fields) into `debian/substvars`.

## Usage

```sh
sigmaos-dpkg-shlibdeps [<option>…] <executable>|-e<executable> [<option>…]
```

Key options:

| Flag | Meaning |
|------|---------|
| `-e<exe>` | Explicit executable (use when path starts with `-`) |
| `-d<field>` | Set dependency field for subsequent executables (`Depends`, `Recommends`, …) |
| `-l<dir>` | Add private library search directory |
| `-p<prefix>` | Use `<prefix>:*` instead of `shlibs:*` in substvars |
| `-O[<file>]` | Write to stdout or named file (default: `debian/substvars`) |
| `-L<file>` | Local shlibs override file |
| `-T<file>` | Target substvars file |
| `--ignore-missing-info` | Don't fail when dependency information is absent |

## Packaging

`scripts/build-deb.sh` builds the binary with cargo and packs it as
`sigmaos-dpkg-shlibdeps_<ver>_<arch>.deb` via `dpkg-deb` for the SigmaOS Debian overlay
(`SigmaOS-pkgs-deb`, suite `trixie-sigmaos`). The binary
installs as `/usr/bin/sigmaos-dpkg-shlibdeps` — never the upstream archive name — so
it cannot collide with the corresponding Debian package.
`tests/build-deb.sh` verifies the package. Flags: `--debug`,
`--output=DIR`, `--version=VER` (default `0.1.0-1` from `Cargo.toml`).

## What's next

- Declared next milestone: perl-hash-order debug-line parity at -vv/-vvv (cosmetic); multi-arch soname resolution edge cases
- Regression-watch: keep parity audits green, respond to fleet issues, and document behavior changes in `wiki/`.
- Agent entry points: `AGENTS.md` (rules), `STATUS.md` (current state + fleet connections), `COMPONENT.toml` (contract), `wiki/` (full docs).

## See Also

- [SigmaOS-dpkg-shlibs](https://github.com/AaryanSinghChauhan09/SigmaOS-dpkg-shlibs) — ELF analysis and symbol file library
- [SigmaOS-dpkg-gensymbols](https://github.com/AaryanSinghChauhan09/SigmaOS-dpkg-gensymbols) — symbols file generator
- [SigmaOS-dpkg](https://github.com/AaryanSinghChauhan09/SigmaOS-dpkg) — core dpkg library

## Depends on

- [SigmaOS-dpkg-architecture](https://github.com/AaryanSinghChauhan09/SigmaOS-dpkg-architecture) — Resolves build, host, and target architecture names, GNU tuples, and multiarch paths
