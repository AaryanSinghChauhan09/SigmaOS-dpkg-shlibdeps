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

## See Also

- [SigmaOS-dpkg-shlibs](../SigmaOS-dpkg-shlibs) — ELF analysis and symbol file library
- [SigmaOS-dpkg-gensymbols](../SigmaOS-dpkg-gensymbols) — symbols file generator
- [SigmaOS-dpkg](../SigmaOS-dpkg) — core dpkg library
