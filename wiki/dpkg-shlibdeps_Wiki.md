# SigmaOS-dpkg-shlibdeps Component Wiki

dpkg-shlibdeps-compatible shared library dependency resolver: analyses ELF binaries, resolves NEEDED libs via shlibs/symbols files, writes shlibs:Depends into debian/substvars

## Overview

SigmaOS-dpkg-shlibdeps is a SigmaOS component. **Kind:** tool · **Category:** packaging

**Provides:** `dpkg-shlibdeps` `sigmaos-dpkg-shlibdeps`

**Depends on:** `sigmaos-dpkg-shlibs` `sigmaos-dpkg-architecture` `sigmaos-dpkg`

**License:** GPL-3.0-or-later · **Maturity:** stable

**Test evidence:** cargo test: 10 AAA CLI integration tests green; clippy --all-targets -D warnings clean; fmt clean; differential vs Ubuntu dpkg-shlibdeps 1.22.6ubuntu6.6: 29/32 cases byte-identical (rest: --version branding, perl hash-order debug lines); tests/build-deb.sh PASS

## Engineering principles

SigmaOS components follow fleet-wide rules: single responsibility,
fail-fast errors, secure defaults, SOLID/GRASP, DRY/KISS/YAGNI,
AAA + FIRST testing, SigmaOS identity only, GPL-3.0-or-later, and
`#![forbid(unsafe_code)]` outside kernel/driver modules.

## Development & verification

Run the build/test/lint gates before committing:

```sh
cargo build
cargo test
cargo clippy -- -D warnings
cargo fmt --check
```

See `AGENTS.md` and `COMPONENT.toml` for the full contract and agent rules.

## Roadmap

**Next milestone:** perl-hash-order debug-line parity at -vv/-vvv (cosmetic); multi-arch soname resolution edge cases

## See Also

- [Home](Home.md)
- [SigmaOS connector](https://github.com/AaryanSinghChauhan09/SigmaOS) — fleet registry and hub

---

*This page summarizes registry metadata; implementation details are established from the component repository's source, CI, and release evidence.*
