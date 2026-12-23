# AGENTS.md — SigmaOS-dpkg-shlibdeps

## Build & Test

```sh
cargo build
cargo test
cargo clippy -- -D warnings
cargo fmt --check
```

## Rules

- No unsafe code (`#![forbid(unsafe_code)]`).
- No hardcoded secrets — env vars or secret manager only.
- GPL-3.0-or-later. SigmaOS identity only; no upstream project references.
- Single `main` branch; tests follow AAA pattern.
- Component manifest: `COMPONENT.toml`. Interconnect: `tools-sigmaos.sh`.
- NO DEMO & NO STUB — real working code only.

## Component notes

- Inspired by `dpkg-shlibdeps` (dpkg-dev); adopts Debian packaging conventions.
- Dependency fields in increasing strength: Suggests/Recommends/Depends/Pre-Depends.
- Resolution order: local shlibs (-L) → symbols file → package shlibs → dpkg info.
- Untyped shlibs entries apply to all package types; typed entries (e.g. `udeb:`) are filtered.
- Substvars file updated atomically (temp + rename) to prevent truncation on crash.
- Depends on `sigmaos-dpkg-shlibs` for ELF/objdump analysis and library path setup.

## Repository Skill

- Read `.agents/skills/sigmaos-dpkg-shlibdeps-maintenance/SKILL.md` before changing code, tests, manifests, or documentation.
- Also load `~/.agents/skills/sigmaos-universal-component-maintenance/SKILL.md` (universal rules for all SigmaOS repos).
- Also load `~/.agents/skills/sigmaos-cli-coreutils-maintenance/SKILL.md` (domain-specific rules).
- Also load `.agents/skills/sigmaos-debian-mint-parity/SKILL.md`, `.agents/skills/sigmaos-testing-and-verification/SKILL.md`, and `.agents/skills/sigmaos-docs-wiki-and-security/SKILL.md`.
