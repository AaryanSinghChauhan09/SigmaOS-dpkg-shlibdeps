# SigmaOS-dpkg-shlibdeps — Current Working & Connection Status

## Component

- **Name:** SigmaOS-dpkg-shlibdeps
- **Description:** dpkg-shlibdeps-compatible shared library dependency resolver: analyses ELF binaries, resolves NEEDED libs via shlibs/symbols files, writes shlibs:Depends into debian/substvars
- **Manifest:** `COMPONENT.toml`
- **Agent rules:** `AGENTS.md`

## Working status

- Implementation: Rust crate (`src/lib.rs` + `src/main.rs`), real working code — no stubs.
- Verification gates: `cargo build`, `cargo test`, `cargo clippy -- -D warnings`, `cargo fmt --check`.
- Tests: AAA-pattern integration tests under `tests/`; where the component mirrors a standard Unix tool, output is verified byte-identical against the reference implementation.

## Contract

- Provides:  dpkg-shlibdeps  sigmaos-dpkg-shlibdeps
- Depends on:  sigmaos-dpkg-shlibs  sigmaos-dpkg-architecture  sigmaos-dpkg
- Interconnect hook: `tools-sigmaos.sh`

## Connection status

- Part of the SigmaOS multi-repository component ecosystem; single `main` branch per repository.
- Cross-component wiring is declared in `COMPONENT.toml` ([contract] provides/depends_on) and exercised through `tools-sigmaos.sh`.
- Gaps and next milestones are tracked in `COMPONENT.toml` ([maturity]) and the project wiki.

## AI agent rules for future development

See `AGENTS.md` — it is the authoritative rule set (build/test gates, no-unsafe, AAA tests,
GPL-3.0-or-later, SigmaOS identity, no upstream references, fail-fast, secure defaults).
