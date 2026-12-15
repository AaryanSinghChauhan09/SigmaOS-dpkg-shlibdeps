//! AAA CLI integration tests for sigmaos-dpkg-shlibdeps.

use std::process::Command;

fn bin() -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_BIN_EXE_sigmaos-dpkg-shlibdeps"))
}

fn tmp_dir(name: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("sigmaos-shlibdeps-{}-{}", name, std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// Minimal `debian/control` source stanza for fixture trees.
fn write_control(dir: &std::path::Path) {
    std::fs::create_dir_all(dir.join("debian")).unwrap();
    std::fs::write(
        dir.join("debian/control"),
        "Source: testpkg\n\
         Section: utils\n\
         Priority: optional\n\
         Maintainer: T <t@t>\n\
         Build-Depends: debhelper-compat (= 13)\n\
         Standards-Version: 4.6.0\n\
         \n\
         Package: testpkg\n\
         Architecture: amd64\n\
         Description: test\n",
    )
    .unwrap();
}

// ── Test 1: --version ─────────────────────────────────────────────────

#[test]
fn version_flag_prints_version() {
    // Arrange
    // Act
    let out = Command::new(bin()).arg("--version").output().unwrap();
    // Assert
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("dpkg-shlibdeps version"));
}

// ── Test 2: --help → stdout, exit 0 ───────────────────────────────────

#[test]
fn help_flag_exits_zero() {
    // Arrange
    // Act
    let out = Command::new(bin()).arg("--help").output().unwrap();
    // Assert
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("Usage:"));
    assert!(stdout.contains("shlibs:<dependency-field>"));
}

// ── Test 3: no arguments → usageerr exit 2 ────────────────────────────

#[test]
fn no_args_exits_two() {
    // Arrange
    // Act
    let out = Command::new(bin()).output().unwrap();
    // Assert
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("need at least one executable"));
    assert!(stderr.contains("Use --help for program usage information."));
}

// ── Test 4: unknown option → usageerr exit 2 ──────────────────────────

#[test]
fn unknown_option_exits_two() {
    // Arrange
    // Act
    let out = Command::new(bin()).arg("--frobulate").output().unwrap();
    // Assert
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("unknown option '--frobulate'"));
}

// ── Test 5: unrecognized -d field warns but continues ─────────────────

#[test]
fn invalid_dep_field_warns() {
    // Arrange — real dpkg-shlibdeps warns and keeps going; it then fails
    //   on the missing debian/control in the crate-root cwd.
    // Act
    let out = Command::new(bin())
        .args(["-dInvalidField", "/bin/sh"])
        .output()
        .unwrap();
    // Assert
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("unrecognized dependency field 'Invalidfield'"));
}

// ── Test 6: missing debian/control → syserr exit 25 ───────────────────

#[test]
fn missing_control_exits_25() {
    // Arrange — empty tempdir has no debian/control.
    let dir = tmp_dir("nocontrol");
    // Act
    let out = Command::new(bin())
        .args(["-e", "/bin/sh"])
        .current_dir(&dir)
        .output()
        .unwrap();
    // Assert
    std::fs::remove_dir_all(&dir).ok();
    assert_eq!(out.status.code(), Some(25));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("cannot read debian/control"));
}

// ── Test 7: missing executable → die exit 2 (errno ENOENT) ────────────

#[test]
fn missing_executable_exits_errno() {
    // Arrange — perl `die` exits with `$!`; the failed open leaves ENOENT.
    let dir = tmp_dir("noexec");
    write_control(&dir);
    // Act
    let out = Command::new(bin())
        .args(["-e", "/nonexistent/binary"])
        .current_dir(&dir)
        .output()
        .unwrap();
    // Assert
    std::fs::remove_dir_all(&dir).ok();
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("cannot read /nonexistent/binary"));
}

// ── Test 8: -O emits shlibs:Depends for a system binary ───────────────

#[test]
fn output_mode_emits_depends() {
    // Arrange — fixture tree + real ELF binary linked against libc.
    let dir = tmp_dir("emit");
    write_control(&dir);
    let prog = dir.join("prog");
    std::fs::copy("/bin/ls", &prog).unwrap();
    // Act
    let out = Command::new(bin())
        .args(["-O", "-e"])
        .arg(&prog)
        .current_dir(&dir)
        .output()
        .unwrap();
    // Assert
    std::fs::remove_dir_all(&dir).ok();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("shlibs:Depends="), "stdout: {stdout}");
    assert!(stdout.contains("libc6"), "stdout: {stdout}");
}

// ── Test 9: default mode writes debian/substvars atomically ───────────

#[test]
fn default_mode_writes_substvars() {
    // Arrange
    let dir = tmp_dir("substvars");
    write_control(&dir);
    let prog = dir.join("prog");
    std::fs::copy("/bin/ls", &prog).unwrap();
    // Act
    let out = Command::new(bin())
        .args(["-e"])
        .arg(&prog)
        .current_dir(&dir)
        .output()
        .unwrap();
    // Assert
    let sv = dir.join("debian/substvars");
    let content = std::fs::read_to_string(&sv).unwrap_or_default();
    std::fs::remove_dir_all(&dir).ok();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(content.contains("shlibs:Depends="), "content: {content}");
    assert!(!dir.join("debian/substvars.new").exists());
}

// ── Test 10: -d field strength — later stronger field wins ────────────

#[test]
fn dep_field_strength_ordering() {
    // Arrange — Suggests then Depends for the same file: Depends (stronger)
    //   must win, matching %depstrength comparison in the perl original.
    let dir = tmp_dir("depfield");
    write_control(&dir);
    let prog = dir.join("prog");
    std::fs::copy("/bin/ls", &prog).unwrap();
    // Act
    let out = Command::new(bin())
        .args(["-dSuggests", "-e"])
        .arg(&prog)
        .args(["-dDepends", "-e"])
        .arg(&prog)
        .arg("-O")
        .current_dir(&dir)
        .output()
        .unwrap();
    // Assert
    std::fs::remove_dir_all(&dir).ok();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("shlibs:Depends="), "stdout: {stdout}");
    assert!(!stdout.contains("shlibs:Suggests="), "stdout: {stdout}");
}
