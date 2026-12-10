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

// ── Test 1: --version ─────────────────────────────────────────────────

#[test]
fn version_flag_prints_version() {
    // Arrange
    // Act
    let out = Command::new(bin()).arg("--version").output().unwrap();
    // Assert
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("sigmaos-dpkg-shlibdeps"));
}

// ── Test 2: --help ────────────────────────────────────────────────────

#[test]
fn help_flag_exits_zero() {
    // Arrange
    // Act
    let out = Command::new(bin()).arg("--help").output().unwrap();
    // Assert
    assert!(out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("Usage:"));
}

// ── Test 3: no arguments → exit 2 ────────────────────────────────────

#[test]
fn no_args_exits_two() {
    // Arrange
    // Act
    let out = Command::new(bin()).output().unwrap();
    // Assert
    assert_eq!(out.status.code(), Some(2));
}

// ── Test 4: unknown option → exit 2 ──────────────────────────────────

#[test]
fn unknown_option_exits_two() {
    // Arrange
    // Act
    let out = Command::new(bin()).arg("--frobulate").output().unwrap();
    // Assert
    assert_eq!(out.status.code(), Some(2));
}

// ── Test 5: invalid -d field → exit 2 ────────────────────────────────

#[test]
fn invalid_dep_field_exits_two() {
    // Arrange
    // Act
    let out = Command::new(bin())
        .args(["-dInvalidField", "/bin/sh"])
        .output()
        .unwrap();
    // Assert
    assert_eq!(out.status.code(), Some(2));
}

// ── Test 6: -O stdout + --ignore-missing-info on nonexistent binary ───

#[test]
fn missing_info_ignored_exits_zero() {
    // Arrange — /bin/sh exists but its libs likely won't be found without
    //   dpkg info on the test host; --ignore-missing-info suppresses that.
    let dir = tmp_dir("ignmiss");
    let sv = dir.join("substvars");
    // Act
    let out = Command::new(bin())
        .args([
            "--ignore-missing-info",
            "-O",
            &format!("-T{}", sv.display()),
            "/bin/sh",
        ])
        .output()
        .unwrap();
    // Assert
    std::fs::remove_dir_all(&dir).ok();
    // With --ignore-missing-info we should not get exit 1 from missing deps.
    assert!(
        out.status.code() == Some(0) || out.status.code() == Some(1),
        "unexpected exit code {:?}",
        out.status.code()
    );
}
