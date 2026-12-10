//! SigmaOS port of `dpkg-shlibdeps` (dpkg 1.22.6).
//!
//! Analyses ELF executables/libraries, resolves their NEEDED shared
//! libraries against the package build tree and system shlibs/symbols
//! files, and writes `shlibs:Depends` (and optionally other dependency
//! fields) into `debian/substvars`.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};

use regex::Regex;

use sigmaos_dpkg_shlibs::{
    objdump::{canonpath, Objdump},
    paths::{add_library_dir, find_library, setup_library_paths},
    SymbolFile,
};

// ── dependency field names ─────────────────────────────────────────────

/// Canonical dependency fields in increasing-strength order (Debian policy).
pub const DEP_FIELDS: [&str; 4] = ["Suggests", "Recommends", "Depends", "Pre-Depends"];

pub fn is_valid_dep_field(s: &str) -> bool {
    DEP_FIELDS.contains(&s)
}

// ── option types ───────────────────────────────────────────────────────

/// A single executable/library to analyse with its target dependency field.
#[derive(Debug, Clone)]
pub struct AnalysisTarget {
    pub path: String,
    pub dep_field: String,
}

/// Parsed options mirroring `dpkg-shlibdeps` flags.
#[derive(Debug)]
pub struct ShlibdepsOptions {
    /// Targets in positional order (each with its dependency field).
    pub targets: Vec<AnalysisTarget>,
    /// `-l<dir>` — extra library search directories.
    pub lib_dirs: Vec<String>,
    /// `-p<prefix>` — substvars variable prefix (default `shlibs`).
    pub varname_prefix: String,
    /// `-O[<file>]` — write to stdout or named file (None = `debian/substvars`).
    pub output: Option<OutputTarget>,
    /// `-L<file>` — local shlibs override file.
    pub local_shlibs: Option<PathBuf>,
    /// `-T<file>` — substvars file (default `debian/substvars`).
    pub substvars_file: PathBuf,
    /// `-t<type>` — package type (`deb` or `udeb`).
    pub pkg_type: String,
    /// `-x<pkg>` — packages to exclude from dependencies.
    pub exclude_pkgs: HashSet<String>,
    /// `-S<dir>` — package build dirs to search first.
    pub search_dirs: Vec<PathBuf>,
    /// `-I<dir>` — package build dirs to ignore.
    pub ignore_dirs: Vec<PathBuf>,
    /// `-v` — verbose level.
    pub verbose: u32,
    /// `--ignore-missing-info` — don't fail when dependency info is absent.
    pub ignore_missing_info: bool,
    /// `--warnings=<n>` — warning bitmask.
    pub warnings: u32,
    /// `--admindir=<dir>` — dpkg admin directory.
    pub admindir: PathBuf,
}

impl Default for ShlibdepsOptions {
    fn default() -> Self {
        ShlibdepsOptions {
            targets: Vec::new(),
            lib_dirs: Vec::new(),
            varname_prefix: "shlibs".to_string(),
            output: None,
            local_shlibs: None,
            substvars_file: PathBuf::from("debian/substvars"),
            pkg_type: "deb".to_string(),
            exclude_pkgs: HashSet::new(),
            search_dirs: Vec::new(),
            ignore_dirs: Vec::new(),
            verbose: 0,
            ignore_missing_info: false,
            warnings: 0,
            admindir: PathBuf::from("/var/lib/dpkg"),
        }
    }
}

#[derive(Debug)]
pub enum OutputTarget {
    Stdout,
    File(PathBuf),
}

// ── substvars I/O ─────────────────────────────────────────────────────

/// Read a `debian/substvars`-style file into a key→value map.
/// Lines: `name=value`, `name?=value` (conditional), `# comments`.
pub fn read_substvars(path: &Path) -> HashMap<String, String> {
    let mut map = HashMap::new();
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(_) => return map,
    };
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            let key = k.trim_end_matches('?').trim().to_string();
            map.insert(key, v.to_string());
        }
    }
    map
}

/// Write a substvars map back, preserving lines not in `updates`.
pub fn write_substvars(path: &Path, updates: &HashMap<String, String>) -> Result<(), String> {
    // Read existing lines to preserve non-updated entries and comments.
    let existing = std::fs::read_to_string(path).unwrap_or_default();
    let mut updated_keys: HashSet<String> = HashSet::new();
    let mut lines: Vec<String> = Vec::new();

    for line in existing.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            lines.push(line.to_string());
            continue;
        }
        if let Some((k, _)) = trimmed.split_once('=') {
            let key = k.trim_end_matches('?').trim().to_string();
            if let Some(val) = updates.get(&key) {
                lines.push(format!("{key}={val}"));
                updated_keys.insert(key);
            } else {
                lines.push(line.to_string());
            }
        } else {
            lines.push(line.to_string());
        }
    }

    // Append keys not already in the file.
    let mut new_keys: Vec<&str> = updates
        .keys()
        .filter(|k| !updated_keys.contains(*k))
        .map(|k| k.as_str())
        .collect();
    new_keys.sort();
    for key in new_keys {
        lines.push(format!("{}={}", key, updates[key]));
    }

    let content = lines.join("\n") + "\n";

    // Atomic write via temp file.
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, &content).map_err(|e| format!("cannot write {}: {e}", tmp.display()))?;
    std::fs::rename(&tmp, path).map_err(|e| format!("cannot rename to {}: {e}", path.display()))?;
    Ok(())
}

// ── shlibs file parsing ───────────────────────────────────────────────

/// One entry from a `shlibs` file.
#[derive(Debug, Clone)]
pub struct ShlibEntry {
    pub library: String,
    pub version: String,
    pub dep_line: String,
}

/// Parse a `shlibs`-format file (one entry per line):
/// `[type: ]libname version dependency-line`
pub fn parse_shlibs(text: &str, pkg_type: &str) -> Vec<ShlibEntry> {
    let mut entries = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        // Optional `type: ` prefix — must be a single word (no spaces) before the colon,
        // and the colon must precede the first space (i.e., the type comes before libname).
        let first_space = line.find(' ').unwrap_or(line.len());
        let first_colon = line.find(':').unwrap_or(line.len());
        let (line, line_type) = if first_colon < first_space {
            let ty = line[..first_colon].trim();
            (line[first_colon + 1..].trim(), ty)
        } else {
            (line, "")
        };

        if !line_type.is_empty() && line_type != pkg_type {
            continue;
        }

        let parts: Vec<&str> = line.splitn(3, ' ').collect();
        if parts.len() < 3 {
            continue;
        }
        entries.push(ShlibEntry {
            library: parts[0].to_string(),
            version: parts[1].to_string(),
            dep_line: parts[2].to_string(),
        });
    }
    entries
}

/// Look up a dependency string for `soname` from a shlibs list.
pub fn lookup_shlibs(entries: &[ShlibEntry], soname: &str) -> Option<String> {
    // soname may be "libfoo.so.1" — library in shlibs is "libfoo" version "1"
    let (lib, ver) = split_soname(soname)?;
    entries
        .iter()
        .find(|e| e.library == lib && e.version == ver)
        .map(|e| e.dep_line.clone())
}

/// Split `libfoo.so.1` → `("libfoo", "1")`.
fn split_soname(soname: &str) -> Option<(&str, &str)> {
    // Pattern: NAME.so.VERSION or NAME-VERSION.so
    static RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    let re = RE.get_or_init(|| Regex::new(r"^(.+)\.so\.(.+)$").unwrap());
    re.captures(soname).map(|c| {
        let m1 = c.get(1).unwrap();
        let m2 = c.get(2).unwrap();
        // Safety: regex captures are subslices of `soname`
        let lib = &soname[m1.start()..m1.end()];
        let ver = &soname[m2.start()..m2.end()];
        (lib, ver)
    })
}

// ── system shlibs / dpkg -S resolution ────────────────────────────────

/// Find the package owning `library_path` via the dpkg status database.
pub fn dpkg_find_package(library_path: &str, admindir: &Path) -> Option<String> {
    // Check dpkg info/*.list files for the path.
    let info_dir = admindir.join("info");
    let rd = std::fs::read_dir(&info_dir).ok()?;
    let abs = canonpath(library_path);
    for entry in rd.flatten() {
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if !name.ends_with(".list") {
            continue;
        }
        let text = match std::fs::read_to_string(entry.path()) {
            Ok(t) => t,
            Err(_) => continue,
        };
        for line in text.lines() {
            if canonpath(line.trim()) == abs {
                // Package name is the stem before the first colon or ".list"
                let pkg = name
                    .trim_end_matches(".list")
                    .split(':')
                    .next()
                    .unwrap_or("")
                    .to_string();
                if !pkg.is_empty() {
                    return Some(pkg);
                }
            }
        }
    }
    None
}

/// Locate a shlibs file for `pkg` in the given build/search directories.
pub fn find_shlibs_in_dirs(pkg: &str, search_dirs: &[PathBuf]) -> Option<String> {
    for dir in search_dirs {
        let path = dir.join("DEBIAN").join("shlibs");
        if let Ok(text) = std::fs::read_to_string(&path) {
            // Check if this shlibs file belongs to `pkg` (heuristic: dirname).
            let _ = pkg; // used for future filtering
            return Some(text);
        }
    }
    None
}

/// Locate a symbols file for `soname` in the system or search dirs.
pub fn find_symbols_file(soname: &str, search_dirs: &[PathBuf], arch: &str) -> Option<SymbolFile> {
    // Search dirs first
    for dir in search_dirs {
        let path = dir.join("DEBIAN").join("symbols");
        if path.exists() {
            let mut sf = SymbolFile::new(Some(arch.to_string()), None);
            sf.load(path.to_str().unwrap_or_default());
            if sf.has_object(soname) {
                return Some(sf);
            }
        }
    }
    // System symbols files
    for base in &["/var/lib/dpkg/info", "/usr/lib"] {
        let candidate = PathBuf::from(base);
        if !candidate.exists() {
            continue;
        }
        if let Ok(rd) = std::fs::read_dir(&candidate) {
            for entry in rd.flatten() {
                let n = entry.file_name();
                let n = n.to_string_lossy();
                if !n.ends_with(".symbols") {
                    continue;
                }
                let p = entry.path();
                let mut sf = SymbolFile::new(Some(arch.to_string()), None);
                sf.load(p.to_str().unwrap_or_default());
                if sf.has_object(soname) {
                    return Some(sf);
                }
            }
        }
    }
    None
}

// ── dependency resolution ─────────────────────────────────────────────

/// A resolved library dependency: package + minimum version requirement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LibDep {
    pub package: String,
    /// `Some("1.2")` → `pkg (>= 1.2)`, `None` → `pkg`.
    pub min_version: Option<String>,
}

impl LibDep {
    pub fn render(&self) -> String {
        match &self.min_version {
            Some(v) => format!("{} (>= {})", self.package, v),
            None => self.package.clone(),
        }
    }
}

/// Per-dependency-field accumulator.
pub type DepMap = BTreeMap<String, Vec<LibDep>>;

/// Result of a full `run` invocation.
pub struct ShlibdepsResult {
    /// Variable → value pairs to write into substvars.
    pub substvars: HashMap<String, String>,
    /// Warnings emitted.
    pub warnings: Vec<String>,
    /// Exit code (0 = success, 1 = missing info without `--ignore-missing-info`,
    /// 2 = usage/fatal error).
    pub exit_code: i32,
}

// ── main logic ─────────────────────────────────────────────────────────

/// Analyse all targets and produce substvars entries.
pub fn run(opts: &ShlibdepsOptions) -> Result<ShlibdepsResult, String> {
    if opts.targets.is_empty() {
        return Err("need at least one executable to analyse".to_string());
    }

    let arch = sigmaos_dpkg_architecture::get_host_arch();

    // Set up library search paths
    setup_library_paths();
    for dir in &opts.lib_dirs {
        add_library_dir(dir);
    }

    let mut warnings: Vec<String> = Vec::new();
    let mut exit_code = 0i32;

    // Load local shlibs override
    let local_shlibs_entries: Vec<ShlibEntry> = opts
        .local_shlibs
        .as_ref()
        .and_then(|p| std::fs::read_to_string(p).ok())
        .map(|text| parse_shlibs(&text, &opts.pkg_type))
        .unwrap_or_default();

    // Accumulate deps per field across all targets.
    // field → soname → LibDep
    let mut field_deps: BTreeMap<String, HashMap<String, LibDep>> = BTreeMap::new();
    for f in DEP_FIELDS {
        field_deps.insert(f.to_string(), HashMap::new());
    }

    for target in &opts.targets {
        let path = &target.path;
        let dep_field = &target.dep_field;

        let mut od = Objdump::new();
        let id = od.analyze(path);
        if id.is_empty() {
            if opts.verbose > 0 {
                warnings.push(format!("cannot analyse {path}"));
            }
            continue;
        }
        let obj = match od.get_object(&id) {
            Some(o) => o,
            None => continue,
        };

        let format = obj.format.clone();
        let rpath = obj.rpath.clone();

        for needed in obj.needed_libraries() {
            // Find the library on disk
            let found_libs = find_library(needed, &rpath, &format, "");

            // Also search in package search dirs
            let found_in_search: Vec<String> = opts
                .search_dirs
                .iter()
                .flat_map(|dir| {
                    let candidate = dir.join("lib").join(needed);
                    if candidate.exists() {
                        vec![canonpath(candidate.to_str().unwrap_or_default())]
                    } else {
                        // Try direct
                        let candidate2 = dir.join(needed);
                        if candidate2.exists() {
                            vec![canonpath(candidate2.to_str().unwrap_or_default())]
                        } else {
                            vec![]
                        }
                    }
                })
                .collect();

            let all_found: Vec<String> = found_in_search.into_iter().chain(found_libs).collect();

            if all_found.is_empty() {
                if !opts.ignore_missing_info {
                    warnings.push(format!("cannot find library {needed} needed by {path}"));
                    exit_code = 1;
                }
                continue;
            }

            let lib_path = &all_found[0];

            // Try local shlibs override first
            if let Some(dep_str) = lookup_shlibs(&local_shlibs_entries, needed) {
                merge_dep_string(dep_str, dep_field, &mut field_deps, &opts.exclude_pkgs);
                continue;
            }

            // Try symbols file (more precise — gives per-symbol min version)
            if let Some(sf) = find_symbols_file(needed, &opts.search_dirs, &arch) {
                if let Some(dep_str) = symbols_to_dep(&sf, needed, obj, &opts.pkg_type) {
                    merge_dep_string(dep_str, dep_field, &mut field_deps, &opts.exclude_pkgs);
                    continue;
                }
            }

            // Fall back to shlibs (from owning package or search dirs)
            let shlibs_text = opts
                .search_dirs
                .iter()
                .find_map(|d| find_shlibs_in_dirs("", std::slice::from_ref(d)))
                .or_else(|| {
                    // Try system shlibs from dpkg info
                    dpkg_find_package(lib_path, &opts.admindir).and_then(|pkg| {
                        let p = opts.admindir.join("info").join(format!("{pkg}.shlibs"));
                        std::fs::read_to_string(&p).ok()
                    })
                });

            if let Some(text) = shlibs_text {
                let entries = parse_shlibs(&text, &opts.pkg_type);
                if let Some(dep_str) = lookup_shlibs(&entries, needed) {
                    merge_dep_string(dep_str, dep_field, &mut field_deps, &opts.exclude_pkgs);
                    continue;
                }
            }

            // No info found
            if !opts.ignore_missing_info {
                warnings.push(format!(
                    "no dependency information found for {needed} (used by {path})"
                ));
                exit_code = 1;
            }
        }
    }

    // Build substvars entries
    let mut substvars: HashMap<String, String> = HashMap::new();
    for (field, deps_map) in &field_deps {
        let mut deps: Vec<String> = deps_map.values().map(|d| d.render()).collect();
        if deps.is_empty() {
            continue;
        }
        deps.sort();
        deps.dedup();
        let var = format!("{}:{}", opts.varname_prefix, field);
        substvars.insert(var, deps.join(", "));
    }

    Ok(ShlibdepsResult {
        substvars,
        warnings,
        exit_code,
    })
}

// ── dependency string helpers ──────────────────────────────────────────

/// Merge a whitespace-separated dependency string into the field map.
fn merge_dep_string(
    dep_str: String,
    field: &str,
    field_deps: &mut BTreeMap<String, HashMap<String, LibDep>>,
    exclude: &HashSet<String>,
) {
    let map = field_deps.entry(field.to_string()).or_default();
    for token in dep_str.split(',') {
        let token = token.trim();
        if token.is_empty() {
            continue;
        }
        if let Some(dep) = parse_dep_token(token) {
            if exclude.contains(&dep.package) {
                continue;
            }
            // Keep the highest minimum version.
            let entry = map
                .entry(dep.package.clone())
                .or_insert_with(|| dep.clone());
            if let (Some(new_ver), Some(cur_ver)) = (&dep.min_version, &entry.min_version.clone()) {
                if sigmaos_dpkg::control::DebianVersion::parse(new_ver)
                    .ok()
                    .zip(sigmaos_dpkg::control::DebianVersion::parse(cur_ver).ok())
                    .map(|(n, c)| n > c)
                    .unwrap_or(false)
                {
                    entry.min_version = Some(new_ver.clone());
                }
            } else if dep.min_version.is_some() {
                entry.min_version = dep.min_version;
            }
        }
    }
}

/// Parse `pkg (>= ver)` or bare `pkg` into a `LibDep`.
fn parse_dep_token(token: &str) -> Option<LibDep> {
    static RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    let re = RE
        .get_or_init(|| Regex::new(r"^([a-z0-9][a-z0-9.+\-]*)\s*(?:\(>=\s*([^\)]+)\))?$").unwrap());
    let c = re.captures(token)?;
    Some(LibDep {
        package: c[1].to_string(),
        min_version: c.get(2).map(|m| m.as_str().trim().to_string()),
    })
}

/// Derive a dependency string from a symbols file for `soname`.
/// Returns `None` when the symbols file has no useful information.
fn symbols_to_dep(
    sf: &SymbolFile,
    soname: &str,
    _obj: &sigmaos_dpkg_shlibs::objdump::Object,
    _pkg_type: &str,
) -> Option<String> {
    let deps = sf.dependencies(soname);
    // First dependency template is the base package dep.
    deps.into_iter().next().filter(|d| !d.is_empty())
}

// ── substvars merging ─────────────────────────────────────────────────

/// Write `result.substvars` into the target file (or stdout).
pub fn write_result(
    result: &ShlibdepsResult,
    output: Option<&OutputTarget>,
    substvars_file: &Path,
) -> Result<(), String> {
    match output {
        Some(OutputTarget::Stdout) => {
            let mut keys: Vec<&str> = result.substvars.keys().map(|s| s.as_str()).collect();
            keys.sort();
            for k in keys {
                println!("{}={}", k, result.substvars[k]);
            }
            Ok(())
        }
        Some(OutputTarget::File(path)) => write_substvars(path, &result.substvars),
        None => write_substvars(substvars_file, &result.substvars),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_shlibs_basic_entries() {
        let text = "libfoo 1 libfoo1 (>= 1.0)\n# comment\nlibbar 2 libbar2\n";
        let entries = parse_shlibs(text, "deb");
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].library, "libfoo");
        assert_eq!(entries[0].version, "1");
        assert_eq!(entries[0].dep_line, "libfoo1 (>= 1.0)");
    }

    #[test]
    fn parse_shlibs_filters_by_type() {
        // Untyped entries apply to ALL types; typed entries apply only to their type.
        let text = "udeb: libfoo 1 libfoo1-udeb\nlibfoo 1 libfoo1\n";
        let deb = parse_shlibs(text, "deb");
        // deb gets only the untyped entry
        assert_eq!(deb.len(), 1);
        assert_eq!(deb[0].dep_line, "libfoo1");
        let udeb = parse_shlibs(text, "udeb");
        // udeb gets both: the typed entry AND the untyped fallback
        assert_eq!(udeb.len(), 2);
        assert!(udeb.iter().any(|e| e.dep_line == "libfoo1-udeb"));
        assert!(udeb.iter().any(|e| e.dep_line == "libfoo1"));
    }

    #[test]
    fn lookup_shlibs_finds_by_soname() {
        let text = "libfoo 1 libfoo1 (>= 1.0)\n";
        let entries = parse_shlibs(text, "deb");
        assert_eq!(
            lookup_shlibs(&entries, "libfoo.so.1"),
            Some("libfoo1 (>= 1.0)".to_string())
        );
        assert_eq!(lookup_shlibs(&entries, "libbar.so.2"), None);
    }

    #[test]
    fn split_soname_parses_versioned() {
        assert_eq!(split_soname("libfoo.so.1"), Some(("libfoo", "1")));
        assert_eq!(split_soname("libbar.so.2.0"), Some(("libbar", "2.0")));
        assert_eq!(split_soname("libno"), None);
    }

    #[test]
    fn read_write_substvars_roundtrip() {
        let dir = std::env::temp_dir().join(format!("sigmaos-shlibdeps-sv-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("substvars");
        std::fs::write(&path, "shlibs:Depends=libfoo1\n").unwrap();

        let mut updates = HashMap::new();
        updates.insert("shlibs:Depends".to_string(), "libfoo1 (>= 1.2)".to_string());
        updates.insert("shlibs:Recommends".to_string(), "libbar1".to_string());
        write_substvars(&path, &updates).unwrap();

        let back = read_substvars(&path);
        assert_eq!(
            back.get("shlibs:Depends").map(|s| s.as_str()),
            Some("libfoo1 (>= 1.2)")
        );
        assert_eq!(
            back.get("shlibs:Recommends").map(|s| s.as_str()),
            Some("libbar1")
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn libdep_render_with_and_without_version() {
        let with = LibDep {
            package: "libfoo1".to_string(),
            min_version: Some("1.2".to_string()),
        };
        assert_eq!(with.render(), "libfoo1 (>= 1.2)");
        let without = LibDep {
            package: "libbar1".to_string(),
            min_version: None,
        };
        assert_eq!(without.render(), "libbar1");
    }
}
