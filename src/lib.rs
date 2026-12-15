//! SigmaOS port of `dpkg-shlibdeps` (dpkg 1.22.6).
//!
//! Analyses ELF executables/libraries, resolves their NEEDED shared
//! libraries against the package build tree and system shlibs/symbols
//! files, and writes `shlibs:Depends` (and optionally other dependency
//! fields) into `debian/substvars`.
//!
//! Faithful port of `scripts/dpkg-shlibdeps.pl` plus the `Dpkg::Deps`,
//! `Dpkg::Substvars`, `Dpkg::Path` and `Dpkg::BuildAPI` helpers it uses.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, HashMap};
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::OnceLock;

use indexmap::IndexMap;
use regex::Regex;

use sigmaos_dpkg_shlibs::objdump::{Objdump, Object};
use sigmaos_dpkg_shlibs::paths::{add_library_dir, find_library, get_library_paths};
use sigmaos_dpkg_shlibs::symbol;
use sigmaos_dpkg_shlibs::symbolfile::SymbolFile;
use sigmaos_dpkg_shlibs::{
    debug, error, errormsg, set_debug_level, syserr, version_compare, warning,
};

// ── constants ──────────────────────────────────────────────────────────

/// `@depfields` — by increasing importance.
pub const DEP_FIELDS: [&str; 4] = ["Suggests", "Recommends", "Depends", "Pre-Depends"];

const WARN_SYM_NOT_FOUND: u64 = 1;
const WARN_DEP_AVOIDABLE: u64 = 2;
const WARN_NOT_NEEDED: u64 = 4;

const CONFDIR: &str = "/etc/dpkg";

// ── reporting helpers (sprintf-style, matching Dpkg::ErrorHandling) ────

fn sprintf(fmt: &str, args: &[&str]) -> String {
    let mut out = String::new();
    let mut it = args.iter();
    let mut chars = fmt.chars();
    while let Some(c) = chars.next() {
        if c == '%' {
            match chars.next() {
                Some('%') => out.push('%'),
                Some('s') | Some('d') => out.push_str(it.next().copied().unwrap_or("")),
                _ => out.push('%'),
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn warn_s(fmt: &str, args: &[&str]) {
    warning(&sprintf(fmt, args));
}

fn err_s(fmt: &str, args: &[&str]) {
    errormsg(&sprintf(fmt, args));
}

fn dbg_s(level: i32, fmt: &str, args: &[&str]) {
    debug(level, &sprintf(fmt, args));
}

// ── perl helpers ───────────────────────────────────────────────────────

/// `split ' '` — awk-style: split on whitespace runs, drop empties.
fn perl_split_space(s: &str) -> Vec<String> {
    s.split_whitespace().map(|x| x.to_string()).collect()
}

/// `split /[ ,]/`-ish: split on `sep`, trim parts, drop trailing empties.
fn perl_split_trim(s: &str, sep: char) -> Vec<String> {
    let mut parts: Vec<String> = s.split(sep).map(|x| x.trim().to_string()).collect();
    while parts.last().is_some_and(|x| x.is_empty()) {
        parts.pop();
    }
    parts
}

/// `split /\s*,\s*/m`-equivalent.
fn perl_split_comma(s: &str) -> Vec<String> {
    perl_split_trim(s, ',')
}

/// `split /\s*\|\s*/m`-equivalent.
fn perl_split_pipe(s: &str) -> Vec<String> {
    perl_split_trim(s, '|')
}

/// `split /[ ,\s]+/` for dev-pkg lists (`split /[,\s]+/`).
fn perl_split_pkglist(s: &str) -> Vec<String> {
    s.split(|c: char| c == ',' || c.is_whitespace())
        .filter(|x| !x.is_empty())
        .map(|x| x.to_string())
        .collect()
}

fn realpath(p: &str) -> Option<String> {
    match std::fs::canonicalize(p) {
        Ok(d) => Some(d.to_string_lossy().to_string()),
        Err(e) => {
            // perl `$!` tracks the last failed syscall.
            sigmaos_dpkg_shlibs::set_errno(&e);
            None
        }
    }
}

fn file_exists(p: &str) -> bool {
    match std::fs::metadata(p) {
        Ok(_) => true,
        Err(e) => {
            sigmaos_dpkg_shlibs::set_errno(&e);
            false
        }
    }
}

fn is_dir(p: &str) -> bool {
    match std::fs::metadata(p) {
        Ok(m) => m.is_dir(),
        Err(e) => {
            sigmaos_dpkg_shlibs::set_errno(&e);
            false
        }
    }
}

// ── Dpkg::Path ports ───────────────────────────────────────────────────

/// `s{/+[^/]+$}{}` — strip last path component (perl regex, keeps root).
fn strip_last_comp(path: &str) -> String {
    // Matches one-or-more slashes followed by non-slash chars at end.
    let trimmed = path.trim_end_matches('/');
    match trimmed.rfind('/') {
        Some(i) => {
            let head = &trimmed[..i];
            if head.is_empty() {
                "/".to_string()
            } else {
                head.to_string()
            }
        }
        None => String::new(),
    }
}

/// `get_pkg_root_dir($file)` — walk up looking for a `DEBIAN` subdir.
fn get_pkg_root_dir(file: &str) -> Option<String> {
    let mut file = file.trim_end_matches('/').to_string();
    if !is_dir(&file) {
        file = strip_last_comp(&file);
    }
    loop {
        if file.is_empty() {
            return None;
        }
        if is_dir(&format!("{file}/DEBIAN")) {
            return Some(file);
        }
        if !file.contains('/') {
            return None;
        }
        file = strip_last_comp(&file);
    }
}

/// `relative_to_pkg_root($file)`.
fn relative_to_pkg_root(file: &str) -> Option<String> {
    let root = get_pkg_root_dir(file)?;
    let prefix = format!("{root}/");
    file.strip_prefix(&prefix).map(|s| s.to_string())
}

/// `check_files_are_the_same($f1, $f2)` — lstat dev+ino compare.
fn check_files_are_the_same(f1: &str, f2: &str) -> bool {
    use std::os::unix::fs::MetadataExt;
    if f1 == f2 {
        return true;
    }
    let (Ok(m1), Ok(m2)) = (std::fs::symlink_metadata(f1), std::fs::symlink_metadata(f2)) else {
        return false;
    };
    m1.dev() == m2.dev() && m1.ino() == m2.ino()
}

/// `guess_pkg_root_dir($file)`.
fn guess_pkg_root_dir(file: &str) -> Option<String> {
    if let Some(root) = get_pkg_root_dir(file) {
        return Some(root);
    }
    let mut file = file.trim_end_matches('/').to_string();
    if !is_dir(&file) {
        file = strip_last_comp(&file);
    }
    let mut parent = file.clone();
    loop {
        parent = strip_last_comp(&parent);
        if parent.is_empty() || !is_dir(&parent) {
            break;
        }
        if check_files_are_the_same("debian", &parent) {
            return Some(file.clone());
        }
        file = parent.clone();
        if !file.contains('/') {
            break;
        }
    }
    None
}

/// perl `dirname` (File::Basename) for our path shapes.
fn dirname(path: &str) -> String {
    match path.rfind('/') {
        Some(i) if i > 0 => path[..i].to_string(),
        Some(_) => "/".to_string(),
        None => ".".to_string(),
    }
}

// ── Dpkg::Deps port ────────────────────────────────────────────────────

/// Normalized version relation (`version_normalize_relation`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Rel {
    Lt, // <<
    Le, // <=
    Eq, // =
    Ge, // >=
    Gt, // >>
}

impl Rel {
    fn as_str(self) -> &'static str {
        match self {
            Rel::Lt => "<<",
            Rel::Le => "<=",
            Rel::Eq => "=",
            Rel::Ge => ">=",
            Rel::Gt => ">>",
        }
    }
    /// `%relation_ordering` for deps_compare (undef handled separately).
    fn order(self) -> i32 {
        match self {
            Rel::Ge => 1,
            Rel::Gt => 2,
            Rel::Eq => 3,
            Rel::Lt => 4,
            Rel::Le => 5,
        }
    }
}

/// `version_normalize_relation($op)` — deprecated single-char forms warn.
fn normalize_relation(op: &str) -> Rel {
    match op {
        ">>" | "gt" => Rel::Gt,
        ">=" | "ge" => Rel::Ge,
        "=" | "eq" => Rel::Eq,
        "<=" | "le" => Rel::Le,
        "<<" | "lt" => Rel::Lt,
        ">" => {
            warn_s(
                "relation %s is deprecated: use %s or %s",
                &[">", ">>", ">="],
            );
            Rel::Ge
        }
        "<" => {
            warn_s(
                "relation %s is deprecated: use %s or %s",
                &["<", "<<", "<="],
            );
            Rel::Le
        }
        _ => error(&format!("bad relation '{op}'")),
    }
}

/// `Dpkg::Deps::Simple`.
#[derive(Debug, Clone)]
struct Simple {
    package: Option<String>,
    archqual: Option<String>,
    relation: Option<Rel>,
    version: Option<String>,
    arches: Option<Vec<String>>,
    restrictions: Option<Vec<Vec<String>>>,
}

impl Simple {
    fn is_empty(&self) -> bool {
        self.package.is_none()
    }

    /// `reset()`.
    fn reset(&mut self) {
        self.package = None;
        self.archqual = None;
        self.relation = None;
        self.version = None;
        self.arches = None;
        self.restrictions = None;
    }

    fn output(&self) -> String {
        let Some(pkg) = &self.package else {
            return String::new();
        };
        let mut res = pkg.clone();
        if let Some(aq) = &self.archqual {
            res.push(':');
            res.push_str(aq);
        }
        if let Some(rel) = self.relation {
            res.push_str(&format!(
                " ({} {})",
                rel.as_str(),
                self.version.as_deref().unwrap_or("")
            ));
        }
        if let Some(arches) = &self.arches {
            res.push_str(&format!(" [{}]", arches.join(" ")));
        }
        if let Some(restrictions) = &self.restrictions {
            for group in restrictions {
                res.push_str(&format!(" <{}>", group.join(" ")));
            }
        }
        res
    }

    /// `arch_is_concerned($host_arch)`.
    fn arch_is_concerned(&self, host_arch: &str) -> bool {
        if self.package.is_none() {
            return false;
        }
        match &self.arches {
            None => true,
            Some(a) => sigmaos_dpkg_architecture::arch_is_concerned(host_arch, a),
        }
    }

    /// `reduce_arch($host_arch)`.
    fn reduce_arch(&mut self, host_arch: &str) {
        if !self.arch_is_concerned(host_arch) {
            self.reset();
        } else {
            self.arches = None;
        }
    }

    /// `profile_is_concerned(\@profiles)`.
    fn profile_is_concerned(&self, profiles: &[String]) -> bool {
        if self.package.is_none() {
            return false;
        }
        match &self.restrictions {
            None => true,
            Some(f) => evaluate_restriction_formula(f, profiles),
        }
    }

    /// `reduce_profiles(\@profiles)`.
    fn reduce_profiles(&mut self, profiles: &[String]) {
        if !self.profile_is_concerned(profiles) {
            self.reset();
        } else {
            self.restrictions = None;
        }
    }
}

/// `Dpkg::Deps::AND` — each member is a `Vec<Simple>` (len>1 = OR).
#[derive(Debug, Clone, Default)]
struct Deps {
    ands: Vec<Vec<Simple>>,
}

impl Deps {
    /// `deps_iterate` flattening — all non-empty simples in order.
    fn simples(&self) -> Vec<&Simple> {
        let mut out = Vec::new();
        for and in &self.ands {
            for s in and {
                if !s.is_empty() {
                    out.push(s);
                }
            }
        }
        out
    }

    /// `output()`.
    fn output(&self) -> String {
        self.ands
            .iter()
            .filter_map(|or| {
                let parts: Vec<String> = or
                    .iter()
                    .filter(|s| !s.is_empty())
                    .map(|s| s.output())
                    .collect();
                if parts.is_empty() {
                    None
                } else {
                    Some(parts.join(" | "))
                }
            })
            .collect::<Vec<_>>()
            .join(", ")
    }

    /// `sort()` — stable sort of AND members by `deps_compare`.
    fn sort(&mut self) {
        self.ands.sort_by(|a, b| deps_compare(a, b));
    }
}

fn relation_order(rel: Option<Rel>) -> i32 {
    rel.map(|r| r.order()).unwrap_or(0)
}

/// `deps_compare($a, $b)` over two AND members (each possibly an OR).
fn deps_compare(a: &[Simple], b: &[Simple]) -> std::cmp::Ordering {
    let as_: Vec<&Simple> = a.iter().filter(|s| !s.is_empty()).collect();
    let bs: Vec<&Simple> = b.iter().filter(|s| !s.is_empty()).collect();
    let (mut ai, mut bi) = (0usize, 0usize);
    loop {
        let au = ai >= as_.len();
        let bu = bi >= bs.len();
        if au && bu {
            return std::cmp::Ordering::Equal;
        }
        if au {
            return std::cmp::Ordering::Less;
        }
        if bu {
            return std::cmp::Ordering::Greater;
        }
        let (sa, sb) = (as_[ai], bs[bi]);
        ai += 1;
        bi += 1;
        let res = sa
            .package
            .as_deref()
            .unwrap_or("")
            .cmp(sb.package.as_deref().unwrap_or(""))
            .then(relation_order(sa.relation).cmp(&relation_order(sb.relation)))
            .then(
                sa.version
                    .as_deref()
                    .unwrap_or("")
                    .cmp(sb.version.as_deref().unwrap_or("")),
            );
        if res != std::cmp::Ordering::Equal {
            return res;
        }
    }
}

/// `debarch_is_illegal($arch)` (non-positive allowed).
fn debarch_is_illegal(arch: &str) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| Regex::new(r"^!?[a-zA-Z0-9][a-zA-Z0-9-]*$").unwrap());
    !re.is_match(arch)
}

/// `debarch_list_parse($arch_list)` — illegal entries die via `error()`.
fn debarch_list_parse(arch_list: &str) -> Vec<String> {
    let arches = perl_split_space(arch_list);
    for arch in &arches {
        if debarch_is_illegal(arch) {
            error(&format!(
                "'{arch}' is not a legal architecture in list '{arch_list}'"
            ));
        }
    }
    arches
}

/// `parse_build_profiles($string)` → DNF groups (Vec of AND-term lists).
fn parse_build_profiles(string: &str) -> Vec<Vec<String>> {
    // s/^\s*<\s*(.*)\s*>\s*$/$1/ — greedy strip of outer brackets.
    let s = string.trim();
    let inner = s
        .strip_prefix('<')
        .and_then(|x| x.strip_suffix('>'))
        .map(|x| x.trim().to_string())
        .unwrap_or_else(|| s.to_string());
    // split /\s*>\s+<\s*/
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| Regex::new(r"\s*>\s+<\s*").unwrap());
    re.split(&inner).map(perl_split_space).collect()
}

/// `evaluate_restriction_formula(\@formula, \@profiles)`.
fn evaluate_restriction_formula(formula: &[Vec<String>], profiles: &[String]) -> bool {
    for restrlist in formula {
        let mut seen_profile = true;
        for restriction in restrlist {
            let (negated, profile) = match restriction.strip_prefix('!') {
                Some(p) => (true, p),
                None => (false, restriction.as_str()),
            };
            if profile.is_empty() {
                continue;
            }
            let found = profiles.iter().any(|p| p == profile);
            if found == negated {
                seen_profile = false;
                break;
            }
        }
        if seen_profile {
            return true;
        }
    }
    false
}

/// `Dpkg::Deps::Simple->parse_string`.
fn simple_parse_string(dep: &str, build_dep: bool) -> Option<Simple> {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| {
        Regex::new(
            r"(?x)^\s*
            ([a-zA-Z0-9][a-zA-Z0-9+.-]*)        # 1 package name
            (?::([a-zA-Z0-9][a-zA-Z0-9-]*))?     # 2 archqual
            (?:\s*\(\s*(<<|<=|=|>=|>>|[<>])\s*([^\s\)]+)\s*\))?  # 3,4 version
            (?:\s*\[\s*([^\]]+)\s*\])?          # 5 arches
            ((?:\s*<\s*[^>]+\s*>\s*)+)?         # 6 restrictions
            \s*$",
        )
        .unwrap()
    });
    let c = re.captures(dep)?;
    let archqual = c.get(2).map(|m| m.as_str().to_string());
    if archqual.as_deref() == Some("native") && !build_dep {
        return None;
    }
    let relation = c.get(3).map(|m| normalize_relation(m.as_str()));
    let version = c.get(4).map(|m| m.as_str().to_string());
    let arches = c.get(5).map(|m| debarch_list_parse(m.as_str()));
    let restrictions = c.get(6).map(|m| parse_build_profiles(m.as_str()));
    Some(Simple {
        package: Some(c[1].to_string()),
        archqual,
        relation,
        version,
        arches,
        restrictions,
    })
}

/// `deps_parse($line, %options)` for our call sites.
fn deps_parse(
    dep_line: &str,
    build_dep: bool,
    reduce_restrictions: bool,
    host_arch: &str,
    build_profiles: &[String],
) -> Option<Deps> {
    // Merge in a single-line: s/\s*[\r\n]\s*/ /g, then strip ends.
    static NL_RE: OnceLock<Regex> = OnceLock::new();
    let nl_re = NL_RE.get_or_init(|| Regex::new(r"\s*[\r\n]\s*").unwrap());
    let line = nl_re.replace_all(dep_line, " ");
    let line = line.trim().to_string();

    let mut deps = Deps::default();
    if line.is_empty() {
        return Some(deps);
    }
    for dep_and in perl_split_comma(&line) {
        let mut or_list: Vec<Simple> = Vec::new();
        for dep_or in perl_split_pipe(&dep_and) {
            let mut s = match simple_parse_string(&dep_or, build_dep) {
                Some(s) => s,
                None => {
                    warn_s("can't parse dependency %s", &[&dep_or]);
                    return None;
                }
            };
            // `not defined $dep_simple->{package}` → warn + fail whole parse.
            if s.package.is_none() {
                warn_s("can't parse dependency %s", &[&dep_or]);
                return None;
            }
            if reduce_restrictions {
                s.reduce_arch(host_arch);
                if !s.arch_is_concerned(host_arch) {
                    continue;
                }
                s.reduce_profiles(build_profiles);
                if !s.profile_is_concerned(build_profiles) {
                    continue;
                }
            }
            or_list.push(s);
        }
        if or_list.is_empty() {
            continue;
        }
        deps.ands.push(or_list);
    }
    Some(deps)
}

/// `deps_concat(@dep_list)` — join defined fields with ", ".
fn deps_concat(list: &[Option<String>]) -> String {
    list.iter()
        .filter_map(|x| x.clone())
        .collect::<Vec<_>>()
        .join(", ")
}

/// `Dpkg::Version->new($v)->is_valid()`.
fn debian_version_is_valid(v: &str) -> bool {
    sigmaos_dpkg::control::DebianVersion::parse(v).is_ok()
}

/// `get_min_version_from_deps($dep, $pkg)` — max version over GE/GT deps.
fn get_min_version_from_deps(dep: &Deps, pkg: &str) -> Option<String> {
    let mut res: Option<String> = None;
    for s in dep.simples() {
        if s.package.as_deref() == Some(pkg)
            && matches!(s.relation, Some(Rel::Ge) | Some(Rel::Gt))
            && s.version.is_some()
        {
            let v = s.version.clone().unwrap();
            match &res {
                None => res = Some(v),
                Some(cur) => {
                    if version_compare(&v, cur) == std::cmp::Ordering::Greater {
                        res = Some(v);
                    }
                }
            }
        }
    }
    res
}

// ── shlibs / symbols file helpers ──────────────────────────────────────

/// `split_soname($soname)` → (name, version).
fn split_soname(soname: &str) -> Option<(String, String)> {
    static RE1: OnceLock<Regex> = OnceLock::new();
    static RE2: OnceLock<Regex> = OnceLock::new();
    let re1 = RE1.get_or_init(|| Regex::new(r"^(.+)\.so\.(.+)$").unwrap());
    let re2 = RE2.get_or_init(|| Regex::new(r"^(.+)-(\d.*)\.so$").unwrap());
    if let Some(c) = re1.captures(soname) {
        return Some((c[1].to_string(), c[2].to_string()));
    }
    if let Some(c) = re2.captures(soname) {
        return Some((c[1].to_string(), c[2].to_string()));
    }
    None
}

/// `extract_from_shlibs($soname, $shlibfile)` — cached per (file, soname).
fn extract_from_shlibs(
    soname: &str,
    shlibfile: &str,
    packagetype: &str,
    cache: &mut HashMap<(String, String), Option<String>>,
) -> Option<String> {
    let key = (shlibfile.to_string(), soname.to_string());
    if let Some(v) = cache.get(&key) {
        return v.clone();
    }
    let (libname, libversion) = match split_soname(soname) {
        Some(x) => x,
        None => {
            warn_s(
                "can't extract name and version from library name '%s'",
                &[soname],
            );
            cache.insert(key, None);
            return None;
        }
    };
    let content = match std::fs::read_to_string(shlibfile) {
        Ok(c) => c,
        Err(e) => {
            sigmaos_dpkg_shlibs::set_errno(&e);
            syserr(&format!(
                "unable to open shared libs info file '{shlibfile}'"
            ));
        }
    };
    static SHLIBS_RE: OnceLock<Regex> = OnceLock::new();
    let re = SHLIBS_RE.get_or_init(|| {
        Regex::new(
            r"(?x)^\s*
            (?:(\S+):\s+)?    # 1 optional type
            (\S+)\s+          # 2 library
            (\S+)             # 3 version
            (?:\s+(\S.*\S))?  # 4 dependencies
            \s*$",
        )
        .unwrap()
    });
    let mut dep: Option<String> = None;
    // perl reads lines and applies `s/\s*\n$//` — every line except a
    // final unterminated one loses trailing whitespace.
    let terminated = content.ends_with('\n');
    let mut segs: Vec<&str> = content.split('\n').collect();
    if terminated {
        segs.pop();
    }
    if content.is_empty() {
        segs.clear();
    }
    for (i, raw) in segs.iter().enumerate() {
        let line = if terminated || i + 1 < segs.len() {
            raw.trim_end()
        } else {
            *raw
        };
        let line_no = i + 1;
        if line.starts_with('#') {
            continue;
        }
        let Some(c) = re.captures(line) else {
            warn_s(
                "shared libs info file '%s' line %d: bad line '%s'",
                &[shlibfile, &line_no.to_string(), line],
            );
            continue;
        };
        let depread = c.get(4).map(|m| m.as_str()).unwrap_or("");
        if libname == c[2] && libversion == c[3] {
            if let Some(ty) = c.get(1) {
                if ty.as_str() == packagetype {
                    dep = Some(depread.to_string());
                    break;
                }
            } else if dep.is_none() {
                dep = Some(depread.to_string());
            }
        }
    }
    cache.insert(key.clone(), dep.clone());
    dep
}

/// `symfile_has_soname($file, $soname)` — line starts with "soname ".
fn symfile_has_soname(
    file: &str,
    soname: &str,
    cache: &mut HashMap<(String, String), bool>,
) -> bool {
    let key = (file.to_string(), soname.to_string());
    if let Some(v) = cache.get(&key) {
        return *v;
    }
    let content = match std::fs::read_to_string(file) {
        Ok(c) => c,
        Err(_) => syserr(&format!("cannot open file {file}")),
    };
    let prefix = format!("{soname} ");
    let result = content.lines().any(|l| l.starts_with(&prefix));
    cache.insert(key, result);
    result
}

// ── substvars ──────────────────────────────────────────────────────────

#[derive(Debug, Clone)]
struct SubstVar {
    value: String,
    opt: bool,
    auto: bool,
}

/// `Dpkg::Substvars`.
#[derive(Debug, Default)]
struct Substvars {
    vars: IndexMap<String, SubstVar>,
}

impl Substvars {
    fn new() -> Self {
        let mut v = Substvars::default();
        let progversion = env!("CARGO_PKG_VERSION");
        let upstream = progversion
            .rsplit_once('-')
            .map(|(a, _)| a.to_string())
            .unwrap_or_else(|| progversion.to_string());
        for (k, val) in [
            ("Newline", "\n".to_string()),
            ("Space", " ".to_string()),
            ("Tab", "\t".to_string()),
            ("dpkg:Version", progversion.to_string()),
            ("dpkg:Upstream-Version", upstream),
        ] {
            v.vars.insert(
                k.to_string(),
                SubstVar {
                    value: val,
                    opt: false,
                    auto: true,
                },
            );
        }
        v
    }

    fn set(&mut self, key: &str, value: &str, opt: bool) {
        self.vars.insert(
            key.to_string(),
            SubstVar {
                value: value.to_string(),
                opt,
                auto: false,
            },
        );
    }

    fn set_as_used(&mut self, key: &str, value: &str) {
        self.set(key, value, false);
    }

    /// `parse($fh, $varlistfile)` — bad lines die via `error()`.
    fn parse(&mut self, content: &str, varlistfile: &str) {
        static LINE_RE: OnceLock<Regex> = OnceLock::new();
        let re = LINE_RE.get_or_init(|| Regex::new(r"^(\w[-:0-9A-Za-z]*)(\?)?=(.*)$").unwrap());
        // perl `while (<$fh>)` + `s/\s*\n$//` — trailing ws stripped on all
        // but a final unterminated line.
        let terminated = content.ends_with('\n');
        let mut segs: Vec<&str> = content.split('\n').collect();
        if terminated {
            segs.pop();
        }
        if content.is_empty() {
            segs.clear();
        }
        for (i, raw) in segs.iter().enumerate() {
            if raw.trim_start().starts_with('#') || !raw.chars().any(|c| !c.is_whitespace()) {
                continue;
            }
            let line = if terminated || i + 1 < segs.len() {
                raw.trim_end()
            } else {
                *raw
            };
            let Some(c) = re.captures(line) else {
                error(&format!(
                    "bad line in substvars file {varlistfile} at line {}",
                    i + 1
                ));
            };
            let opt = c.get(2).is_some();
            self.set(&c[1], c.get(3).map(|m| m.as_str()).unwrap_or(""), opt);
        }
    }

    /// `load($file)` — open failure → syserr "cannot read".
    fn load(&mut self, file: &str) {
        let content = match read_file_maybe_compressed(file) {
            Ok(c) => c,
            Err(e) => {
                sigmaos_dpkg_shlibs::set_errno(&e);
                syserr(&format!("cannot read {file}"));
            }
        };
        self.parse(&content, file);
    }

    /// `output([$fh])` — sorted non-auto vars.
    fn output(&self) -> String {
        let mut keys: Vec<&String> = self.vars.keys().collect();
        keys.sort();
        let mut out = String::new();
        for k in keys {
            let v = &self.vars[k];
            if v.auto {
                continue;
            }
            let op = if v.opt { "?=" } else { "=" };
            out.push_str(&format!("{k}{op}{}\n", v.value));
        }
        out
    }

    /// `save($file)` — '-' → stdout; else compression-aware write.
    fn save(&self, file: &str) {
        if file == "-" {
            print!("{}", self.output());
            let _ = std::io::stdout().flush();
            return;
        }
        if let Err(e) = write_file_maybe_compressed(file, &self.output()) {
            sigmaos_dpkg_shlibs::set_errno(&e);
            syserr(&format!("cannot write {file}"));
        }
    }
}

// ── compression-aware file I/O (Dpkg::Compression::FileHandle) ─────────

fn compression_kind(path: &str) -> Option<&'static str> {
    for ext in ["gz", "bz2", "lzma", "xz"] {
        if path.ends_with(&format!(".{ext}")) {
            return Some(match ext {
                "gz" => "gzip",
                "bz2" => "bzip2",
                "lzma" => "lzma",
                _ => "xz",
            });
        }
    }
    None
}

fn comp_prog(name: &str) -> Vec<String> {
    match name {
        "gzip" => vec![
            "gzip".into(),
            "-n".into(),
            "--rsyncable".into(),
            "-9".into(),
        ],
        "bzip2" => vec!["bzip2".into(), "-9".into()],
        "lzma" => vec!["xz".into(), "--format=lzma".into(), "-6".into()],
        "xz" => vec!["xz".into(), "-6".into()],
        _ => vec![name.into()],
    }
}

fn decomp_prog(name: &str) -> Vec<String> {
    match name {
        "gzip" => vec!["gunzip".into()],
        "bzip2" => vec!["bunzip2".into()],
        "lzma" => vec!["unxz".into(), "--format=lzma".into()],
        "xz" => vec!["unxz".into()],
        _ => vec![name.into()],
    }
}

fn read_file_maybe_compressed(path: &str) -> std::io::Result<String> {
    match compression_kind(path) {
        None => std::fs::read_to_string(path),
        Some(comp) => {
            let prog = decomp_prog(comp);
            let out = Command::new(&prog[0])
                .args(&prog[1..])
                .arg("-c")
                .arg(path)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .output()?;
            if !out.status.success() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("decompression failed for {path}"),
                ));
            }
            Ok(String::from_utf8_lossy(&out.stdout).to_string())
        }
    }
}

fn write_file_maybe_compressed(path: &str, data: &str) -> std::io::Result<()> {
    match compression_kind(path) {
        None => std::fs::write(path, data),
        Some(comp) => {
            let prog = comp_prog(comp);
            let mut child = Command::new(&prog[0])
                .args(&prog[1..])
                .arg("-c")
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()?;
            child
                .stdin
                .as_mut()
                .unwrap()
                .write_all(data.as_bytes())
                .map_err(|e| std::io::Error::new(e.kind(), format!("compress {path}: {e}")))?;
            let out = child.wait_with_output()?;
            if !out.status.success() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("compression failed for {path}"),
                ));
            }
            std::fs::write(path, &out.stdout)
        }
    }
}

// ── options / context ──────────────────────────────────────────────────

/// Parsed options mirroring `dpkg-shlibdeps` flags.
#[derive(Debug)]
pub struct ShlibdepsOptions {
    /// Executables → target dependency field (insertion = `keys %exec` order).
    pub targets: IndexMap<String, String>,
    /// `-l<dir>` — private shared library search dirs.
    pub lib_dirs: Vec<String>,
    /// `-p<prefix>` — substvars variable prefix (default `shlibs`).
    pub varname_prefix: String,
    /// `-O` bare → write substvars to stdout.
    pub output_stdout: bool,
    /// `-O<file>`/`-T<file>` — substvars file (default `debian/substvars`).
    pub varlistfile: String,
    /// `-L<file>` — local shlibs file (default `debian/shlibs.local`).
    pub shlibslocal: String,
    /// `-t<type>` — package type (default `deb`).
    pub packagetype: String,
    /// `-x<package>` — exclusion regex sources.
    pub exclude: Vec<String>,
    /// `-S<dir>` — package build dirs to search first.
    pub pkg_dir_to_search: Vec<String>,
    /// `-I<dir>` — package build dirs to ignore.
    pub pkg_dir_to_ignore: Vec<String>,
    /// `-v` count → debug level.
    pub debug: i32,
    /// `--ignore-missing-info`.
    pub ignore_missing_info: bool,
    /// `--warnings=<n>` bitmask.
    pub warnings: u64,
    /// `--admindir=<dir>`.
    pub admindir: String,
}

impl Default for ShlibdepsOptions {
    fn default() -> Self {
        Self {
            targets: IndexMap::new(),
            lib_dirs: Vec::new(),
            varname_prefix: "shlibs".to_string(),
            output_stdout: false,
            varlistfile: "debian/substvars".to_string(),
            shlibslocal: "debian/shlibs.local".to_string(),
            packagetype: "deb".to_string(),
            exclude: Vec::new(),
            pkg_dir_to_search: Vec::new(),
            pkg_dir_to_ignore: Vec::new(),
            debug: 0,
            ignore_missing_info: false,
            warnings: WARN_SYM_NOT_FOUND | WARN_DEP_AVOIDABLE,
            admindir: "/var/lib/dpkg".to_string(),
        }
    }
}

/// `field_capitalize($field_name)` — lc + ucfirst per hyphen word, known
/// fields from the FieldsCore table take precedence.
fn field_capitalize(field: &str) -> String {
    const KNOWN: &[&str] = &[
        "Acquire-By-Hash",
        "Architecture",
        "Architectures",
        "Auto-Built-Package",
        "Binary",
        "Binary-Only",
        "Binary-Only-Changes",
        "Breaks",
        "Bugs",
        "Build-Architecture",
        "Build-Conflicts",
        "Build-Conflicts-Arch",
        "Build-Conflicts-Indep",
        "Build-Date",
        "Build-Depends",
        "Build-Depends-Arch",
        "Build-Depends-Indep",
        "Build-Essential",
        "Build-Kernel-Version",
        "Build-Origin",
        "Build-Path",
        "Build-Profiles",
        "Build-Tainted-By",
        "Built-For-Profiles",
        "Built-Using",
        "ButAutomaticUpgrades",
        "Changed-By",
        "Changelogs",
        "Changes",
        "Checksums-Md5",
        "Checksums-Sha1",
        "Checksums-Sha256",
        "Classes",
        "Closes",
        "Codename",
        "Comment",
        "Components",
        "Conffiles",
        "Config-Version",
        "Conflicts",
        "Copyright",
        "Date",
        "Depends",
        "Description",
        "Disclaimer",
        "Directory",
        "Distribution",
        "Enhances",
        "Environment",
        "Essential",
        "Features",
        "Filename",
        "Files",
        "Format",
        "Homepage",
        "Installed-Build-Depends",
        "Installed-Size",
        "Installer-Menu-Item",
        "Kernel-Version",
        "Label",
        "License",
        "Origin",
        "Maintainer",
        "MD5sum",
        "Multi-Arch",
        "No-Support-for-Architecture-all",
        "NotAutomatic",
        "Package",
        "Package-List",
        "Package-Type",
        "Parent",
        "Pre-Depends",
        "Priority",
        "Protected",
        "Provides",
        "Recommends",
        "Replaces",
        "Restrictions",
        "Rules-Requires-Root",
        "Section",
        "SHA1",
        "SHA256",
        "Size",
        "Source",
        "Standards-Version",
        "Static-Built-Using",
        "Status",
        "Subarchitecture",
        "Suite",
        "Suggests",
        "Tag",
        "Task",
        "Test-Command",
        "Tests",
        "Tests-Directory",
        "Testsuite",
        "Testsuite-Triggers",
        "Timestamp",
        "Triggers-Awaited",
        "Triggers-Pending",
        "Uploaders",
        "Upstream-Name",
        "Upstream-Contact",
        "Urgency",
        "Valid-Until",
        "Vcs-Browser",
        "Vcs-Arch",
        "Vcs-Bzr",
        "Vcs-Cvs",
        "Vcs-Darcs",
        "Vcs-Git",
        "Vcs-Hg",
        "Vcs-Mtn",
        "Vcs-Svn",
        "Vendor",
        "Vendor-Url",
        "Version",
    ];
    let lc = field.to_lowercase();
    for k in KNOWN {
        if k.to_lowercase() == lc {
            return (*k).to_string();
        }
    }
    lc.split('-')
        .map(|w| {
            let mut c = w.chars();
            match c.next() {
                Some(f) => f.to_uppercase().collect::<String>() + c.as_str(),
                None => String::new(),
            }
        })
        .collect::<Vec<_>>()
        .join("-")
}

/// `Dpkg::BuildAPI::get_build_api($ctrl)` — env `DPKG_BUILD_API` or the
/// `dpkg-build-api (= v)` entry in the source build-depends. The result is
/// cached process-wide in perl; here the caller mirrors it via env for the
/// shlibs crate's `build_api()`.
fn get_build_api(fields: &BTreeMap<String, String>) -> i64 {
    let raw: String = if let Ok(v) = std::env::var("DPKG_BUILD_API") {
        v
    } else {
        let bd = deps_concat(&[
            fields.get("Build-Depends").cloned(),
            fields.get("Build-Depends-Indep").cloned(),
            fields.get("Build-Depends-Arch").cloned(),
        ]);
        let host = sigmaos_dpkg_architecture::get_host_arch();
        let profiles: Vec<String> = std::env::var("DEB_BUILD_PROFILES")
            .map(|v| perl_split_space(&v))
            .unwrap_or_default();
        let Some(deps) = deps_parse(&bd, true, true, &host, &profiles) else {
            return 0; // DEFAULT_BUILD_API
        };
        let mut api: Option<String> = None;
        for s in deps.simples() {
            if s.package.as_deref() != Some("dpkg-build-api") {
                continue;
            }
            if s.relation != Some(Rel::Eq) {
                error("dpkg build API level needs an exact version");
            }
            let v = s.version.clone().unwrap_or_default();
            if let Some(prev) = &api {
                if prev != &v {
                    error(&format!(
                        "dpkg build API level with conflicting versions: {prev} vs {v}"
                    ));
                }
            }
            api = Some(v);
        }
        // `$build_api //= DEFAULT_BUILD_API` ('0').
        api.unwrap_or_else(|| "0".to_string())
    };
    // `!~ m/^[0-9]+$/` and `> MAX_BUILD_API` ('1').
    if raw.is_empty() || !raw.chars().all(|c| c.is_ascii_digit()) {
        error(&format!("invalid dpkg build API level '{raw}'"));
    }
    let n: i64 = raw.parse().unwrap_or(i64::MAX);
    if n > 1 {
        error(&format!(
            "dpkg build API level '{raw}' greater than max '1'"
        ));
    }
    n
}

// ── run context ────────────────────────────────────────────────────────

struct Ctx {
    opts: ShlibdepsOptions,
    host_arch: String,
    build_profiles: Vec<String>,
    cur_field: String,

    pkg_symbols: Vec<String>,
    pkg_shlibs: Vec<String>,
    pkg_root_dirs: Vec<String>,

    build_deps: Deps,

    shlibs_cache: HashMap<(String, String), Option<String>>,
    symfile_has_soname_cache: HashMap<(String, String), bool>,
    symfile_cache: HashMap<String, SymbolFile>,
    objdump_cache: HashMap<String, Object>,
    control_file_cache: HashMap<String, Option<String>>,
    cached_pkgmatch: HashMap<String, Vec<String>>,

    symfile: SymbolFile,

    /// `%dependencies{field}{template}` → version string ('' = empty ver).
    dependencies: BTreeMap<String, IndexMap<String, String>>,

    global_soname_notfound: HashMap<String, bool>,
    global_soname_used: HashMap<String, u64>,
    global_soname_needed: IndexMap<String, Vec<String>>,
    error_count: u32,

    dpkg_db: Option<sigmaos_dpkg_query::DpkgDb>,
}

impl Ctx {
    fn depstrength(field: &str) -> Option<i32> {
        DEP_FIELDS
            .iter()
            .position(|f| *f == field)
            .map(|i| i as i32)
    }

    fn ignore_pkgdir(&self, path: &str) -> bool {
        self.opts
            .pkg_dir_to_ignore
            .iter()
            .any(|d| path.starts_with(d.as_str()))
    }

    /// `my_find_library($soname, \@rpath, $format, $execfile)`.
    fn my_find_library(
        &self,
        soname: &str,
        rpath: &[String],
        format: &str,
        execfile: &str,
    ) -> Vec<String> {
        // Create real RPATH in case $ORIGIN is used.
        let libdir = relative_to_pkg_root(execfile);
        let mut origin: Option<String> = None;
        if let Some(ld) = &libdir {
            let mut o = format!("/{ld}");
            // s{/+[^/]*$}{} — may yield "".
            o = strip_last_comp(&o);
            if o == "/" {
                o = String::new();
            }
            origin = Some(o);
        }
        let mut rpath_out = Vec::new();
        for path in rpath {
            let mut p = path.clone();
            if p.contains("$ORIGIN") || p.contains("${ORIGIN}") {
                if let Some(o) = &origin {
                    p = p.replace("$ORIGIN", o).replace("${ORIGIN}", o);
                } else {
                    warn_s(
                        "$ORIGIN is used in RPATH of %s and the corresponding directory could not be identified due to lack of DEBIAN sub-directory in the root of package's build tree",
                        &[execfile],
                    );
                }
            }
            rpath_out.push(p);
        }

        // Look into the packages we're currently building, in order.
        let mut builddirs: Vec<String> = Vec::new();
        if let Some(root) = guess_pkg_root_dir(execfile) {
            builddirs.push(root);
        }
        builddirs.extend(self.opts.pkg_dir_to_search.iter().cloned());
        builddirs.extend(self.pkg_root_dirs.iter().cloned());
        let mut dir_checked: HashMap<String, bool> = HashMap::new();
        for builddir in builddirs {
            if dir_checked.contains_key(&builddir) {
                continue;
            }
            if self.ignore_pkgdir(&builddir) {
                continue;
            }
            let libs = find_library(soname, &rpath_out, format, &builddir);
            if !libs.is_empty() {
                return libs;
            }
            dir_checked.insert(builddir, true);
        }
        find_library(soname, &rpath_out, format, "")
    }

    /// `find_packages(\@paths)` — `dpkg-query --search` port.
    fn find_packages(&mut self, paths: &[String]) -> HashMap<String, Vec<String>> {
        let mut files: Vec<String> = Vec::new();
        let mut pkgmatch: HashMap<String, Vec<String>> = HashMap::new();
        for path in paths {
            if let Some(v) = self.cached_pkgmatch.get(path) {
                pkgmatch.insert(path.clone(), v.clone());
            } else {
                files.push(path.clone());
                self.cached_pkgmatch
                    .insert(path.clone(), vec![String::new()]);
                pkgmatch.insert(path.clone(), vec![String::new()]);
            }
        }
        if files.is_empty() {
            return pkgmatch;
        }
        if self.dpkg_db.is_none() {
            self.dpkg_db = sigmaos_dpkg_query::DpkgDb::load(Path::new(&self.opts.admindir)).ok();
        }
        let mut out = String::new();
        if let Some(db) = &mut self.dpkg_db {
            if let Ok((o, _)) = sigmaos_dpkg_query::search_output(db, &files) {
                out = o;
            }
        }
        static PKG_RE: OnceLock<Regex> = OnceLock::new();
        let pkg_re = PKG_RE.get_or_init(|| Regex::new(r"^([-a-z0-9+.:, ]+): (\/.*)$").unwrap());
        for line in out.lines() {
            if line.starts_with("local diversion ") || line.starts_with("diversion by") {
                warn_s("diversions involved - output may be incorrect", &[]);
                eprintln!(" {line}");
            } else if let Some(c) = pkg_re.captures(line) {
                let pkgs: Vec<String> = c[1].split(", ").map(|s| s.to_string()).collect();
                let path = c[2].to_string();
                let rp = realpath(&path);
                self.cached_pkgmatch.insert(path.clone(), pkgs.clone());
                pkgmatch.insert(path.clone(), pkgs.clone());
                if let Some(r) = rp {
                    self.cached_pkgmatch.insert(r.clone(), pkgs.clone());
                    pkgmatch.insert(r, pkgs);
                }
            } else {
                warn_s("unknown output from dpkg --search: '%s'", &[line]);
            }
        }
        pkgmatch
    }

    /// `get_control_path($pkg, $filetype)`.
    fn get_control_path(&mut self, pkg: &str, filetype: &str) -> Option<String> {
        if self.dpkg_db.is_none() {
            self.dpkg_db = sigmaos_dpkg_query::DpkgDb::load(Path::new(&self.opts.admindir)).ok();
        }
        let db = self.dpkg_db.as_ref()?;
        let res = db.resolve_singleton(pkg, "control-path").ok()?;
        if res.blank {
            return None;
        }
        let path = db.infodb_file_named(&res, filetype);
        if path.is_file() {
            Some(path.to_string_lossy().to_string())
        } else {
            None
        }
    }

    /// `find_symbols_file($pkg, $soname, $libfile)`.
    fn find_symbols_file(&mut self, pkg: &str, soname: &str, libfile: &str) -> Option<String> {
        let mut files: Vec<String> = Vec::new();
        if pkg.is_empty() {
            if let Some(root) = guess_pkg_root_dir(libfile) {
                files.push(format!("{root}/DEBIAN/symbols"));
            }
            files.extend(self.pkg_symbols.iter().cloned());
        } else {
            files.push(format!(
                "{CONFDIR}/symbols/{pkg}.symbols.{}",
                self.host_arch
            ));
            files.push(format!("{CONFDIR}/symbols/{pkg}.symbols"));
            if !self.control_file_cache.contains_key(pkg) {
                let v = self.get_control_path(pkg, "symbols");
                self.control_file_cache.insert(pkg.to_string(), v);
            }
            if let Some(cf) = self.control_file_cache.get(pkg).and_then(|x| x.clone()) {
                files.push(cf);
            }
        }
        files.into_iter().find(|file| {
            file_exists(file)
                && symfile_has_soname(file, soname, &mut self.symfile_has_soname_cache)
        })
    }

    /// `update_dependency_version($dep, $minver, $existing_only)`.
    fn update_dependency_version(&mut self, dep: &str, minver: Option<&str>, existing_only: bool) {
        let Some(minver) = minver else { return };
        let field = self.cur_field.clone();
        let deps = self.dependencies.entry(field).or_default();
        // perl `split /\s*,\s*/` — whitespace around commas is consumed.
        static COMMA_RE: OnceLock<Regex> = OnceLock::new();
        let re = COMMA_RE.get_or_init(|| Regex::new(r"\s*,\s*").unwrap());
        for subdep in re.split(dep) {
            let stored = deps.get(subdep).cloned();
            let should_insert = match &stored {
                Some(stored) => {
                    stored.is_empty()
                        || (!minver.is_empty()
                            && version_compare(minver, stored) == std::cmp::Ordering::Greater)
                }
                None => !existing_only,
            };
            if should_insert {
                deps.insert(subdep.to_string(), minver.to_string());
            }
        }
    }

    /// `add_shlibs_dep($soname, $pkg, $libfile)`.
    fn add_shlibs_dep(&mut self, soname: &str, pkg: &str, libfile: &str) -> bool {
        let mut shlibs: Vec<String> = vec![
            self.opts.shlibslocal.clone(),
            format!("{CONFDIR}/shlibs.override"),
        ];
        if pkg.is_empty() {
            if let Some(root) = guess_pkg_root_dir(libfile) {
                shlibs.push(format!("{root}/DEBIAN/shlibs"));
            }
            shlibs.extend(self.pkg_shlibs.iter().cloned());
        } else if let Some(cf) = self.get_control_path(pkg, "shlibs") {
            shlibs.push(cf);
        }
        shlibs.push(format!("{CONFDIR}/shlibs.default"));
        dbg_s(
            1,
            " Looking up shlibs dependency of %s provided by '%s'",
            &[soname, pkg],
        );
        for file in shlibs {
            if !file_exists(&file) {
                continue;
            }
            if let Some(dep) = extract_from_shlibs(
                soname,
                &file,
                &self.opts.packagetype,
                &mut self.shlibs_cache,
            ) {
                dbg_s(1, " Found %s in %s", &[&dep, &file]);
                let field = self.cur_field.clone();
                let deps = self.dependencies.entry(field).or_default();
                // perl `split(/,\s*/, $dep)` — only post-comma ws consumed.
                static COMMA_NL_RE: OnceLock<Regex> = OnceLock::new();
                let re = COMMA_NL_RE.get_or_init(|| Regex::new(r",\s*").unwrap());
                for sub in re.split(&dep) {
                    deps.insert(sub.to_string(), String::new());
                }
                return true;
            }
        }
        dbg_s(1, " Found nothing", &[]);
        false
    }
}

// ── public API ─────────────────────────────────────────────────────────

/// Run the full dpkg-shlibdeps pipeline. Diagnostics stream to
/// stdout/stderr like the perl original; fatal paths exit the process.
pub fn run(opts: ShlibdepsOptions) {
    let mut ctx = Ctx {
        host_arch: sigmaos_dpkg_architecture::get_host_arch(),
        build_profiles: std::env::var("DEB_BUILD_PROFILES")
            .map(|v| perl_split_space(&v))
            .unwrap_or_default(),
        cur_field: String::new(),
        pkg_symbols: Vec::new(),
        pkg_shlibs: Vec::new(),
        pkg_root_dirs: Vec::new(),
        build_deps: Deps::default(),
        shlibs_cache: HashMap::new(),
        symfile_has_soname_cache: HashMap::new(),
        symfile_cache: HashMap::new(),
        objdump_cache: HashMap::new(),
        control_file_cache: HashMap::new(),
        cached_pkgmatch: HashMap::new(),
        symfile: SymbolFile::new(None, None),
        dependencies: BTreeMap::new(),
        global_soname_notfound: HashMap::new(),
        global_soname_used: HashMap::new(),
        global_soname_needed: IndexMap::new(),
        error_count: 0,
        dpkg_db: None,
        opts,
    };
    set_debug_level(ctx.opts.debug);

    // `if (-d 'debian')` — collect package build-tree symbols/shlibs.
    if is_dir("debian") {
        for (pat, is_symbols) in [
            ("debian/*/DEBIAN/symbols", true),
            ("debian/*/DEBIAN/shlibs", false),
        ] {
            for f in glob_simple(pat) {
                if ctx.ignore_pkgdir(&f) {
                    continue;
                }
                if is_symbols {
                    ctx.pkg_symbols.push(f);
                } else {
                    ctx.pkg_shlibs.push(f);
                }
            }
        }
        let mut uniq: IndexMap<String, bool> = IndexMap::new();
        for f in ctx.pkg_symbols.iter().chain(ctx.pkg_shlibs.iter()) {
            if let Some(root) = guess_pkg_root_dir(f) {
                uniq.insert(root, true);
            }
        }
        ctx.pkg_root_dirs = uniq.keys().cloned().collect();
    }

    // debian/control → source fields → build API + build deps.
    let control_text = match read_file_maybe_compressed("debian/control") {
        Ok(t) => t,
        Err(e) => {
            sigmaos_dpkg_shlibs::set_errno(&e);
            syserr("cannot read debian/control");
        }
    };
    let fields = parse_control_source_fields(&control_text);
    let build_api = get_build_api(&fields);
    // Expose the derived API to sigmaos-dpkg-shlibs path setup.
    if std::env::var("DPKG_BUILD_API").is_err() && build_api > 0 {
        std::env::set_var("DPKG_BUILD_API", build_api.to_string());
    }

    for libdir in ctx.opts.lib_dirs.clone() {
        add_library_dir(&libdir);
    }

    let bd = deps_concat(&[
        fields.get("Build-Depends").cloned(),
        fields.get("Build-Depends-Arch").cloned(),
    ]);
    ctx.build_deps = deps_parse(&bd, true, true, &ctx.host_arch, &ctx.build_profiles)
        .unwrap_or_else(|| error("cannot parse Build-Depends/Build-Depends-Arch field"));

    run_analysis(&mut ctx);
    write_substvars(&mut ctx);
}

/// Minimal glob for `debian/*/DEBIAN/*` patterns (perl `glob`).
fn glob_simple(pattern: &str) -> Vec<String> {
    let parts: Vec<&str> = pattern.split('/').collect();
    let mut results: Vec<String> = vec![String::new()];
    for part in parts {
        let mut next = Vec::new();
        for base in &results {
            if part.contains('*') || part.contains('?') {
                let dir = if base.is_empty() {
                    ".".to_string()
                } else {
                    base.clone()
                };
                if let Ok(rd) = std::fs::read_dir(&dir) {
                    let mut names: Vec<String> = rd
                        .flatten()
                        .map(|e| e.file_name().to_string_lossy().to_string())
                        .filter(|n| glob_match(part, n))
                        .collect();
                    names.sort();
                    for n in names {
                        next.push(if base.is_empty() {
                            n
                        } else {
                            format!("{base}/{n}")
                        });
                    }
                }
            } else {
                next.push(if base.is_empty() {
                    part.to_string()
                } else {
                    format!("{base}/{part}")
                });
            }
        }
        results = next;
    }
    results
}

fn glob_match(pat: &str, s: &str) -> bool {
    let p: Vec<char> = pat.chars().collect();
    let t: Vec<char> = s.chars().collect();
    fn rec(p: &[char], pi: usize, t: &[char], ti: usize) -> bool {
        if pi == p.len() {
            return ti == t.len();
        }
        match p[pi] {
            '*' => (ti..=t.len()).any(|k| rec(p, pi + 1, t, k)),
            '?' => ti < t.len() && rec(p, pi + 1, t, ti + 1),
            c => ti < t.len() && t[ti] == c && rec(p, pi + 1, t, ti + 1),
        }
    }
    rec(&p, 0, &t, 0)
}

/// Extract source-stanza fields from `debian/control` text.
fn parse_control_source_fields(text: &str) -> BTreeMap<String, String> {
    let mut fields: BTreeMap<String, String> = BTreeMap::new();
    let mut key: Option<String> = None;
    for line in text.lines() {
        if line.trim().is_empty() {
            break; // end of first stanza
        }
        if line.starts_with(' ') || line.starts_with('\t') {
            if let Some(k) = &key {
                let cont = line.trim();
                if let Some(v) = fields.get_mut(k) {
                    if !v.is_empty() {
                        v.push(' ');
                    }
                    v.push_str(cont);
                }
            }
            continue;
        }
        if let Some((k, v)) = line.split_once(':') {
            let k = k.trim().to_string();
            if !k.is_empty() {
                fields.insert(k.clone(), v.trim().to_string());
                key = Some(k);
            }
        }
    }
    fields
}

// ── analysis ───────────────────────────────────────────────────────────

fn run_analysis(ctx: &mut Ctx) {
    let exec_files: Vec<(String, String)> = ctx
        .opts
        .targets
        .iter()
        .map(|(f, d)| (f.clone(), d.clone()))
        .collect();

    for (file, field) in &exec_files {
        ctx.cur_field = field.clone();
        dbg_s(1, ">> Scanning %s (for %s field)", &[file, field]);

        let mut obj = Object::new();
        obj.analyze(file);
        let sonames: Vec<String> = obj.needed_libraries().to_vec();

        // Load symbols files for all needed libraries (identified by SONAME).
        let mut libfiles: IndexMap<String, String> = IndexMap::new();
        let mut altlibfiles: IndexMap<String, String> = IndexMap::new();
        let mut soname_libs: IndexMap<String, Vec<String>> = IndexMap::new();
        let mut soname_notfound: HashMap<String, bool> = HashMap::new();
        let mut alt_soname: HashMap<String, String> = HashMap::new();

        for soname in &sonames {
            let format = obj.exec_abi.clone().unwrap_or_default();
            let libs = ctx.my_find_library(soname, &obj.rpath, &format, file);
            if libs.is_empty() {
                soname_notfound.insert(soname.clone(), true);
                ctx.global_soname_notfound.insert(soname.clone(), true);
                let rpath_str = obj.rpath.join(":");
                let args = [
                    soname.as_str(),
                    file.as_str(),
                    obj.format.as_str(),
                    obj.exec_abi.as_deref().unwrap_or(""),
                    rpath_str.as_str(),
                ];
                let msg =
                    "cannot find library %s needed by %s (ELF format: '%s' abi: '%s'; RPATH: '%s')";
                if split_soname(soname).is_some() {
                    err_s(msg, &args);
                    ctx.error_count += 1;
                } else {
                    warn_s(msg, &args);
                }
                continue;
            }
            soname_libs.insert(soname.clone(), libs.clone());
            for lib in &libs {
                libfiles.insert(lib.clone(), soname.clone());
                if let Some(reallib) = realpath(lib) {
                    if reallib != *lib {
                        altlibfiles.insert(reallib, soname.clone());
                    }
                }
                dbg_s(1, "Library %s found in %s", &[soname, lib]);
            }
        }

        let mut paths: Vec<String> = libfiles.keys().cloned().collect();
        paths.extend(altlibfiles.keys().cloned());
        let mut file2pkg = ctx.find_packages(&paths);
        ctx.symfile = SymbolFile::new(None, None);
        let mut dumplibs_wo_symfile = Objdump::new();

        'soname: for soname in &sonames {
            let libs = soname_libs.get(soname).cloned().unwrap_or_default();
            for lib in libs {
                // realpath fallback for pkg lookup.
                let mut pkglist = file2pkg.get(&lib).cloned().unwrap_or_default();
                if pkglist.iter().all(|p| p.is_empty()) {
                    if let Some(reallib) = realpath(&lib) {
                        if let Some(v) = file2pkg.get(&reallib) {
                            pkglist = v.clone();
                            file2pkg.insert(lib.clone(), pkglist.clone());
                        }
                    }
                }
                if pkglist.iter().all(|p| p.is_empty()) {
                    // Not packaged — symbols file of the package being built.
                    pkglist = vec![String::new()];
                    file2pkg.insert(lib.clone(), pkglist.clone());
                    dbg_s(1, "No associated package found for %s", &[&lib]);
                }

                let mut missing_wanted_shlibs_info = false;
                for pkg in &pkglist {
                    let mut symfile_path: Option<String> = None;
                    let mut haslocaldep = false;
                    if file_exists(&ctx.opts.shlibslocal)
                        && extract_from_shlibs(
                            soname,
                            &ctx.opts.shlibslocal,
                            &ctx.opts.packagetype,
                            &mut ctx.shlibs_cache,
                        )
                        .is_some()
                    {
                        haslocaldep = true;
                    }
                    if ctx.opts.packagetype == "deb" && !haslocaldep {
                        symfile_path = ctx.find_symbols_file(pkg, soname, &lib);
                    }
                    if let Some(path) = &symfile_path {
                        dbg_s(1, "Using symbols file %s for %s", &[path, soname]);
                        if !ctx.symfile_cache.contains_key(path) {
                            let mut sf = SymbolFile::new(None, None);
                            sf.load(path);
                            ctx.symfile_cache.insert(path.clone(), sf);
                        }
                        ctx.symfile.merge_object_from_symfile(
                            ctx.symfile_cache.get(path).unwrap(),
                            soname,
                        );
                    }
                    if symfile_path.is_some() && ctx.symfile.has_object(soname) {
                        let dep = ctx.symfile.dependency(soname, 0).unwrap_or_default();
                        let minver = ctx.symfile.smallest_version(soname, 0).unwrap_or_default();
                        ctx.update_dependency_version(&dep, Some(&minver), false);
                        dbg_s(
                            2,
                            " Minimal version of (%s) initialized with (%s)",
                            &[&dep, &minver],
                        );
                        continue 'soname;
                    }

                    // No symbol file — fall back to shlibs+objdump.
                    dbg_s(1, "Using shlibs+objdump for %s (file %s)", &[soname, &lib]);
                    if !ctx.objdump_cache.contains_key(&lib) {
                        let mut o = Object::new();
                        o.analyze(&lib);
                        ctx.objdump_cache.insert(lib.clone(), o);
                    }
                    let libobj = ctx.objdump_cache.get(&lib).unwrap().clone();
                    let id = dumplibs_wo_symfile.add_object(libobj.clone());
                    if id != *soname && id != lib {
                        warn_s("%s has an unexpected SONAME (%s)", &[&lib, &id]);
                        alt_soname.insert(id.clone(), soname.clone());
                    }
                    if !libobj.is_public_library() {
                        dbg_s(
                            1,
                            "Skipping shlibs+objdump info for private library %s",
                            &[&lib],
                        );
                        continue;
                    }
                    if ctx.add_shlibs_dep(soname, pkg, &lib) {
                        continue 'soname;
                    }
                    missing_wanted_shlibs_info = true;
                    dbg_s(
                        1,
                        "No shlibs+objdump info available, trying next package for %s",
                        &[&lib],
                    );
                }

                if !missing_wanted_shlibs_info {
                    continue;
                }

                // No symbols nor shlibs found for this lib.
                let mut ignore = 0;
                let root_file = guess_pkg_root_dir(file);
                let root_lib = guess_pkg_root_dir(&lib);
                if let (Some(rf), Some(rl)) = (&root_file, &root_lib) {
                    if check_files_are_the_same(rf, rl) {
                        ignore += 1;
                    }
                }
                if split_soname(soname).is_none() {
                    ignore += 1;
                }
                if ctx.opts.ignore_missing_info {
                    ignore += 1;
                }
                if ignore == 0 {
                    error(&format!(
                        "no dependency information found for {lib} (used by {file})\n\
                         Hint: check if the library actually comes from a package."
                    ));
                }
            }
        }

        // Scan all undefined symbols of the binary.
        let mut soname_used: HashMap<String, u64> = HashMap::new();
        for soname in &sonames {
            soname_used.insert(soname.clone(), 0);
            ctx.global_soname_used.entry(soname.clone()).or_insert(0);
            ctx.global_soname_needed
                .entry(soname.clone())
                .or_default()
                .push(file.clone());
        }
        let mut nb_warnings = 0u32;
        let mut nb_skipped_warnings = 0u32;
        let disable_warnings = !soname_notfound.is_empty();
        let mut in_public_dir = true;
        if let Some(relname) = relative_to_pkg_root(file) {
            let parent_dir = format!("/{}", dirname(&relname));
            in_public_dir = get_library_paths().iter().any(|p| p == &parent_dir);
        } else {
            warn_s(
                "binaries to analyze should already be installed in their package's directory",
                &[],
            );
        }
        dbg_s(2, "Analyzing all undefined symbols", &[]);

        // Deterministic order (perl hash order is arbitrary anyway).
        let mut undef: Vec<_> = obj.undefined_dynamic_symbols().into_iter().collect();
        undef.sort_by(|a, b| a.name.cmp(&b.name).then(a.version.cmp(&b.version)));
        for sym in undef {
            let mut name = sym.name.clone();
            if !sym.version.is_empty() {
                name.push('@');
                name.push_str(&sym.version);
            } else {
                name.push_str("@Base");
            }
            dbg_s(2, " Looking up symbol %s", &[&name]);
            // `$symfile->lookup_symbol($name, \@sonames)` — first soname wins.
            let found = ctx.symfile.lookup_symbol_with_soname(&name, &sonames);
            if let Some((symref, so)) = found {
                let dep_id: u32 = symbol::get_dep_id(&symref).trim().parse().unwrap_or(0);
                let depends = ctx.symfile.dependency(&so, dep_id).unwrap_or_default();
                // perl uses the *symbol's own* minver, not smallest_version.
                let minver = symbol::get_minver(&symref);
                dbg_s(
                    2,
                    " Found in symbols file of %s (minver: %s, dep: %s)",
                    &[&so, minver.as_deref().unwrap_or(""), &depends],
                );
                *soname_used.entry(so.clone()).or_insert(0) += 1;
                *ctx.global_soname_used.entry(so.clone()).or_insert(0) += 1;
                if let Some(alt) = alt_soname.get(&so) {
                    *soname_used.entry(alt.clone()).or_insert(0) += 1;
                    *ctx.global_soname_used.entry(alt.clone()).or_insert(0) += 1;
                }
                ctx.update_dependency_version(&depends, minver.as_deref(), false);
            } else {
                match dumplibs_wo_symfile.locate_symbol(&name) {
                    None => {
                        dbg_s(2, " Not found", &[]);
                        if ctx.opts.warnings & WARN_SYM_NOT_FOUND == 0 || disable_warnings {
                            continue;
                        }
                        if obj.is_executable() || obj.is_public_library() {
                            let mut print_name = name.clone();
                            if let Some(stripped) = print_name.strip_suffix("@Base") {
                                print_name = stripped.to_string();
                            }
                            if !sym.weak {
                                let show = if ctx.opts.debug > 0 {
                                    true
                                } else if in_public_dir {
                                    nb_warnings < 10
                                } else {
                                    nb_warnings < 1
                                };
                                if show {
                                    if in_public_dir {
                                        warn_s(
                                            "symbol %s used by %s found in none of the libraries",
                                            &[&print_name, file],
                                        );
                                    } else {
                                        warn_s(
                                            "%s contains an unresolvable reference to symbol %s: it's probably a plugin",
                                            &[file, &print_name],
                                        );
                                    }
                                    nb_warnings += 1;
                                } else {
                                    nb_skipped_warnings += 1;
                                }
                            }
                        }
                    }
                    Some(info) => {
                        dbg_s(2, " Found in %s (%s)", &[&info.soname, &info.objid]);
                        if let Some(alt) = alt_soname.get(&info.soname) {
                            *soname_used.entry(alt.clone()).or_insert(0) += 1;
                            *ctx.global_soname_used.entry(alt.clone()).or_insert(0) += 1;
                        }
                        *soname_used.entry(info.soname.clone()).or_insert(0) += 1;
                        *ctx.global_soname_used
                            .entry(info.soname.clone())
                            .or_insert(0) += 1;
                    }
                }
            }
        }
        if nb_skipped_warnings > 0 {
            let msg = if nb_skipped_warnings == 1 {
                format!("{nb_skipped_warnings} similar warning has been skipped (use -v to see it)")
            } else {
                format!("{nb_skipped_warnings} other similar warnings have been skipped (use -v to see them all)")
            };
            warning(&msg);
        }

        for soname in &sonames {
            // Build-depends minimum version propagation.
            let dev_pkgs = ctx
                .symfile
                .field(soname, "Build-Depends-Packages")
                .or_else(|| ctx.symfile.field(soname, "Build-Depends-Package"))
                .unwrap_or_default();
            for dev_pkg in perl_split_pkglist(&dev_pkgs) {
                dbg_s(
                    1,
                    "Updating dependencies of %s with build-dependencies",
                    &[soname],
                );
                let minver = get_min_version_from_deps(&ctx.build_deps, &dev_pkg);
                if let Some(minver) = minver {
                    for dep in ctx.symfile.dependencies(soname) {
                        ctx.update_dependency_version(&dep, Some(&minver), true);
                        dbg_s(
                            1,
                            " Minimal version of %s updated with %s",
                            &[&dep, &minver],
                        );
                    }
                } else {
                    dbg_s(
                        1,
                        " No minimal version found in %s build-dependency",
                        &[&dev_pkg],
                    );
                }
            }

            // Warn about un-NEEDED libraries.
            let used = soname_used.get(soname).copied().unwrap_or(0);
            if !(soname_notfound.contains_key(soname) || used > 0) {
                static LIBM_RE: OnceLock<Regex> = OnceLock::new();
                static STDCXX_RE: OnceLock<Regex> = OnceLock::new();
                let libm = LIBM_RE
                    .get_or_init(|| Regex::new(r"^libm\.so\.\d+$").unwrap())
                    .is_match(soname);
                let stdcxx = STDCXX_RE
                    .get_or_init(|| Regex::new(r"^libstdc\+\+\.so\.\d+").unwrap())
                    .is_match(soname);
                // libm exemption needs libstdc++ among @sonames.
                let has_stdcxx = sonames.iter().any(|s| {
                    STDCXX_RE
                        .get_or_init(|| Regex::new(r"^libstdc\+\+\.so\.\d+").unwrap())
                        .is_match(s)
                });
                if libm && has_stdcxx {
                    continue;
                }
                let _ = stdcxx;
                if ctx.opts.warnings & WARN_NOT_NEEDED == 0 {
                    continue;
                }
                warn_s(
                    "%s should not be linked against %s (it uses none of the library's symbols)",
                    &[file, soname],
                );
            }
        }
    }

    // Package-level unneeded-library warnings.
    for (soname, files) in &ctx.global_soname_needed {
        let notfound = ctx.global_soname_notfound.contains_key(soname);
        let used = ctx.global_soname_used.get(soname).copied().unwrap_or(0);
        if !(notfound || used > 0) {
            static LIBM_RE: OnceLock<Regex> = OnceLock::new();
            static STDCXX_RE: OnceLock<Regex> = OnceLock::new();
            let libm = LIBM_RE
                .get_or_init(|| Regex::new(r"^libm\.so\.\d+$").unwrap())
                .is_match(soname);
            let has_stdcxx = ctx.global_soname_needed.keys().any(|s| {
                STDCXX_RE
                    .get_or_init(|| Regex::new(r"^libstdc\+\+\.so\.\d+").unwrap())
                    .is_match(s)
            });
            if libm && has_stdcxx {
                continue;
            }
            if ctx.opts.warnings & WARN_DEP_AVOIDABLE == 0 {
                continue;
            }
            let msg = if files.len() == 1 {
                format!(
                    "package could avoid a useless dependency if {} was not linked against {soname} (it uses none of the library's symbols)",
                    files.join(" ")
                )
            } else {
                format!(
                    "package could avoid a useless dependency if {} were not linked against {soname} (they use none of the library's symbols)",
                    files.join(" ")
                )
            };
            warning(&msg);
        }
    }

    if ctx.error_count >= 1 {
        let msg = if ctx.error_count == 1 {
            "cannot continue due to the error above"
        } else {
            "cannot continue due to the errors listed above"
        };
        error(&format!(
            "{msg}\nNote: libraries are not searched in other binary packages that do not have any shlibs or symbols file.\nTo help dpkg-shlibdeps find private libraries, you might need to use -l."
        ));
    }
}

// ── substvars output ───────────────────────────────────────────────────

fn write_substvars(ctx: &mut Ctx) {
    let stdout_mode = ctx.opts.output_stdout;
    let mut substvars = Substvars::new();
    let varlistfilenew = if stdout_mode {
        "-".to_string()
    } else {
        if file_exists(&ctx.opts.varlistfile) {
            substvars.load(&ctx.opts.varlistfile);
        }
        // filter(remove => sub { $_[0] =~ m/^\Q$varnameprefix\E:/ })
        let prefix = format!("{}:", ctx.opts.varname_prefix);
        substvars.vars.retain(|k, _| !k.starts_with(&prefix));
        format!("{}.new", ctx.opts.varlistfile)
    };

    // Emit `prefix:Field` variables, fields in reverse strength order.
    let mut depseen: HashMap<String, String> = HashMap::new();
    for field in DEP_FIELDS.iter().rev() {
        let mut dep = String::new();
        if let Some(map) = ctx.dependencies.get(*field) {
            if !map.is_empty() {
                let mut parts: Vec<String> = Vec::new();
                for templ in map.keys() {
                    if !filter_deps(templ, map, &mut depseen, &ctx.opts.exclude) {
                        continue;
                    }
                    let mut t = templ.clone();
                    let ver = map.get(templ).cloned().unwrap_or_default();
                    // is_valid() && as_string() — non-empty valid versions only.
                    let subst = if !ver.is_empty() && debian_version_is_valid(&ver) {
                        format!("(>= {ver})")
                    } else {
                        String::new()
                    };
                    // perl `s/#MINVER#/.../` replaces the first occurrence only.
                    if let Some(pos) = t.find("#MINVER#") {
                        t.replace_range(pos..pos + 8, &subst);
                    }
                    t = t.split_whitespace().collect::<Vec<_>>().join(" ");
                    parts.push(t);
                }
                dep = parts.join(", ");
            }
        }
        if !dep.is_empty() {
            let mut obj = deps_parse(&dep, false, false, &ctx.host_arch, &ctx.build_profiles)
                .unwrap_or_else(|| error(&format!("invalid dependency got generated: {dep}")));
            obj.sort();
            substvars.set_as_used(
                &format!("{}:{}", ctx.opts.varname_prefix, field),
                &obj.output(),
            );
        }
    }

    substvars.save(&varlistfilenew);

    if !stdout_mode {
        if let Err(e) = std::fs::rename(&varlistfilenew, &ctx.opts.varlistfile) {
            sigmaos_dpkg_shlibs::set_errno(&e);
            syserr(&format!(
                "install new varlist file '{}'",
                ctx.opts.varlistfile
            ));
        }
    }
}

/// `filter_deps($dep, $field)` — exclusion regex + cross-field dedup.
fn filter_deps(
    dep: &str,
    map: &IndexMap<String, String>,
    depseen: &mut HashMap<String, String>,
    exclude: &[String],
) -> bool {
    // Skip dependencies on excluded packages: /^\s*\Q$exc\E\b/
    for exc in exclude {
        static RE_CACHE: OnceLock<std::sync::Mutex<HashMap<String, Regex>>> = OnceLock::new();
        let cache = RE_CACHE.get_or_init(|| std::sync::Mutex::new(HashMap::new()));
        let re = {
            let mut c = cache.lock().unwrap();
            c.entry(exc.clone())
                .or_insert_with(|| Regex::new(&format!("^\\s*{}\\b", regex::escape(exc))).unwrap())
                .clone()
        };
        if re.is_match(dep) {
            return false;
        }
    }
    let cur_ver = map.get(dep).cloned().unwrap_or_default();
    match depseen.get(dep) {
        None => {
            depseen.insert(dep.to_string(), cur_ver);
            true
        }
        Some(prev) => {
            // $stronger logic from the perl source.
            let stronger = if prev == &cur_ver || cur_ver.is_empty() {
                false
            } else if prev.is_empty() {
                true // previously seen unversioned
            } else {
                // version_compare_relation($depseen, REL_GT, $new):
                // prev > cur → prev stronger → 0, else 1.
                version_compare(prev, &cur_ver) != std::cmp::Ordering::Greater
            };
            if stronger {
                depseen.insert(dep.to_string(), cur_ver);
            }
            stronger
        }
    }
}

// ── misc ───────────────────────────────────────────────────────────────

/// `is_valid_dep_field` — kept for API compatibility.
pub fn is_valid_dep_field(s: &str) -> bool {
    DEP_FIELDS.contains(&s)
}

/// `field_capitalize` exposed for main.rs `-d` handling.
pub fn capitalize_field(field: &str) -> String {
    field_capitalize(field)
}

/// `depstrength` lookup exposed for main.rs `-d`/`-e` handling.
pub fn dep_field_strength(field: &str) -> Option<i32> {
    Ctx::depstrength(field)
}
