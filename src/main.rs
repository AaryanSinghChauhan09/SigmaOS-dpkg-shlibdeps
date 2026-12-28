//! `sigmaos-dpkg-shlibdeps` — CLI entry point (port of
//! `scripts/dpkg-shlibdeps.pl` argument handling).

#![forbid(unsafe_code)]

use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};

use sigmaos_dpkg_shlibdeps::{
    capitalize_field, dep_field_strength, pkg_name_is_invalid, run, ShlibdepsOptions, DEP_FIELDS,
    DPKG_PROGVERSION,
};
use sigmaos_dpkg_shlibs::{error, perl_warn, set_progname};

/// perl `warn` dedup — identical warnings on one line print once.
static WARNINGS_SUM_UNINIT: AtomicBool = AtomicBool::new(false);

fn progname() -> String {
    std::env::args()
        .next()
        .and_then(|a| {
            std::path::Path::new(&a)
                .file_name()
                .map(|s| s.to_string_lossy().to_string())
        })
        .unwrap_or_else(|| "sigmaos-dpkg-shlibdeps".to_string())
}

fn prog0() -> String {
    std::env::args().next().unwrap_or_default()
}

fn usage() {
    println!(
        "Usage: {prog} [<option>…] <executable>|-e<executable> [<option>…]\n\
         \n\
         Positional options (order is significant):\n\
         \x20 <executable>             include dependencies for <executable>,\n\
         \x20 -e<executable>           (use -e if <executable> starts with '-')\n\
         \x20 -d<dependency-field>     next executable(s) set shlibs:<dependency-field>.\n\
         \n\
         Options:\n\
         \x20 --package=<package>      generate substvars for <package> (default is unset).\n\
         \x20 -l<library-dir>          add directory to private shared library search list.\n\
         \x20 -p<varname-prefix>       set <varname-prefix>:* instead of shlibs:*.\n\
         \x20 -O[<file>]               write variable settings to stdout (or <file>).\n\
         \x20 -L<local-shlibs-file>    shlibs override file, not debian/shlibs.local.\n\
         \x20 -T<substvars-file>       update variables here, not debian/substvars.\n\
         \x20 -t<type>                 set package type (default is deb).\n\
         \x20 -x<package>              exclude package from the generated dependencies.\n\
         \x20 -S<package-build-dir>    search needed libraries in the given\n\
         \x20                            package build directory first.\n\
         \x20 -I<package-build-dir>    ignore needed libraries, shlibs and symbols files\n\
         \x20                            in the given build directory.\n\
         \x20 -v                       enable verbose mode (can be used multiple times).\n\
         \x20 --ignore-missing-info    do not fail on missing dependency information.\n\
         \x20 --warnings=<value>       define set of active warnings (see manual page).\n\
         \x20 --admindir=<directory>   change the administrative directory.\n\
         \x20 -?, --help               show this help message.\n\
         \x20     --version            show the version.\n\
         \n\
         Dependency fields recognized are:\n\
         \x20 {fields}",
        prog = progname(),
        fields = DEP_FIELDS.join("/")
    );
}

fn version(prog: &str) {
    println!("Debian {prog} version {DPKG_PROGVERSION}.");
    print!(
        "\nThis is free software; see the GNU General Public License version 2 or\n\
         later for copying conditions. There is NO warranty.\n"
    );
}

/// `usageerr($msg)` — stderr report + trailer, exit 2.
fn usageerr(msg: &str) -> ! {
    eprintln!("{}: error: {msg}\n", progname());
    eprintln!("Use --help for program usage information.");
    std::process::exit(2);
}

/// `m/^-p(\w[-:0-9A-Za-z]*)$/` — full-arg anchored match.
fn is_varname_prefix_arg(arg: &str) -> bool {
    let Some(rest) = arg.strip_prefix("-p") else {
        return false;
    };
    let mut chars = rest.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphanumeric() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '-' || c == ':')
}

/// `split m{,}, $names` with perl trailing-empty drop, then
/// `sum map { $warn2bits{$_} }` — unknown names contribute undef (0)
/// with an uninitialized-value warning.
fn warnings_from_names(names: &str) -> u64 {
    // perl split drops trailing empty fields.
    let mut parts: Vec<&str> = names.split(',').collect();
    while parts.last() == Some(&"") {
        parts.pop();
    }
    let mut sum: u64 = 0;
    for name in parts {
        let bits = match name {
            "symbol-not-found" => 1,
            "avoidable-dependency" => 2,
            "useless-linkage" => 4,
            _ => {
                if !WARNINGS_SUM_UNINIT.swap(true, Ordering::Relaxed) {
                    // List::Util::sum is XS — the uninit warning reports
                    // "subroutine entry", not an operator.
                    perl_warn(
                        "Use of uninitialized value in subroutine entry",
                        &prog0(),
                        133,
                    );
                }
                0
            }
        };
        sum |= bits;
    }
    sum
}

fn main() -> ExitCode {
    let prog0 = prog0();
    let prog = progname();
    set_progname(&prog);

    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut opts = ShlibdepsOptions::default();
    // `@execs` — (file, $dependencyfield-at-push-time) pairs; the field
    // stays `undef` until the first `-d`.
    let mut dependency_field: Option<String> = None;

    for arg in &args {
        let a = arg.as_str();
        // Faithful port of the perl `foreach (@ARGV)` elsif chain, in
        // the same order. Failed regex branches fall through to later
        // ones; anything starting with '-' ends at `unknown option`.
        if let Some(v) = a.strip_prefix("-T") {
            opts.varlistfile = v.to_string();
        } else if is_varname_prefix_arg(a) {
            opts.varname_prefix = a[2..].to_string();
        } else if let Some(v) = a.strip_prefix("-L") {
            opts.shlibslocal = v.to_string();
        } else if let Some(v) = a.strip_prefix("-l") {
            opts.lib_dirs.push(v.to_string());
        } else if let Some(v) = a.strip_prefix("-S") {
            opts.pkg_dir_to_search.push(v.to_string());
        } else if let Some(v) = a.strip_prefix("-I") {
            opts.pkg_dir_to_ignore.push(v.to_string());
        } else if a == "-O" {
            opts.output_stdout = true;
        } else if let Some(v) = a.strip_prefix("-O") {
            opts.varlistfile = v.to_string();
        } else if a == "-?" || a == "-help" || a == "--help" {
            usage();
            return ExitCode::SUCCESS;
        } else if a == "--version" {
            version(&prog);
            return ExitCode::SUCCESS;
        } else if let Some(v) = a.strip_prefix("--admindir=") {
            opts.admindir = v.to_string();
            if !std::path::Path::new(&opts.admindir).is_dir() {
                error(&format!(
                    "administrative directory '{}' does not exist",
                    opts.admindir
                ));
            }
            std::env::set_var("DPKG_ADMINDIR", &opts.admindir);
        } else if let Some(v) = a.strip_prefix("-d") {
            let field = capitalize_field(v);
            if dep_field_strength(&field).is_none() {
                sigmaos_dpkg_shlibs::warning(&format!("unrecognized dependency field '{field}'"));
            }
            dependency_field = Some(field);
        } else if let Some(v) = a.strip_prefix("-e") {
            opts.execs.push((v.to_string(), dependency_field.clone()));
        } else if a == "--ignore-missing-info" {
            opts.ignore_missing_info = true;
        } else if let Some(v) = a.strip_prefix("--warnings=") {
            if !v.is_empty() && v.chars().all(|c| c.is_ascii_digit()) {
                opts.warnings = v.parse::<u64>().unwrap_or(u64::MAX);
            } else if !v.is_empty()
                && v.chars()
                    .all(|c| c.is_ascii_lowercase() || c == ',' || c == '-')
            {
                opts.warnings = warnings_from_names(v);
            } else {
                usageerr(&format!("unknown option '{a}'"));
            }
        } else if let Some(v) = a.strip_prefix("--package=") {
            if !v.is_empty() {
                opts.oppackage = Some(v.to_string());
                if let Some(err) = pkg_name_is_invalid(v) {
                    error(&format!("invalid package name '{v}': {err}"));
                }
                // Exclude self.
                opts.exclude.push(v.to_string());
            } else {
                usageerr(&format!("unknown option '{a}'"));
            }
        } else if let Some(v) = a.strip_prefix("-t") {
            opts.packagetype = Some(v.to_string());
        } else if a == "-v" {
            opts.debug += 1;
        } else if let Some(v) = a.strip_prefix("-x") {
            opts.exclude.push(v.to_string());
        } else if a.starts_with('-') {
            usageerr(&format!("unknown option '{a}'"));
        } else {
            opts.execs.push((a.to_string(), dependency_field.clone()));
        }
    }

    if opts.execs.is_empty() {
        usageerr("need at least one executable");
    }

    run(opts, &prog0);
    ExitCode::SUCCESS
}
