//! `sigmaos-dpkg-shlibdeps` — CLI entry point (port of
//! `scripts/dpkg-shlibdeps.pl` argument handling).

#![forbid(unsafe_code)]

use std::process::ExitCode;

use indexmap::IndexMap;
use sigmaos_dpkg_shlibdeps::{
    capitalize_field, dep_field_strength, run, ShlibdepsOptions, DEP_FIELDS,
};
use sigmaos_dpkg_shlibs::{error, set_progname};

const VERSION: &str = env!("CARGO_PKG_VERSION");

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
         \x20 --ignore-missing-info    don't fail if dependency information can't be found.\n\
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

fn version() {
    println!("SigmaOS dpkg-shlibdeps version {VERSION}.");
    println!(
        "\nThis is free software; see the GNU General Public License version 2 or\n\
         later for copying conditions. There is NO warranty."
    );
}

/// `usageerr($msg)` — stderr report + trailer, exit 2.
fn usageerr(msg: &str) -> ! {
    eprintln!("{}: error: {msg}\n", progname());
    eprintln!("Use --help for program usage information.");
    std::process::exit(2);
}

fn main() -> ExitCode {
    let prog = progname();
    set_progname(&prog);

    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut opts = ShlibdepsOptions::default();
    // `%exec` — ordered map file → target dependency field.
    let mut exec: IndexMap<String, String> = IndexMap::new();
    let mut dependency_field = "Depends".to_string();

    for arg in &args {
        // Faithful port of the perl elsif chain in dpkg-shlibdeps.pl.
        if arg == "-?" || arg == "--help" {
            usage();
            return ExitCode::SUCCESS;
        } else if arg == "--version" {
            version();
            return ExitCode::SUCCESS;
        } else if let Some(v) = arg.strip_prefix("--admindir=") {
            opts.admindir = v.to_string();
        } else if arg == "--ignore-missing-info" {
            opts.ignore_missing_info = true;
        } else if let Some(v) = arg.strip_prefix("--warnings=") {
            match v.parse::<u64>() {
                Ok(n) => opts.warnings = n,
                Err(_) => usageerr(&format!("unknown option '{arg}'")),
            }
        } else if let Some(rest) = arg.strip_prefix("-d") {
            let field = capitalize_field(rest);
            if dep_field_strength(&field).is_none() {
                sigmaos_dpkg_shlibs::warning(&format!("unrecognized dependency field '{field}'"));
            }
            dependency_field = field;
        } else if let Some(rest) = arg.strip_prefix("-e") {
            // `%exec` assignment with depstrength comparison.
            if let Some(old) = exec.get(rest) {
                let old_s = dep_field_strength(old).unwrap_or(0);
                let new_s = dep_field_strength(&dependency_field).unwrap_or(0);
                if new_s > old_s {
                    exec.insert(rest.to_string(), dependency_field.clone());
                }
            } else {
                exec.insert(rest.to_string(), dependency_field.clone());
            }
        } else if let Some(v) = arg.strip_prefix("-T") {
            opts.varlistfile = v.to_string();
        } else if let Some(rest) = arg.strip_prefix("-p") {
            // m/^-p(\w[-:0-9A-Za-z]*)$/ — class is dash/colon/digits/letters only.
            let ok = !rest.is_empty()
                && rest
                    .chars()
                    .next()
                    .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
                && rest[1..]
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == ':');
            if ok {
                opts.varname_prefix = rest.to_string();
            } else {
                usageerr(&format!("unknown option '{arg}'"));
            }
        } else if let Some(v) = arg.strip_prefix("-L") {
            opts.shlibslocal = v.to_string();
        } else if let Some(v) = arg.strip_prefix("-l") {
            opts.lib_dirs.push(v.to_string());
        } else if let Some(v) = arg.strip_prefix("-S") {
            opts.pkg_dir_to_search.push(v.to_string());
        } else if let Some(v) = arg.strip_prefix("-I") {
            opts.pkg_dir_to_ignore.push(v.to_string());
        } else if arg == "-O" {
            opts.output_stdout = true;
        } else if let Some(v) = arg.strip_prefix("-O") {
            opts.varlistfile = v.to_string();
        } else if let Some(v) = arg.strip_prefix("-t") {
            opts.packagetype = v.to_string();
        } else if arg == "-v" {
            opts.debug += 1;
        } else if let Some(v) = arg.strip_prefix("-x") {
            opts.exclude.push(v.to_string());
        } else if arg.starts_with('-') {
            usageerr(&format!("unknown option '{arg}'"));
        } else {
            // Positional executable — same depstrength assignment.
            if let Some(old) = exec.get(arg) {
                let old_s = dep_field_strength(old).unwrap_or(0);
                let new_s = dep_field_strength(&dependency_field).unwrap_or(0);
                if new_s > old_s {
                    exec.insert(arg.clone(), dependency_field.clone());
                }
            } else {
                exec.insert(arg.clone(), dependency_field.clone());
            }
        }
    }

    if exec.is_empty() {
        usageerr("need at least one executable");
    }
    if !std::path::Path::new(&opts.admindir).is_dir() {
        error(&format!(
            "administrative directory '{}' does not exist",
            opts.admindir
        ));
    }

    opts.targets = exec;
    run(opts);
    ExitCode::SUCCESS
}
