//! `sigmaos-dpkg-shlibdeps` — CLI entry point.

#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::process::ExitCode;

use sigmaos_dpkg_shlibdeps::{
    is_valid_dep_field, run, write_result, AnalysisTarget, OutputTarget, ShlibdepsOptions,
    DEP_FIELDS,
};

const VERSION: &str = "0.1.0";

fn usage() {
    eprintln!(
        "Usage: sigmaos-dpkg-shlibdeps [<option>…] <executable>|-e<executable> [<option>…]\n\
         \n\
         Positional options (order is significant):\n\
           <executable>             include dependencies for <executable>,\n\
           -e<executable>           (use -e if <executable> starts with '-')\n\
           -d<dependency-field>     next executable(s) set shlibs:<dependency-field>.\n\
         \n\
         Options:\n\
           -l<library-dir>          add directory to private shared library search list.\n\
           -p<varname-prefix>       set <varname-prefix>:* instead of shlibs:*.\n\
           -O[<file>]               write variable settings to stdout (or <file>).\n\
           -L<local-shlibs-file>    shlibs override file, not debian/shlibs.local.\n\
           -T<substvars-file>       update variables here, not debian/substvars.\n\
           -t<type>                 set package type (default is deb).\n\
           -x<package>              exclude package from the generated dependencies.\n\
           -S<package-build-dir>    search needed libraries in the given build dir first.\n\
           -I<package-build-dir>    ignore needed libraries in the given build dir.\n\
           -v                       enable verbose mode (can be used multiple times).\n\
           --ignore-missing-info    don't fail if dependency information can't be found.\n\
           --warnings=<value>       define set of active warnings.\n\
           --admindir=<directory>   change the administrative directory.\n\
           -?, --help               show this help.\n\
               --version            show the version.\n\
         \n\
         Dependency fields recognized are:\n\
           {}",
        DEP_FIELDS.join("/")
    );
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        usage();
        return ExitCode::from(2);
    }

    let mut opts = ShlibdepsOptions::default();
    let mut current_field = "Depends".to_string();
    let mut i = 0;

    while i < args.len() {
        let arg = &args[i];
        if arg == "-?" || arg == "--help" {
            usage();
            return ExitCode::SUCCESS;
        }
        if arg == "--version" {
            println!("Debian sigmaos-dpkg-shlibdeps version {VERSION}.");
            return ExitCode::SUCCESS;
        }
        if arg == "--ignore-missing-info" {
            opts.ignore_missing_info = true;
        } else if arg == "-v" {
            opts.verbose += 1;
        } else if let Some(rest) = arg.strip_prefix("--warnings=") {
            opts.warnings = rest.parse::<u32>().unwrap_or(0);
        } else if let Some(rest) = arg.strip_prefix("--admindir=") {
            opts.admindir = PathBuf::from(rest);
        } else if let Some(rest) = arg.strip_prefix("-d") {
            if !is_valid_dep_field(rest) {
                eprintln!("sigmaos-dpkg-shlibdeps: error: invalid dependency field '{rest}'");
                return ExitCode::from(2);
            }
            current_field = rest.to_string();
        } else if let Some(rest) = arg.strip_prefix("-e") {
            opts.targets.push(AnalysisTarget {
                path: rest.to_string(),
                dep_field: current_field.clone(),
            });
        } else if let Some(rest) = arg.strip_prefix("-l") {
            opts.lib_dirs.push(rest.to_string());
        } else if let Some(rest) = arg.strip_prefix("-p") {
            opts.varname_prefix = rest.to_string();
        } else if let Some(rest) = arg.strip_prefix("-O") {
            opts.output = Some(if rest.is_empty() {
                OutputTarget::Stdout
            } else {
                OutputTarget::File(PathBuf::from(rest))
            });
        } else if let Some(rest) = arg.strip_prefix("-L") {
            opts.local_shlibs = Some(PathBuf::from(rest));
        } else if let Some(rest) = arg.strip_prefix("-T") {
            opts.substvars_file = PathBuf::from(rest);
        } else if let Some(rest) = arg.strip_prefix("-t") {
            opts.pkg_type = rest.to_string();
        } else if let Some(rest) = arg.strip_prefix("-x") {
            opts.exclude_pkgs.insert(rest.to_string());
        } else if let Some(rest) = arg.strip_prefix("-S") {
            opts.search_dirs.push(PathBuf::from(rest));
        } else if let Some(rest) = arg.strip_prefix("-I") {
            opts.ignore_dirs.push(PathBuf::from(rest));
        } else if arg.starts_with('-') {
            eprintln!("sigmaos-dpkg-shlibdeps: error: unknown option {arg}");
            return ExitCode::from(2);
        } else {
            // Positional executable
            opts.targets.push(AnalysisTarget {
                path: arg.clone(),
                dep_field: current_field.clone(),
            });
        }
        i += 1;
    }

    match run(&opts) {
        Err(e) => {
            eprintln!("sigmaos-dpkg-shlibdeps: error: {e}");
            ExitCode::from(2)
        }
        Ok(result) => {
            for w in &result.warnings {
                eprintln!("sigmaos-dpkg-shlibdeps: warning: {w}");
            }
            if let Err(e) = write_result(&result, opts.output.as_ref(), &opts.substvars_file) {
                eprintln!("sigmaos-dpkg-shlibdeps: {e}");
                return ExitCode::from(2);
            }
            ExitCode::from(result.exit_code as u8)
        }
    }
}
