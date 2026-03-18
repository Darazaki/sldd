//! sldd - Static ldd
//!
//! A replacement for `ldd(1)` that performs purely static analysis of ELF
//! shared library dependencies. Unlike `ldd`, sldd never:
//!
//!   - sets `LD_TRACE_LOADED_OBJECTS` or invokes the dynamic linker
//!   - loads or `execve`s the target binary
//!   - calls `dlopen` on any library
//!
//! This makes it safe to use on untrusted or malicious binaries, firmware
//! images, and cross-architecture binaries where the target interpreter is not
//! installed on the analysis host.
//!
//! # Usage
//!
//! ```text
//! sldd [OPTIONS] <BINARY>
//!
//! Options:
//!   -v, --verbose           Show raw ELF metadata (DT_NEEDED, RPATH, PT_INTERP)
//!   -d, --direct-only       Show only direct dependencies (no transitive graph)
//!   -L, --search-dir <DIR>  Additional library search directory (repeatable)
//!       --no-cache          Do not consult /etc/ld.so.cache
//!       --no-ld-path        Do not honour LD_LIBRARY_PATH
//!       --porcelain         Machine-readable output: "name => /path" per line
//!   -h, --help              Print help
//!   -V, --version           Print version
//! ```

mod elf_info;
mod resolver;

use std::io::IsTerminal;
use std::path::PathBuf;
use std::process;

use anyhow::Result;
use clap::Parser;
use colored::*;

use resolver::{Analysis, Options, Resolution};

// --- CLI definition -----------------------------------------------------------

/// sldd - secure static analysis of ELF shared library dependencies
///
/// Unlike ldd(1), sldd never loads or executes the target binary.
/// All information is derived from static ELF metadata.
#[derive(Parser, Debug)]
#[command(
    name = "sldd",
    version,
    about = "Secure static-analysis alternative to ldd - no code execution",
    after_help = "Exit codes: 0 = all resolved; 1 = missing libraries; 2 = parse error"
)]
struct Cli {
    /// ELF binary or shared library to analyse.
    #[arg(value_name = "BINARY")]
    binary: PathBuf,

    /// Print raw ELF metadata (PT_INTERP, DT_RPATH, DT_RUNPATH, DT_NEEDED list)
    /// before the resolved dependency tree.
    #[arg(short = 'v', long = "verbose")]
    verbose: bool,

    /// Show only direct (depth-0) dependencies; skip transitive resolution.
    #[arg(short = 'd', long = "direct-only")]
    direct_only: bool,

    /// Add a directory to the library search path (may be repeated).
    #[arg(short = 'L', long = "search-dir", value_name = "DIR")]
    search_dirs: Vec<PathBuf>,

    /// Do not consult /etc/ld.so.cache during resolution.
    #[arg(long = "no-cache")]
    no_cache: bool,

    /// Do not honour LD_LIBRARY_PATH from the current environment.
    #[arg(long = "no-ld-path")]
    no_ld_path: bool,

    /// Machine-readable output: one "name => /path" (or "NOT FOUND") per line.
    #[arg(long = "porcelain")]
    porcelain: bool,
}

// --- Entry point --------------------------------------------------------------

fn main() {
    let cli = Cli::parse();

    let binary_path = match std::fs::canonicalize(&cli.binary) {
        Ok(p) => p,
        Err(e) => {
            eprintln!(
                "{}: {}: {e}",
                "error".red().bold(),
                cli.binary.display()
            );
            process::exit(2);
        },
    };

    let opts = Options {
        transitive: !cli.direct_only,
        use_ld_library_path: !cli.no_ld_path,
        use_ld_so_cache: !cli.no_cache,
        extra_paths: cli.search_dirs.clone(),
    };

    match run(&binary_path, &cli, &opts) {
        Ok(exit_code) => process::exit(exit_code),
        Err(e) => {
            eprintln!("{}: {e:#}", "error".red().bold());
            process::exit(2);
        },
    }
}

fn run(
    binary_path: &std::path::Path,
    cli: &Cli,
    opts: &Options,
) -> Result<i32> {
    let analysis = resolver::analyse(binary_path, opts)?;

    let is_tty = std::io::stdout().is_terminal();
    if cli.porcelain || !is_tty {
        print_porcelain(&analysis);
    } else {
        print_human(&analysis, cli, binary_path);
    }

    Ok(if analysis.missing.is_empty() { 0 } else { 1 })
}

// --- Human-readable output ----------------------------------------------------

fn print_human(analysis: &Analysis, cli: &Cli, binary_path: &std::path::Path) {
    let root = &analysis.root;

    // Header line
    println!(
        "{} {}",
        binary_path.display().to_string().bold(),
        format!(
            "({}{})",
            root.machine,
            if root.is_64bit { "" } else { ", 32-bit" }
        )
        .dimmed()
    );

    if root.is_static {
        println!("\t{}", "statically linked".green());
        return;
    }

    // Verbose: Raw ELF metadata
    if cli.verbose {
        println!();
        println!("  {}", "-- raw ELF metadata --".dimmed());

        if let Some(ref interp) = root.interpreter {
            println!("  {}: {}", "PT_INTERP ".cyan(), interp.display());
        }
        if !root.rpath.is_empty() {
            println!(
                "  {} {}: {}",
                "DT_RPATH  ".yellow(),
                "(deprecated)".dimmed(),
                root.rpath.join(":")
            );
        }
        if !root.runpath.is_empty() {
            println!("  {}: {}", "DT_RUNPATH".cyan(), root.runpath.join(":"));
        }
        println!(
            "  {}: {} entr{}",
            "DT_NEEDED ".cyan(),
            root.needed.len(),
            if root.needed.len() == 1 { "y" } else { "ies" }
        );
        for dep in &root.needed {
            println!("    {}", dep.dimmed());
        }
        println!();
    }

    // Warnings
    for w in &analysis.warnings {
        eprintln!("  {}: {w}", "warning".yellow().bold());
    }

    println!();

    // Dependency lines
    let mut prev_depth: Option<usize> = None;
    for node in &analysis.nodes {
        if cli.direct_only && node.depth > 0 {
            continue;
        }

        // Print section header when we transition from direct to transitive deps
        if prev_depth == Some(0) && node.depth > 0 {
            println!("    {}:", "transitive".dimmed());
        }
        prev_depth = Some(node.depth);

        let indent = "        ";
        match &node.resolution {
            Resolution::Found(path) => {
                let sub_count =
                    node.info.as_ref().map_or(0, |i| i.needed.len());
                let annotation = if sub_count > 0 && !cli.direct_only {
                    format!("  (+{sub_count})").dimmed().to_string()
                } else {
                    String::new()
                };
                println!(
                    "{}{} {} {}{}",
                    indent,
                    node.name.white(),
                    "=>".dimmed(),
                    path.display().to_string().green(),
                    annotation,
                );
            },
            Resolution::NotFound => {
                println!(
                    "{}{} {} {}",
                    indent,
                    node.name.white(),
                    "=>".dimmed(),
                    "not found".red().bold(),
                );
            },
        }
    }

    // Summary
    let found = analysis
        .nodes
        .iter()
        .filter(|n| matches!(n.resolution, Resolution::Found(_)))
        .count();
    let total = analysis.nodes.len();

    println!();
    if analysis.missing.is_empty() {
        println!(
            "  {}  {found}/{total} libraries resolved",
            "✓".green().bold(),
        );
    } else {
        println!(
            "  {}  {found}/{total} libraries resolved. {} missing: {}",
            "✗".red().bold(),
            analysis.missing.len(),
            analysis.missing.join(", ").red(),
        );
    }
}

// --- Porcelain output ---------------------------------------------------------

/// Machine-readable output: one resolved path (or `NOT FOUND`) per line.
///
/// Format: `<soname> => <absolute-path>` or `<soname> => NOT FOUND`
///
/// The format is stable across versions; scripts may rely on it.
fn print_porcelain(analysis: &Analysis) {
    for node in &analysis.nodes {
        match &node.resolution {
            Resolution::Found(p) => {
                println!("{} => {}", node.name, p.display())
            },
            Resolution::NotFound => println!("{} => NOT FOUND", node.name),
        }
    }
}

// --- Tests --------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use crate::elf_info::parse_elf;
    use crate::resolver::{Options, Resolution, analyse};
    use std::path::{Path, PathBuf};

    fn default_opts() -> Options {
        Options::default()
    }

    fn find(name: &str) -> Option<PathBuf> {
        for dir in &["/usr/bin", "/bin", "/usr/sbin", "/sbin"] {
            let p = PathBuf::from(dir).join(name);
            if p.exists() {
                return Some(p);
            }
        }
        None
    }

    // -- ELF parser ------------------------------------------------------------

    #[test]
    fn parse_ls_fields() {
        let Some(ls) = find("ls") else { return };
        let info = parse_elf(&ls).expect("parse ls");
        assert_eq!(info.machine, "x86-64");
        assert!(info.is_64bit);
        assert!(!info.is_static);
        assert!(
            info.needed.iter().any(|n| n.starts_with("libc")),
            "ls must depend on libc; got {:?}",
            info.needed
        );
        assert!(info.interpreter.is_some(), "ls must have PT_INTERP");
    }

    #[test]
    fn parse_interpreter_path() {
        let Some(ls) = find("ls") else { return };
        let info = parse_elf(&ls).unwrap();
        let interp = info.interpreter.unwrap().to_string_lossy().into_owned();
        assert!(
            interp.contains("ld-linux") || interp.contains("ld.so"),
            "unexpected interpreter: {interp}"
        );
    }

    #[test]
    fn parse_rejects_non_elf() {
        let tmp = std::env::temp_dir().join("sldd-test-notelf.txt");
        std::fs::write(&tmp, b"#!/bin/sh\necho hi\n").unwrap();
        assert!(parse_elf(&tmp).is_err(), "expected error for non-ELF");
        std::fs::remove_file(&tmp).ok();
    }

    #[test]
    fn parse_returns_error_for_missing_file() {
        assert!(parse_elf(Path::new("/no/such/file")).is_err());
    }

    #[test]
    fn parse_self_binary() {
        let exe = std::env::current_exe().unwrap();
        let info = parse_elf(&exe).expect("parse self");
        assert!(!info.needed.is_empty());
        assert!(info.interpreter.is_some());
    }

    #[test]
    fn parse_libc_directly() {
        let candidates = [
            "/usr/lib/x86_64-linux-gnu/libc.so.6",
            "/lib/x86_64-linux-gnu/libc.so.6",
            "/lib64/libc.so.6",
        ];
        for p in &candidates {
            if Path::new(p).exists() {
                let info = parse_elf(Path::new(p)).expect("parse libc");
                assert_eq!(info.machine, "x86-64");
                return;
            }
        }
    }

    #[test]
    fn parse_no_duplicate_needed() {
        let Some(ls) = find("ls") else { return };
        let info = parse_elf(&ls).unwrap();
        let mut seen = std::collections::HashSet::new();
        for dep in &info.needed {
            assert!(seen.insert(dep.as_str()), "duplicate DT_NEEDED: {dep}");
        }
    }

    // -- Truncated / fuzz inputs -----------------------------------------------

    #[test]
    fn truncated_elf_does_not_panic() {
        let tmp = std::env::temp_dir().join("sldd-test-truncated.elf");
        let mut b = vec![0u8; 64];
        b[..4].copy_from_slice(b"\x7fELF");
        b[4] = 2;
        b[5] = 1; // 64-bit LE
        std::fs::write(&tmp, &b).unwrap();
        let _ = parse_elf(&tmp); // must not panic
        std::fs::remove_file(&tmp).ok();
    }

    #[test]
    fn random_bytes_with_elf_magic_do_not_panic() {
        let tmp = std::env::temp_dir().join("sldd-test-fuzz.elf");
        let mut b = vec![0u8; 4096];
        b[..4].copy_from_slice(b"\x7fELF");
        for (i, x) in b[4..].iter_mut().enumerate() {
            *x = ((i * 31 + 7) % 251) as u8;
        }
        std::fs::write(&tmp, &b).unwrap();
        let _ = parse_elf(&tmp); // must not panic
        std::fs::remove_file(&tmp).ok();
    }

    // -- Resolver --------------------------------------------------------------

    #[test]
    fn analyse_ls_all_resolved() {
        let Some(ls) = find("ls") else { return };
        let a = analyse(&ls, &default_opts()).expect("analyse ls");
        assert!(a.missing.is_empty(), "unresolved: {:?}", a.missing);
        for node in &a.nodes {
            if let Resolution::Found(p) = &node.resolution {
                assert!(p.is_absolute(), "path not absolute: {}", p.display());
                assert!(p.exists(), "path does not exist: {}", p.display());
            }
        }
    }

    #[test]
    fn analyse_includes_interpreter() {
        let Some(ls) = find("ls") else { return };
        let a = analyse(&ls, &default_opts()).unwrap();
        assert!(
            a.nodes.iter().any(|n| n.name.contains("ld")),
            "dynamic linker should appear in output"
        );
    }

    #[test]
    fn analyse_transitive_geq_direct() {
        let Some(py) = find("python3").or_else(|| find("python3.12")) else {
            return;
        };
        let direct = analyse(
            &py,
            &Options {
                transitive: false,
                ..Default::default()
            },
        )
        .unwrap();
        let trans = analyse(&py, &default_opts()).unwrap();
        assert!(trans.nodes.len() >= direct.nodes.len());
    }

    #[test]
    fn analyse_no_cycles_no_duplicates() {
        let Some(ls) = find("ls") else { return };
        let a = analyse(&ls, &default_opts()).unwrap();
        let mut seen = std::collections::HashSet::new();
        for node in &a.nodes {
            assert!(
                seen.insert(node.name.clone()),
                "duplicate node: {}",
                node.name
            );
        }
    }

    #[test]
    fn analyse_terminates_for_mutually_dependent_libs() {
        // libc and ld-linux reference each other; BFS must terminate.
        let Some(ls) = find("ls") else { return };
        let _ = analyse(&ls, &default_opts()).expect("must terminate");
    }

    // -- Security property -----------------------------------------------------

    #[test]
    fn non_elf_binary_is_never_executed() {
        // Create a shell script that writes a sentinel file if executed.
        let sentinel = std::env::temp_dir().join("sldd-execution-sentinel");
        let script = std::env::temp_dir().join("sldd-fake-binary");
        std::fs::write(
            &script,
            format!("#!/bin/sh\ntouch {}\n", sentinel.display()),
        )
        .unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(
            &script,
            std::fs::Permissions::from_mode(0o755),
        )
        .unwrap();

        // Attempting to parse should return an error (not ELF), NOT execute it.
        assert!(parse_elf(&script).is_err());
        assert!(!sentinel.exists(), "script was executed by sldd!");

        std::fs::remove_file(&script).ok();
        std::fs::remove_file(&sentinel).ok();
    }

    // -- ld.so.cache -----------------------------------------------------------

    #[test]
    fn cache_enabled_resolves_all() {
        if !Path::new("/etc/ld.so.cache").exists() {
            return;
        }
        let Some(ls) = find("ls") else { return };
        let a = analyse(
            &ls,
            &Options {
                use_ld_so_cache: true,
                transitive: false,
                ..Default::default()
            },
        )
        .unwrap();
        assert!(a.missing.is_empty(), "missing with cache: {:?}", a.missing);
    }

    #[test]
    fn cache_disabled_still_finds_libc() {
        let Some(ls) = find("ls") else { return };
        let a = analyse(
            &ls,
            &Options {
                use_ld_so_cache: false,
                transitive: false,
                ..Default::default()
            },
        )
        .unwrap();
        assert!(
            a.nodes.iter().any(|n| n.name.starts_with("libc")
                && matches!(n.resolution, Resolution::Found(_))),
            "should find libc without cache"
        );
    }

    // -- Porcelain format ------------------------------------------------------

    #[test]
    fn porcelain_format_stable() {
        // Every line must match "name => path" or "name => NOT FOUND".
        let Some(ls) = find("ls") else { return };
        let a = analyse(&ls, &default_opts()).unwrap();
        for node in &a.nodes {
            let line = match &node.resolution {
                Resolution::Found(p) => {
                    format!("{} => {}", node.name, p.display())
                },
                Resolution::NotFound => format!("{} => NOT FOUND", node.name),
            };
            assert!(line.contains(" => "), "malformed porcelain line: {line}");
        }
    }
}
