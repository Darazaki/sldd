//! Library resolution: statically replicates the dynamic linker search order.
//!
//! The Linux dynamic linker (`ld.so`) resolves shared library names in this order:
//!
//!  1. `DT_RPATH` embedded in the *requesting* binary (deprecated)
//!  2. `LD_LIBRARY_PATH` from the environment
//!  3. `DT_RUNPATH` embedded in the *requesting* binary
//!  4. `/etc/ld.so.cache` (parsed as a binary structure => no loader involved)
//!  5. Default system paths: `/lib`, `/lib64`, `/usr/lib`, `/usr/lib64`, ...
//!
//! This module reproduces that algorithm through pure filesystem and byte-level
//! operations. It **never** invokes `dlopen`, `execve`, or any library loader.
//!
//! Library resolution is performed breadth-first so that the output order
//! mirrors what `ldd(1)` would show. Cycle detection (e.g. `libc / ld-linux`)
//! uses a `HashSet` to guarantee termination.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};

use crate::elf_info::{ElfInfo, Limits, parse_elf};

// --- Public types -------------------------------------------------------------

/// Resolution outcome for a single `DT_NEEDED` name.
#[derive(Debug, Clone)]
pub enum Resolution {
    /// Library found at this canonical absolute path.
    Found(PathBuf),
    /// Library name could not be located in any search path.
    NotFound,
}

/// A fully resolved node in the dependency graph.
#[derive(Debug, Clone)]
pub struct DepNode {
    /// The `DT_NEEDED` soname as it appears in the parent's dynamic section
    /// (or the `PT_INTERP` path for the dynamic linker itself).
    pub name: String,
    pub resolution: Resolution,
    /// Parsed ELF metadata of the resolved file (`None` if not found or unreadable).
    pub info: Option<ElfInfo>,
    /// Depth in the BFS tree (`0` = direct dependency of the root binary).
    pub depth: usize,
}

/// Result of a complete dependency analysis.
pub struct Analysis {
    /// All dependency nodes in BFS order.
    pub nodes: Vec<DepNode>,
    /// Parsed metadata of the root (input) binary.
    pub root: ElfInfo,
    /// Names of libraries that could not be resolved.
    pub missing: Vec<String>,
    /// Non-fatal warnings accumulated during resolution.
    pub warnings: Vec<String>,
}

/// Options controlling resolution behavior.
pub struct Options {
    /// Include transitive (recursive) dependencies, not just direct ones.
    pub transitive: bool,
    /// Honor `LD_LIBRARY_PATH` from the environment (emitted as a warning).
    pub use_ld_library_path: bool,
    /// Consult `/etc/ld.so.cache` during resolution.
    pub use_ld_so_cache: bool,
    /// Extra search directories injected by the user (`--search-dir`).
    pub extra_paths: Vec<PathBuf>,
    /// Size and count limits applied during ELF parsing
    pub limits: Limits,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            transitive: true,
            use_ld_library_path: true,
            use_ld_so_cache: true,
            extra_paths: Vec::new(),
            limits: Limits::default(),
        }
    }
}

// --- Public API ---------------------------------------------------------------

/// Analyse all dependencies of `binary_path`.
pub fn analyse(binary_path: &Path, opts: &Options) -> Result<Analysis> {
    let root = parse_elf(binary_path, &opts.limits).with_context(|| {
        format!("failed to parse '{}'", binary_path.display())
    })?;

    if root.is_static {
        return Ok(Analysis {
            nodes:    Vec::new(),
            root,
            missing:  Vec::new(),
            warnings: vec![
                "Binary is statically linked => no shared library dependencies.".into(),
            ],
        });
    }

    let mut warnings = Vec::<String>::new();

    // Build LD_LIBRARY_PATH list once (same for every lookup).
    let ld_lib_path: Vec<PathBuf> = if opts.use_ld_library_path {
        match std::env::var("LD_LIBRARY_PATH") {
            Ok(v) if !v.is_empty() => {
                warnings.push(format!(
                    "LD_LIBRARY_PATH is set ({v}); results may differ on other systems"
                ));
                v.split(':')
                    .filter(|s| !s.is_empty())
                    .map(PathBuf::from)
                    .collect()
            },
            _ => Vec::new(),
        }
    } else {
        Vec::new()
    };

    // Parse /etc/ld.so.cache once. Consulted for every lookup.
    let ld_cache: HashMap<String, PathBuf> = if opts.use_ld_so_cache {
        parse_ld_so_cache().unwrap_or_default()
    } else {
        HashMap::new()
    };

    // BFS over the dependency graph.
    // Queue items: (soname, parent_rpath, parent_runpath, depth)
    type QueueItem = (String, Vec<PathBuf>, Vec<PathBuf>, usize);
    let mut queue: VecDeque<QueueItem> = VecDeque::new();
    let mut visited: HashSet<String> = HashSet::new();
    let mut nodes: Vec<DepNode> = Vec::new();
    let mut missing: Vec<String> = Vec::new();

    // The dynamic linker (PT_INTERP) is always the first dependency we emit,
    // even though it is not listed in DT_NEEDED.
    if let Some(ref interp) = root.interpreter {
        let name = interp.to_string_lossy().into_owned();
        let resolved = resolve_interp(interp);
        if matches!(resolved, Resolution::NotFound) {
            missing.push(name.clone());
        }
        let info = if let Resolution::Found(ref p) = resolved {
            parse_elf(p, &opts.limits).ok()
        } else {
            None
        };
        nodes.push(DepNode {
            name: name.clone(),
            resolution: resolved,
            info,
            depth: 0,
        });
        visited.insert(name);
    }

    // Seed with the root binary's direct DT_NEEDED entries.
    let root_rpath: Vec<PathBuf> =
        root.rpath.iter().map(PathBuf::from).collect();
    let root_runpath: Vec<PathBuf> =
        root.runpath.iter().map(PathBuf::from).collect();
    for dep in &root.needed {
        if !visited.contains(dep) {
            queue.push_back((
                dep.clone(),
                root_rpath.clone(),
                root_runpath.clone(),
                0,
            ));
        }
    }

    while let Some((name, parent_rpath, parent_runpath, depth)) =
        queue.pop_front()
    {
        if visited.contains(&name) {
            continue;
        }
        visited.insert(name.clone());

        let search = search_dirs(
            &parent_rpath,
            &ld_lib_path,
            &parent_runpath,
            &opts.extra_paths,
        );
        let resolution = resolve_library(&name, &search, &ld_cache);

        if matches!(resolution, Resolution::NotFound) {
            missing.push(name.clone());
        }

        let info: Option<ElfInfo> = match &resolution {
            Resolution::Found(p) => match parse_elf(p, &opts.limits) {
                Ok(i) => Some(i),
                Err(e) => {
                    warnings.push(format!(
                        "warning: cannot parse '{}': {e}",
                        p.display()
                    ));
                    None
                },
            },
            Resolution::NotFound => None,
        };

        // Enqueue this library's own dependencies for transitive resolution.
        if opts.transitive {
            if let Some(ref lib_info) = info {
                let lib_rpath: Vec<PathBuf> =
                    lib_info.rpath.iter().map(PathBuf::from).collect();
                let lib_runpath: Vec<PathBuf> =
                    lib_info.runpath.iter().map(PathBuf::from).collect();
                for sub in &lib_info.needed {
                    if !visited.contains(sub) {
                        queue.push_back((
                            sub.clone(),
                            lib_rpath.clone(),
                            lib_runpath.clone(),
                            // saturating_add prevents overflow in a
                            // pathologically deep (but non-cyclic) graph.
                            depth.saturating_add(1),
                        ));
                    }
                }
            }
        }

        nodes.push(DepNode {
            name,
            resolution,
            info,
            depth,
        });
    }

    Ok(Analysis {
        nodes,
        root,
        missing,
        warnings,
    })
}

// --- Search order -------------------------------------------------------------

/// Build the ordered search directory list for one library lookup
///
/// Follows ld.so(8):
///   1. DT_RPATH of the requesting ELF (deprecated)
///   2. LD_LIBRARY_PATH
///   3. DT_RUNPATH of the requesting ELF
///   4. Extra paths supplied by the user
///   5. Hard-coded default system paths
fn search_dirs(
    rpath: &[PathBuf],
    ld_library_path: &[PathBuf],
    runpath: &[PathBuf],
    extra: &[PathBuf],
) -> Vec<PathBuf> {
    const DEFAULTS: &[&str] = &[
        "/lib",
        "/lib64",
        "/usr/lib",
        "/usr/lib64",
        "/usr/local/lib",
        "/usr/local/lib64",
        // Debian/Ubuntu multiarch paths
        "/lib/x86_64-linux-gnu",
        "/usr/lib/x86_64-linux-gnu",
        "/lib/aarch64-linux-gnu",
        "/usr/lib/aarch64-linux-gnu",
        "/lib/arm-linux-gnueabihf",
        "/usr/lib/arm-linux-gnueabihf",
        "/lib/riscv64-linux-gnu",
        "/usr/lib/riscv64-linux-gnu",
    ];

    let mut dirs = Vec::with_capacity(
        rpath.len()
            + ld_library_path.len()
            + runpath.len()
            + extra.len()
            + DEFAULTS.len(),
    );
    dirs.extend_from_slice(rpath);
    dirs.extend_from_slice(ld_library_path);
    dirs.extend_from_slice(runpath);
    dirs.extend_from_slice(extra);
    dirs.extend(DEFAULTS.iter().map(PathBuf::from));
    dirs
}

// --- Library resolution -------------------------------------------------------

/// Resolve PT_INTERP: it is an absolute path; we just check existence
fn resolve_interp(interp: &Path) -> Resolution {
    if interp.exists() {
        Resolution::Found(
            fs::canonicalize(interp).unwrap_or_else(|_| interp.to_path_buf()),
        )
    } else {
        Resolution::NotFound
    }
}

/// Resolve a DT_NEEDED soname to an absolute path
fn resolve_library(
    name: &str,
    search: &[PathBuf],
    cache: &HashMap<String, PathBuf>,
) -> Resolution {
    // Absolute path (rare but valid).
    if name.starts_with('/') {
        let p = Path::new(name);
        return if p.exists() {
            Resolution::Found(
                fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf()),
            )
        } else {
            Resolution::NotFound
        };
    }

    // Search explicit directories
    for dir in search {
        // Exact match first => cheap
        let candidate = dir.join(name);
        if candidate.exists() {
            return Resolution::Found(
                fs::canonicalize(&candidate).unwrap_or(candidate),
            );
        }
        // Fuzzy soname match: e.g. `libm.so.6` vs `libm.so.6.2.1`.
        // Only try this if the exact match failed to keep directory scans
        // proportional to the number of found libraries, not the number of
        // files in every searched directory.
        if let Some(p) = soname_glob(dir, name) {
            return Resolution::Found(p);
        }
    }

    // Fall back to /etc/ld.so.cache.
    if let Some(cached) = cache.get(name) {
        if cached.exists() {
            return Resolution::Found(
                fs::canonicalize(cached).unwrap_or_else(|_| cached.clone()),
            );
        }
    }

    Resolution::NotFound
}

/// Look for a file in `dir` whose name starts with `name` (but not the reverse).
///
/// This handles the common case where the filesystem has `libfoo.so.6.2` but
/// the DT_NEEDED entry says `libfoo.so.6`.
///
/// The previous implementation also checked `name.starts_with(fname)`, which
/// would cause a short filename like `libc.so` on disk to match a DT_NEEDED
/// entry of `libc.so.6.completely.wrong`. Only the forward direction is correct:
/// the on-disk name is a versioned extension of the soname, not the other way.
fn soname_glob(dir: &Path, name: &str) -> Option<PathBuf> {
    let entries = fs::read_dir(dir).ok()?;
    for entry in entries.flatten() {
        let fname = entry.file_name();
        let fname = fname.to_string_lossy();
        // Only match if the filename on disk starts with the requested soname.
        if fname.starts_with(name) {
            let p = entry.path();
            if p.is_file() || p.is_symlink() {
                return Some(fs::canonicalize(&p).unwrap_or(p));
            }
        }
    }
    None
}

// --- /etc/ld.so.cache parser --------------------------------------------------
//
// Format: "glibc-ld.so.cache1.1" (new format, glibc >= 2.2)
//
//   Offset  Size  Field
//   0       20    magic = b"glibc-ld.so.cache1.1"
//   20       4    nlibs  (u32 LE) => number of entries
//   24       4    len_strings (u32 LE) => size of string table
//   28      20    reserved / flags
//   48    24*N    entry array:
//                   [0..4]   flags    u32
//                   [4..8]   key_off  u32 => offset into string table
//                   [8..12]  val_off  u32 => offset into string table
//                   [12..16] os_ver   u32
//                   [16..24] hwcap    u64
//   48+24*N  ...   string table (null-terminated C strings).

const CACHE_MAGIC: &[u8] = b"glibc-ld.so.cache1.1";
const CACHE_HDR: usize = 48;
const CACHE_ENTRY: usize = 24;

fn parse_ld_so_cache() -> Option<HashMap<String, PathBuf>> {
    let data = fs::read("/etc/ld.so.cache").ok()?;
    if !data.starts_with(CACHE_MAGIC) {
        return None;
    }

    let nlibs = u32_le(&data, 20)? as usize;
    let entries_end = CACHE_HDR.checked_add(nlibs.checked_mul(CACHE_ENTRY)?)?;
    if data.len() < entries_end {
        return None;
    }

    let strtab = &data[entries_end..];
    let mut map = HashMap::with_capacity(nlibs);

    for i in 0..nlibs {
        let base = CACHE_HDR + i * CACHE_ENTRY;
        let key_off = u32_le(&data, base + 4)? as usize;
        let val_off = u32_le(&data, base + 8)? as usize;
        if let (Some(k), Some(v)) =
            (cstr_raw(strtab, key_off), cstr_raw(strtab, val_off))
        {
            map.insert(k, PathBuf::from(v));
        }
    }
    Some(map)
}

// --- Low-level helpers --------------------------------------------------------

fn u32_le(data: &[u8], off: usize) -> Option<u32> {
    let b: [u8; 4] = data.get(off..off + 4)?.try_into().ok()?;
    Some(u32::from_le_bytes(b))
}

fn cstr_raw(data: &[u8], offset: usize) -> Option<String> {
    let slice = data.get(offset..)?;
    let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    if end == 0 {
        return None;
    }
    String::from_utf8(slice[..end].to_vec()).ok()
}
