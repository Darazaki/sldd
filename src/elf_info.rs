//! Static ELF metadata extraction.
//!
//! Parses ELF files using direct byte-level reads. This module **never**:
//!   - calls `execve`, `fork`, `dlopen`, or any variant thereof
//!   - sets `LD_TRACE_LOADED_OBJECTS` or any other loader environment variable
//!   - maps memory with `PROT_EXEC`
//!
//! All input is validated through checked slice indexing; a malformed or
//! adversarial ELF cannot trigger undefined behavior or a panic.
//!
//! Supported: ELF32 / ELF64, little-endian and big-endian, all `EM_*` arches.

use std::mem::size_of;
use std::fs::File;
use std::io::{BufReader, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use num_traits::{ConstZero, FromBytes};
use object::elf;

// --- Limits ------------------------------------------------------------------
//
// All limits are generous multiples of what any real binary contains, but
// finite, so a malicious ELF cannot trigger unbounded heap allocation.
// Hitting any of these limits is an error, silently truncating would hide
// malicious information and is therefore itself a vulnerability.
//
// The defaults below are used when the user does not specify `--limit-*` flags.

/// Default maximum size of a `PT_INTERP` segment (4 KiB).
/// Real interpreter paths are under 50 bytes; 4 KiB is a safe ceiling.
pub const DEFAULT_MAX_INTERP_SIZE: usize = 4 * 1024;

/// Default maximum size of a `PT_DYNAMIC` segment (1 MiB).
/// The largest real `.dynamic` sections (e.g. Chromium) are a few KB.
/// 1 MiB leaves room for pathological-but-legitimate cases.
pub const DEFAULT_MAX_DYNAMIC_SIZE: usize = 1 * 1024 * 1024;

/// Default maximum size of a dynamic string table (`DT_STRSZ`) (32 MiB).
/// Real string tables are under 1 MiB; 32 MiB is a safe ceiling.
pub const DEFAULT_MAX_STRTAB_SIZE: usize = 32 * 1024 * 1024;

/// Default maximum number of `DT_NEEDED` entries (1024).
/// Real binaries have fewer than 50. 1024 prevents amplification attacks in
/// the resolver (`soname_glob` directory scans multiply by this count).
pub const DEFAULT_MAX_NEEDED: usize = 1024;

/// Default maximum size of the section header table (8 MiB).
/// `e_shnum` is a `u16` so the absolute ceiling is 65535 * 64 = ~4 MiB;
/// we set 8 MiB to leave headroom.
pub const DEFAULT_MAX_SHDRS_SIZE: usize = 8 * 1024 * 1024;

/// Size limits applied during ELF parsing.
///
/// Construct with `Limits::default()` to get the built-in safe defaults,
/// or build from CLI flags to honour user overrides.
/// Every limit that is exceeded causes a hard error (exit code 3) rather
/// than silent truncation, since truncation could hide malicious information.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Maximum allowed size of a `PT_INTERP` segment in bytes
    pub max_interp_size:   usize,
    /// Maximum allowed size of a `PT_DYNAMIC` segment in bytes
    pub max_dynamic_size:  usize,
    /// Maximum allowed size of the dynamic string table in bytes
    pub max_strtab_size:   usize,
    /// Maximum allowed number of `DT_NEEDED` entries
    pub max_needed:        usize,
    /// Maximum allowed size of the section header table in bytes
    pub max_shdrs_size:    usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_interp_size:  DEFAULT_MAX_INTERP_SIZE,
            max_dynamic_size: DEFAULT_MAX_DYNAMIC_SIZE,
            max_strtab_size:  DEFAULT_MAX_STRTAB_SIZE,
            max_needed:       DEFAULT_MAX_NEEDED,
            max_shdrs_size:   DEFAULT_MAX_SHDRS_SIZE,
        }
    }
}

// --- Error types -------------------------------------------------------------

/// Marker type attached to any error that originates from a size-limit check.
///
/// `main` inspects the error chain for this type to select exit code 3 instead
/// of exit code 2, so callers can distinguish "file is malformed / unreadable"
/// from "file exceeded a safety limit and output would be incomplete".
#[derive(Debug)]
pub struct LimitExceeded;

impl std::fmt::Display for LimitExceeded {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "size limit exceeded")
    }
}

impl std::error::Error for LimitExceeded {}

/// Produce a limit-exceeded error with a descriptive message and the
/// `LimitExceeded` marker in the chain so `main` can detect it
///
/// We place `LimitExceeded` as the *source* (innermost error) and the human
/// message as the context wrapping it. This ensures `error.chain()` yields
/// a `&dyn Error` whose concrete type is `LimitExceeded`, which lets `main`
/// call `.is::<LimitExceeded>()` successfully to select exit code 3.
macro_rules! bail_limit {
    ($($arg:tt)*) => {
        return Err(anyhow::Error::new(LimitExceeded).context(format!($($arg)*)))
    };
}

// --- Public types ------------------------------------------------------------

/// All dependency-relevant metadata extracted from one ELF binary
#[derive(Debug, Clone)]
pub struct ElfInfo {
    /// Canonical path of the file we parsed
    #[allow(unused)] // Used for debugging
    pub path: PathBuf,
    /// `DT_NEEDED` entries in declaration order (e.g. `"libm.so.6"`)
    pub needed: Vec<String>,
    /// `DT_RPATH` search paths (colon-split, deprecated but still seen)
    pub rpath: Vec<String>,
    /// `DT_RUNPATH` search paths (colon-split, supersedes `DT_RPATH`)
    pub runpath: Vec<String>,
    /// `PT_INTERP` path (i.e. the dynamic linker/loader)
    pub interpreter: Option<PathBuf>,
    /// Human-readable architecture string, e.g. `"x86-64"`
    pub machine: String,
    /// `true` for ELF64 files
    pub is_64bit: bool,
    /// `true` when there is no `PT_INTERP` and no `DT_NEEDED` entries
    pub is_static: bool,
}

// --- Public API --------------------------------------------------------------

/// Parse ELF metadata from `path` without executing or loading the file
///
/// The file is opened read-only and accessed via targeted seeks. Only the bytes
/// structurally required are read into memory:
///
///   1. 64-byte ELF header (identity + `e_phoff` / `e_phnum` / `e_phentsize`)
///   2. Program header table (`e_phnum * e_phentsize` bytes; `u16` count, bounded)
///   3. `PT_INTERP` segment (capped at `limits.max_interp_size`)
///   4. `PT_DYNAMIC` segment (capped at `limits.max_dynamic_size`)
///   5. `.dynstr`. Tried first via section headers, then via `DT_STRTAB`
///      (both capped at `limits.max_strtab_size`)
///
/// Passing `/dev/urandom`, a pipe, or a multi-gigabyte file will never cause
/// unbounded allocation. Memory usage is proportional to the binary's
/// ELF structure, not its total size.
pub fn parse_elf(path: &Path, limits: &Limits) -> Result<ElfInfo> {
    let file = File::open(path)
        .with_context(|| format!("cannot open '{}'", path.display()))?;
    let mut r = BufReader::new(file);

    // Step 1: ELF header (64 bytes covers both ELF32 and ELF64).
    let mut hdr = [0u8; 64];
    r.read_exact(&mut hdr).with_context(|| {
        format!("'{}' is too short to be an ELF file", path.display())
    })?;

    if &hdr[0..4] != b"\x7fELF" {
        bail!("'{}' is not an ELF file", path.display());
    }

    let is_64bit = hdr[4] == 2; // EI_CLASS: 1 = 32-bit, 2 = 64-bit
    let is_le    = hdr[5] == 1; // EI_DATA:  1 = LE, 2 = BE
    let machine  = machine_name(&hdr);

    // Parse `phoff`/`phentsz`/`phnum` from the header bytes we already have
    let hr = Reader::new(&hdr, is_le);
    let (phoff, phentsz, phnum) = hr.ph_table(is_64bit);
    let (shoff, shentsz, shnum, shstrndx) = hr.sh_table(is_64bit);

    // Reject a zero `phentsz` since it would cause an infinite loop later
    // because every computed `base` would equal 0
    if phentsz == 0 && phnum > 0 {
        bail!("'{}' has invalid e_phentsize = 0", path.display());
    }

    // Step 2: Program header table.
    // `e_phnum` is a `u16`, so the table is at most 65535 * 56 = 3.6 MB
    let ph_table_size = (phnum as usize)
        .checked_mul(phentsz as usize)
        .context("program header table size overflow")?;

    let mut ph_data = vec![0u8; ph_table_size];
    r.seek(SeekFrom::Start(phoff)).with_context(|| {
        format!("cannot seek to program headers in '{}'", path.display())
    })?;
    r.read_exact(&mut ph_data).with_context(|| {
        format!("cannot read program headers from '{}'", path.display())
    })?;

    // Scan program headers to collect the file offsets/sizes we need
    let pr    = Reader::new(&ph_data, is_le);
    let entry = phentsz as usize;

    let mut interp_region: Option<(u64, usize)> = None; // (file_offset, size)
    let mut dyn_region:    Option<(u64, usize)> = None;
    let mut load_segs:     Vec<LoadSeg>         = Vec::new();

    for i in 0..phnum as usize {
        let base = i.checked_mul(entry).context("ph index overflow")?;
        if base + 4 > ph_data.len() {
            break;
        }
        match pr.u32(base) {
            elf::PT_INTERP  => interp_region = Some(pr.ph_off_filesz_u64(base, is_64bit)),
            elf::PT_DYNAMIC => dyn_region    = Some(pr.ph_off_filesz_u64(base, is_64bit)),
            elf::PT_LOAD    => load_segs.push(pr.load_seg(base, is_64bit)),
            _               => {},
        }
    }

    // Step 3: PT_INTERP
    let mut interpreter = None;
    if let Some((off, sz)) = interp_region {
        if sz > limits.max_interp_size {
            bail_limit!(
                "'{}' PT_INTERP segment exceeds size limit ({} > {})",
                path.display(), sz, limits.max_interp_size
            );
        }
        let mut buf = vec![0u8; sz];
        r.seek(SeekFrom::Start(off))
            .context("cannot seek to PT_INTERP")?;
        r.read_exact(&mut buf).context("cannot read PT_INTERP")?;
        let s = buf.split(|&b| b == 0).next().unwrap_or(&buf);
        if !s.is_empty() {
            interpreter = Some(PathBuf::from(String::from_utf8_lossy(s).as_ref()));
        }
    }

    // Step 4: PT_DYNAMIC
    let dyn_data: Option<Vec<u8>> = if let Some((off, sz)) = dyn_region {
        if sz > limits.max_dynamic_size {
            bail_limit!(
                "'{}' PT_DYNAMIC segment exceeds size limit ({} > {})",
                path.display(), sz, limits.max_dynamic_size
            );
        }
        let mut buf = vec![0u8; sz];
        r.seek(SeekFrom::Start(off))
            .context("cannot seek to PT_DYNAMIC")?;
        r.read_exact(&mut buf).context("cannot read PT_DYNAMIC")?;
        Some(buf)
    } else {
        None
    };

    // Step 5: `.dynstr` / dynamic string table.
    //
    // We try section headers first (fast path for non-stripped binaries),
    // then fall back to `DT_STRTAB`+`DT_STRSZ` for stripped ones. Both
    // paths are implemented with the same `Reader` / seek pattern. No
    // external crate is involved beyond the `elf::*` constants.
    //
    // Hitting a size limit in either path is a hard error, not a silent
    // truncation, because truncating would hide library names from output.
    let dynstr: Result<Option<Vec<u8>>> =
        try_dynstr_via_shdrs(&mut r, path, is_64bit, is_le, shoff, shentsz, shnum, shstrndx, limits);

    let dynstr: Option<Vec<u8>> = match dynstr {
        // Section headers present and `.dynstr` found. Use it
        Ok(Some(v)) => Some(v),
        // Section headers absent or stripped. Fall back to DT_STRTAB
        Ok(None) => {
            dynstr_via_dynamic(&mut r, path, &dyn_data, &load_segs, is_64bit, is_le, limits)?
        },
        // Section headers were present but something was oversized. Hard error
        Err(e) => return Err(e),
    };

    // Walk `DT_*` entries to collect `needed` / `rpath` / `runpath`
    let mut needed  = Vec::new();
    let mut rpath   = Vec::new();
    let mut runpath = Vec::new();

    if let (Some(ref dyn_slice), Some(ref st)) = (dyn_data, dynstr) {
        let entry_sz = if is_64bit { 16usize } else { 8usize };
        let dr  = Reader::new(dyn_slice, is_le);
        let mut cur = 0usize;

        while cur + entry_sz <= dyn_slice.len() {
            let tag = dr.word(cur, is_64bit);
            let val = dr.word(cur + if is_64bit { 8 } else { 4 }, is_64bit);
            cur += entry_sz;

            match tag as u32 {
                elf::DT_NEEDED => {
                    // Enforce the `DT_NEEDED` cap to prevent resolver amplification
                    if needed.len() >= limits.max_needed {
                        bail_limit!(
                            "'{}' has too many DT_NEEDED entries (max: {})",
                            path.display(), limits.max_needed
                        );
                    }
                    if let Some(s) = cstr(st, val as usize) {
                        needed.push(s);
                    }
                },
                elf::DT_RPATH => {
                    if let Some(s) = cstr(st, val as usize) {
                        rpath.extend(colon_split(&s));
                    }
                },
                elf::DT_RUNPATH => {
                    if let Some(s) = cstr(st, val as usize) {
                        runpath.extend(colon_split(&s));
                    }
                },
                elf::DT_NULL => break,
                _ => {},
            }
        }
    }

    let is_static = interpreter.is_none() && needed.is_empty();
    Ok(ElfInfo {
        path: path.to_path_buf(),
        needed,
        rpath,
        runpath,
        interpreter,
        machine,
        is_64bit,
        is_static,
    })
}

// --- Section-header `.dynstr` reader -----------------------------------------

/// Try to read `.dynstr` by walking the section header table.
///
/// Returns:
///   - `Ok(Some(bytes))` if section headers exist and `.dynstr` was found
///   - `Ok(None)` if section headers are absent (stripped binary) or there
///     is no `.dynstr` section (caller should fall back to `DT_STRTAB`)
///   - `Err(...)` if section headers were present but a size limit was exceeded
///
/// This replaces the previous `object`-crate path which required loading the
/// entire file. We read only the section header table (bounded by `u16` count)
/// and the `.shstrtab` and `.dynstr` sections individually.
fn try_dynstr_via_shdrs(
    r:        &mut BufReader<File>,
    path:     &Path,
    is_64:    bool,
    is_le:    bool,
    shoff:    u64,
    shentsz:  u16,
    shnum:    u16,
    shstrndx: u16,
    limits:   &Limits,
) -> Result<Option<Vec<u8>>> {
    // A zero `shoff` means no section headers (common in stripped binaries)
    if shoff == 0 || shnum == 0 || shentsz == 0 {
        return Ok(None);
    }

    // Section header entry size sanity check -- the spec mandates 40 (ELF32)
    // or 64 (ELF64) bytes; anything smaller means we cannot safely index fields
    let min_shentsz: u16 = if is_64 { 64 } else { 40 };
    if shentsz < min_shentsz {
        return Ok(None);
    }

    // Read the full section header table.
    // `e_shnum` is a `u16` so the absolute maximum is 65535 * 64 = 4 MiB,
    // well within `MAX_SHDRS_SIZE`
    let sh_table_size = (shnum as usize)
        .checked_mul(shentsz as usize)
        .context("section header table size overflow")?;
    if sh_table_size > limits.max_shdrs_size {
        bail_limit!(
            "'{}' section header table exceeds size limit ({} > {})",
            path.display(), sh_table_size, limits.max_shdrs_size
        );
    }

    let mut sh_data = vec![0u8; sh_table_size];
    r.seek(SeekFrom::Start(shoff)).with_context(|| {
        format!("cannot seek to section headers in '{}'", path.display())
    })?;
    // A seek failure here likely means the file is truncated / not a real ELF;
    // treat it as "no section headers" rather than a hard error
    if r.read_exact(&mut sh_data).is_err() {
        return Ok(None);
    }

    let sr      = Reader::new(&sh_data, is_le);
    let sh_ent  = shentsz as usize;

    // Read `.shstrtab` (the section name string table) so we can match names
    if shstrndx as usize >= shnum as usize {
        return Ok(None);
    }
    let shstr_base            = shstrndx as usize * sh_ent;
    let (shstr_off, shstr_sz) = sr.sh_off_size(shstr_base, is_64);
    if shstr_sz > limits.max_strtab_size {
        bail_limit!(
            "'{}' .shstrtab section exceeds size limit ({} > {})",
            path.display(), shstr_sz, limits.max_strtab_size
        );
    }
    let mut shstrtab = vec![0u8; shstr_sz];
    r.seek(SeekFrom::Start(shstr_off)).with_context(|| {
        format!("cannot seek to .shstrtab in '{}'", path.display())
    })?;
    if r.read_exact(&mut shstrtab).is_err() {
        return Ok(None);
    }

    // Walk section headers looking for a section whose name is ".dynstr"
    for i in 0..shnum as usize {
        let base             = i * sh_ent;
        let sh_name_off      = sr.u32(base) as usize; // sh_name is always u32
        let sh_type          = sr.u32(base + 4);

        // `SHT_STRTAB` = 3
        if sh_type != 3 {
            continue;
        }

        let name = cstr(&shstrtab, sh_name_off).unwrap_or_default();
        if name != ".dynstr" {
            continue;
        }

        let (dynstr_off, dynstr_sz) = sr.sh_off_size(base, is_64);
        if dynstr_sz > limits.max_strtab_size {
            bail_limit!(
                "'{}' .dynstr section exceeds size limit ({} > {})",
                path.display(), dynstr_sz, limits.max_strtab_size
            );
        }
        let mut buf = vec![0u8; dynstr_sz];
        r.seek(SeekFrom::Start(dynstr_off)).with_context(|| {
            format!("cannot seek to .dynstr in '{}'", path.display())
        })?;
        r.read_exact(&mut buf).with_context(|| {
            format!("cannot read .dynstr in '{}'", path.display())
        })?;
        return Ok(Some(buf));
    }

    // Section headers present but no `.dynstr` found
    Ok(None)
}

/// Locate `.dynstr` via `DT_STRTAB`+`DT_STRSZ` in the dynamic section.
///
/// Used when section headers are absent (stripped binaries). Translates the
/// virtual address in `DT_STRTAB` to a file offset via `PT_LOAD` segments,
/// then seeks and reads exactly `DT_STRSZ` bytes.
fn dynstr_via_dynamic(
    r:         &mut BufReader<File>,
    path:      &Path,
    dyn_data:  &Option<Vec<u8>>,
    load_segs: &[LoadSeg],
    is_64:     bool,
    is_le:     bool,
    limits:    &Limits,
) -> Result<Option<Vec<u8>>> {
    let dyn_slice = match dyn_data.as_deref() {
        Some(s) => s,
        None    => return Ok(None),
    };

    let dr       = Reader::new(dyn_slice, is_le);
    let entry_sz = if is_64 { 16usize } else { 8usize };
    let mut strtab_vaddr = 0u64;
    let mut strsz        = 0u64;
    let mut cur          = 0usize;

    while cur + entry_sz <= dyn_slice.len() {
        let tag = dr.word(cur, is_64);
        let val = dr.word(cur + if is_64 { 8 } else { 4 }, is_64);
        cur += entry_sz;
        match tag as u32 {
            elf::DT_STRTAB => strtab_vaddr = val,
            elf::DT_STRSZ  => strsz = val,
            elf::DT_NULL   => break,
            _              => {},
        }
    }

    if strtab_vaddr == 0 || strsz == 0 {
        return Ok(None);
    }

    let strsz_usize = usize::try_from(strsz).unwrap_or(usize::MAX);
    if strsz_usize > limits.max_strtab_size {
        bail_limit!(
            "'{}' DT_STRSZ exceeds size limit ({} > {})",
            path.display(), strsz, limits.max_strtab_size
        );
    }

    let file_off = match vaddr_to_file_offset(strtab_vaddr, load_segs) {
        Some(off) => off,
        None      => return Ok(None),
    };

    let mut buf = vec![0u8; strsz_usize];
    r.seek(SeekFrom::Start(file_off)).with_context(|| {
        format!("cannot seek to DT_STRTAB in '{}'", path.display())
    })?;
    r.read_exact(&mut buf).with_context(|| {
        format!("cannot read DT_STRTAB in '{}'", path.display())
    })?;
    Ok(Some(buf))
}

/// Translate an ELF virtual address to a file offset via the `PT_LOAD` table
fn vaddr_to_file_offset(vaddr: u64, loads: &[LoadSeg]) -> Option<u64> {
    for seg in loads {
        if vaddr >= seg.vaddr && vaddr < seg.vaddr.saturating_add(seg.filesz) {
            // Use `checked_add` to guard against a malicious `foff + delta` overflow
            return seg.foff.checked_add(vaddr - seg.vaddr);
        }
    }
    None
}

// --- Byte reader and supporting types ----------------------------------------

struct LoadSeg {
    vaddr:  u64,
    filesz: u64,
    foff:   u64,
}

struct Reader<'a> {
    data:  &'a [u8],
    is_le: bool,
}

impl<'a> Reader<'a> {
    fn new(data: &'a [u8], is_le: bool) -> Self {
        Self { data, is_le }
    }

    /// Read a generic integer type at `offset` using the correct endianness
    fn generic_num<T>(&self, offset: usize) -> T
    where
        T: FromBytes + ConstZero,
        T::Bytes: for<'tmp> TryFrom<&'tmp [u8]>,
    {
        let Some(b) = self.data.get(offset..offset + size_of::<T>()) else {
            return T::ZERO;
        };
        // The slice has exactly `size_of::<T>()` bytes so this cannot fail
        let Some(b): Option<T::Bytes> = b.try_into().ok() else {
            unreachable!("slice length matches size_of::<T>()");
        };
        if self.is_le { T::from_le_bytes(&b) } else { T::from_be_bytes(&b) }
    }

    #[inline] fn u16(&self, offset: usize) -> u16 { self.generic_num(offset) }
    #[inline] fn u32(&self, offset: usize) -> u32 { self.generic_num(offset) }
    #[inline] fn u64(&self, offset: usize) -> u64 { self.generic_num(offset) }

    #[inline]
    fn word(&self, offset: usize, is_64: bool) -> u64 {
        if is_64 { self.u64(offset) } else { self.u32(offset) as u64 }
    }

    /// Return `(e_phoff, e_phentsize, e_phnum)`
    fn ph_table(&self, is_64: bool) -> (u64, u16, u16) {
        if is_64 {
            (self.u64(32), self.u16(54), self.u16(56))
        } else {
            (self.u32(28) as u64, self.u16(42), self.u16(44))
        }
    }

    /// Return `(e_shoff, e_shentsize, e_shnum, e_shstrndx)`
    fn sh_table(&self, is_64: bool) -> (u64, u16, u16, u16) {
        if is_64 {
            (self.u64(40), self.u16(58), self.u16(60), self.u16(62))
        } else {
            (self.u32(32) as u64, self.u16(46), self.u16(48), self.u16(50))
        }
    }

    /// Return `(p_offset as u64, p_filesz as usize)` for the program header at `ph`
    ///
    /// `p_filesz` is cast via `try_from` so that on 32-bit hosts a 64-bit ELF
    /// with a huge `p_filesz` does not silently truncate to zero. Values that do
    /// not fit in `usize` are clamped to `usize::MAX`; the caller's size check
    /// (`MAX_INTERP_SIZE` / `MAX_DYNAMIC_SIZE`) then rejects them with an error.
    fn ph_off_filesz_u64(&self, ph: usize, is_64: bool) -> (u64, usize) {
        if is_64 {
            let off    = self.u64(ph + 8);
            let filesz = self.u64(ph + 32);
            (off, usize::try_from(filesz).unwrap_or(usize::MAX))
        } else {
            (self.u32(ph + 4) as u64, self.u32(ph + 16) as usize)
        }
    }

    /// Return `(sh_offset as u64, sh_size as usize)` for the section header at `sh`
    ///
    /// Same overflow handling as `ph_off_filesz_u64`.
    fn sh_off_size(&self, sh: usize, is_64: bool) -> (u64, usize) {
        if is_64 {
            let off  = self.u64(sh + 24);
            let size = self.u64(sh + 32);
            (off, usize::try_from(size).unwrap_or(usize::MAX))
        } else {
            (self.u32(sh + 16) as u64, self.u32(sh + 20) as usize)
        }
    }

    /// Return a `LoadSeg` from the program header at `ph`
    fn load_seg(&self, ph: usize, is_64: bool) -> LoadSeg {
        if is_64 {
            LoadSeg {
                vaddr:  self.u64(ph + 16),
                filesz: self.u64(ph + 32),
                foff:   self.u64(ph + 8),
            }
        } else {
            LoadSeg {
                vaddr:  self.u32(ph + 8)  as u64,
                filesz: self.u32(ph + 16) as u64,
                foff:   self.u32(ph + 4)  as u64,
            }
        }
    }
}

// --- Helpers -----------------------------------------------------------------

/// Read a null-terminated C string from `data` at `offset`
fn cstr(data: &[u8], offset: usize) -> Option<String> {
    let slice = data.get(offset..)?;
    let end   = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    if end == 0 {
        return None;
    }
    String::from_utf8(slice[..end].to_vec()).ok()
}

/// Split a colon-separated path string, discarding empty components
fn colon_split(s: &str) -> impl Iterator<Item = String> + '_ {
    s.split(':')
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .map(str::to_owned)
}

/// Return a human-readable name for `e_machine`
fn machine_name(data: &[u8]) -> String {
    if data.len() < 20 {
        return "unknown".into();
    }
    let is_le = data[5] == 1;
    let b: [u8; 2] = data[18..20].try_into().unwrap_or([0; 2]);
    let em = if is_le { u16::from_le_bytes(b) } else { u16::from_be_bytes(b) };
    match em {
        elf::EM_386       => "x86 (32-bit)",
        elf::EM_X86_64    => "x86-64",
        elf::EM_ARM       => "ARM (32-bit)",
        elf::EM_AARCH64   => "AArch64",
        elf::EM_RISCV     => "RISC-V",
        elf::EM_MIPS      => "MIPS",
        elf::EM_PPC       => "PowerPC (32-bit)",
        elf::EM_PPC64     => "PowerPC 64-bit",
        elf::EM_S390      => "IBM S/390",
        elf::EM_LOONGARCH => "LoongArch",
        other             => return format!("unknown (0x{other:04x})"),
    }
    .to_string()
}
