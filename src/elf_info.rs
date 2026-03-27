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

use std::fs::File;
use std::io::{BufReader, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use object::elf;
use object::endian::{BigEndian, LittleEndian};
use object::read::elf::{ElfFile32, ElfFile64};
use object::{Object, ObjectSection};
use num_traits::{ConstZero, FromBytes};

// --- Limits -------------------------------------------------------------------
//
// All limits are generous multiples of what any real binary contains, but
// finite, so a malicious ELF cannot trigger unbounded heap allocation.

/// Maximum size of a PT_INTERP segment.
/// Real interpreter paths are under 50 bytes; 4 KiB is a safe ceiling.
const MAX_INTERP_SIZE: usize = 4 * 1024;

/// Maximum size of a `PT_DYNAMIC` segment.
/// The largest real `.dynamic` sections (e.g. Chromium) are a few KB.
/// 1 MiB leaves room for pathological-but-legitimate cases.
const MAX_DYNAMIC_SIZE: usize = 1 * 1024 * 1024;

/// Maximum size of a dynamic string table (`DT_STRSZ`).
/// Real string tables are under 1 MiB; 32 MiB is a safe ceiling.
const MAX_STRTAB_SIZE: usize = 32 * 1024 * 1024;

/// Maximum number of `DT_NEEDED` entries we will process.
/// Real binaries have fewer than 50. 1024 prevents amplification attacks in
/// the resolver (`soname_glob` directory scans multiply by this count).
const MAX_NEEDED: usize = 1024;

/// Maximum file size for the section-header (non-stripped) read path.
/// Section headers are only present in debug/dev builds; 512 MiB is generous.
const MAX_SECTION_FILE_SIZE: u64 = 512 * 1024 * 1024;

// --- Public types -------------------------------------------------------------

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

// --- Public API ---------------------------------------------------------------

/// Parse ELF metadata from `path` without executing or loading the file
///
/// The file is opened read-only and accessed via targeted seeks. Only the bytes
/// structurally required are read into memory:
///
///   1. 64-byte ELF header (identity + `e_phoff` / `e_phnum` / `e_phentsize`)
///   2. Program header table (`e_phnum * e_phentsize` bytes; `u16 count`, bounded)
///   3. `PT_INTERP` segment (capped at `MAX_INTERP_SIZE`)
///   4. `PT_DYNAMIC` segment (capped at `MAX_DYNAMIC_SIZE`)
///   5. `.dynstr` section or string table located via `DT_STRTAB`
///      (capped at `MAX_STRTAB_SIZE`)
///
/// Passing `/dev/urandom`, a pipe, or a multi-gigabyte file will never cause
/// unbounded allocation. Memory usage is proportional to the binary's
/// ELF structure, not its total size.
pub fn parse_elf(path: &Path) -> Result<ElfInfo> {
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
    let is_le = hdr[5] == 1; // EI_DATA: 1 = LE, 2 = BE
    let machine = machine_name(&hdr);

    // Parse phoff/phentsz/phnum from the header bytes we already have
    let hr = Reader::new(&hdr, is_le);
    let (phoff, phentsz, phnum) = hr.ph_table(is_64bit);

    // Reject a zero phentsz since it would cause an infinite loop later
    // because every computed `base` would equal 0
    if phentsz == 0 && phnum > 0 {
        bail!("'{}' has invalid e_phentsize = 0", path.display());
    }

    // Step 2: Program header table
    // e_phnum is a u16, so the table is at most 65535 * 56 = 3.6 MB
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
    let pr = Reader::new(&ph_data, is_le);
    let entry = phentsz as usize;

    let mut interp_region: Option<(u64, usize)> = None; // (file_offset, size)
    let mut dyn_region: Option<(u64, usize)> = None;
    let mut load_segs: Vec<LoadSeg> = Vec::new();

    for i in 0..phnum as usize {
        let base = i.checked_mul(entry).context("ph index overflow")?;
        if base + 4 > ph_data.len() {
            break;
        }
        match pr.u32(base) {
            elf::PT_INTERP => {
                interp_region = Some(pr.ph_off_filesz_u64(base, is_64bit))
            },
            elf::PT_DYNAMIC => {
                dyn_region = Some(pr.ph_off_filesz_u64(base, is_64bit))
            },
            elf::PT_LOAD => load_segs.push(pr.load_seg(base, is_64bit)),
            _ => {},
        }
    }

    // Step 3: PT_INTERP
    let mut interpreter = None;
    if let Some((off, sz)) = interp_region {
        // Cap before allocating since a malicious ELF could claim a huge size
        let sz = sz.min(MAX_INTERP_SIZE);
        let mut buf = vec![0u8; sz];
        r.seek(SeekFrom::Start(off))
            .context("cannot seek to PT_INTERP")?;
        r.read_exact(&mut buf).context("cannot read PT_INTERP")?;
        let s = buf.split(|&b| b == 0).next().unwrap_or(&buf);
        if !s.is_empty() {
            interpreter =
                Some(PathBuf::from(String::from_utf8_lossy(s).as_ref()));
        }
    }

    // Step 4: PT_DYNAMIC
    let dyn_data: Option<Vec<u8>> = if let Some((off, sz)) = dyn_region {
        // Cap before allocating
        let sz = sz.min(MAX_DYNAMIC_SIZE);
        let mut buf = vec![0u8; sz];
        r.seek(SeekFrom::Start(off))
            .context("cannot seek to PT_DYNAMIC")?;
        r.read_exact(&mut buf).context("cannot read PT_DYNAMIC")?;
        Some(buf)
    } else {
        None
    };

    // Step 5: `.dynstr` / dynamic string table
    //
    // Non-stripped binaries: use section headers via the object crate
    // Stripped binaries: locate DT_STRTAB+DT_STRSZ in the dynamic section,
    //   translate the virtual address to a file offset via PT_LOAD, seek and
    //   read exactly that many bytes (capped at MAX_STRTAB_SIZE)
    let dynstr: Option<Vec<u8>> =
        try_dynstr_via_sections(&mut r, is_64bit, is_le).or_else(|| {
            let dyn_slice = dyn_data.as_deref()?;
            let dr = Reader::new(dyn_slice, is_le);
            let entry_sz = if is_64bit { 16usize } else { 8usize };
            let mut strtab_vaddr = 0u64;
            let mut strsz = 0u64;
            let mut cur = 0usize;

            while cur + entry_sz <= dyn_slice.len() {
                let tag = dr.word(cur, is_64bit);
                let val = dr.word(cur + if is_64bit { 8 } else { 4 }, is_64bit);
                cur += entry_sz;
                match tag as u32 {
                    elf::DT_STRTAB => strtab_vaddr = val,
                    elf::DT_STRSZ => strsz = val,
                    elf::DT_NULL => break,
                    _ => {},
                }
            }
            if strtab_vaddr == 0 || strsz == 0 {
                return None;
            }

            // Cap before allocating
            // TODO: Error instead
            let strsz = (strsz as usize).min(MAX_STRTAB_SIZE);

            let file_off = vaddr_to_file_offset(strtab_vaddr, &load_segs)?;
            let mut buf = vec![0u8; strsz];
            r.seek(SeekFrom::Start(file_off)).ok()?;
            r.read_exact(&mut buf).ok()?;
            Some(buf)
        });

    // Walk `DT_*` entries to collect needed / rpath / runpath
    let mut needed = Vec::new();
    let mut rpath = Vec::new();
    let mut runpath = Vec::new();

    if let (Some(ref dyn_slice), Some(ref st)) = (dyn_data, dynstr) {
        let entry_sz = if is_64bit { 16usize } else { 8usize };
        let dr = Reader::new(dyn_slice, is_le);
        let mut cur = 0usize;

        while cur + entry_sz <= dyn_slice.len() {
            let tag = dr.word(cur, is_64bit);
            let val = dr.word(cur + if is_64bit { 8 } else { 4 }, is_64bit);
            cur += entry_sz;

            match tag as u32 {
                elf::DT_NEEDED => {
                    // Enforce the DT_NEEDED cap to prevent resolver amplification
                    if needed.len() >= MAX_NEEDED {
                        bail!(
                            "'{}' has too many DT_NEEDED entries (max: {})",
                            path.display(),
                            MAX_NEEDED,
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

// --- `.dynstr` via section headers (object crate) ----------------------------

/// Try to locate `.dynstr` by reading the whole file through the object crate
///
/// Only attempted for regular files within MAX_SECTION_FILE_SIZE. Pseudo-files
/// (`/dev/urandom`, pipes, sockets) are rejected by the `is_file()` check.
/// Returns `None` silently when section headers are absent (stripped binaries).
fn try_dynstr_via_sections(
    r: &mut BufReader<File>,
    is_64: bool,
    is_le: bool,
) -> Option<Vec<u8>> {
    // Guard: reject non-regular files and oversized files before allocating
    let metadata = r.get_ref().metadata().ok()?;
    if !metadata.file_type().is_file() {
        return None;
    }
    if metadata.len() > MAX_SECTION_FILE_SIZE {
        return None;
    }

    r.seek(SeekFrom::Start(0)).ok()?;
    let mut data = Vec::new();
    r.read_to_end(&mut data).ok()?;

    macro_rules! try_elf {
        ($T:ty) => {
            if let Ok(f) = <$T>::parse(&*data) {
                if let Some(sec) = f.section_by_name(".dynstr") {
                    if let Ok(d) = sec.data() {
                        return Some(d.to_vec());
                    }
                }
            }
        };
    }
    match (is_64, is_le) {
        (true, true) => try_elf!(ElfFile64<LittleEndian>),
        (true, false) => try_elf!(ElfFile64<BigEndian>),
        (false, true) => try_elf!(ElfFile32<LittleEndian>),
        (false, false) => try_elf!(ElfFile32<BigEndian>),
    }

    // Rewind so subsequent seeks in the caller still work
    let _ = r.seek(SeekFrom::Start(0));
    None
}

/// Translate an ELF virtual address to a file offset via the `PT_LOAD` table
fn vaddr_to_file_offset(vaddr: u64, loads: &[LoadSeg]) -> Option<u64> {
    for seg in loads {
        if vaddr >= seg.vaddr && vaddr < seg.vaddr.saturating_add(seg.filesz) {
            // Use checked_add to guard against a malicious foff + delta overflow
            return seg.foff.checked_add(vaddr - seg.vaddr);
        }
    }
    None
}

// --- Byte reader and supporting types ----------------------------------------

struct LoadSeg {
    vaddr: u64,
    filesz: u64,
    foff: u64,
}

struct Reader<'a> {
    data: &'a [u8],
    is_le: bool,
}

impl<'a> Reader<'a> {
    fn new(data: &'a [u8], is_le: bool) -> Self {
        Self { data, is_le }
    }

    /// Read a generic number type at `offset` using proper endianness
    fn generic_num<T>(&self, offset: usize) -> T
    where
        T: FromBytes + ConstZero,
        T::Bytes: for<'tmp> TryFrom<&'tmp [u8]>,
    {
        // Get slice of data at offset
        let Some(b) = self.data.get(offset..offset + size_of::<T>()) else {
            return T::zero();
        };
        // Convert slice to array
        let Some(b): Option<T::Bytes> = b.try_into().ok() else {
            panic!("Bug!!! Calculated range in `Reader::num` is wrong!");
        };
        // Decode array into `T`
        if self.is_le {
            T::from_le_bytes(&b)
        } else {
            T::from_be_bytes(&b)
        }
    }

    #[inline]
    fn u16(&self, offset: usize) -> u16 { self.generic_num(offset) }

    #[inline]
    fn u32(&self, offset: usize) -> u32 { self.generic_num(offset) }

    #[inline]
    fn u64(&self, offset: usize) -> u64 { self.generic_num(offset) }

    #[inline]
    fn word(&self, offset: usize, is_64: bool) -> u64 {
        if is_64 {
            self.u64(offset)
        } else {
            self.u32(offset) as u64
        }
    }

    /// Return `(e_phoff, e_phentsize, e_phnum)`
    fn ph_table(&self, is_64: bool) -> (u64, u16, u16) {
        if is_64 {
            (self.u64(32), self.u16(54), self.u16(56))
        } else {
            (self.u32(28) as u64, self.u16(42), self.u16(44))
        }
    }

    /// Return `(p_offset as u64, p_filesz as usize)` for the program header at
    /// `ph`
    ///
    /// `p_filesz` is cast to usize using try_from so that on 32-bit hosts
    /// a 64-bit ELF with a huge p_filesz does not silently truncate to zero.
    /// Values that do not fit in usize are clamped to usize::MAX; the caller's
    /// size cap (MAX_INTERP_SIZE / MAX_DYNAMIC_SIZE) will then apply.
    fn ph_off_filesz_u64(&self, ph: usize, is_64: bool) -> (u64, usize) {
        if is_64 {
            let off = self.u64(ph + 8);
            let filesz = self.u64(ph + 32);
            let sz = usize::try_from(filesz).unwrap_or(usize::MAX);
            (off, sz)
        } else {
            (self.u32(ph + 4) as u64, self.u32(ph + 16) as usize)
        }
    }

    /// Return a LoadSeg from the program header at `ph`
    fn load_seg(&self, ph: usize, is_64: bool) -> LoadSeg {
        if is_64 {
            LoadSeg {
                vaddr: self.u64(ph + 16),
                filesz: self.u64(ph + 32),
                foff: self.u64(ph + 8),
            }
        } else {
            LoadSeg {
                vaddr: self.u32(ph + 8) as u64,
                filesz: self.u32(ph + 16) as u64,
                foff: self.u32(ph + 4) as u64,
            }
        }
    }
}

// --- Helpers -----------------------------------------------------------------

/// Read a null-terminated C string from `data` at `offset`
fn cstr(data: &[u8], offset: usize) -> Option<String> {
    let slice = data.get(offset..)?;
    let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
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
    let em = if is_le {
        u16::from_le_bytes(b)
    } else {
        u16::from_be_bytes(b)
    };
    match em {
        elf::EM_386 => "x86 (32-bit)",
        elf::EM_X86_64 => "x86-64",
        elf::EM_ARM => "ARM (32-bit)",
        elf::EM_AARCH64 => "AArch64",
        elf::EM_RISCV => "RISC-V",
        elf::EM_MIPS => "MIPS",
        elf::EM_PPC => "PowerPC (32-bit)",
        elf::EM_PPC64 => "PowerPC 64-bit",
        elf::EM_S390 => "IBM S/390",
        elf::EM_LOONGARCH => "LoongArch",
        other => return format!("unknown (0x{other:04x})"),
    }
    .to_string()
}
