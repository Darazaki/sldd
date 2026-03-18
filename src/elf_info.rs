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

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use object::elf;
use object::endian::{BigEndian, LittleEndian};
use object::read::elf::{ElfFile32, ElfFile64};
use object::{Object, ObjectSection};

// --- Public types -------------------------------------------------------------

/// All dependency-relevant metadata extracted from one ELF binary.
#[derive(Debug, Clone)]
pub struct ElfInfo {
    /// Canonical path of the file we parsed.
    pub path: PathBuf,
    /// `DT_NEEDED` entries in declaration order (e.g. `"libm.so.6"`).
    pub needed: Vec<String>,
    /// `DT_RPATH` search paths (colon-split, deprecated but still seen).
    pub rpath: Vec<String>,
    /// `DT_RUNPATH` search paths (colon-split, supersedes `DT_RPATH`).
    pub runpath: Vec<String>,
    /// `PT_INTERP` path — the dynamic linker/loader.
    pub interpreter: Option<PathBuf>,
    /// Human-readable architecture string, e.g. `"x86-64"`.
    pub machine: String,
    /// `true` for ELF64 files.
    pub is_64bit: bool,
    /// `true` when there is no `PT_INTERP` and no `DT_NEEDED` entries.
    pub is_static: bool,
}

// --- Public API ---------------------------------------------------------------

/// Parse ELF metadata from `path` without executing or loading the file.
///
/// The file is opened read-only via [`std::fs::read`]. All ELF field accesses
/// go through bounds-checked slice operations; invalid offsets return an error
/// rather than panicking.
pub fn parse_elf(path: &Path) -> Result<ElfInfo> {
    let data = fs::read(path)
        .with_context(|| format!("cannot read '{}'", path.display()))?;

    if data.len() < 16 || &data[0..4] != b"\x7fELF" {
        bail!("'{}' is not an ELF file", path.display());
    }

    let is_64bit = data[4] == 2; // EI_CLASS: 1 = 32-bit, 2 = 64-bit
    let is_le = data[5] == 1; // EI_DATA: 1 = LE, 2 = BE
    let machine = machine_name(&data);

    // Try to locate `.dynstr` via section headers (works for non-stripped binaries)
    let dynstr: Option<Vec<u8>> =
        get_dynstr_via_sections(&data, is_64bit, is_le);

    let mut needed = Vec::new();
    let mut rpath = Vec::new();
    let mut runpath = Vec::new();
    let mut interpreter = None;

    // Single pass over program headers: collect everything we need
    let r = Reader::new(&data, is_le);
    let (phoff, phentsz, phnum) = r.ph_table(is_64bit);

    let mut dyn_region: Option<(usize, usize)> = None;
    let mut interp_region: Option<(usize, usize)> = None;
    let mut load_segs: Vec<LoadSeg> = Vec::new();

    for i in 0..phnum as u64 {
        let ph = checked_add(
            phoff,
            i.checked_mul(phentsz as u64)
                .context("program header offset overflow")?,
        )
        .context("program header offset overflow")? as usize;

        if ph + 4 > data.len() {
            break;
        }

        match r.u32(ph) {
            elf::PT_INTERP => {
                interp_region = Some(r.ph_off_filesz(ph, is_64bit))
            },
            elf::PT_DYNAMIC => dyn_region = Some(r.ph_off_filesz(ph, is_64bit)),
            elf::PT_LOAD => load_segs.push(r.load_seg(ph, is_64bit)),
            _ => {},
        }
    }

    // Extract PT_INTERP path
    if let Some((off, sz)) = interp_region
        && let Some(slice) = data.get(off..off.saturating_add(sz))
    {
        let s = slice.split(|&b| b == 0).next().unwrap_or(slice);
        if !s.is_empty() {
            interpreter =
                Some(PathBuf::from(String::from_utf8_lossy(s).as_ref()));
        }
    }

    // Resolve the dynamic string table
    let strtab: Option<Vec<u8>> = dynstr.or_else(|| {
        // Stripped binary: find DT_STRTAB + DT_STRSZ in the dynamic section,
        // then map the virtual address to a file offset via PT_LOAD segments
        let (off, sz) = dyn_region?;
        find_strtab_in_dynamic(
            &r,
            is_64bit,
            data.get(off..off.saturating_add(sz))?,
            &load_segs,
            &data,
        )
    });

    // Walk DT_* entries
    if let (Some((off, sz)), Some(ref st)) = (dyn_region, strtab) {
        let entry_sz = if is_64bit { 16usize } else { 8usize };
        let mut cur = off;
        let end = off.saturating_add(sz);

        while cur.saturating_add(entry_sz) <= end.min(data.len()) {
            let val_off = cur + if is_64bit { 8 } else { 4 };
            let tag = r.word(cur, is_64bit);
            let val = r.word(val_off, is_64bit);
            cur += entry_sz;

            match tag as u32 {
                elf::DT_NEEDED => {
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

// --- .dynstr via section headers (object crate) -------------------------------

/// Use the `object` crate's section-header parser to find `.dynstr`.
///
/// This is more robust than raw-byte parsing when section headers are present,
/// but silently returns `None` for stripped binaries where they've been removed.
fn get_dynstr_via_sections(
    data: &[u8],
    is_64: bool,
    is_le: bool,
) -> Option<Vec<u8>> {
    macro_rules! try_elf {
        ($T:ty) => {
            if let Ok(f) = <$T>::parse(data) {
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
    None
}

// --- DT_STRTAB fallback for stripped binaries ---------------------------------

struct LoadSeg {
    vaddr: u64,
    filesz: u64,
    foff: u64,
}

fn find_strtab_in_dynamic(
    r: &Reader<'_>,
    is_64: bool,
    dyn_slice: &[u8],
    loads: &[LoadSeg],
    data: &[u8],
) -> Option<Vec<u8>> {
    let entry_sz = if is_64 { 16usize } else { 8usize };
    let r2 = Reader::new(dyn_slice, r.is_le);
    let mut strtab_vaddr = 0u64;
    let mut strsz = 0u64;
    let mut cur = 0usize;

    while cur + entry_sz <= dyn_slice.len() {
        let tag = r2.word(cur, is_64);
        let val = r2.word(cur + if is_64 { 8 } else { 4 }, is_64);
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

    for seg in loads {
        if strtab_vaddr >= seg.vaddr
            && strtab_vaddr < seg.vaddr.saturating_add(seg.filesz)
        {
            let delta = (strtab_vaddr - seg.vaddr) as usize;
            let start = seg.foff as usize + delta;
            let end = start.saturating_add(strsz as usize);
            return data.get(start..end).map(<[u8]>::to_vec);
        }
    }
    None
}

// --- Byte reader --------------------------------------------------------------

struct Reader<'a> {
    data: &'a [u8],
    is_le: bool,
}

impl<'a> Reader<'a> {
    fn new(data: &'a [u8], is_le: bool) -> Self {
        Self { data, is_le }
    }

    #[inline]
    fn u16(&self, off: usize) -> u16 {
        let Some(b) = self.data.get(off..off + 2) else {
            return 0;
        };
        let b: [u8; 2] = b.try_into().unwrap();
        if self.is_le {
            u16::from_le_bytes(b)
        } else {
            u16::from_be_bytes(b)
        }
    }
    #[inline]
    fn u32(&self, off: usize) -> u32 {
        let Some(b) = self.data.get(off..off + 4) else {
            return 0;
        };
        let b: [u8; 4] = b.try_into().unwrap();
        if self.is_le {
            u32::from_le_bytes(b)
        } else {
            u32::from_be_bytes(b)
        }
    }
    #[inline]
    fn u64(&self, off: usize) -> u64 {
        let Some(b) = self.data.get(off..off + 8) else {
            return 0;
        };
        let b: [u8; 8] = b.try_into().unwrap();
        if self.is_le {
            u64::from_le_bytes(b)
        } else {
            u64::from_be_bytes(b)
        }
    }
    #[inline]
    fn word(&self, off: usize, is_64: bool) -> u64 {
        if is_64 {
            self.u64(off)
        } else {
            self.u32(off) as u64
        }
    }

    /// Returns `(e_phoff, e_phentsize, e_phnum)`.
    fn ph_table(&self, is_64: bool) -> (u64, u16, u16) {
        if is_64 {
            (self.u64(32), self.u16(54), self.u16(56))
        } else {
            (self.u32(28) as u64, self.u16(42), self.u16(44))
        }
    }

    /// Returns `(p_offset, p_filesz)` for the program header at `ph`.
    fn ph_off_filesz(&self, ph: usize, is_64: bool) -> (usize, usize) {
        if is_64 {
            (self.u64(ph + 8) as usize, self.u64(ph + 32) as usize)
        } else {
            (self.u32(ph + 4) as usize, self.u32(ph + 16) as usize)
        }
    }

    /// Returns a `LoadSeg` from the program header at `ph`.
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

// --- Helpers ------------------------------------------------------------------

/// Read a null-terminated C string from `data` at `offset`.
fn cstr(data: &[u8], offset: usize) -> Option<String> {
    let slice = data.get(offset..)?;
    let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    if end == 0 {
        return None;
    }
    String::from_utf8(slice[..end].to_vec()).ok()
}

/// Split a colon-separated path string, discarding empty components.
fn colon_split(s: &str) -> impl Iterator<Item = String> + '_ {
    s.split(':')
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .map(str::to_owned)
}

/// Overflow-checked `u64` addition returning `anyhow::Result`.
fn checked_add(a: u64, b: u64) -> Result<u64> {
    a.checked_add(b)
        .context("integer overflow in ELF offset calculation")
}

/// Return a human-readable name for `e_machine`.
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
