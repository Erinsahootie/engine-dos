//! DOS MZ executable header parsing (std-only, bounds-checked).
//!
//! Vocabulary is AI-SPEC §4: formats `mz-dos`/`com`/`pe`/`unknown`,
//! arch `none` + bits 16 for DOS, routes `dos`/`wine`/`vm-later`/
//! `deny` with reasons `dos-binary`/`windows-pe`/`wrong-arch`/
//! `unknown-format`. The guardian crate still spells the DOS format
//! `mz` and arch `i8086`, so [`MzInfo`] also carries
//! `guardian_format`/`guardian_arch`; do not feed it spec names yet.
//! A `.COM` has no header/magic, so it is never guessed from bytes or
//! extension (spec: sniffing is magic/header only, unknown -> deny):
//! the caller/sniffer must assert it via [`inspect_as_com`].
//!
//! Layout reference (offsets in bytes, little-endian u16 unless noted):
//! 0x00 signature "MZ"/"ZM", 0x02 bytes in last 512-byte page,
//! 0x04 pages in file, 0x06 relocation count, 0x08 header size in
//! 16-byte paragraphs, 0x0A/0x0C min/max extra allocation paragraphs,
//! 0x0E initial SS, 0x10 initial SP, 0x12 checksum, 0x14 initial IP,
//! 0x16 initial CS, 0x18 relocation table offset, 0x1A overlay number,
//! 0x3C e_lfanew (u32) pointing at an NE/PE/LE/LX header when present.

use std::fmt;

/// Spec §4 route. Only `Dos` may be handed to a DOSBox-family
/// engine or produce a launch plan (§6: deny/vm-later never plan;
/// a PE stub belongs to Wine, not here).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Route {
    Dos,
    Wine,
    VmLater,
    Deny,
}

impl Route {
    pub fn as_str(self) -> &'static str {
        match self {
            Route::Dos => "dos",
            Route::Wine => "wine",
            Route::VmLater => "vm-later",
            Route::Deny => "deny",
        }
    }
    pub fn is_dos(self) -> bool {
        matches!(self, Route::Dos)
    }
}

/// Engine-local detail behind the spec route (not a spec value):
/// what the stub actually was, for honest user-facing messages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Detail {
    DosMz,
    DosCom,
    /// Windows PE behind a DOS stub.
    WindowsPe,
    /// Windows 3.x/95-era NE behind a DOS stub: no spec format/route.
    WindowsNe,
    /// OS/2 / DOS-extender LE or LX: no spec format/route (yet).
    LinearExecutable,
    /// Not MZ and not asserted .COM: unknown bytes.
    NotMz,
}

impl Detail {
    pub fn as_str(self) -> &'static str {
        match self {
            Detail::DosMz => "dos-mz",
            Detail::DosCom => "dos-com",
            Detail::WindowsPe => "windows-pe",
            Detail::WindowsNe => "windows-ne",
            Detail::LinearExecutable => "linear-executable",
            Detail::NotMz => "not-mz",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Relocation {
    pub offset: u16,
    pub segment: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MzHeader {
    pub bytes_in_last_page: u16,
    pub pages_in_file: u16,
    pub relocation_count: u16,
    pub header_paragraphs: u16,
    pub min_alloc_paragraphs: u16,
    pub max_alloc_paragraphs: u16,
    pub initial_ss: u16,
    pub initial_sp: u16,
    pub checksum: u16,
    pub initial_ip: u16,
    pub initial_cs: u16,
    pub relocation_table_offset: u16,
    pub overlay_number: u16,
    /// Raw e_lfanew value, when the file is long enough to hold one.
    pub e_lfanew: Option<u32>,
}

impl MzHeader {
    pub fn header_bytes(&self) -> u32 {
        u32::from(self.header_paragraphs) * 16
    }
    /// Declared load-image size from the page fields, if meaningful.
    /// `pages_in_file == 0` appears in some packers/linkers; treat as unknown.
    pub fn declared_image_bytes(&self) -> Option<u32> {
        if self.pages_in_file == 0 {
            return None;
        }
        let mut bytes = u32::from(self.pages_in_file) * 512;
        if self.bytes_in_last_page != 0 && self.bytes_in_last_page < 512 {
            bytes -= 512 - u32::from(self.bytes_in_last_page);
        }
        Some(bytes)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MzInfo {
    pub route: Route,
    /// Spec §4 descriptor fields.
    pub format: &'static str, // "mz-dos" | "com" | "pe" | "unknown"
    pub arch: &'static str, // "none" | "x86_64" | "i386" | "aarch64" | "arm" | "other"
    pub bits: u32,          // 16 | 32 | 64 | 0
    pub reason: &'static str,
    pub detail: Detail,
    pub file_len: usize,
    pub header: Option<MzHeader>,
    pub relocations: Vec<Relocation>,
    /// Bytes past the declared DOS image (overlay data or a stub payload).
    pub trailing_bytes: Option<usize>,
    pub warnings: Vec<String>,
}

impl MzInfo {
    /// Guardian-crate spelling of the format (`mz`, not `mz-dos`).
    pub fn guardian_format(&self) -> &'static str {
        match self.format {
            "mz-dos" => "mz",
            other => other,
        }
    }
    /// Guardian-crate arch: DOS is `i8086` there, spec `none`/16 here.
    pub fn guardian_arch(&self) -> &'static str {
        match self.arch {
            // Only DOS descriptors (arch none/16) are i8086 there;
            // an unknown-format none must not look like DOS.
            "none" if matches!(self.format, "mz-dos" | "com") => "i8086",
            "none" => "unknown",
            "aarch64" => "arm64",
            other => other,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MzError {
    /// MZ signature present but the fixed header is cut off.
    TruncatedHeader { file_len: usize },
    /// Relocation table runs past end of file.
    TruncatedRelocations { table_end: usize, file_len: usize },
}

impl fmt::Display for MzError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MzError::TruncatedHeader { file_len } => {
                write!(
                    f,
                    "MZ signature present but header truncated ({file_len} bytes)"
                )
            }
            MzError::TruncatedRelocations {
                table_end,
                file_len,
            } => write!(
                f,
                "relocation table ends at {table_end}, past file length {file_len}"
            ),
        }
    }
}
impl std::error::Error for MzError {}

fn u16le(data: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([data[at], data[at + 1]])
}
fn u32le(data: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([data[at], data[at + 1], data[at + 2], data[at + 3]])
}

/// Minimum bytes needed for the fixed fields through overlay number (0x1C).
const FIXED_HEADER_LEN: usize = 0x1C;
const E_LFANEW_OFFSET: usize = 0x3C;

/// Inspect `data`. Non-MZ input is a successful inspection with
/// [`Route::NotMz`], not an error: routing is the caller's decision.
pub fn inspect(data: &[u8]) -> Result<MzInfo, MzError> {
    let file_len = data.len();
    let is_mz = file_len >= 2 && (&data[0..2] == b"MZ" || &data[0..2] == b"ZM");
    if !is_mz {
        // Unknown bytes are deny/unknown-format (spec rule 6). A .COM
        // cannot be sniffed; only an explicit caller assertion
        // (inspect_as_com) may route headerless bytes to DOS.
        return Ok(MzInfo {
            route: Route::Deny,
            format: "unknown",
            arch: "none",
            bits: 0,
            reason: "unknown-format",
            detail: Detail::NotMz,
            file_len,
            header: None,
            relocations: Vec::new(),
            trailing_bytes: None,
            warnings: vec![
                "no MZ/ZM signature: unknown format (assert .COM explicitly if it is one)".into(),
            ],
        });
    }
    if file_len < FIXED_HEADER_LEN {
        return Err(MzError::TruncatedHeader { file_len });
    }

    let header = MzHeader {
        bytes_in_last_page: u16le(data, 0x02),
        pages_in_file: u16le(data, 0x04),
        relocation_count: u16le(data, 0x06),
        header_paragraphs: u16le(data, 0x08),
        min_alloc_paragraphs: u16le(data, 0x0A),
        max_alloc_paragraphs: u16le(data, 0x0C),
        initial_ss: u16le(data, 0x0E),
        initial_sp: u16le(data, 0x10),
        checksum: u16le(data, 0x12),
        initial_ip: u16le(data, 0x14),
        initial_cs: u16le(data, 0x16),
        relocation_table_offset: u16le(data, 0x18),
        overlay_number: u16le(data, 0x1A),
        e_lfanew: if file_len >= E_LFANEW_OFFSET + 4 {
            Some(u32le(data, E_LFANEW_OFFSET))
        } else {
            None
        },
    };

    let mut warnings = Vec::new();
    if header.header_paragraphs == 0 {
        warnings.push("header size is zero paragraphs".into());
    }
    if (header.header_bytes() as usize) > file_len {
        warnings.push(format!(
            "header size {} bytes exceeds file length {file_len}",
            header.header_bytes()
        ));
    }
    if header.min_alloc_paragraphs > header.max_alloc_paragraphs && header.max_alloc_paragraphs != 0
    {
        warnings.push("min allocation exceeds max allocation".into());
    }
    if header.initial_sp == 0 {
        warnings.push("initial SP is zero".into());
    }
    if header.bytes_in_last_page >= 512 {
        warnings.push("bytes-in-last-page is >= 512".into());
    }

    // Relocations: 4 bytes each (offset, segment) at the table offset.
    let table_start = usize::from(header.relocation_table_offset);
    let table_end = table_start + usize::from(header.relocation_count) * 4;
    if header.relocation_count > 0 && table_end > file_len {
        return Err(MzError::TruncatedRelocations {
            table_end,
            file_len,
        });
    }
    let mut relocations = Vec::with_capacity(usize::from(header.relocation_count));
    for i in 0..usize::from(header.relocation_count) {
        let at = table_start + i * 4;
        relocations.push(Relocation {
            offset: u16le(data, at),
            segment: u16le(data, at + 2),
        });
    }

    // NE/PE/LE/LX stub detection. e_lfanew is garbage in many plain DOS
    // executables, so only trust it when it points inside the file, past
    // the fixed DOS header, at a known signature. Anything else stays DOS.
    // Default: plain DOS MZ. A secondary header reroutes in spec
    // vocabulary: PE -> wine/vm-later by COFF machine, NE/LE/LX have
    // no spec format, so deny/unknown-format with the detail kept.
    let mut route = Route::Dos;
    let mut format = "mz-dos";
    let mut arch = "none";
    let mut bits = 16;
    let mut reason = "dos-binary";
    let mut detail = Detail::DosMz;
    if let Some(e_lfanew) = header.e_lfanew {
        let at = e_lfanew as usize;
        if at >= 64 && at + 4 <= file_len {
            match &data[at..at + 4] {
                b"PE\0\0" => {
                    detail = Detail::WindowsPe;
                    format = "pe";
                    // COFF machine follows the PE signature.
                    let machine = if at + 6 <= file_len {
                        u16le(data, at + 4)
                    } else {
                        0
                    };
                    (arch, bits) = match machine {
                        0x8664 => ("x86_64", 64),
                        0x014c => ("i386", 32),
                        0xaa64 => ("aarch64", 64),
                        0x01c0 | 0x01c4 | 0x01f0 => ("arm", 32),
                        _ => ("other", 0),
                    };
                    if matches!(arch, "x86_64" | "i386") {
                        route = Route::Wine;
                        reason = "windows-pe";
                    } else {
                        route = Route::VmLater;
                        reason = "wrong-arch";
                    }
                }
                [b'N', b'E', _, _] => {
                    detail = Detail::WindowsNe;
                    format = "unknown";
                    arch = "none";
                    bits = 0;
                    route = Route::Deny;
                    reason = "unknown-format";
                }
                [b'L', b'E', _, _] | [b'L', b'X', _, _] => {
                    detail = Detail::LinearExecutable;
                    format = "unknown";
                    arch = "none";
                    bits = 0;
                    route = Route::Deny;
                    reason = "unknown-format";
                }
                _ => {}
            }
            if route != Route::Dos {
                warnings.push(format!(
                    "DOS stub with {} header at offset {at}: route {}/{} away from DOS engine",
                    detail.as_str(),
                    route.as_str(),
                    reason
                ));
            }
        }
    }

    let trailing_bytes = header
        .declared_image_bytes()
        .and_then(|img| file_len.checked_sub(img as usize));

    Ok(MzInfo {
        route,
        format,
        arch,
        bits,
        reason,
        detail,
        file_len,
        header: Some(header),
        relocations,
        trailing_bytes,
        warnings,
    })
}

/// Inspect headerless bytes the caller asserts are a DOS .COM program
/// (spec §4 rule 4: `com` + arch `none`, bits 16 -> `dos`).
/// A .COM image loads at offset 0x100 in one 64 KiB segment, so the
/// largest valid image is 65280 bytes; empty/oversized input and
/// MZ-signed input (that is an .EXE, inspect it as one) are denied,
/// not planned.
pub fn inspect_as_com(data: &[u8]) -> MzInfo {
    let file_len = data.len();
    let mut warnings = Vec::new();
    let (route, reason) = if file_len == 0 {
        warnings.push("empty file cannot be a .COM program".into());
        (Route::Deny, "unknown-format")
    } else if file_len > 65_280 {
        warnings.push(format!(
            ".COM image is {file_len} bytes, over the 65280-byte single-segment limit"
        ));
        (Route::Deny, "unsupported-arch")
    } else if file_len >= 2 && (&data[0..2] == b"MZ" || &data[0..2] == b"ZM") {
        warnings.push("MZ signature present: this is an MZ executable, not a .COM".into());
        (Route::Deny, "unknown-format")
    } else {
        (Route::Dos, "dos-binary")
    };
    MzInfo {
        route,
        format: "com",
        arch: "none",
        bits: 16,
        reason,
        detail: Detail::DosCom,
        file_len,
        header: None,
        relocations: Vec::new(),
        trailing_bytes: None,
        warnings,
    }
}
