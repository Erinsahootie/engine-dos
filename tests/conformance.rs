//! Round-4 cross-repo conformance vectors for engine-dos.
//!
//! Each vector pins the verdict in three vocabularies, read
//! read-only from the sibling repos (no cross-crate dependency):
//!
//! - router (`universal-router` / AI-SPEC §4): `mz-dos`/`com` +
//!   arch `none`, bits 16 -> `dos`/`dos-binary`; PE stub ->
//!   `wine`/`windows-pe` (x86_64/i386) or `vm-later`/`wrong-arch`;
//!   unknown bytes -> `deny`/`unknown-format`. The router never
//!   consults file extension and a `.COM` has no magic, so `com`
//!   is descriptor/assertion-only;
//! - guardian (`guardian` ENGINES table): engine `dos` approves
//!   formats `mz`/`com` on arches `i8086`/`i386` only;
//! - this engine: inspect verdict + plan/no-plan.
//!
//! `.COM` extension routing is PROPOSED ONLY, not implemented
//! (round-4 instruction): headerless bytes named `*.COM` still
//! inspect as `unknown`/`deny` until a caller asserts
//! `--format com`. Implementing extension routing would need a
//! spec/router change first (sniffing is magic/header only, §4),
//! plus a guard that MZ/PE/ELF/Wasm bytes under a `.COM` name
//! still route by magic. See README "Proposal (not implemented)".
//!
//! `qemu`/`wasm` are later engines: no vector routes to them, no
//! plan names them, and neither a hand-assembled descriptor nor a
//! `qemu`/`wasm` engine_impl can produce a plan.

use engine_dos::config::{ConfigError, ConfigOptions};
use engine_dos::mz::{inspect, inspect_as_com, Detail, MzInfo, Route};
use engine_dos::plan;
use engine_dos::probe::{self, Engine, ProbeResult, KNOWN_ENGINES};
use std::ffi::OsString;
use std::path::{Path, PathBuf};

fn put_u16(buf: &mut [u8], at: usize, v: u16) {
    buf[at..at + 2].copy_from_slice(&v.to_le_bytes());
}
fn put_u32(buf: &mut [u8], at: usize, v: u32) {
    buf[at..at + 4].copy_from_slice(&v.to_le_bytes());
}

/// Minimal plain DOS MZ (2-paragraph header, no relocations).
fn synthetic_mz() -> Vec<u8> {
    let mut buf = vec![0u8; 96];
    buf[0..2].copy_from_slice(b"MZ");
    put_u16(&mut buf, 0x02, 96);
    put_u16(&mut buf, 0x04, 1);
    put_u16(&mut buf, 0x08, 2); // header paragraphs
    put_u16(&mut buf, 0x0A, 0x10);
    put_u16(&mut buf, 0x0C, 0xFFFF);
    put_u16(&mut buf, 0x0E, 0x20);
    put_u16(&mut buf, 0x10, 0x400);
    put_u16(&mut buf, 0x18, 0x1C);
    buf
}

/// DOS stub + secondary header `sig` at e_lfanew=0x80; for PE, the
/// COFF machine follows the signature.
fn synthetic_stub(sig: &[u8; 4], machine: Option<u16>) -> Vec<u8> {
    let mut buf = synthetic_mz();
    buf.resize(0x88, 0);
    put_u32(&mut buf, 0x3C, 0x80);
    buf[0x80..0x84].copy_from_slice(sig);
    if let Some(m) = machine {
        put_u16(&mut buf, 0x84, m);
    }
    buf
}

struct Vector {
    name: &'static str,
    info: MzInfo,
    format: &'static str,
    arch: &'static str,
    bits: u32,
    route: &'static str,
    reason: &'static str,
    guardian_format: &'static str,
    guardian_arch: &'static str,
    /// Guardian verdict for engine `dos` (no risky capabilities).
    guardian: &'static str, // "allow" | "deny"
    /// Whether this engine may build a DOS plan.
    plan: bool,
}

fn vectors() -> Vec<Vector> {
    let com_bytes: &[u8] = b"\xb4\x09\xba\x08\x01\xcd\x21\xb8\x00\x4c\xcd\x21";
    vec![
        Vector {
            name: "mz-dos",
            info: inspect(&synthetic_mz()).unwrap(),
            format: "mz-dos",
            arch: "none",
            bits: 16,
            route: "dos",
            reason: "dos-binary",
            guardian_format: "mz",
            guardian_arch: "i8086",
            guardian: "allow",
            plan: true,
        },
        Vector {
            // Asserted .COM (explicit --format com): the only way
            // headerless bytes route to DOS today.
            name: "com-asserted",
            info: inspect_as_com(com_bytes),
            format: "com",
            arch: "none",
            bits: 16,
            route: "dos",
            reason: "dos-binary",
            guardian_format: "com",
            guardian_arch: "i8086",
            guardian: "allow",
            plan: true,
        },
        Vector {
            // Same bytes, NOT asserted: extension routing is
            // proposed only — still unknown/deny, never guessed.
            name: "com-unasserted-extension-only",
            info: inspect(com_bytes).unwrap(),
            format: "unknown",
            arch: "none",
            bits: 0,
            route: "deny",
            reason: "unknown-format",
            guardian_format: "unknown",
            guardian_arch: "unknown",
            guardian: "deny",
            plan: false,
        },
        Vector {
            name: "com-empty",
            info: inspect_as_com(&[]),
            format: "com",
            arch: "none",
            bits: 16,
            route: "deny",
            reason: "unknown-format",
            guardian_format: "com",
            guardian_arch: "i8086",
            guardian: "allow", // descriptor approvable; empty image is not
            plan: false,
        },
        Vector {
            name: "com-oversized",
            info: inspect_as_com(&vec![0x90u8; 65_281]),
            format: "com",
            arch: "none",
            bits: 16,
            route: "deny",
            reason: "unsupported-arch",
            guardian_format: "com",
            guardian_arch: "i8086",
            guardian: "allow", // descriptor approvable; image too big
            plan: false,
        },
        Vector {
            // MZ-signed bytes asserted as .COM: that is an MZ exe.
            name: "com-mz-signed",
            info: inspect_as_com(&synthetic_mz()),
            format: "com",
            arch: "none",
            bits: 16,
            route: "deny",
            reason: "unknown-format",
            guardian_format: "com",
            guardian_arch: "i8086",
            guardian: "allow",
            plan: false,
        },
        Vector {
            name: "pe-stub-amd64",
            info: inspect(&synthetic_stub(b"PE\0\0", Some(0x8664))).unwrap(),
            format: "pe",
            arch: "x86_64",
            bits: 64,
            route: "wine",
            reason: "windows-pe",
            guardian_format: "pe",
            guardian_arch: "x86_64",
            guardian: "deny", // for engine dos; wine approves it
            plan: false,
        },
        Vector {
            name: "pe-stub-i386-wow64",
            info: inspect(&synthetic_stub(b"PE\0\0", Some(0x014c))).unwrap(),
            format: "pe",
            arch: "i386",
            bits: 32,
            route: "wine",
            reason: "windows-pe",
            guardian_format: "pe",
            guardian_arch: "i386",
            guardian: "deny",
            plan: false,
        },
        Vector {
            name: "pe-stub-arm64-wrong-arch",
            info: inspect(&synthetic_stub(b"PE\0\0", Some(0xaa64))).unwrap(),
            format: "pe",
            arch: "aarch64",
            bits: 64,
            route: "vm-later",
            reason: "wrong-arch",
            guardian_format: "pe",
            guardian_arch: "arm64",
            guardian: "deny",
            plan: false,
        },
        Vector {
            name: "ne-stub",
            info: inspect(&synthetic_stub(b"NE\0\0", None)).unwrap(),
            format: "unknown",
            arch: "none",
            bits: 0,
            route: "deny",
            reason: "unknown-format",
            guardian_format: "unknown",
            guardian_arch: "unknown",
            guardian: "deny",
            plan: false,
        },
        Vector {
            name: "unknown-wasm-module",
            info: inspect(b"\0asm\x01\0\0\0").unwrap(),
            format: "unknown",
            arch: "none",
            bits: 0,
            route: "deny",
            reason: "unknown-format",
            guardian_format: "unknown",
            guardian_arch: "unknown",
            guardian: "deny",
            plan: false,
        },
        Vector {
            name: "unknown-elf",
            info: inspect(b"\x7fELF\x02\x01\x01\0").unwrap(),
            format: "unknown",
            arch: "none",
            bits: 0,
            route: "deny",
            reason: "unknown-format",
            guardian_format: "unknown",
            guardian_arch: "unknown",
            guardian: "deny",
            plan: false,
        },
    ]
}

fn absent_probe() -> ProbeResult {
    probe::probe_in(Some(OsString::from("/nonexistent-engine-dos-dir")))
}

fn try_plan(info: &MzInfo, exe: &str) -> Result<plan::LaunchPlan, ConfigError> {
    plan::build(
        Path::new("/home/tester/apps/game"),
        Path::new("/home/tester/.universal/containers/dos/game-0123456789abcdef"),
        exe,
        &ConfigOptions::default(),
        &absent_probe(),
        None,
        info,
        [],
    )
}

#[test]
fn dos_vectors_match_router_and_guardian() {
    for v in vectors() {
        assert_eq!(
            (v.info.format, v.info.arch, v.info.bits),
            (v.format, v.arch, v.bits),
            "{} descriptor",
            v.name
        );
        assert_eq!(
            (v.info.route.as_str(), v.info.reason),
            (v.route, v.reason),
            "{} route",
            v.name
        );
        assert_eq!(v.info.guardian_format(), v.guardian_format, "{}", v.name);
        assert_eq!(v.info.guardian_arch(), v.guardian_arch, "{}", v.name);
        // A DOS plan exists exactly for dos/dos-binary verdicts.
        assert_eq!(v.plan, v.route == "dos", "{} plan flag", v.name);
        let exe = if v.format == "com" {
            "GAME.COM"
        } else {
            "GAME.EXE"
        };
        match try_plan(&v.info, exe) {
            Ok(p) => {
                assert!(v.plan, "{} must not plan", v.name);
                assert_eq!(v.guardian, "allow", "{} guardian", v.name);
                let j = p.to_json();
                for needle in [
                    "\"route\": \"dos\"",
                    "\"engine\": \"dos\"",
                    "\"reason\": \"dos-binary\"",
                    "\"guardian_arch\": \"i8086\"",
                    "\"bits\": 16",
                ] {
                    assert!(j.contains(needle), "{} missing {needle} in {j}", v.name);
                }
                assert!(!j.contains("qemu") && !j.contains("wasm"), "{} {j}", v.name);
            }
            Err(e) => {
                assert!(!v.plan, "{} must plan, got {e}", v.name);
                assert!(
                    matches!(e, ConfigError::NotDosRoute { .. }),
                    "{}: {e}",
                    v.name
                );
            }
        }
    }
}

#[test]
fn later_engines_are_never_approvable() {
    assert_eq!(KNOWN_ENGINES, ["dosbox-staging", "dosbox-x", "dosbox"]);
    for name in [
        "qemu",
        "qemu-system-x86_64",
        "wasm",
        "wasmtime",
        "wine",
        "darling",
    ] {
        assert!(
            probe::resolve_override(name, Some(OsString::from("/usr/bin"))).is_none(),
            "{name} must not resolve as a DOS engine"
        );
    }
    // Hand-assembled descriptor claiming a later-engine format with
    // a Dos route flag must not plan (MzInfo fields are public).
    for format in ["wasm", "qemu", "pe", "elf", "macho"] {
        let forged = MzInfo {
            route: Route::Dos,
            format,
            arch: "none",
            bits: 16,
            reason: "dos-binary",
            detail: Detail::DosMz,
            file_len: 96,
            header: None,
            relocations: Vec::new(),
            trailing_bytes: None,
            warnings: Vec::new(),
        };
        assert!(try_plan(&forged, "GAME.EXE").is_err(), "forged {format}");
    }
    // A qemu/wasm engine_impl override must not plan either.
    let info = inspect(&synthetic_mz()).unwrap();
    for name in ["qemu", "wasm", "qemu-system-i386"] {
        let engine = Engine {
            name: name.to_string(),
            path: PathBuf::from(format!("/usr/bin/{name}")),
        };
        let err = plan::build(
            Path::new("/home/tester/apps/game"),
            Path::new("/home/tester/.universal/containers/dos/game-0123456789abcdef"),
            "GAME.EXE",
            &ConfigOptions::default(),
            &absent_probe(),
            Some(&engine),
            &info,
            [],
        )
        .unwrap_err();
        assert!(
            matches!(err, ConfigError::UnknownEngineImpl(_)),
            "{name}: {err}"
        );
    }
}
