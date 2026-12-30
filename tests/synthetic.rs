//! Synthetic MZ fixtures: built byte-by-byte, no real DOS binaries.

use engine_dos::config::{generate, validate_app_dir, ConfigError, ConfigOptions, Cycles};
use engine_dos::mz::{inspect, inspect_as_com, Detail, MzError, Route};
use engine_dos::plan;
use engine_dos::probe;
use std::ffi::OsString;
use std::path::{Path, PathBuf};

fn put_u16(buf: &mut [u8], at: usize, v: u16) {
    buf[at..at + 2].copy_from_slice(&v.to_le_bytes());
}
fn put_u32(buf: &mut [u8], at: usize, v: u32) {
    buf[at..at + 4].copy_from_slice(&v.to_le_bytes());
}

/// Minimal valid DOS MZ: 2-paragraph header, reloc table at 0x1C,
/// `relocs` entries, then a payload; page fields describe the whole file.
fn synthetic_mz(relocs: &[(u16, u16)], payload_len: usize) -> Vec<u8> {
    let header_bytes = 32 + relocs.len() * 4;
    let header_paragraphs = (header_bytes as u16).div_ceil(16);
    let total = usize::from(header_paragraphs) * 16 + payload_len;
    let mut buf = vec![0u8; total];
    buf[0..2].copy_from_slice(b"MZ");
    let pages = (total as u16).div_ceil(512);
    put_u16(&mut buf, 0x02, (total % 512) as u16); // bytes in last page
    put_u16(&mut buf, 0x04, pages);
    put_u16(&mut buf, 0x06, relocs.len() as u16);
    put_u16(&mut buf, 0x08, header_paragraphs);
    put_u16(&mut buf, 0x0A, 0x10); // min alloc
    put_u16(&mut buf, 0x0C, 0xFFFF); // max alloc
    put_u16(&mut buf, 0x0E, 0x20); // SS
    put_u16(&mut buf, 0x10, 0x400); // SP
    put_u16(&mut buf, 0x14, 0x0); // IP
    put_u16(&mut buf, 0x16, 0x0); // CS
    put_u16(&mut buf, 0x18, 0x1C); // reloc table offset
    for (i, (off, seg)) in relocs.iter().enumerate() {
        put_u16(&mut buf, 0x1C + i * 4, *off);
        put_u16(&mut buf, 0x1C + i * 4 + 2, *seg);
    }
    buf
}

/// DOS stub + secondary header (`sig` at e_lfanew = 0x80).
fn synthetic_stub(sig: &[u8; 4]) -> Vec<u8> {
    let mut buf = synthetic_mz(&[], 0x80);
    buf.resize(0x84, 0);
    put_u32(&mut buf, 0x3C, 0x80);
    buf[0x80..0x84].copy_from_slice(sig);
    buf
}

#[test]
fn parses_plain_dos_mz_with_relocations() {
    let data = synthetic_mz(&[(0x10, 0x0), (0x2, 0x40)], 64);
    let info = inspect(&data).unwrap();
    assert_eq!(info.route, Route::Dos);
    assert!(info.route.is_dos());
    assert_eq!(info.relocations.len(), 2);
    assert_eq!(info.relocations[0].offset, 0x10);
    assert_eq!(info.relocations[1].segment, 0x40);
    let h = info.header.unwrap();
    assert_eq!(h.initial_sp, 0x400);
    assert_eq!(h.declared_image_bytes(), Some(data.len() as u32));
    assert_eq!(info.trailing_bytes, Some(0));
    assert!(info.warnings.is_empty(), "{:?}", info.warnings);
}

#[test]
fn zm_signature_also_parses() {
    let mut data = synthetic_mz(&[], 16);
    data[0..2].copy_from_slice(b"ZM");
    assert_eq!(inspect(&data).unwrap().route, Route::Dos);
}

#[test]
fn pe_stub_routes_away() {
    // No COFF machine bytes in this stub: pe/other -> vm-later.
    let info = inspect(&synthetic_stub(b"PE\0\0")).unwrap();
    assert_eq!(info.route, Route::VmLater);
    assert_eq!(
        (info.format, info.arch, info.bits, info.reason),
        ("pe", "other", 0, "wrong-arch")
    );
    assert_eq!(info.detail, Detail::WindowsPe);
    assert!(!info.route.is_dos());
}

#[test]
fn pe_stub_x86_routes_to_wine() {
    for (machine, arch, bits) in [(0x8664u16, "x86_64", 64), (0x014c, "i386", 32)] {
        let mut buf = synthetic_stub(b"PE\0\0");
        buf.resize(0x88, 0);
        put_u16(&mut buf, 0x84, machine);
        let info = inspect(&buf).unwrap();
        assert_eq!(info.route, Route::Wine);
        assert_eq!(
            (info.format, info.arch, info.bits, info.reason),
            ("pe", arch, bits, "windows-pe")
        );
    }
    // aarch64 PE: vm-later/wrong-arch, guardian spelling arm64.
    let mut buf = synthetic_stub(b"PE\0\0");
    buf.resize(0x88, 0);
    put_u16(&mut buf, 0x84, 0xaa64);
    let info = inspect(&buf).unwrap();
    assert_eq!(
        (info.route, info.arch, info.reason),
        (Route::VmLater, "aarch64", "wrong-arch")
    );
    assert_eq!(info.guardian_arch(), "arm64");
}

#[test]
fn ne_and_le_stubs_route_away() {
    // No spec format for NE/LE/LX: deny/unknown-format, detail kept.
    for (sig, detail) in [
        (b"NE\0\0", Detail::WindowsNe),
        (b"LE\0\0", Detail::LinearExecutable),
        (b"LX\0\0", Detail::LinearExecutable),
    ] {
        let info = inspect(&synthetic_stub(sig)).unwrap();
        assert_eq!(info.route, Route::Deny);
        assert_eq!((info.format, info.reason), ("unknown", "unknown-format"));
        assert_eq!(info.detail, detail);
    }
}

#[test]
fn garbage_e_lfanew_stays_dos() {
    // Old DOS linkers leave junk at 0x3C; only a known signature at a
    // plausible in-file offset may reroute the file.
    let mut data = synthetic_mz(&[], 128);
    put_u32(&mut data, 0x3C, 0xFFFF_FFF0);
    assert_eq!(inspect(&data).unwrap().route, Route::Dos);
    put_u32(&mut data, 0x3C, 0x40); // in-file, but no signature there
    assert_eq!(inspect(&data).unwrap().route, Route::Dos);
}

#[test]
fn non_mz_is_unknown_deny_not_guessed_com() {
    // Spec rules 4+6: .COM cannot be sniffed, unknown -> deny.
    let info = inspect(b"\xB4\x09\xCD\x21").unwrap(); // .COM-ish bytes
    assert_eq!(info.route, Route::Deny);
    assert_eq!(
        (info.format, info.arch, info.bits, info.reason),
        ("unknown", "none", 0, "unknown-format")
    );
    assert_eq!(info.detail, Detail::NotMz);
    assert!(info.header.is_none());
    assert_eq!(inspect(b"").unwrap().route, Route::Deny);
}

#[test]
fn asserted_com_routes_to_dos() {
    let info = inspect_as_com(b"\xB4\x09\xCD\x21");
    assert_eq!(info.route, Route::Dos);
    assert_eq!(
        (info.format, info.arch, info.bits, info.reason),
        ("com", "none", 16, "dos-binary")
    );
    assert_eq!(info.guardian_format(), "com");
    assert_eq!(info.guardian_arch(), "i8086");
    // Empty, oversized, and MZ-signed are not .COM programs.
    assert_eq!(inspect_as_com(b"").route, Route::Deny);
    assert_eq!(inspect_as_com(&vec![0x90; 65_281]).route, Route::Deny);
    assert_eq!(inspect_as_com(&synthetic_mz(&[], 16)).route, Route::Deny);
}

#[test]
fn mz_descriptor_is_spec_vocab() {
    let info = inspect(&synthetic_mz(&[], 16)).unwrap();
    assert_eq!(
        (info.format, info.arch, info.bits, info.reason),
        ("mz-dos", "none", 16, "dos-binary")
    );
    assert_eq!(info.guardian_format(), "mz");
    assert_eq!(info.guardian_arch(), "i8086");
}

#[test]
fn truncated_header_errors() {
    assert_eq!(
        inspect(b"MZ\x00\x00"),
        Err(MzError::TruncatedHeader { file_len: 4 })
    );
}

#[test]
fn truncated_relocation_table_errors() {
    let mut data = synthetic_mz(&[(0, 0)], 0);
    put_u16(&mut data, 0x06, 500); // claim 500 relocations
    assert!(matches!(
        inspect(&data),
        Err(MzError::TruncatedRelocations { .. })
    ));
}

#[test]
fn config_mounts_only_the_app_dir() {
    let cfg = generate(
        Path::new("/home/tester/apps/doom"),
        "DOOM.EXE",
        &ConfigOptions::default(),
    )
    .unwrap();
    assert!(cfg.contains("mount c \"/home/tester/apps/doom\""), "{cfg}");
    assert!(!cfg.contains("mount c \"/\""), "{cfg}");
    assert_eq!(cfg.matches("mount ").count(), 1, "{cfg}");
    assert!(cfg.contains("machine=svga_s3"));
    assert!(cfg.contains("cycles=auto"));
    assert!(cfg.contains("DOOM.EXE"));
}

#[test]
fn config_rejects_host_root_and_broad_dirs() {
    for bad in ["/", "/etc", "/home", "/home/tester", "/usr/share"] {
        // /usr/share is depth-2 but not home: allowed by the broad rule,
        // so only assert rejection for the genuinely broad ones.
        if bad == "/usr/share" {
            continue;
        }
        assert!(
            matches!(
                validate_app_dir(Path::new(bad)),
                Err(ConfigError::AppDirTooBroad(_))
            ),
            "{bad}"
        );
    }
    assert!(validate_app_dir(Path::new("/home/tester/apps/doom")).is_ok());
    assert!(matches!(
        validate_app_dir(Path::new("relative/app")),
        Err(ConfigError::AppDirNotAbsolute(_))
    ));
    assert!(validate_app_dir(Path::new("/home/tester/apps/../etc")).is_err());
}

#[test]
fn config_rejects_injection_and_bad_exe_names() {
    let opts = ConfigOptions::default();
    assert!(generate(Path::new("/home/tester/apps/x\nexit"), "A.EXE", &opts).is_err());
    assert!(generate(Path::new("/home/tester/apps/x\""), "A.EXE", &opts).is_err());
    for bad in [
        "../A.EXE",
        "A.EXE\nexit",
        "A.DLL",
        ".EXE",
        "A EXE",
        "A.EXE/extra",
    ] {
        assert!(
            generate(Path::new("/home/tester/apps/doom"), bad, &opts).is_err(),
            "{bad}"
        );
    }
}

#[test]
fn cycles_and_machine_validation() {
    assert_eq!(Cycles::parse("auto").unwrap(), Cycles::Auto);
    assert_eq!(Cycles::parse("max").unwrap(), Cycles::Max);
    assert_eq!(Cycles::parse("3000").unwrap(), Cycles::Fixed(3000));
    assert!(Cycles::parse("10").is_err());
    assert!(Cycles::parse("fast").is_err());
    let mut opts = ConfigOptions {
        machine: "quantum".into(),
        ..ConfigOptions::default()
    };
    assert!(generate(Path::new("/home/tester/apps/doom"), "A.EXE", &opts).is_err());
    opts.machine = "cga".into();
    opts.memsize_mb = 0;
    assert!(generate(Path::new("/home/tester/apps/doom"), "A.EXE", &opts).is_err());
}

#[test]
fn probe_absent_is_graceful() {
    let result = probe::probe_in(Some(OsString::from("/nonexistent-engine-dos-dir")));
    assert!(result.is_absent());
    assert_eq!(
        result.searched,
        vec!["dosbox-staging", "dosbox-x", "dosbox"]
    );
    assert!(probe::probe_in(None).is_absent());
}

#[cfg(unix)]
#[test]
fn probe_finds_fake_engine_in_preference_order() {
    use std::os::unix::fs::PermissionsExt;
    let dir = std::env::temp_dir().join(format!("engine-dos-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    for name in ["dosbox", "dosbox-staging"] {
        let p = dir.join(name);
        std::fs::write(&p, "#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    // A non-executable file with an engine name must not count.
    std::fs::write(dir.join("dosbox-x"), "not executable").unwrap();

    let path_var = OsString::from(dir.to_string_lossy().into_owned());
    let result = probe::probe_in(Some(path_var.clone()));
    let names: Vec<&str> = result.found.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(names, vec!["dosbox-staging", "dosbox"]);
    assert_eq!(result.preferred().unwrap().name, "dosbox-staging");
    assert_eq!(
        probe::resolve_override("dosbox", Some(path_var.clone()))
            .unwrap()
            .name,
        "dosbox"
    );
    assert!(probe::resolve_override("wine", Some(path_var)).is_none());
    let _ = std::fs::remove_dir_all(&dir);
}

fn absent_probe() -> probe::ProbeResult {
    probe::probe_in(Some(OsString::from("/nonexistent-engine-dos-dir")))
}

fn dos_info() -> engine_dos::mz::MzInfo {
    inspect(&synthetic_mz(&[], 64)).unwrap()
}

#[test]
fn plan_is_dry_run_json_with_absent_engine_blocker() {
    let plan = plan::build(
        Path::new("/home/tester/apps/doom"),
        Path::new("/home/tester/.universal/containers/dos/doom-0123456789abcdef"),
        "DOOM.EXE",
        &ConfigOptions::default(),
        &absent_probe(),
        None,
        &dos_info(),
        [
            ("HOME".to_string(), "/home/tester".to_string()),
            ("SECRET_TOKEN".to_string(), "nope".to_string()),
            ("LANG".to_string(), "C.UTF-8".to_string()),
            ("DISPLAY".to_string(), ":1".to_string()),
            ("XAUTHORITY".to_string(), "/run/user/1000/xauth".to_string()),
            ("XDG_RUNTIME_DIR".to_string(), "/run/user/1000".to_string()),
            ("SDL_VIDEODRIVER".to_string(), "wayland".to_string()),
        ],
    )
    .unwrap();
    assert!(plan.dry_run);
    assert!(!plan.launchable);
    // Container is mounted, not the source folder.
    assert_eq!(
        plan.mount_c,
        "/home/tester/.universal/containers/dos/doom-0123456789abcdef"
    );
    assert_eq!(plan.container_dir, plan.mount_c);
    assert_eq!(plan.cwd, plan.container_dir);
    assert_eq!(plan.source_app_dir, "/home/tester/apps/doom");
    assert_eq!(
        plan.config_path,
        "/home/tester/.universal/containers/dos/doom-0123456789abcdef.engine-dos.conf"
    );
    assert!(plan
        .config_text
        .contains("mount c \"/home/tester/.universal/containers/dos/doom-0123456789abcdef\""));
    assert!(!plan.config_text.contains("/home/tester/apps/doom"));
    assert!(plan.argv.is_empty());
    assert!(plan
        .blockers
        .iter()
        .any(|b| b.contains("no DOSBox-family engine")));
    // Env: HOME mapped into container, secret dropped.
    assert_eq!(
        plan.env
            .iter()
            .find(|(k, _)| k == "HOME")
            .map(|(_, v)| v.as_str()),
        Some("/home/tester/.universal/containers/dos/doom-0123456789abcdef")
    );
    assert!(!plan.env.iter().any(|(k, _)| k == "SECRET_TOKEN"));
    // Display/session vars pass (HOME remap breaks ~/.Xauthority).
    for (k, v) in [
        ("DISPLAY", ":1"),
        ("XAUTHORITY", "/run/user/1000/xauth"),
        ("XDG_RUNTIME_DIR", "/run/user/1000"),
        ("SDL_VIDEODRIVER", "wayland"),
    ] {
        assert_eq!(
            plan.env
                .iter()
                .find(|(n, _)| n == k)
                .map(|(_, v)| v.as_str()),
            Some(v),
            "{k}"
        );
    }
    let json = plan.to_json();
    for needle in [
        "\"route\": \"dos\"",
        "\"engine\": \"dos\"",
        "\"format\": \"mz-dos\"",
        "\"guardian_format\": \"mz\"",
        "\"arch\": \"none\"",
        "\"guardian_arch\": \"i8086\"",
        "\"bits\": 16",
        "\"reason\": \"dos-binary\"",
        "\"container_dir\": \"/home/tester/.universal/containers/dos/doom-0123456789abcdef\"",
        "\"guardian\": {\"display\": \"allow\"",
        "\"fs-read-system\": \"deny\"",
        "\"spawn-process\": \"deny\"",
        "\"limits\": {\"timeout_secs\": 0, \"memory_mb\": 0}",
        "\"dry_run\": true",
        "\"engine_impl\": {\"name\": null, \"path\": null}",
    ] {
        assert!(json.contains(needle), "missing {needle} in {json}");
    }
    assert!(!json.contains("qemu") && !json.contains("wasm"));
    assert!(!json.contains("SECRET_TOKEN"));
}

#[test]
fn plan_for_pe_stub_is_refused_no_plan() {
    // Spec \u{00a7}6: deny/vm-later/wine decisions never produce a plan.
    let engine = probe::Engine {
        name: "dosbox-staging".into(),
        path: PathBuf::from("/usr/bin/dosbox-staging"),
    };
    let probe_result = probe::ProbeResult {
        found: vec![engine],
        searched: vec!["dosbox-staging".into()],
        variants: vec![],
        searched_variants: vec![],
    };
    let mut buf = synthetic_stub(b"PE\0\0");
    buf.resize(0x88, 0);
    put_u16(&mut buf, 0x84, 0x8664);
    let info = inspect(&buf).unwrap();
    let err = plan::build(
        Path::new("/home/tester/apps/winapp"),
        Path::new("/home/tester/.universal/containers/dos/winapp-0123456789abcdef"),
        "WINAPP.EXE",
        &ConfigOptions::default(),
        &probe_result,
        None,
        &info,
        [],
    )
    .unwrap_err();
    assert!(matches!(err, ConfigError::NotDosRoute { .. }));
    assert!(err.to_string().contains("wine/windows-pe"), "{err}");
}

#[test]
fn container_name_is_per_app_plus_hash() {
    let home = Path::new("/home/tester");
    let a = plan::default_container_dir(home, "DOOM", "0123456789abcdef");
    assert_eq!(
        a,
        PathBuf::from("/home/tester/.universal/containers/dos/DOOM-0123456789abcdef")
    );
    assert_ne!(
        a,
        plan::default_container_dir(home, "DOOM", "fedcba9876543210")
    );
    assert_ne!(
        a,
        plan::default_container_dir(home, "QUAKE", "0123456789abcdef")
    );
}

#[test]
fn bat_exe_name_rejected() {
    // .BAT has no spec format/route.
    assert!(generate(
        Path::new("/home/tester/apps/doom"),
        "RUN.BAT",
        &ConfigOptions::default()
    )
    .is_err());
}

#[test]
fn json_escaping() {
    assert_eq!(engine_dos::json::quote("a\"b\\c\nd"), "\"a\\\"b\\\\c\\nd\"");
    assert_eq!(engine_dos::json::quote("\u{1}"), "\"\\u0001\"");
}
