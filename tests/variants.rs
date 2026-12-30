//! Engine-variant probing: detection is recording only. The DOS
//! engine choice (DOSBox-X vs DOSEMU2 vs write-own) is held, so a
//! detected `dosemu`/`dosemu2` — or a drivable binary found only in
//! a known location off PATH — must never be selected, never make a
//! plan launchable, and never change argv. All dirs are fake and
//! known locations are injected, so these tests are deterministic
//! on a box with real engines installed.

#![cfg(unix)]

use engine_dos::config::ConfigOptions;
use engine_dos::mz::inspect;
use engine_dos::plan;
use engine_dos::probe;
use std::ffi::OsString;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

static COUNTER: AtomicUsize = AtomicUsize::new(0);

fn fake_dir(label: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!(
        "engine-dos-variants-{}-{label}-{n}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn fake_engine(dir: &Path, name: &str) -> PathBuf {
    let p = dir.join(name);
    std::fs::write(&p, "#!/bin/sh\nexit 0\n").unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
    p
}

fn path_var(dir: &Path) -> Option<OsString> {
    Some(OsString::from(dir.to_string_lossy().into_owned()))
}

/// Minimal valid DOS MZ (2-paragraph header, no relocations).
fn dos_info() -> engine_dos::mz::MzInfo {
    let mut buf = vec![0u8; 96];
    buf[0..2].copy_from_slice(b"MZ");
    let put = |buf: &mut [u8], at: usize, v: u16| {
        buf[at..at + 2].copy_from_slice(&v.to_le_bytes());
    };
    put(&mut buf, 0x02, 96); // bytes in last page
    put(&mut buf, 0x04, 1); // pages
    put(&mut buf, 0x08, 2); // header paragraphs
    put(&mut buf, 0x0A, 0x10); // min alloc
    put(&mut buf, 0x0C, 0xFFFF); // max alloc
    put(&mut buf, 0x18, 0x1C); // reloc table offset
    inspect(&buf).unwrap()
}

fn build_plan(probe_result: &probe::ProbeResult) -> plan::LaunchPlan {
    plan::build(
        Path::new("/home/tester/apps/doom"),
        Path::new("/home/tester/.universal/containers/dos/doom-0123456789abcdef"),
        "DOOM.EXE",
        &ConfigOptions::default(),
        probe_result,
        None,
        &dos_info(),
        [],
    )
    .unwrap()
}

#[test]
fn detects_all_variants_without_changing_drivable_preference() {
    let bin = fake_dir("all");
    for name in probe::VARIANT_ENGINES {
        fake_engine(&bin, name);
    }
    let result = probe::probe_in_with_locations(path_var(&bin), &[]);
    // Drivable set and preference order are exactly as before.
    let found: Vec<&str> = result.found.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(found, vec!["dosbox-staging", "dosbox-x", "dosbox"]);
    assert_eq!(
        result.searched,
        vec!["dosbox-staging", "dosbox-x", "dosbox"]
    );
    assert_eq!(result.preferred().unwrap().name, "dosbox-staging");
    // Every variant is detected, classified, and version-free.
    let variants: Vec<(&str, &str, bool, bool)> = result
        .variants
        .iter()
        .map(|v| (v.name.as_str(), v.family, v.drivable, v.held))
        .collect();
    assert_eq!(
        variants,
        vec![
            ("dosbox-staging", "dosbox", true, false),
            ("dosbox-x", "dosbox", true, false),
            ("dosbox", "dosbox", true, false),
            ("dosemu2", "dosemu", false, true),
            ("dosemu", "dosemu", false, true),
        ]
    );
    assert_eq!(
        result.searched_variants,
        vec!["dosbox-staging", "dosbox-x", "dosbox", "dosemu2", "dosemu"]
    );
    assert!(result
        .variants
        .iter()
        .all(|v| v.source == "path" && v.version.is_none()));
    let json = probe::variants_json(&result.variants);
    assert!(json.contains("\"name\": \"dosemu2\""), "{json}");
    assert!(json.contains("\"family\": \"dosemu\""), "{json}");
    assert!(json.contains("\"drivable\": false"), "{json}");
    assert!(json.contains("\"held\": true"), "{json}");
    assert!(json.contains("\"version\": null"), "{json}");
    let _ = std::fs::remove_dir_all(&bin);
}

#[test]
fn dosemu_only_is_detected_never_selected() {
    let bin = fake_dir("dosemu-only");
    let dosemu2 = fake_engine(&bin, "dosemu2");
    fake_engine(&bin, "dosemu");
    let result = probe::probe_in_with_locations(path_var(&bin), &[]);
    assert!(result.is_absent(), "DOSEMU is not a drivable engine");
    assert!(result.preferred().is_none());
    assert_eq!(result.variants.len(), 2);
    // Not an override either, by name or by path.
    assert!(probe::resolve_override("dosemu2", path_var(&bin)).is_none());
    assert!(probe::resolve_override("dosemu", path_var(&bin)).is_none());
    assert!(probe::resolve_override(&dosemu2.to_string_lossy(), path_var(&bin)).is_none());
    // Plan records the detection but stays unlaunchable, argv empty.
    let plan = build_plan(&result);
    assert!(!plan.launchable);
    assert!(plan.argv.is_empty());
    assert_eq!(plan.engine_name, None);
    assert_eq!(plan.would_use_variant, None);
    assert_eq!(plan.engine_variants.len(), 2);
    assert!(
        plan.blockers[0].contains("no DOSBox-family engine on PATH"),
        "{:?}",
        plan.blockers
    );
    assert!(
        plan.blockers[0].contains("detected dosemu2")
            && plan.blockers[0].contains("engine choice held"),
        "{:?}",
        plan.blockers
    );
    let json = plan.to_json();
    assert!(json.contains("\"would_use\": null"), "{json}");
    assert!(json.contains("\"selection_held\": true"), "{json}");
    assert!(
        json.contains("\"detected_only\": [\"dosemu2\", \"dosemu\"]"),
        "{json}"
    );
    assert!(json.contains("\"name\": \"dosemu2\""), "{json}");
    let _ = std::fs::remove_dir_all(&bin);
}

#[test]
fn known_location_is_recorded_not_selected() {
    let empty_path = fake_dir("empty-path");
    let known = fake_dir("known");
    let dosbox = fake_engine(&known, "dosbox");
    fake_engine(&known, "dosemu2");
    let result =
        probe::probe_in_with_locations(path_var(&empty_path), std::slice::from_ref(&known));
    // Selection is PATH-only: nothing found, nothing preferred,
    // even though a drivable dosbox exists in a known location.
    assert!(result.is_absent());
    assert!(result.preferred().is_none());
    assert_eq!(result.variants.len(), 2);
    assert!(result.variants.iter().all(|v| v.source == "known-location"));
    assert_eq!(result.variants[0].path, dosbox);
    let plan = build_plan(&result);
    assert!(!plan.launchable);
    assert!(plan.argv.is_empty());
    assert_eq!(plan.would_use_variant, None);
    assert!(
        plan.blockers[0].contains("known location, off PATH"),
        "{:?}",
        plan.blockers
    );
    let _ = std::fs::remove_dir_all(&empty_path);
    let _ = std::fs::remove_dir_all(&known);
}

#[test]
fn path_hit_wins_over_known_location_without_duplicate() {
    let bin = fake_dir("path-wins-bin");
    let known = fake_dir("path-wins-known");
    let on_path = fake_engine(&bin, "dosbox");
    fake_engine(&known, "dosbox");
    let result = probe::probe_in_with_locations(path_var(&bin), std::slice::from_ref(&known));
    assert_eq!(result.variants.len(), 1, "one entry per variant name");
    assert_eq!(result.variants[0].path, on_path);
    assert_eq!(result.variants[0].source, "path");
    assert_eq!(result.preferred().unwrap().path, on_path);
    let _ = std::fs::remove_dir_all(&bin);
    let _ = std::fs::remove_dir_all(&known);
}

#[test]
fn dosbox_plus_dosemu2_would_use_dosbox_unchanged() {
    let bin = fake_dir("dosbox-dosemu2");
    let dosbox = fake_engine(&bin, "dosbox");
    fake_engine(&bin, "dosemu2");
    let result = probe::probe_in_with_locations(path_var(&bin), &[]);
    let plan = build_plan(&result);
    assert!(plan.launchable, "{:?}", plan.blockers);
    assert_eq!(plan.would_use_variant.as_deref(), Some("dosbox"));
    assert_eq!(plan.engine_name.as_deref(), Some("dosbox"));
    assert_eq!(plan.argv[0], dosbox.to_string_lossy());
    assert_eq!(plan.argv[1], "-conf");
    // The held variant is recorded as a warning, not selected.
    assert!(
        plan.warnings
            .iter()
            .any(|w| w.contains("detected dosemu2") && w.contains("not selected")),
        "{:?}",
        plan.warnings
    );
    let json = plan.to_json();
    assert!(json.contains("\"would_use\": \"dosbox\""), "{json}");
    assert!(
        json.contains("\"preference_order\": [\"dosbox-staging\", \"dosbox-x\", \"dosbox\"]"),
        "{json}"
    );
    assert!(json.contains("\"selection_held\": true"), "{json}");
    let _ = std::fs::remove_dir_all(&bin);
}

#[test]
fn non_executable_and_directory_variants_are_ignored() {
    let bin = fake_dir("ignored");
    std::fs::write(bin.join("dosemu2"), "not executable").unwrap();
    std::fs::create_dir_all(bin.join("dosbox")).unwrap();
    let result = probe::probe_in_with_locations(path_var(&bin), &[]);
    assert!(result.is_absent());
    assert!(result.variants.is_empty(), "{:?}", result.variants);
    let _ = std::fs::remove_dir_all(&bin);
}

#[test]
fn probing_never_executes_a_candidate() {
    // Presence only: no --version exec, so a candidate that would
    // leave a marker (or open a window / hang) is never run and its
    // version stays null.
    let bin = fake_dir("no-exec");
    let marker = bin.join("executed-marker");
    let script = format!("#!/bin/sh\ntouch {}\n", marker.display());
    for name in ["dosbox", "dosemu2"] {
        let p = bin.join(name);
        std::fs::write(&p, &script).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let result = probe::probe_in_with_locations(path_var(&bin), &[]);
    assert_eq!(result.variants.len(), 2);
    assert!(result.variants.iter().all(|v| v.version.is_none()));
    assert!(!marker.exists(), "probing executed a candidate binary");
    let _ = std::fs::remove_dir_all(&bin);
}

#[test]
fn cli_probe_json_records_variants_and_held_selection() {
    let bin = fake_dir("cli");
    fake_engine(&bin, "dosbox");
    let dosemu2 = fake_engine(&bin, "dosemu2");
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_engine-dos"))
        .args(["probe", "--json"])
        .env("PATH", &bin)
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    let stdout = String::from_utf8(out.stdout).unwrap();
    // Contains-based: known locations are the real system dirs, so a
    // box with real engines may report extra variants.
    for needle in [
        "\"preferred\": \"dosbox\"",
        "\"would_use\": \"dosbox\"",
        "\"selection_held\": true",
        "\"searched_variants\"",
        "\"name\": \"dosemu2\"",
        "\"drivable\": false",
        "\"version\": null",
    ] {
        assert!(stdout.contains(needle), "missing {needle} in {stdout}");
    }
    assert!(
        stdout.contains(&dosemu2.to_string_lossy().into_owned()),
        "{stdout}"
    );
    let _ = std::fs::remove_dir_all(&bin);
}
