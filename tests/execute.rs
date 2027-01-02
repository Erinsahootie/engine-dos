//! Executor tests with a fake DOSBox-family engine script: staging,
//! atomic config write, exact argv/env/cwd, and every refusal gate.
//! No real DOSBox or DOS binary needed.
#![cfg(unix)]

use engine_dos::config::ConfigOptions;
use engine_dos::execute::{execute, guardian_ask_capabilities, ExecuteOptions};
use engine_dos::mz::inspect;
use engine_dos::plan::{self, LaunchPlan};
use engine_dos::probe::{Engine, ProbeResult};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

static COUNTER: AtomicUsize = AtomicUsize::new(0);

fn temp_root(tag: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let dir =
        std::env::temp_dir().join(format!("engine-dos-exec-{}-{tag}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    // Canonicalize so /tmp symlink quirks don't trip path compares.
    std::fs::canonicalize(&dir).unwrap()
}

/// Minimal valid DOS MZ (same shape as tests/synthetic.rs).
fn synthetic_mz(payload_len: usize) -> Vec<u8> {
    let total = 32 + payload_len;
    let mut buf = vec![0u8; total];
    buf[0..2].copy_from_slice(b"MZ");
    let put = |buf: &mut [u8], at: usize, v: u16| buf[at..at + 2].copy_from_slice(&v.to_le_bytes());
    put(&mut buf, 0x02, (total % 512) as u16);
    put(&mut buf, 0x04, (total as u16).div_ceil(512));
    put(&mut buf, 0x08, 2); // header paragraphs
    put(&mut buf, 0x0A, 0x10);
    put(&mut buf, 0x0C, 0xFFFF);
    put(&mut buf, 0x0E, 0x20);
    put(&mut buf, 0x10, 0x400);
    put(&mut buf, 0x18, 0x1C);
    buf
}

struct Fixture {
    root: PathBuf,
    source: PathBuf,
    container: PathBuf,
    record: PathBuf,
    exe_bytes: Vec<u8>,
    plan: LaunchPlan,
}

/// Source app (HELLO.EXE + data + subdir + escaping symlink), fake
/// `dosbox-staging` that records argv/cwd/env/config, and a plan.
fn fixture(tag: &str) -> Fixture {
    let root = temp_root(tag);
    let source = root.join("apps").join("hello");
    std::fs::create_dir_all(source.join("DATA")).unwrap();
    std::fs::create_dir_all(source.join("EMPTY")).unwrap();
    let exe_bytes = synthetic_mz(64);
    std::fs::write(source.join("HELLO.EXE"), &exe_bytes).unwrap();
    std::fs::write(source.join("README.TXT"), "hello dos\n").unwrap();
    std::fs::write(source.join("DATA").join("LEVEL.DAT"), [1u8, 2, 3]).unwrap();
    // Symlink escaping the source tree: must be skipped, never copied.
    let secret = root.join("secret.txt");
    std::fs::write(&secret, "host secret\n").unwrap();
    std::os::unix::fs::symlink(&secret, source.join("ESCAPE.TXT")).unwrap();
    std::os::unix::fs::symlink(root.join("apps"), source.join("LINKDIR")).unwrap();

    let record = root.join("record.txt");
    let bin = root.join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    let engine_path = bin.join("dosbox-staging");
    let script = format!(
        "#!/bin/sh\n\
         {{\n\
         echo \"argv0=$0\"\n\
         for a in \"$@\"; do echo \"arg=$a\"; done\n\
         echo \"cwd=$(pwd)\"\n\
         echo \"HOME=$HOME\"\n\
         echo \"SECRET_TOKEN=${{SECRET_TOKEN:-unset}}\"\n\
         echo \"DISPLAY=${{DISPLAY:-unset}}\"\n\
         echo \"WAYLAND_DISPLAY=${{WAYLAND_DISPLAY:-unset}}\"\n\
         echo \"XAUTHORITY=${{XAUTHORITY:-unset}}\"\n\
         echo \"XDG_RUNTIME_DIR=${{XDG_RUNTIME_DIR:-unset}}\"\n\
         echo \"---config---\"\n\
         cat \"$2\"\n\
         echo \"---staged---\"\n\
         ls HELLO.EXE README.TXT DATA/LEVEL.DAT\n\
         }} > \"{}\"\n\
         exit 7\n",
        record.display()
    );
    std::fs::write(&engine_path, script).unwrap();
    std::fs::set_permissions(&engine_path, std::fs::Permissions::from_mode(0o755)).unwrap();

    let container = root
        .join(".universal")
        .join("containers")
        .join("dos")
        .join(format!("HELLO-{}", plan::fnv1a64_hex(&exe_bytes)));
    let probe = ProbeResult {
        found: vec![Engine {
            name: "dosbox-staging".into(),
            path: engine_path,
        }],
        searched: vec!["dosbox-staging".into()],
        variants: vec![],
        searched_variants: vec![],
    };
    let info = inspect(&exe_bytes).unwrap();
    let plan = plan::build(
        &source,
        &container,
        "HELLO.EXE",
        &ConfigOptions::default(),
        &probe,
        None,
        &info,
        [
            ("HOME".to_string(), root.to_string_lossy().into_owned()),
            ("SECRET_TOKEN".to_string(), "nope".to_string()),
            ("LANG".to_string(), "C.UTF-8".to_string()),
            // the reference system 2026-12-29: Wayland session, Xwayland DISPLAY.
            ("DISPLAY".to_string(), ":1".to_string()),
            ("WAYLAND_DISPLAY".to_string(), "wayland-0".to_string()),
            (
                "XAUTHORITY".to_string(),
                "/run/user/1000/.mutter-Xwaylandauth.abc".to_string(),
            ),
            ("XDG_RUNTIME_DIR".to_string(), "/run/user/1000".to_string()),
            ("XDG_SESSION_TYPE".to_string(), "wayland".to_string()),
        ],
    )
    .unwrap();
    Fixture {
        root,
        source,
        container,
        record,
        exe_bytes,
        plan,
    }
}

fn accept() -> ExecuteOptions {
    ExecuteOptions {
        accept_guardian_ask: true,
    }
}

#[test]
fn guardian_ask_caps_are_the_spec_ask_set() {
    assert_eq!(
        guardian_ask_capabilities(),
        vec![
            "fs-read-home",
            "fs-write-home",
            "network",
            "clipboard",
            "devices"
        ]
    );
}

#[test]
fn execute_refuses_unresolved_guardian_ask_and_writes_nothing() {
    let fx = fixture("ask");
    // Dry-run plan alone wrote nothing.
    assert!(!fx.container.exists());
    assert!(!Path::new(&fx.plan.config_path).exists());

    let err = execute(
        &fx.plan,
        &plan::fnv1a64_hex(&fx.exe_bytes),
        ExecuteOptions::default(),
    )
    .unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("guardian ask"), "{msg}");
    assert!(
        msg.contains("fs-write-home") && msg.contains("network"),
        "{msg}"
    );
    assert!(msg.contains("--accept-guardian-ask"), "{msg}");
    // Refusal is before any write/spawn.
    assert!(!fx.container.exists());
    assert!(!Path::new(&fx.plan.config_path).exists());
    assert!(!fx.record.exists());
    let _ = std::fs::remove_dir_all(&fx.root);
}

#[test]
fn execute_stages_writes_config_and_spawns_exact_argv() {
    let fx = fixture("run");
    let outcome = execute(&fx.plan, &plan::fnv1a64_hex(&fx.exe_bytes), accept()).unwrap();

    assert_eq!(outcome.exit_code, Some(7)); // fake engine's code, mapped through
    assert_eq!(outcome.staged_files, 3);
    assert_eq!(outcome.kept_identical_files, 0);
    assert_eq!(outcome.skipped_symlinks_or_special, 2);
    assert_eq!(outcome.guardian_ask_accepted.len(), 5);
    assert_eq!(outcome.argv, fx.plan.argv);

    // Staged tree: regular files + empty dir, no symlink escape.
    assert_eq!(
        std::fs::read(fx.container.join("HELLO.EXE")).unwrap(),
        fx.exe_bytes
    );
    assert_eq!(
        std::fs::read_to_string(fx.container.join("README.TXT")).unwrap(),
        "hello dos\n"
    );
    assert_eq!(
        std::fs::read(fx.container.join("DATA").join("LEVEL.DAT")).unwrap(),
        vec![1, 2, 3]
    );
    assert!(fx.container.join("EMPTY").is_dir());
    assert!(!fx.container.join("ESCAPE.TXT").exists());
    assert!(!fx.container.join("LINKDIR").exists());

    // Config: sibling of container, mounts only the container.
    let config = std::fs::read_to_string(&fx.plan.config_path).unwrap();
    assert_eq!(config, fx.plan.config_text);
    assert!(config.contains(&format!("mount c \"{}\"", fx.container.display())));
    assert!(!config.contains(&fx.source.to_string_lossy().into_owned()));
    assert!(config.contains("HELLO.EXE"));

    // Engine saw exact argv, cwd=container, HOME=container, no secret.
    let record = std::fs::read_to_string(&fx.record).unwrap();
    assert!(record.contains("arg=-conf"), "{record}");
    assert!(
        record.contains(&format!("arg={}", fx.plan.config_path)),
        "{record}"
    );
    assert!(
        record.contains(&format!("cwd={}", fx.container.display())),
        "{record}"
    );
    assert!(
        record.contains(&format!("HOME={}", fx.container.display())),
        "{record}"
    );
    assert!(record.contains("SECRET_TOKEN=unset"), "{record}");
    // Display/session vars reached the engine (2026-12-29 no-window bug).
    for needle in [
        "DISPLAY=:1",
        "WAYLAND_DISPLAY=wayland-0",
        "XAUTHORITY=/run/user/1000/.mutter-Xwaylandauth.abc",
        "XDG_RUNTIME_DIR=/run/user/1000",
    ] {
        assert!(record.contains(needle), "{needle} missing: {record}");
    }
    assert!(record.contains("HELLO.EXE"), "{record}");

    // Re-run: identical files kept, config rewritten, still spawns.
    let again = execute(&fx.plan, &plan::fnv1a64_hex(&fx.exe_bytes), accept()).unwrap();
    assert_eq!(again.staged_files, 0);
    assert_eq!(again.kept_identical_files, 3);
    assert_eq!(again.exit_code, Some(7));
    let _ = std::fs::remove_dir_all(&fx.root);
}

#[test]
fn execute_refuses_differing_container_file_without_overwriting() {
    let fx = fixture("conflict");
    std::fs::create_dir_all(&fx.container).unwrap();
    std::fs::write(fx.container.join("README.TXT"), "dos save, keep me\n").unwrap();
    let err = execute(&fx.plan, &plan::fnv1a64_hex(&fx.exe_bytes), accept()).unwrap_err();
    assert!(err.to_string().contains("refusing to overwrite"), "{err}");
    assert_eq!(
        std::fs::read_to_string(fx.container.join("README.TXT")).unwrap(),
        "dos save, keep me\n"
    );
    assert!(!fx.record.exists());
    let _ = std::fs::remove_dir_all(&fx.root);
}

#[test]
fn execute_refuses_no_engine_blocker() {
    let mut fx = fixture("noengine");
    fx.plan.blockers = vec!["no DOSBox-family engine on PATH".into()];
    fx.plan.launchable = false;
    fx.plan.engine_name = None;
    fx.plan.engine_path = None;
    fx.plan.argv = Vec::new();
    let err = execute(&fx.plan, &plan::fnv1a64_hex(&fx.exe_bytes), accept()).unwrap_err();
    assert!(err.to_string().contains("blockers"), "{err}");
    assert!(!fx.container.exists());
    let _ = std::fs::remove_dir_all(&fx.root);
}

#[test]
fn execute_refuses_hash_mismatch_and_tampered_plan() {
    let fx = fixture("hash");
    let err = execute(&fx.plan, "0000000000000000", accept()).unwrap_err();
    assert!(err.to_string().contains("hash"), "{err}");
    assert!(!fx.container.exists());

    // Tampered argv (extra flag smuggled in) refuses: exactly the plan.
    let mut plan = fx.plan.clone();
    plan.argv.push("-fullscreen".into());
    let err = execute(&plan, &plan::fnv1a64_hex(&fx.exe_bytes), accept()).unwrap_err();
    assert!(err.to_string().contains("argv"), "{err}");

    // Tampered env (secret injected) refuses.
    let mut plan = fx.plan.clone();
    plan.env.push(("SECRET_TOKEN".into(), "x".into()));
    let err = execute(&plan, &plan::fnv1a64_hex(&fx.exe_bytes), accept()).unwrap_err();
    assert!(err.to_string().contains("SECRET_TOKEN"), "{err}");
    assert!(!fx.container.exists());
    assert!(!fx.record.exists());
    let _ = std::fs::remove_dir_all(&fx.root);
}

#[test]
fn execute_refuses_source_container_overlap() {
    let fx = fixture("overlap");
    for container in [
        fx.source.clone(),
        fx.source.join("inner-container"),
        fx.root.join("apps"),
    ] {
        let probe = ProbeResult {
            found: vec![Engine {
                name: "dosbox-staging".into(),
                path: PathBuf::from(fx.plan.engine_path.clone().unwrap()),
            }],
            searched: vec!["dosbox-staging".into()],
            variants: vec![],
            searched_variants: vec![],
        };
        let info = inspect(&fx.exe_bytes).unwrap();
        // root/apps as container contains the source; build may still
        // plan it (lexically valid), executor must refuse.
        if let Ok(plan) = plan::build(
            &fx.source,
            &container,
            "HELLO.EXE",
            &ConfigOptions::default(),
            &probe,
            None,
            &info,
            [],
        ) {
            let err = execute(&plan, &plan::fnv1a64_hex(&fx.exe_bytes), accept()).unwrap_err();
            assert!(
                err.to_string().contains("separate trees"),
                "{}: {err}",
                container.display()
            );
        }
    }
    assert!(!fx.record.exists());
    let _ = std::fs::remove_dir_all(&fx.root);
}

#[test]
fn cli_dry_run_writes_nothing_execute_needs_guardian_accept() {
    let fx = fixture("cli");
    let bin = env!("CARGO_BIN_EXE_engine-dos");
    let engine = fx.plan.engine_path.clone().unwrap();
    let base = [
        "plan",
        "--app-dir",
        fx.source.to_str().unwrap(),
        "--exe",
        "HELLO.EXE",
        "--container-dir",
        fx.container.to_str().unwrap(),
        "--engine",
        &engine,
    ];

    // Default + explicit dry-run: JSON plan, zero writes.
    for extra in [&[][..], &["--dry-run"][..]] {
        let out = std::process::Command::new(bin)
            .args(base)
            .args(extra)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(stdout.contains("\"dry_run\": true"), "{stdout}");
        assert!(stdout.contains("\"config_path\""), "{stdout}");
        assert!(!fx.container.exists());
        assert!(!Path::new(&fx.plan.config_path).exists());
        assert!(!fx.record.exists());
    }

    // --execute without guardian resolution: refused, zero writes.
    let out = std::process::Command::new(bin)
        .args(base)
        .arg("--execute")
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("--accept-guardian-ask"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!fx.container.exists());
    assert!(!fx.record.exists());

    // --execute + accept: stages, writes config, spawns fake engine,
    // propagates its exit code (7).
    let out = std::process::Command::new(bin)
        .args(base)
        .args(["--execute", "--accept-guardian-ask"])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(7),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("staged 3 file(s)"), "{stdout}");
    assert!(stdout.contains("config written:"), "{stdout}");
    assert!(stdout.contains("engine exit code: 7"), "{stdout}");
    assert!(fx.container.join("HELLO.EXE").exists());
    assert!(Path::new(&fx.plan.config_path).exists());
    assert!(fx.record.exists());
    let _ = std::fs::remove_dir_all(&fx.root);
}
