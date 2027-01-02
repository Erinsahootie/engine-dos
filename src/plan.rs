//! Dry-run launch plans: everything needed to launch, nothing launched
//! by planning itself. `dry_run` is always true in the emitted plan;
//! launching is the executor's job (`crate::execute`), gated on an
//! explicit `--execute` plus guardian-ask resolution.
//!
//! Plan shape is AI-SPEC §6 (route/engine/argv/env/cwd/container_dir/
//! guardian/limits) plus engine extras. `engine` is the spec/guardian
//! engine name `dos`; the DOSBox-family binary is `engine_impl`, never
//! fed to guardian as an engine. A non-DOS route never produces a
//! plan (§6): `build` errors instead of emitting launchable:false.
//!
//! Variant recording: `engine_variants` lists every DOS-engine
//! variant probing detected (DOSBox family + DOSEMU family, PATH +
//! known locations) and `engine_selection.would_use` records which
//! variant this plan would run under the current, unchanged default
//! preference (`probe::KNOWN_ENGINES`, PATH-only). Detection never
//! selects: the DOS engine choice is held (maintainers), so a detected
//! `dosemu`/`dosemu2` — or a drivable binary found only off PATH —
//! is recorded in the plan/blocker/warnings and changes neither
//! argv nor launchability.
//!
//! Container: `container_dir` is the per-app+hash DOS sandbox mounted
//! as C:, not the binary's own directory. The executor
//! (`crate::execute`) stages `source_app_dir` into it before running,
//! so DOS writes land in the sandbox, not the user's original app
//! folder (§5: the
//! container is the foreign binary's whole world).

use crate::config::{generate, validate_app_dir, validate_exe_name, ConfigError, ConfigOptions};
use crate::json;
use crate::mz::MzInfo;
use crate::probe::{
    variants_json, Engine, EngineVariant, ProbeResult, KNOWN_ENGINES, SELECTION_HELD,
    VARIANT_ENGINES,
};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// Spec §5 foreign-engine guardian defaults (spec vocabulary; the
/// guardian crate's own caps/verdicts differ — see mz.rs note).
pub const GUARDIAN_DEFAULTS: &[(&str, &str)] = &[
    ("display", "allow"),
    ("audio", "allow"),
    ("fs-read-home", "ask"),
    ("fs-write-home", "ask"),
    ("network", "ask"),
    ("clipboard", "ask"),
    ("devices", "ask"),
    ("fs-read-system", "deny"),
    ("spawn-process", "deny"),
];

/// Env allowlist (spec §6): PATH, LANG/LC_*, display/session vars.
/// HOME is mapped into the container by the plan, never inherited —
/// which is exactly why `XAUTHORITY` must pass through explicitly:
/// with HOME remapped, the default `~/.Xauthority` lookup misses the
/// real cookie and Xwayland answers "Authorization required" (reference system
/// 2026-12-29: DOSBox exit 0, no window). `XDG_RUNTIME_DIR`
/// carries the Wayland/Pulse/PipeWire sockets; without it SDL cannot
/// reach the compositor. `SDL_*DRIVER`/`PULSE_SERVER` pass only when
/// already set in the caller's env. Everything else is dropped.
pub const ENV_ALLOWLIST: &[&str] = &[
    "PATH",
    "TERM",
    "LANG",
    "DISPLAY",
    "WAYLAND_DISPLAY",
    "XAUTHORITY",
    "XDG_RUNTIME_DIR",
    "XDG_SESSION_TYPE",
    "SDL_VIDEODRIVER",
    "SDL_AUDIODRIVER",
    "PULSE_SERVER",
];

pub fn env_allowed(name: &str) -> bool {
    ENV_ALLOWLIST.contains(&name) || name.starts_with("LC_")
}

/// FNV-1a 64-bit hex, for per-app+hash container naming only
/// (non-cryptographic; spec §8 leaves the exact hash open).
pub fn fnv1a64_hex(bytes: &[u8]) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        hash ^= b as u64;
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("{hash:016x}")
}

fn sanitize_app(app: &str) -> String {
    let cleaned: String = app
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '-'
            }
        })
        .collect();
    let trimmed = cleaned.trim_matches(['-', '.']);
    if trimmed.is_empty() {
        "app".to_string()
    } else {
        trimmed.to_string()
    }
}

/// Default DOS sandbox: `$HOME/.universal/containers/dos/<app>-<hash>`
/// (per-app+hash naming as settled for Wine prefixes in spec §6).
pub fn default_container_dir(home: &Path, app: &str, hash_hex: &str) -> PathBuf {
    home.join(".universal")
        .join("containers")
        .join("dos")
        .join(format!("{}-{}", sanitize_app(app), hash_hex))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaunchPlan {
    pub dry_run: bool,
    /// True only when an engine exists (route is always DOS here).
    pub launchable: bool,
    /// Spec descriptor of the inspected program.
    pub format: &'static str,
    pub arch: &'static str,
    pub bits: u32,
    pub reason: &'static str,
    pub detail: &'static str,
    pub guardian_format: &'static str,
    pub guardian_arch: &'static str,
    /// DOSBox-family implementation binary, if found.
    pub engine_name: Option<String>,
    pub engine_path: Option<String>,
    /// Variant this plan would run under the current default
    /// preference — always exactly `engine_name` (selection is
    /// unchanged by variant detection), `None` when no drivable
    /// engine was found on PATH even if variants were detected.
    pub would_use_variant: Option<String>,
    /// Every variant probing detected (recording only; see module
    /// docs). Empty for a hand-assembled probe that detected none.
    pub engine_variants: Vec<EngineVariant>,
    /// Directory the program/data came from (staged into container).
    pub source_app_dir: String,
    pub exe_name: String,
    /// Spec §6 container_dir: the sandbox mounted as C:.
    pub container_dir: String,
    /// Host directory mounted as C: — always exactly container_dir.
    pub mount_c: String,
    /// Spec §6 cwd, inside the container.
    pub cwd: String,
    pub env: Vec<(String, String)>,
    /// Spec §6 limits; 0 = none. Guest RAM is `memsize_mb` in the
    /// DOSBox config, not a host memory limit.
    pub timeout_secs: u64,
    pub memory_mb: u64,
    pub memsize_mb: u32,
    /// Proposed config location: a sibling of the container, so the
    /// DOS program cannot see or modify its own config through C:.
    pub config_path: String,
    pub config_text: String,
    /// Argv the executor runs exactly. Empty when no engine found.
    pub argv: Vec<String>,
    pub blockers: Vec<String>,
    pub warnings: Vec<String>,
}

/// Build a plan for an inspected DOS program. `info` must route to
/// DOS; anything else (wine/vm-later/deny) is an error, never a plan.
/// `container_dir` is validated like an app dir (absolute, not broad).
#[allow(clippy::too_many_arguments)]
pub fn build(
    source_app_dir: &Path,
    container_dir: &Path,
    exe_name: &str,
    opts: &ConfigOptions,
    probe: &ProbeResult,
    engine_override: Option<&Engine>,
    info: &MzInfo,
    env_source: impl IntoIterator<Item = (String, String)>,
) -> Result<LaunchPlan, ConfigError> {
    // Descriptor must be a consistent DOS verdict, not just a Dos
    // route flag: `MzInfo` fields are public, so a hand-assembled
    // format/arch (e.g. `wasm`/`qemu`, later engines) must not plan.
    // Guardian approves dos = mz|com on i8086 (spec none/16) only.
    let dos_descriptor = matches!(info.format, "mz-dos" | "com")
        && info.arch == "none"
        && info.bits == 16
        && info.reason == "dos-binary";
    if !info.route.is_dos() || !dos_descriptor {
        return Err(ConfigError::NotDosRoute {
            route: info.route.as_str().to_string(),
            reason: info.reason.to_string(),
            detail: info.detail.as_str().to_string(),
        });
    }
    // engine_impl must be a known DOSBox-family binary, whether it
    // came from the probe or a caller override: qemu/wasm (later
    // engines) are never approvable here.
    if let Some(e) = engine_override {
        if !KNOWN_ENGINES.contains(&e.name.as_str()) {
            return Err(ConfigError::UnknownEngineImpl(e.name.clone()));
        }
    }
    if let Some(e) = probe.preferred() {
        if engine_override.is_none() && !KNOWN_ENGINES.contains(&e.name.as_str()) {
            return Err(ConfigError::UnknownEngineImpl(e.name.clone()));
        }
    }
    let source_app_dir = validate_app_dir(source_app_dir)?;
    let container_dir = validate_app_dir(container_dir)?;
    let exe_name = validate_exe_name(exe_name)?;
    // Config mounts the container only, never the source dir.
    let config_text = generate(&container_dir, &exe_name, opts)?;

    let engine = engine_override.or_else(|| probe.preferred());
    let mut blockers = Vec::new();
    let mut warnings: Vec<String> = info.warnings.clone();
    // Record detected-but-not-selected variants without selecting
    // them: in the blocker when nothing is launchable (so "install
    // one" is not the whole story when DOSEMU or an off-PATH DOSBox
    // is present), as warnings when a drivable engine was selected.
    let not_selected: Vec<String> = probe
        .detected_not_selected(engine)
        .iter()
        .map(|v| {
            if v.drivable {
                format!(
                    "detected {} at {} (known location, off PATH) but selection \
                     is PATH-only, so it was not selected",
                    v.name,
                    v.path.display()
                )
            } else {
                format!(
                    "detected {} at {} ({}) but it is not drivable here: DOS \
                     engine choice held (maintainers), so it was not selected",
                    v.name,
                    v.path.display(),
                    v.source
                )
            }
        })
        .collect();
    if engine.is_none() {
        let mut blocker = format!(
            "no DOSBox-family engine on PATH (searched: {}); install one of them",
            probe.searched.join(", ")
        );
        if !not_selected.is_empty() {
            blocker.push_str("; ");
            blocker.push_str(&not_selected.join("; "));
        }
        blockers.push(blocker);
    } else {
        warnings.extend(not_selected);
    }
    if source_app_dir != container_dir {
        warnings.push(
            "executor must stage source_app_dir into container_dir before running;              DOS writes land in the container, not the source folder"
                .into(),
        );
    }
    warnings.push(
        "guardian verdicts are the spec \u{00a7}5 foreign defaults; enforcement is          cooperative (mount/env) until namespace wrapping lands"
            .into(),
    );

    let mut map = BTreeMap::new();
    for (k, v) in env_source {
        if env_allowed(&k) {
            map.insert(k, v);
        }
    }
    map.insert(
        "HOME".to_string(),
        container_dir.to_string_lossy().into_owned(),
    );
    let env: Vec<(String, String)> = map.into_iter().collect();

    let config_path = sibling_config_path(&container_dir);
    let argv = match engine {
        Some(e) => vec![
            e.path.to_string_lossy().into_owned(),
            "-conf".to_string(),
            config_path.clone(),
        ],
        None => Vec::new(),
    };

    Ok(LaunchPlan {
        dry_run: true,
        launchable: blockers.is_empty(),
        format: info.format,
        arch: info.arch,
        bits: info.bits,
        reason: info.reason,
        detail: info.detail.as_str(),
        guardian_format: info.guardian_format(),
        guardian_arch: info.guardian_arch(),
        engine_name: engine.map(|e| e.name.clone()),
        engine_path: engine.map(|e| e.path.to_string_lossy().into_owned()),
        would_use_variant: engine.map(|e| e.name.clone()),
        engine_variants: probe.variants.clone(),
        source_app_dir: source_app_dir.to_string_lossy().into_owned(),
        exe_name,
        container_dir: container_dir.to_string_lossy().into_owned(),
        mount_c: container_dir.to_string_lossy().into_owned(),
        cwd: container_dir.to_string_lossy().into_owned(),
        env,
        timeout_secs: 0,
        memory_mb: 0,
        memsize_mb: opts.memsize_mb,
        config_path,
        config_text,
        argv,
        blockers,
        warnings,
    })
}

fn sibling_config_path(container_dir: &Path) -> String {
    let name = container_dir
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "app".into());
    let parent: PathBuf = container_dir
        .parent()
        .map(|p| p.to_path_buf())
        .unwrap_or_default();
    parent
        .join(format!("{name}.engine-dos.conf"))
        .to_string_lossy()
        .into_owned()
}

impl LaunchPlan {
    pub fn to_json(&self) -> String {
        let env: Vec<String> = self
            .env
            .iter()
            .map(|(k, v)| format!("{}: {}", json::quote(k), json::quote(v)))
            .collect();
        let guardian: Vec<String> = GUARDIAN_DEFAULTS
            .iter()
            .map(|(k, v)| format!("{}: {}", json::quote(k), json::quote(v)))
            .collect();
        let preference: Vec<String> = KNOWN_ENGINES.iter().map(|n| json::quote(n)).collect();
        let detected_only: Vec<String> = VARIANT_ENGINES
            .iter()
            .filter(|n| !KNOWN_ENGINES.contains(n))
            .map(|n| json::quote(n))
            .collect();
        format!(
            "{{\n  \"route\": \"dos\",\n  \"engine\": \"dos\",\n  \"format\": {format},\n  \"guardian_format\": {gformat},\n  \"arch\": {arch},\n  \"guardian_arch\": {garch},\n  \"bits\": {bits},\n  \"reason\": {reason},\n  \"detail\": {detail},\n  \"argv\": {argv},\n  \"env\": {{{env}}},\n  \"cwd\": {cwd},\n  \"container_dir\": {container},\n  \"guardian\": {{{guardian}}},\n  \"limits\": {{\"timeout_secs\": {timeout}, \"memory_mb\": {memory}}},\n  \"dry_run\": {dry_run},\n  \"launchable\": {launchable},\n  \"engine_impl\": {{\"name\": {engine_name}, \"path\": {engine_path}}},\n  \"engine_variants\": {engine_variants},\n  \"engine_selection\": {{\"would_use\": {would_use}, \"preference_order\": [{preference}], \"selection_held\": {selection_held}, \"detected_only\": [{detected_only}]}},\n  \"source_app_dir\": {source},\n  \"exe\": {exe},\n  \"mount\": {{\"c\": {mount_c}}},\n  \"memsize_mb\": {memsize},\n  \"config_path\": {config_path},\n  \"config\": {config},\n  \"blockers\": {blockers},\n  \"warnings\": {warnings}\n}}",
            format = json::quote(self.format),
            gformat = json::quote(self.guardian_format),
            arch = json::quote(self.arch),
            garch = json::quote(self.guardian_arch),
            bits = self.bits,
            reason = json::quote(self.reason),
            detail = json::quote(self.detail),
            argv = json::string_array(&self.argv, "  "),
            env = env.join(", "),
            cwd = json::quote(&self.cwd),
            container = json::quote(&self.container_dir),
            guardian = guardian.join(", "),
            timeout = self.timeout_secs,
            memory = self.memory_mb,
            dry_run = self.dry_run,
            launchable = self.launchable,
            engine_name = json::opt_string(&self.engine_name),
            engine_path = json::opt_string(&self.engine_path),
            engine_variants = variants_json(&self.engine_variants),
            would_use = json::opt_string(&self.would_use_variant),
            preference = preference.join(", "),
            selection_held = SELECTION_HELD,
            detected_only = detected_only.join(", "),
            source = json::quote(&self.source_app_dir),
            exe = json::quote(&self.exe_name),
            mount_c = json::quote(&self.mount_c),
            memsize = self.memsize_mb,
            config_path = json::quote(&self.config_path),
            config = json::quote(&self.config_text),
            blockers = json::string_array(&self.blockers, "  "),
            warnings = json::string_array(&self.warnings, "  "),
        )
    }
}
