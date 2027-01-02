//! Probing for a DOS engine. Absence is a normal result, never an
//! error: the launch plan reports it as a blocker instead.
//!
//! Two different questions live here, and they must not be conflated:
//!
//! * **Drivable engines** ([`KNOWN_ENGINES`]): the DOSBox-family
//!   binaries this crate knows how to drive (`-conf` argv + the
//!   generated config dialect), searched on PATH only, in preference
//!   order. This is the only set a plan may select and the executor
//!   may spawn. It is unchanged by variant probing.
//! * **Detected variants** ([`VARIANT_ENGINES`]): every DOS-engine
//!   variant we can recognise — the drivable DOSBox family plus
//!   `dosemu2`/`dosemu` — searched on PATH *and* in
//!   [`KNOWN_LOCATIONS`], recorded for reporting only. The DOS engine
//!   choice (DOSBox-X vs DOSEMU2 vs write-own) is the held
//!   decision, so a detected DOSEMU variant is never selected, never
//!   an override, and never makes a plan launchable; likewise a
//!   drivable binary found only in a known location (off PATH) is
//!   recorded but not selected, so probing changes no launch
//!   behaviour — it only records what is installed.
//!
//! Presence only: probing never executes a candidate binary. The
//! existing probe pattern is a filesystem check, and there is no
//! safe `--version` to run instead — DOSBox-family binaries may
//! open an SDL window or wait on a config, DOSEMU's flag semantics
//! differ, and std-only probing has no timeout machinery. So
//! `version` is always `None` (JSON `null`) until a variant is
//! chosen and its version probe can be designed for that engine.

use crate::json;
use std::ffi::OsString;
use std::path::{Path, PathBuf};

/// Engines we know how to drive, in preference order: the maintained
/// Staging fork first, then DOSBox-X (widest compatibility), then the
/// original DOSBox (0.74-3, proven on the reference system). Selection is
/// PATH-only and this order is the current default — variant probing
/// below does not reorder or extend it.
pub const KNOWN_ENGINES: [&str; 3] = ["dosbox-staging", "dosbox-x", "dosbox"];

/// Every DOS-engine variant probing can detect, drivable ones first
/// (same order as [`KNOWN_ENGINES`]), then the DOSEMU family.
/// Detection is reporting only: membership here does not make a
/// binary selectable — see [`EngineVariant::drivable`].
pub const VARIANT_ENGINES: [&str; 5] =
    ["dosbox-staging", "dosbox-x", "dosbox", "dosemu2", "dosemu"];

/// Standard install locations searched for *variant detection* in
/// addition to PATH (Debian: system binaries in `/usr/bin`, games
/// historically in `/usr/games`). A hit here is recorded with
/// `source: "known-location"` but, being off PATH, is not selected:
/// selection stays PATH-only so recording changes no behaviour.
pub const KNOWN_LOCATIONS: [&str; 4] = ["/usr/local/bin", "/usr/bin", "/bin", "/usr/games"];

/// The engine choice is held (the maintainers' decision: DOSBox-X vs DOSEMU2
/// vs write-own). Recorded in probe/plan JSON so a reader never
/// mistakes detection for selection.
pub const SELECTION_HELD: bool = true;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Engine {
    pub name: String,
    pub path: PathBuf,
}

/// One detected DOS-engine variant. Reporting only: `drivable`
/// variants are exactly [`KNOWN_ENGINES`]; the rest are detected
/// because the held engine decision needs to know they exist.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EngineVariant {
    pub name: String,
    /// `"dosbox"` or `"dosemu"`.
    pub family: &'static str,
    pub path: PathBuf,
    /// `"path"` or `"known-location"`.
    pub source: &'static str,
    /// True only for [`KNOWN_ENGINES`] — the binaries a plan may
    /// select. DOSEMU variants are never drivable here: their CLI
    /// and config dialect are not the DOSBox `-conf` shape the
    /// executor spawns, and choosing them is the held decision.
    pub drivable: bool,
    /// True when selecting this variant is part of the held engine
    /// decision (the DOSEMU family today).
    pub held: bool,
    /// Always `None`: presence-only probing, never executed (see
    /// module docs). Serialised as JSON `null`, not omitted, so the
    /// absence of a version is explicit.
    pub version: Option<String>,
}

impl EngineVariant {
    pub fn to_json(&self) -> String {
        format!(
            "{{\"name\": {}, \"family\": {}, \"path\": {}, \"source\": {}, \
             \"drivable\": {}, \"held\": {}, \"version\": {}}}",
            json::quote(&self.name),
            json::quote(self.family),
            json::quote(&self.path.to_string_lossy()),
            json::quote(self.source),
            self.drivable,
            self.held,
            json::opt_string(&self.version),
        )
    }
}

/// JSON array of variants, `[]` when none were detected.
pub fn variants_json(variants: &[EngineVariant]) -> String {
    let items: Vec<String> = variants.iter().map(|v| v.to_json()).collect();
    format!("[{}]", items.join(", "))
}

/// Family of a variant name, or `None` if it is not a variant we
/// recognise at all.
pub fn variant_family(name: &str) -> Option<&'static str> {
    match name {
        "dosbox-staging" | "dosbox-x" | "dosbox" => Some("dosbox"),
        "dosemu2" | "dosemu" => Some("dosemu"),
        _ => None,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeResult {
    /// Every drivable engine found on PATH, in preference order.
    /// This — and only this — drives selection.
    pub found: Vec<Engine>,
    /// Drivable names searched on PATH, in preference order.
    pub searched: Vec<String>,
    /// Every variant detected on PATH or in the known locations,
    /// in [`VARIANT_ENGINES`] order, one entry per name (a PATH hit
    /// wins over a known-location hit). Recording only.
    pub variants: Vec<EngineVariant>,
    /// Variant names searched, in [`VARIANT_ENGINES`] order.
    pub searched_variants: Vec<String>,
}

impl ProbeResult {
    pub fn preferred(&self) -> Option<&Engine> {
        self.found.first()
    }
    pub fn is_absent(&self) -> bool {
        self.found.is_empty()
    }
    /// Detected variants a plan should call out as not selected:
    /// the DOSEMU family (held decision, always), and — when nothing
    /// was selected — drivable binaries found only off PATH, which
    /// explain why detection did not make the plan launchable.
    /// Drivable PATH variants that merely lost the preference order
    /// are recorded in `variants` without a callout.
    pub fn detected_not_selected(&self, selected: Option<&Engine>) -> Vec<&EngineVariant> {
        self.variants
            .iter()
            .filter(|v| !v.drivable || (selected.is_none() && v.source != "path"))
            .collect()
    }
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

fn path_dirs(path_var: &Option<OsString>) -> Vec<PathBuf> {
    match path_var {
        Some(v) => std::env::split_paths(v).collect(),
        None => Vec::new(),
    }
}

/// First executable `name` in `dirs`, if any. An empty PATH entry
/// means "." in POSIX shells; `split_paths` yields "" for it, so it
/// is treated as the current directory.
fn find_in_dirs(name: &str, dirs: &[PathBuf]) -> Option<PathBuf> {
    for dir in dirs {
        let candidate = if dir.as_os_str().is_empty() {
            PathBuf::from(".").join(name)
        } else {
            dir.join(name)
        };
        if is_executable_file(&candidate) {
            return Some(candidate);
        }
    }
    None
}

/// Probe an explicit PATH value plus explicit known locations
/// (tests pass synthetic ones, so detection is deterministic on a
/// box with real engines installed). Drivable selection is PATH
/// only; known locations feed variant detection only.
pub fn probe_in_with_locations(
    path_var: Option<OsString>,
    known_locations: &[PathBuf],
) -> ProbeResult {
    let dirs = path_dirs(&path_var);
    let mut found = Vec::new();
    for name in KNOWN_ENGINES {
        if let Some(path) = find_in_dirs(name, &dirs) {
            found.push(Engine {
                name: name.to_string(),
                path,
            });
        }
    }
    let mut variants = Vec::new();
    for name in VARIANT_ENGINES {
        let (path, source) = match find_in_dirs(name, &dirs) {
            Some(p) => (p, "path"),
            None => match find_in_dirs(name, known_locations) {
                Some(p) => (p, "known-location"),
                None => continue,
            },
        };
        let drivable = KNOWN_ENGINES.contains(&name);
        variants.push(EngineVariant {
            name: name.to_string(),
            family: variant_family(name).expect("VARIANT_ENGINES are all known variants"),
            path,
            source,
            drivable,
            held: !drivable,
            version: None,
        });
    }
    ProbeResult {
        found,
        searched: KNOWN_ENGINES.iter().map(|s| s.to_string()).collect(),
        variants,
        searched_variants: VARIANT_ENGINES.iter().map(|s| s.to_string()).collect(),
    }
}

/// Probe an explicit PATH value, with variant detection also
/// checking [`KNOWN_LOCATIONS`].
pub fn probe_in(path_var: Option<OsString>) -> ProbeResult {
    let known: Vec<PathBuf> = KNOWN_LOCATIONS.iter().map(PathBuf::from).collect();
    probe_in_with_locations(path_var, &known)
}

/// Probe the process PATH.
pub fn probe() -> ProbeResult {
    probe_in(std::env::var_os("PATH"))
}

/// Resolve an explicit engine override: either a known drivable name
/// (looked up on PATH) or a path whose file name is a known drivable
/// engine. Returns None when the override names an unknown engine,
/// a detected-but-held variant (`dosemu`/`dosemu2` — detection is
/// not selection), or is not executable.
pub fn resolve_override(spec: &str, path_var: Option<OsString>) -> Option<Engine> {
    let as_path = PathBuf::from(spec);
    if spec.contains('/') {
        let name = as_path.file_name()?.to_str()?.to_string();
        if KNOWN_ENGINES.contains(&name.as_str()) && is_executable_file(&as_path) {
            return Some(Engine {
                name,
                path: as_path,
            });
        }
        return None;
    }
    if !KNOWN_ENGINES.contains(&spec) {
        return None;
    }
    probe_in(path_var)
        .found
        .into_iter()
        .find(|e| e.name == spec)
}
