//! Probing PATH for a DOSBox-family engine. Absence is a normal result,
//! never an error: the launch plan reports it as a blocker instead.

use std::ffi::OsString;
use std::path::PathBuf;

/// Engines we know how to drive, in preference order: the maintained
/// Staging fork first, then DOSBox-X (widest compatibility), then the
/// original DOSBox.
pub const KNOWN_ENGINES: [&str; 3] = ["dosbox-staging", "dosbox-x", "dosbox"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Engine {
    pub name: String,
    pub path: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeResult {
    /// Every known engine found, in preference order.
    pub found: Vec<Engine>,
    /// Names searched, in preference order.
    pub searched: Vec<String>,
}

impl ProbeResult {
    pub fn preferred(&self) -> Option<&Engine> {
        self.found.first()
    }
    pub fn is_absent(&self) -> bool {
        self.found.is_empty()
    }
}

fn is_executable_file(path: &std::path::Path) -> bool {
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

/// Probe an explicit PATH value (tests pass a synthetic one).
pub fn probe_in(path_var: Option<OsString>) -> ProbeResult {
    let dirs: Vec<PathBuf> = match &path_var {
        Some(v) => std::env::split_paths(v).collect(),
        None => Vec::new(),
    };
    let mut found = Vec::new();
    for name in KNOWN_ENGINES {
        for dir in &dirs {
            // An empty PATH entry means "." in POSIX shells; split_paths
            // yields "" for it. Treat it as the current directory.
            let candidate = if dir.as_os_str().is_empty() {
                PathBuf::from(".").join(name)
            } else {
                dir.join(name)
            };
            if is_executable_file(&candidate) {
                found.push(Engine {
                    name: name.to_string(),
                    path: candidate,
                });
                break;
            }
        }
    }
    ProbeResult {
        found,
        searched: KNOWN_ENGINES.iter().map(|s| s.to_string()).collect(),
    }
}

/// Probe the process PATH.
pub fn probe() -> ProbeResult {
    probe_in(std::env::var_os("PATH"))
}

/// Resolve an explicit engine override: either a known name (looked up on
/// PATH) or a path whose file name is a known engine. Returns None when
/// the override names an unknown engine or is not executable.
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
