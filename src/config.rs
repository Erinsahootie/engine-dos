//! DOSBox-family config generation.
//!
//! Safety rule: the only host directory ever mounted is the per-app
//! directory, as drive C:. The host root (or any system/home directory)
//! is rejected outright, and paths/exe names that could break out of the
//! config file's line-based syntax (newlines, quotes, controls) are
//! rejected rather than escaped — DOSBox config parsing differs subtly
//! between forks, so refusing is the only portable guarantee.

use std::fmt;
use std::path::{Component, Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cycles {
    Auto,
    Max,
    Fixed(u32),
}

impl Cycles {
    pub fn parse(s: &str) -> Result<Cycles, ConfigError> {
        match s {
            "auto" => Ok(Cycles::Auto),
            "max" => Ok(Cycles::Max),
            other => match other.parse::<u32>() {
                Ok(n) if (100..=200_000).contains(&n) => Ok(Cycles::Fixed(n)),
                _ => Err(ConfigError::BadCycles(s.to_string())),
            },
        }
    }
    pub fn as_str(self) -> String {
        match self {
            Cycles::Auto => "auto".into(),
            Cycles::Max => "max".into(),
            Cycles::Fixed(n) => n.to_string(),
        }
    }
}

/// Machine types understood across the DOSBox family (common subset).
pub const MACHINES: [&str; 11] = [
    "hercules",
    "cga",
    "tandy",
    "ega",
    "vgaonly",
    "svga_s3",
    "svga_et3000",
    "svga_et4000",
    "svga_paradise",
    "vesa_nolfb",
    "vesa_oldvbe",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigOptions {
    pub machine: String,
    pub cycles: Cycles,
    pub memsize_mb: u32,
}

impl Default for ConfigOptions {
    fn default() -> Self {
        ConfigOptions {
            machine: "svga_s3".into(),
            cycles: Cycles::Auto,
            memsize_mb: 16,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigError {
    /// App dir is not absolute; the mount plan must be unambiguous.
    AppDirNotAbsolute(String),
    /// App dir is the host root or a system/home directory.
    AppDirTooBroad(String),
    /// Path or name contains characters unsafe in a config file.
    UnsafeCharacters(String),
    /// Exe name is not a bare DOS program name (NAME.EXE/.COM only;
    /// .BAT has no spec format/route, so it is refused).
    BadExeName(String),
    BadCycles(String),
    BadMachine(String),
    BadMemsize(u32),
    /// Inspected file does not route to DOS; spec §6: no plan.
    NotDosRoute {
        route: String,
        reason: String,
        detail: String,
    },
    /// Engine implementation is not a known DOSBox-family binary.
    /// In particular `qemu`/`wasm` are later engines (spec
    /// \u{00a7}\u{00a7}4-6), never approvable as a DOS engine_impl.
    UnknownEngineImpl(String),
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ConfigError::AppDirNotAbsolute(p) => {
                write!(f, "app directory must be an absolute path: {p}")
            }
            ConfigError::AppDirTooBroad(p) => write!(
                f,
                "refusing to mount host root/system/home directory as C: : {p}"
            ),
            ConfigError::UnsafeCharacters(p) => {
                write!(f, "unsafe characters (newline/quote/control) in: {p:?}")
            }
            ConfigError::BadExeName(n) => {
                write!(f, "exe must be a bare NAME.EXE/.COM file name: {n:?}")
            }
            ConfigError::BadCycles(s) => {
                write!(f, "cycles must be auto, max, or 100..=200000: {s:?}")
            }
            ConfigError::BadMachine(s) => {
                write!(f, "unknown machine {s:?} (known: {})", MACHINES.join(", "))
            }
            ConfigError::BadMemsize(n) => write!(f, "memsize must be 1..=64 MB: {n}"),
            ConfigError::NotDosRoute {
                route,
                reason,
                detail,
            } => write!(
                f,
                "file routes {route}/{reason} ({detail}), not dos: no launch plan"
            ),
            ConfigError::UnknownEngineImpl(n) => write!(
                f,
                "engine_impl {n:?} is not a known DOSBox-family engine \
                 (qemu/wasm are later engines, not approvable): no launch plan"
            ),
        }
    }
}
impl std::error::Error for ConfigError {}

fn has_unsafe_chars(s: &str) -> bool {
    s.chars()
        .any(|c| c == '"' || (c as u32) < 0x20 || c == '\u{7f}')
}

/// Top-level directories that must never become a DOS drive, plus any
/// home directory itself (`/home/<user>`): a per-app dir lives *below*
/// those, never equal to them.
fn is_too_broad(path: &Path) -> bool {
    let comps: Vec<String> = path
        .components()
        .filter_map(|c| match c {
            Component::Normal(s) => Some(s.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect();
    match comps.len() {
        0 => true, // "/"
        1 => true, // "/etc", "/home", "/usr", ...
        2 => comps[0] == "home" || comps[0] == "Users",
        _ => false,
    }
}

/// Validate and normalize the per-app directory for mounting as C:.
/// Lexical only (the directory need not exist for a dry-run plan), but
/// `..` components are rejected so the mount cannot wander.
pub fn validate_app_dir(app_dir: &Path) -> Result<PathBuf, ConfigError> {
    let shown = app_dir.to_string_lossy().into_owned();
    if has_unsafe_chars(&shown) {
        return Err(ConfigError::UnsafeCharacters(shown));
    }
    if !app_dir.is_absolute() {
        return Err(ConfigError::AppDirNotAbsolute(shown));
    }
    if app_dir
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(ConfigError::UnsafeCharacters(shown));
    }
    // Strip a trailing slash (except root, rejected next anyway).
    let normalized = PathBuf::from(shown.trim_end_matches('/'));
    let normalized = if normalized.as_os_str().is_empty() {
        PathBuf::from("/")
    } else {
        normalized
    };
    if is_too_broad(&normalized) {
        return Err(ConfigError::AppDirTooBroad(shown));
    }
    Ok(normalized)
}

/// Validate a bare DOS program name. Long names are allowed (DOSBox maps
/// them), but separators, quotes, controls, and odd extensions are not.
pub fn validate_exe_name(name: &str) -> Result<String, ConfigError> {
    if has_unsafe_chars(name) || name.contains('/') || name.contains('\\') {
        return Err(ConfigError::BadExeName(name.to_string()));
    }
    let Some((stem, ext)) = name.rsplit_once('.') else {
        return Err(ConfigError::BadExeName(name.to_string()));
    };
    let ext_ok = ["exe", "com"].iter().any(|e| ext.eq_ignore_ascii_case(e));
    let stem_ok = !stem.is_empty()
        && stem.len() <= 64
        && stem
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '$' | '~'));
    if !ext_ok || !stem_ok {
        return Err(ConfigError::BadExeName(name.to_string()));
    }
    Ok(name.to_string())
}

pub fn validate_options(opts: &ConfigOptions) -> Result<(), ConfigError> {
    if !MACHINES.contains(&opts.machine.as_str()) {
        return Err(ConfigError::BadMachine(opts.machine.clone()));
    }
    if !(1..=64).contains(&opts.memsize_mb) {
        return Err(ConfigError::BadMemsize(opts.memsize_mb));
    }
    Ok(())
}

/// Generate the config text. Only the per-app dir is mounted, as C:;
/// the program runs from C: and DOS exits when it finishes.
pub fn generate(
    app_dir: &Path,
    exe_name: &str,
    opts: &ConfigOptions,
) -> Result<String, ConfigError> {
    let app_dir = validate_app_dir(app_dir)?;
    let exe_name = validate_exe_name(exe_name)?;
    validate_options(opts)?;
    let mount_path = app_dir.to_string_lossy();
    Ok(format!(
        "# Generated by engine-dos. Only the container directory is mounted (C:).\n\
         [sdl]\n\
         fullscreen=false\n\
         \n\
         [dosbox]\n\
         machine={machine}\n\
         memsize={memsize}\n\
         \n\
         [cpu]\n\
         core=auto\n\
         cycles={cycles}\n\
         \n\
         [autoexec]\n\
         mount c \"{mount_path}\"\n\
         c:\n\
         {exe_name}\n\
         exit\n",
        machine = opts.machine,
        memsize = opts.memsize_mb,
        cycles = opts.cycles.as_str(),
    ))
}
