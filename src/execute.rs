//! Executor: the only code path that launches an engine, and only
//! when explicitly asked (`plan --execute`).
//!
//! Spec basis (AI-SPEC §§5–6): the plan fully describes what will be
//! allowed before anything runs, and "the executor runs exactly the
//! plan". Guardian defaults for `dos` allow `display`/`audio`, deny
//! `fs-read-system`/`spawn-process`, and mark the rest `ask` —
//! "prompt the user once" (choices: allow once, allow and remember
//! per binary hash, deny). An unresolved `ask` must therefore never
//! be silently approved here: execution refuses unless the caller
//! passes `accept_guardian_ask`, the user's explicit allow-once
//! answer for this launch. Accepting does not grant those
//! capabilities in the plan — the config still mounts only the
//! container as C:, env is still the §6 allowlist, and no network /
//! home mount is added; it acknowledges that DOSBox-family
//! enforcement is cooperative (mount/env), not a sandbox, until
//! namespace wrapping lands (spec §8).
//!
//! Staging rules (source_app_dir -> container_dir):
//! - refuse if source and container are the same directory or one
//!   contains the other;
//! - copy regular files recursively; symlinks and special files are
//!   skipped (counted), never followed, so nothing outside the
//!   source tree can be pulled into the container;
//! - never overwrite: an existing container file with identical
//!   bytes is kept, one with different bytes refuses the launch
//!   (DOS saves / user edits in the sandbox are not clobbered);
//! - the program file itself must be a regular file, and its bytes
//!   are re-inspected and re-hashed against the plan-time hash both
//!   in the source and after staging, before spawning;
//! - the config is written atomically (temp sibling + rename) at
//!   the plan's `config_path`, a sibling of the container so the DOS
//!   program cannot see it through C:;
//! - spawn is argv-exec, no shell, `env_clear` + the plan's
//!   allowlisted env, cwd = container.

use crate::config::validate_app_dir;
use crate::mz::{inspect, inspect_as_com};
use crate::plan::{env_allowed, fnv1a64_hex, LaunchPlan, GUARDIAN_DEFAULTS};
use crate::probe::KNOWN_ENGINES;
use std::fmt;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Staging caps: a DOS app tree is small; these stop a mistaken
/// broad source dir from being copied wholesale into a container.
pub const MAX_STAGED_FILES: usize = 20_000;
pub const MAX_STAGED_BYTES: u64 = 4 * 1024 * 1024 * 1024;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ExecuteOptions {
    /// The user's explicit allow-once answer to the guardian `ask`
    /// capabilities (spec §5). Never remembered, never defaulted.
    pub accept_guardian_ask: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecuteOutcome {
    pub argv: Vec<String>,
    pub config_path: String,
    pub staged_files: usize,
    pub kept_identical_files: usize,
    pub skipped_symlinks_or_special: usize,
    /// Guardian `ask` capabilities the user accepted for this launch.
    pub guardian_ask_accepted: Vec<String>,
    /// Engine exit code; `None` if killed by a signal.
    pub exit_code: Option<i32>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecuteError(pub String);

impl fmt::Display for ExecuteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}
impl std::error::Error for ExecuteError {}

fn err<T>(msg: impl Into<String>) -> Result<T, ExecuteError> {
    Err(ExecuteError(msg.into()))
}

/// Guardian capabilities whose §5 default verdict is `ask` for `dos`.
pub fn guardian_ask_capabilities() -> Vec<&'static str> {
    GUARDIAN_DEFAULTS
        .iter()
        .filter(|(_, verdict)| *verdict == "ask")
        .map(|(cap, _)| *cap)
        .collect()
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

/// Re-inspect program bytes and check them against the plan: same
/// DOS route/format as planned, same hash as at plan time.
fn verify_program(
    plan: &LaunchPlan,
    bytes: &[u8],
    expected_hash: &str,
    where_: &str,
) -> Result<(), ExecuteError> {
    let info = match plan.format {
        "com" => inspect_as_com(bytes),
        _ => inspect(bytes).map_err(|e| {
            ExecuteError(format!("{where_} program no longer inspects cleanly: {e}"))
        })?,
    };
    if !info.route.is_dos() || info.format != plan.format {
        return err(format!(
            "{where_} program now routes {}/{} ({}), not the planned dos/{}: refusing",
            info.route.as_str(),
            info.reason,
            info.detail.as_str(),
            plan.format
        ));
    }
    let hash = fnv1a64_hex(bytes);
    if hash != expected_hash {
        return err(format!(
            "{where_} program hash {hash} != plan-time hash {expected_hash}: \
             binary changed since planning, refusing (re-plan first)"
        ));
    }
    Ok(())
}

struct StagedFile {
    rel: PathBuf,
    size: u64,
    already_identical: bool,
}

/// Scan the source tree (no writes): collect regular files, count
/// skipped symlinks/specials, and detect destination conflicts.
fn scan_source(
    source: &Path,
    container: &Path,
) -> Result<(Vec<StagedFile>, Vec<PathBuf>, usize), ExecuteError> {
    let mut files = Vec::new();
    let mut dirs = Vec::new();
    let mut skipped = 0usize;
    let mut total_bytes: u64 = 0;
    let mut stack = vec![PathBuf::new()]; // relative dirs to visit
    while let Some(rel_dir) = stack.pop() {
        let abs_dir = source.join(&rel_dir);
        let entries = std::fs::read_dir(&abs_dir).map_err(|e| {
            ExecuteError(format!("cannot read source dir {}: {e}", abs_dir.display()))
        })?;
        for entry in entries {
            let entry =
                entry.map_err(|e| ExecuteError(format!("cannot read source entry: {e}")))?;
            let rel = rel_dir.join(entry.file_name());
            let meta = std::fs::symlink_metadata(entry.path()).map_err(|e| {
                ExecuteError(format!("cannot stat {}: {e}", entry.path().display()))
            })?;
            let ft = meta.file_type();
            if ft.is_symlink() || (!ft.is_file() && !ft.is_dir()) {
                // Never follow: a symlink must not pull host files
                // into the container (§5: container is the whole
                // world; a denied cap must not become granted via a
                // symlinked path).
                skipped += 1;
                continue;
            }
            if ft.is_dir() {
                // A destination file/symlink where a dir is needed
                // is a conflict, not something to replace.
                let dest = container.join(&rel);
                if let Ok(dmeta) = std::fs::symlink_metadata(&dest) {
                    if !dmeta.is_dir() || dmeta.file_type().is_symlink() {
                        return err(format!(
                            "container path {} exists and is not a directory: refusing to overwrite",
                            dest.display()
                        ));
                    }
                }
                dirs.push(rel.clone());
                stack.push(rel);
                continue;
            }
            total_bytes = total_bytes.saturating_add(meta.len());
            if files.len() + 1 > MAX_STAGED_FILES || total_bytes > MAX_STAGED_BYTES {
                return err(format!(
                    "source tree exceeds staging caps ({MAX_STAGED_FILES} files / \
                     {MAX_STAGED_BYTES} bytes): refusing to copy it into a container"
                ));
            }
            let dest = container.join(&rel);
            let already_identical = match std::fs::symlink_metadata(&dest) {
                Ok(dmeta) => {
                    if dmeta.file_type().is_symlink() || !dmeta.is_file() {
                        return err(format!(
                            "container path {} exists and is not a regular file: refusing to overwrite",
                            dest.display()
                        ));
                    }
                    if dmeta.len() != meta.len() {
                        return err(format!(
                            "container file {} already exists with different contents: \
                             refusing to overwrite (DOS saves/edits are kept; \
                             remove the container or use a fresh one to re-stage)",
                            dest.display()
                        ));
                    }
                    let src_bytes = std::fs::read(entry.path()).map_err(|e| {
                        ExecuteError(format!("cannot read {}: {e}", entry.path().display()))
                    })?;
                    let dst_bytes = std::fs::read(&dest).map_err(|e| {
                        ExecuteError(format!("cannot read {}: {e}", dest.display()))
                    })?;
                    if src_bytes != dst_bytes {
                        return err(format!(
                            "container file {} already exists with different contents: \
                             refusing to overwrite (DOS saves/edits are kept; \
                             remove the container or use a fresh one to re-stage)",
                            dest.display()
                        ));
                    }
                    true
                }
                Err(_) => false,
            };
            files.push(StagedFile {
                rel,
                size: meta.len(),
                already_identical,
            });
        }
    }
    Ok((files, dirs, skipped))
}

/// Write `contents` to `path` atomically: temp file in the same
/// directory, fsync, rename over. Refuses a symlinked destination.
fn write_atomic(path: &Path, contents: &str) -> Result<(), ExecuteError> {
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return err(format!(
                "config path {} exists and is not a regular file: refusing",
                path.display()
            ));
        }
    }
    let parent = path.parent().unwrap_or_else(|| Path::new("/"));
    let tmp = parent.join(format!(
        ".{}.tmp-{}",
        path.file_name().unwrap_or_default().to_string_lossy(),
        std::process::id()
    ));
    let write_tmp = || -> Result<(), ExecuteError> {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
            .map_err(|e| ExecuteError(format!("cannot create {}: {e}", tmp.display())))?;
        f.write_all(contents.as_bytes())
            .and_then(|()| f.sync_all())
            .map_err(|e| ExecuteError(format!("cannot write {}: {e}", tmp.display())))?;
        Ok(())
    };
    if let Err(e) = write_tmp() {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    std::fs::rename(&tmp, path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        ExecuteError(format!(
            "cannot move config into place at {}: {e}",
            path.display()
        ))
    })
}

/// Execute exactly `plan`. `expected_exe_hash` is the plan-time
/// `fnv1a64_hex` of the program bytes (identity check, not a
/// security hash). All refusal gates run before any write, except
/// the staging copy itself (a copy failure may leave a partial
/// container; nothing is spawned in that case).
pub fn execute(
    plan: &LaunchPlan,
    expected_exe_hash: &str,
    opts: ExecuteOptions,
) -> Result<ExecuteOutcome, ExecuteError> {
    // --- Gate 1: plan must be launchable, engine present. ---
    if !plan.blockers.is_empty() {
        return err(format!(
            "plan has blockers, refusing to execute: {}",
            plan.blockers.join("; ")
        ));
    }
    if !plan.launchable {
        return err("plan is not launchable, refusing to execute");
    }
    let (Some(engine_name), Some(engine_path)) = (&plan.engine_name, &plan.engine_path) else {
        return err("no DOSBox-family engine in plan, refusing to execute");
    };
    if !KNOWN_ENGINES.contains(&engine_name.as_str()) {
        return err(format!(
            "engine_impl {engine_name:?} is not a known DOSBox-family engine: refusing"
        ));
    }
    // Executor runs exactly the plan (§6): argv must be precisely
    // [engine, -conf, config_path], nothing smuggled in.
    let expected_argv = vec![
        engine_path.clone(),
        "-conf".to_string(),
        plan.config_path.clone(),
    ];
    if plan.argv != expected_argv {
        return err(format!(
            "plan argv {:?} is not exactly [engine, -conf, config_path]: refusing",
            plan.argv
        ));
    }
    if !is_executable_file(Path::new(engine_path)) {
        return err(format!(
            "engine {engine_path} is not an executable file: refusing"
        ));
    }

    // --- Gate 2: guardian `ask` must be explicitly resolved (§5). ---
    let ask = guardian_ask_capabilities();
    if !ask.is_empty() && !opts.accept_guardian_ask {
        return err(format!(
            "guardian ask capabilities unresolved: {} (spec \u{00a7}5: ask = prompt \
             the user; display/audio are allowed, fs-read-system/spawn-process \
             denied, and the config mounts only the container). Refusing to \
             silently approve: re-run with --accept-guardian-ask to allow once \
             for this launch (not remembered, and no extra mount/network/env \
             is granted)",
            ask.join(", ")
        ));
    }

    // --- Gate 3: paths, env, config shape — exactly as planned. ---
    let source = validate_app_dir(Path::new(&plan.source_app_dir))
        .map_err(|e| ExecuteError(e.to_string()))?;
    let container = validate_app_dir(Path::new(&plan.container_dir))
        .map_err(|e| ExecuteError(e.to_string()))?;
    if plan.mount_c != plan.container_dir || plan.cwd != plan.container_dir {
        return err("plan mount_c/cwd must be exactly container_dir: refusing");
    }
    let source_canon = std::fs::canonicalize(&source)
        .map_err(|e| ExecuteError(format!("source app dir {}: {e}", source.display())))?;
    if !source_canon.is_dir() {
        return err(format!(
            "source app dir {} is not a directory: refusing",
            source.display()
        ));
    }
    // Container may not exist yet; compare lexically against the
    // canonical source, and canonically when it does exist.
    let container_cmp = std::fs::canonicalize(&container).unwrap_or_else(|_| container.clone());
    if container_cmp == source_canon
        || container_cmp.starts_with(&source_canon)
        || source_canon.starts_with(&container_cmp)
    {
        return err(format!(
            "container {} and source {} must be separate trees (neither may \
             contain the other): refusing",
            container.display(),
            source.display()
        ));
    }
    if let Ok(meta) = std::fs::symlink_metadata(&container) {
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return err(format!(
                "container {} exists and is not a directory: refusing",
                container.display()
            ));
        }
    }
    // Config must be the planned sibling of the container, outside
    // both trees, so the DOS program cannot reach it through C:.
    let config_path = PathBuf::from(&plan.config_path);
    let expected_config = container
        .parent()
        .map(|p| {
            p.join(format!(
                "{}.engine-dos.conf",
                container.file_name().unwrap_or_default().to_string_lossy()
            ))
        })
        .unwrap_or_default();
    if config_path != expected_config {
        return err(format!(
            "plan config_path {} is not the container sibling {}: refusing",
            plan.config_path,
            expected_config.display()
        ));
    }
    // Config must mount exactly the container, once.
    let mount_lines: Vec<&str> = plan
        .config_text
        .lines()
        .filter(|l| l.trim_start().to_ascii_lowercase().starts_with("mount "))
        .collect();
    let expected_mount = format!("mount c \"{}\"", plan.container_dir);
    if mount_lines != [expected_mount.as_str()] {
        return err(format!(
            "plan config must contain exactly one mount line {expected_mount:?}, \
             found {mount_lines:?}: refusing"
        ));
    }
    // Env must be the §6 allowlist, HOME mapped into the container.
    for (k, v) in &plan.env {
        if k == "HOME" {
            if v != &plan.container_dir {
                return err("plan env HOME is not mapped into the container: refusing");
            }
        } else if !env_allowed(k) {
            return err(format!("plan env contains non-allowlisted {k}: refusing"));
        }
    }

    // --- Gate 4: program identity, before any write. ---
    let exe_source = source_canon.join(&plan.exe_name);
    match std::fs::symlink_metadata(&exe_source) {
        Ok(meta) if meta.is_file() && !meta.file_type().is_symlink() => {}
        _ => {
            return err(format!(
                "program {} is not a regular file (symlinks refused): refusing",
                exe_source.display()
            ))
        }
    }
    let exe_bytes = std::fs::read(&exe_source)
        .map_err(|e| ExecuteError(format!("cannot read {}: {e}", exe_source.display())))?;
    verify_program(plan, &exe_bytes, expected_exe_hash, "source")?;

    // --- Gate 5: scan staging (still no writes). ---
    let (files, dirs, skipped) = scan_source(&source_canon, &container)?;
    if !files.iter().any(|f| f.rel == Path::new(&plan.exe_name)) {
        return err(format!(
            "program {} not found in source tree scan: refusing",
            plan.exe_name
        ));
    }
    let _ = files.iter().map(|f| f.size).sum::<u64>(); // caps checked in scan

    // --- Writes: container, staged files, config. ---
    if let Some(parent) = container.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| ExecuteError(format!("cannot create {}: {e}", parent.display())))?;
    }
    std::fs::create_dir_all(&container).map_err(|e| {
        ExecuteError(format!(
            "cannot create container {}: {e}",
            container.display()
        ))
    })?;
    // Re-check after creation: the container we write into must not
    // resolve into/over the source tree via a symlinked parent.
    let container_canon = std::fs::canonicalize(&container).map_err(|e| {
        ExecuteError(format!(
            "cannot resolve container {}: {e}",
            container.display()
        ))
    })?;
    if container_canon == source_canon
        || container_canon.starts_with(&source_canon)
        || source_canon.starts_with(&container_canon)
    {
        return err("container resolves into the source tree via a symlink: refusing");
    }

    for rel in &dirs {
        let dest = container.join(rel);
        std::fs::create_dir_all(&dest)
            .map_err(|e| ExecuteError(format!("cannot create {}: {e}", dest.display())))?;
    }
    let mut staged = 0usize;
    let mut kept = 0usize;
    for file in &files {
        if file.already_identical {
            kept += 1;
            continue;
        }
        let src = source_canon.join(&file.rel);
        let dest = container.join(&file.rel);
        if let Some(parent) = dest.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| ExecuteError(format!("cannot create {}: {e}", parent.display())))?;
        }
        // create_new: never overwrite, even if the scan raced.
        let bytes = std::fs::read(&src)
            .map_err(|e| ExecuteError(format!("cannot read {}: {e}", src.display())))?;
        let mut out = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&dest)
            .map_err(|e| {
                ExecuteError(format!(
                    "cannot create staged file {} (refusing to overwrite): {e}",
                    dest.display()
                ))
            })?;
        out.write_all(&bytes)
            .map_err(|e| ExecuteError(format!("cannot write {}: {e}", dest.display())))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            // DOS programs expect to write their own files/saves;
            // a read-only source must not make the sandbox copy
            // read-only.
            let _ = out.set_permissions(std::fs::Permissions::from_mode(0o644));
        }
        staged += 1;
    }

    write_atomic(&config_path, &plan.config_text)?;

    // --- Final identity check on the staged program, then spawn. ---
    let staged_exe = container.join(&plan.exe_name);
    let staged_bytes = std::fs::read(&staged_exe)
        .map_err(|e| ExecuteError(format!("cannot read staged {}: {e}", staged_exe.display())))?;
    verify_program(plan, &staged_bytes, expected_exe_hash, "staged")?;
    if !is_executable_file(Path::new(engine_path)) {
        return err(format!(
            "engine {engine_path} is no longer executable: refusing"
        ));
    }

    let status = Command::new(&plan.argv[0])
        .args(&plan.argv[1..])
        .env_clear()
        .envs(plan.env.iter().cloned())
        .current_dir(&container)
        .status()
        .map_err(|e| ExecuteError(format!("cannot spawn {}: {e}", plan.argv[0])))?;

    Ok(ExecuteOutcome {
        argv: plan.argv.clone(),
        config_path: plan.config_path.clone(),
        staged_files: staged,
        kept_identical_files: kept,
        skipped_symlinks_or_special: skipped,
        guardian_ask_accepted: ask.iter().map(|s| s.to_string()).collect(),
        exit_code: status.code(),
    })
}
