//! engine-dos CLI. Dry-run by default (writes nothing, launches
//! nothing); `plan --execute --accept-guardian-ask` stages the app
//! into its container, writes the config, and spawns the engine.
//! Headless engine: probe/plan JSON is surfaced by the launcher
//! and GUI; this crate draws no UI.

use engine_dos::config::{generate, ConfigOptions, Cycles};
use engine_dos::execute::{self, ExecuteOptions};
use engine_dos::json;
use engine_dos::mz::{inspect, inspect_as_com, MzInfo};
use engine_dos::plan;
use engine_dos::probe;
use std::path::PathBuf;
use std::process::ExitCode;

const USAGE: &str = "\
engine-dos — Universal DOS engine (DOSBox-family)

USAGE:
  engine-dos probe [--json]
  engine-dos inspect <file> [--json] [--format mz-dos|com]
  engine-dos config --app-dir <dir> --exe <NAME.EXE> [--machine M] [--cycles C] [--memsize MB]
  engine-dos plan (--app-dir <dir> --exe <NAME.EXE> | --file <path>)
                  [--container-dir <dir>] [--format mz-dos|com]
                  [--engine <name|path>] [--machine M] [--cycles C] [--memsize MB]
                  [--dry-run | --execute --accept-guardian-ask]
  engine-dos --help | --version

probe reports drivable DOSBox-family engines on PATH plus every
detected DOS-engine variant (dosbox-staging/dosbox-x/dosbox and
dosemu2/dosemu, PATH + known locations; presence only, never
executed, version null). Detection is recording only: the DOS
engine choice is held, so DOSEMU variants and off-PATH binaries
are never selected. plan records detected variants and
engine_selection.would_use under the unchanged default preference.
plan prints a JSON dry-run launch plan, writes nothing, and
launches nothing (--dry-run is the explicit form of the default).
plan --execute stages source_app_dir into container_dir (regular
files only, symlinks skipped, never overwriting differing files),
writes the config atomically at config_path, and spawns the engine
with exactly the plan argv/env/cwd. Guardian ask capabilities
(fs-read-home, fs-write-home, network, clipboard, devices) are
never silently approved: --execute also requires
--accept-guardian-ask, the user's allow-once answer for this launch
(display/audio allowed; fs-read-system/spawn-process denied; only
the container is mounted). The program file is always inspected
(route is sniffed, never taken from the extension); a non-DOS route
produces no plan. .COM has no magic: assert it with --format com.
Default container (mounted as C:, source staged into it):
$HOME/.universal/containers/dos/<app>-<hash>. Only the container
directory is ever mounted, as drive C:.";

struct Args {
    positional: Vec<String>,
    flags: Vec<(String, Option<String>)>,
}

/// Parse CLI arguments into structured options.
fn parse_args(rest: &[String]) -> Result<Args, String> {
    let mut positional = Vec::new();
    let mut flags = Vec::new();
    let mut i = 0;
    while i < rest.len() {
        let a = &rest[i];
        if let Some(name) = a.strip_prefix("--") {
            if matches!(
                name,
                "json" | "execute" | "dry-run" | "accept-guardian-ask" | "help" | "version"
            ) {
                flags.push((name.to_string(), None));
            } else {
                let value = rest
                    .get(i + 1)
                    .ok_or_else(|| format!("--{name} needs a value"))?;
                flags.push((name.to_string(), Some(value.clone())));
                i += 1;
            }
        } else {
            positional.push(a.clone());
        }
        i += 1;
    }
    Ok(Args { positional, flags })
}

impl Args {
    /// Value of a `--flag value` pair, when present.
    fn flag(&self, name: &str) -> Option<&str> {
        self.flags
            .iter()
            .find(|(n, _)| n == name)
            .and_then(|(_, v)| v.as_deref())
    }
    /// Whether a boolean flag is present.
    fn has(&self, name: &str) -> bool {
        self.flags.iter().any(|(n, _)| n == name)
    }
}

/// Build engine config options from parsed arguments.
fn options_from(args: &Args) -> Result<ConfigOptions, String> {
    let mut opts = ConfigOptions::default();
    if let Some(m) = args.flag("machine") {
        opts.machine = m.to_string();
    }
    if let Some(c) = args.flag("cycles") {
        opts.cycles = Cycles::parse(c).map_err(|e| e.to_string())?;
    }
    if let Some(m) = args.flag("memsize") {
        opts.memsize_mb = m.parse().map_err(|_| format!("bad --memsize: {m:?}"))?;
    }
    Ok(opts)
}

/// Render the inspection result as JSON for the launcher/GUI.
fn inspect_json(path: &str, info: &MzInfo) -> String {
    let header = match &info.header {
        Some(h) => format!(
            "{{\"bytes_in_last_page\": {}, \"pages_in_file\": {}, \"relocations\": {}, \"header_paragraphs\": {}, \"header_bytes\": {}, \"min_alloc_paragraphs\": {}, \"max_alloc_paragraphs\": {}, \"initial_ss\": {}, \"initial_sp\": {}, \"initial_cs\": {}, \"initial_ip\": {}, \"relocation_table_offset\": {}, \"overlay_number\": {}, \"e_lfanew\": {}, \"declared_image_bytes\": {}}}",
            h.bytes_in_last_page,
            h.pages_in_file,
            h.relocation_count,
            h.header_paragraphs,
            h.header_bytes(),
            h.min_alloc_paragraphs,
            h.max_alloc_paragraphs,
            h.initial_ss,
            h.initial_sp,
            h.initial_cs,
            h.initial_ip,
            h.relocation_table_offset,
            h.overlay_number,
            h.e_lfanew.map(|v| v.to_string()).unwrap_or_else(|| "null".into()),
            h.declared_image_bytes().map(|v| v.to_string()).unwrap_or_else(|| "null".into()),
        ),
        None => "null".to_string(),
    };
    let relocs: Vec<String> = info
        .relocations
        .iter()
        .map(|r| format!("{{\"segment\": {}, \"offset\": {}}}", r.segment, r.offset))
        .collect();
    format!(
        "{{\n  \"file\": {},\n  \"file_len\": {},\n  \"format\": {},\n  \"guardian_format\": {},\n  \"arch\": {},\n  \"guardian_arch\": {},\n  \"bits\": {},\n  \"route\": {},\n  \"reason\": {},\n  \"detail\": {},\n  \"header\": {},\n  \"relocations\": [{}],\n  \"trailing_bytes\": {},\n  \"warnings\": {}\n}}",
        json::quote(path),
        info.file_len,
        json::quote(info.format),
        json::quote(info.guardian_format()),
        json::quote(info.arch),
        json::quote(info.guardian_arch()),
        info.bits,
        json::quote(info.route.as_str()),
        json::quote(info.reason),
        json::quote(info.detail.as_str()),
        header,
        relocs.join(", "),
        info.trailing_bytes
            .map(|v| v.to_string())
            .unwrap_or_else(|| "null".into()),
        json::string_array(&info.warnings, "  "),
    )
}

/// Inspect bytes, honouring an explicit --format assertion. Only
/// `com` needs asserting (no magic); `mz-dos` is the sniffed default.
fn inspect_with_format(data: &[u8], format: Option<&str>) -> Result<MzInfo, String> {
    match format {
        None | Some("mz-dos") => inspect(data).map_err(|e| e.to_string()),
        Some("com") => Ok(inspect_as_com(data)),
        Some(other) => Err(format!(
            "--format must be mz-dos or com, got {other:?} (other formats route elsewhere)"
        )),
    }
}

/// Dispatch the CLI subcommand and return its exit code.
fn run() -> Result<(String, u8), (u8, String)> {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let Some(cmd) = argv.first().map(|s| s.as_str()) else {
        return Err((2, USAGE.to_string()));
    };
    match cmd {
        "--help" | "-h" | "help" => return Ok((USAGE.to_string(), 0)),
        "--version" | "-V" => return Ok((format!("engine-dos {}", env!("CARGO_PKG_VERSION")), 0)),
        _ => {}
    }
    let args = parse_args(&argv[1..]).map_err(|e| (2, e))?;
    if args.has("execute") && cmd != "plan" {
        return Err((2, "--execute is only valid with the plan command".into()));
    }
    if args.has("accept-guardian-ask") && !args.has("execute") {
        return Err((
            2,
            "--accept-guardian-ask is only valid with plan --execute".into(),
        ));
    }
    if args.has("execute") && args.has("dry-run") {
        return Err((2, "--execute and --dry-run conflict".into()));
    }

    match cmd {
        "probe" => {
            let result = probe::probe();
            if args.has("json") {
                let found: Vec<String> = result
                    .found
                    .iter()
                    .map(|e| {
                        format!(
                            "{{\"name\": {}, \"path\": {}}}",
                            json::quote(&e.name),
                            json::quote(&e.path.to_string_lossy())
                        )
                    })
                    .collect();
                Ok((
                    format!(
                        "{{\n  \"found\": [{}],\n  \"searched\": {},\n  \"preferred\": {},\n  \"variants\": {},\n  \"searched_variants\": {},\n  \"would_use\": {},\n  \"selection_held\": {}\n}}",
                        found.join(", "),
                        json::string_array(&result.searched, "  "),
                        json::opt_string(&result.preferred().map(|e| e.name.clone())),
                        probe::variants_json(&result.variants),
                        json::string_array(&result.searched_variants, "  "),
                        json::opt_string(&result.preferred().map(|e| e.name.clone())),
                        probe::SELECTION_HELD,
                    ),
                    0,
                ))
            } else {
                // Drivable PATH engines first (the selectable set),
                // then detected-but-not-selected variants, labelled
                // so detection is never mistaken for selection.
                let mut lines: Vec<String> = Vec::new();
                if result.is_absent() {
                    lines.push(format!(
                        "no DOSBox-family engine on PATH (searched: {})",
                        result.searched.join(", ")
                    ));
                } else {
                    lines.extend(
                        result
                            .found
                            .iter()
                            .map(|e| format!("{}: {}", e.name, e.path.display())),
                    );
                }
                for v in result.detected_not_selected(result.preferred()) {
                    if v.drivable {
                        lines.push(format!(
                            "{}: {} (variant, known location off PATH — recorded, not selected)",
                            v.name,
                            v.path.display()
                        ));
                    } else {
                        lines.push(format!(
                            "{}: {} (variant, {} — detected only, engine choice held, not drivable)",
                            v.name,
                            v.path.display(),
                            v.source
                        ));
                    }
                }
                Ok((lines.join("\n"), 0))
            }
        }
        "inspect" => {
            let path = args
                .positional
                .first()
                .ok_or((2, "inspect needs a file path".to_string()))?;
            let data = std::fs::read(path).map_err(|e| (1, format!("cannot read {path}: {e}")))?;
            let info = inspect_with_format(&data, args.flag("format")).map_err(|e| (2, e))?;
            if args.has("json") {
                Ok((inspect_json(path, &info), 0))
            } else {
                let mut out = format!(
                    "{path}: {} bytes, format={} arch={} bits={} route={} reason={} detail={}",
                    info.file_len,
                    info.format,
                    info.arch,
                    info.bits,
                    info.route.as_str(),
                    info.reason,
                    info.detail.as_str()
                );
                if let Some(h) = &info.header {
                    out.push_str(&format!(
                        "\n  header {} paragraphs ({} bytes), {} relocations, entry CS:IP {:04X}:{:04X}, SS:SP {:04X}:{:04X}",
                        h.header_paragraphs,
                        h.header_bytes(),
                        info.relocations.len(),
                        h.initial_cs,
                        h.initial_ip,
                        h.initial_ss,
                        h.initial_sp
                    ));
                }
                for w in &info.warnings {
                    out.push_str(&format!("\n  warning: {w}"));
                }
                Ok((out, 0))
            }
        }
        "config" => {
            let app_dir = args
                .flag("app-dir")
                .ok_or((2, "config needs --app-dir <dir>".to_string()))?;
            let exe = args
                .flag("exe")
                .ok_or((2, "config needs --exe <NAME.EXE>".to_string()))?;
            let opts = options_from(&args).map_err(|e| (2, e))?;
            generate(&PathBuf::from(app_dir), exe, &opts)
                .map(|text| (text, 0))
                .map_err(|e| (2, e.to_string()))
        }
        "plan" => {
            let opts = options_from(&args).map_err(|e| (2, e))?;
            // Resolve source dir + exe name, then always inspect the
            // actual program file: route is sniffed, never assumed
            // from --app-dir/--exe or the extension.
            let mut app_dir = args.flag("app-dir").map(PathBuf::from);
            let mut exe = args.flag("exe").map(|s| s.to_string());
            if let Some(file) = args.flag("file") {
                let path = PathBuf::from(file);
                if app_dir.is_none() {
                    let canon = std::fs::canonicalize(&path)
                        .map_err(|e| (1, format!("cannot resolve {file}: {e}")))?;
                    app_dir = canon.parent().map(|p| p.to_path_buf());
                }
                if exe.is_none() {
                    exe = path.file_name().map(|s| s.to_string_lossy().into_owned());
                }
            }
            let app_dir =
                app_dir.ok_or((2, "plan needs --app-dir <dir> or --file <path>".to_string()))?;
            let exe = exe.ok_or((
                2,
                "plan needs --exe <NAME.EXE> or --file <path>".to_string(),
            ))?;
            let program = app_dir.join(&exe);
            let data = std::fs::read(&program)
                .map_err(|e| (1, format!("cannot read {}: {e}", program.display())))?;
            let info = inspect_with_format(&data, args.flag("format")).map_err(|e| (2, e))?;

            // Container: explicit, else per-app+hash sandbox. The
            // source folder itself is never the default mount.
            let container_dir = match args.flag("container-dir") {
                Some(c) => PathBuf::from(c),
                None => {
                    let home = std::env::var_os("HOME")
                        .map(PathBuf::from)
                        .unwrap_or_else(|| PathBuf::from("/"));
                    let app = PathBuf::from(&exe)
                        .file_stem()
                        .map(|s| s.to_string_lossy().into_owned())
                        .unwrap_or_else(|| "app".to_string());
                    plan::default_container_dir(&home, &app, &plan::fnv1a64_hex(&data))
                }
            };

            let probe_result = probe::probe();
            let engine_override = match args.flag("engine") {
                Some(spec) => Some(
                    probe::resolve_override(spec, std::env::var_os("PATH")).ok_or((
                        2,
                        format!("engine {spec:?} is not a known, executable DOSBox-family engine"),
                    ))?,
                ),
                None => None,
            };
            let plan = plan::build(
                &app_dir,
                &container_dir,
                &exe,
                &opts,
                &probe_result,
                engine_override.as_ref(),
                &info,
                std::env::vars(),
            )
            .map_err(|e| (2, e.to_string()))?;
            if !args.has("execute") {
                // Dry-run (default): print the plan, write nothing.
                return Ok((plan.to_json(), 0));
            }
            let outcome = execute::execute(
                &plan,
                &plan::fnv1a64_hex(&data),
                ExecuteOptions {
                    accept_guardian_ask: args.has("accept-guardian-ask"),
                },
            )
            .map_err(|e| (1, e.to_string()))?;
            let code = outcome.exit_code.unwrap_or(1);
            let summary = format!(
                "staged {} file(s) into {} ({} identical kept, {} symlink/special skipped)\n\
                 config written: {}\n\
                 guardian ask accepted once: {}\n\
                 executed: {}\n\
                 engine exit code: {}",
                outcome.staged_files,
                plan.container_dir,
                outcome.kept_identical_files,
                outcome.skipped_symlinks_or_special,
                outcome.config_path,
                outcome.guardian_ask_accepted.join(", "),
                outcome.argv.join(" "),
                outcome
                    .exit_code
                    .map(|c| c.to_string())
                    .unwrap_or_else(|| "signal".into()),
            );
            Ok((summary, u8::try_from(code).unwrap_or(1)))
        }
        other => Err((2, format!("unknown command {other:?}\n\n{USAGE}"))),
    }
}

/// CLI entry point: parse arguments, dispatch, set the exit code. Headless; output is consumed by the launcher and GUI.
fn main() -> ExitCode {
    match run() {
        Ok((out, code)) => {
            println!("{out}");
            ExitCode::from(code)
        }
        Err((code, msg)) => {
            eprintln!("{msg}");
            ExitCode::from(code)
        }
    }
}
