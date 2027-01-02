# engine-dos

Universal DOS engine for amd64 Debian Trixie: DOS programs run through a
DOSBox-family engine (DOSBox Staging, DOSBox-X, or original DOSBox),
never directly on the host.

Inspection, probing, config generation, **dry-run launch plans**
(the default; writes and launches nothing), and an explicit
**execute gate**: `plan --execute --accept-guardian-ask` stages the
app into its container, writes the config, and spawns the engine.
Nothing runs without both flags.

## What it does

- **MZ header parsing** (`src/mz.rs`): signature (MZ/ZM), page counts,
  header size, min/max allocation, entry CS:IP, SS:SP, overlay number,
  and the relocation table — all bounds-checked. Descriptors use
  AI-SPEC §4 vocabulary (`format`/`arch`/`bits`/`route`/`reason`,
  plus `guardian_format:"mz"`/`guardian_arch:"i8086"` for the
  guardian crate's older spelling): plain MZ is
  `mz-dos`/`none`/16 -> `dos`/`dos-binary`; a PE stub routes
  `wine`/`windows-pe` (x86_64/i386 by COFF machine) or
  `vm-later`/`wrong-arch`; NE/LE/LX stubs (no spec format) are
  `deny`/`unknown-format` with the detail kept; garbage `e_lfanew`
  values common in plain DOS executables do not reroute a file.
  Non-MZ input is `unknown` -> `deny`, never guessed as .COM:
  a headerless .COM routes to DOS only when asserted with
  `--format com` (empty/oversized/MZ-signed input is denied).
- **Engine probing** (`src/probe.rs`): searches `PATH` for the
  drivable DOSBox-family engines `dosbox-staging`, then `dosbox-x`,
  then `dosbox` (preference order — the current default, unchanged).
  Absence is a normal result reported as a plan blocker, not an error.
  Variant probing additionally *detects* `dosbox-staging`/`dosbox-x`/
  `dosbox`/`dosemu2`/`dosemu` on `PATH` plus known locations
  (`/usr/local/bin`, `/usr/bin`, `/bin`, `/usr/games`), recording
  name/family/path/source/`drivable`/`held`/`version` per variant
  (`probe --json`, and `engine_variants` + `engine_selection`
  (`would_use`, `preference_order`, `selection_held`,
  `detected_only`) in every plan). Detection is recording only: the
  DOS engine choice (DOSBox-X vs DOSEMU2 vs write-own) is the maintainers'
  held decision, so DOSEMU variants are never selected, never an
  `--engine` override, and never make a plan launchable; a drivable
  binary found only off `PATH` is likewise recorded, not selected
  (selection stays PATH-only, argv/launchability unchanged).
  Probing is presence-only and never executes a candidate — no safe
  `--version` exists across these families (SDL window/hang risk,
  differing flag semantics, no timeout machinery) — so `version`
  is always `null` until a variant is chosen.
- **Config generation** (`src/config.rs`): emits a DOSBox-family config
  (common subset: `machine`, `memsize`, `core`, `cycles`, `[autoexec]`)
  that mounts **only the container directory as C:**, runs the program,
  and exits. Only `NAME.EXE`/`NAME.COM` are accepted (.BAT has no
  spec format/route). The host root and system/home directories are rejected as
  mount targets; paths/names containing newlines, quotes, or controls
  are rejected rather than escaped, so config injection is impossible.
  Defaults: `machine=svga_s3`, `cycles=auto`, `memsize=16`.
- **Launch plan** (`src/plan.rs`): AI-SPEC §6 JSON, `dry_run: true`
  always: `route`/`engine` `dos` (the DOSBox binary is
  `engine_impl`, never a guardian engine name), descriptor fields,
  argv, allowlisted env (`HOME` mapped into the container;
  display/session vars `DISPLAY WAYLAND_DISPLAY XAUTHORITY
  XDG_RUNTIME_DIR XDG_SESSION_TYPE` plus `SDL_VIDEODRIVER
  SDL_AUDIODRIVER PULSE_SERVER` when already set — HOME remapping
  breaks the default `~/.Xauthority` lookup, so without
  `XAUTHORITY`/`XDG_RUNTIME_DIR` DOSBox gets "Authorization
  required", exits 0, and no window appears; the reference system
  2026-12-29), `cwd`,
  `container_dir`, spec §5 `guardian` defaults, `limits` 0/0, mount
  plan, proposed config path (a sibling of the container, so the DOS
  program cannot see its own config through C:), blockers, warnings.
  The default container is a per-app+hash sandbox,
  `$HOME/.universal/containers/dos/<app>-<hash>`, **not** the
  program's own folder; the executor stages `source_app_dir` into it
  so DOS writes land in the sandbox. A non-DOS route produces **no
  plan** (error), and the program file is always inspected — route
  is sniffed, never taken from `--app-dir`/`--exe`/extension.
- **Executor** (`src/execute.rs`): runs exactly the plan (AI-SPEC
  §6). Gates, all before any write: no blockers / engine present
  and a known DOSBox-family binary; argv exactly
  `[engine, -conf, config_path]`; env allowlist with `HOME` mapped
  into the container; config mounts exactly the container, once;
  source and container are separate trees (neither contains the
  other); program is a regular file whose re-inspected route/format
  and hash match plan time. Guardian `ask` capabilities (§5:
  `fs-read-home`, `fs-write-home`, `network`, `clipboard`,
  `devices`) are never silently approved — `--execute` refuses
  unless `--accept-guardian-ask` gives the user's allow-once answer
  for that launch (not remembered; accepting grants no extra mount,
  network, or env — `display`/`audio` are allowed,
  `fs-read-system`/`spawn-process` denied, enforcement cooperative
  until namespace wrapping). Staging copies regular files
  recursively (caps: 20,000 files / 4 GiB), skips symlinks and
  special files without following them, and never overwrites: an
  identical container file is kept, a differing one refuses the
  launch so DOS saves are not clobbered. The config is written
  atomically (temp sibling + rename) at `config_path`, the staged
  program is re-inspected/re-hashed, then the engine is spawned
  argv-exec (no shell), `env_clear` + plan env, cwd = container,
  and its exit code is propagated.

Std-only Rust: no dependencies.

## Round-4 conformance

`tests/conformance.rs` pins each verdict against the router
(AI-SPEC §4) and guardian (engine `dos` approves `mz`/`com` on
`i8086`/`i386` only): plain MZ and asserted `.COM` route
`dos`/`dos-binary` and plan; unasserted headerless bytes, empty/
oversized/MZ-signed asserted `.COM`, NE/LE stubs, ELF and Wasm
bytes deny with no plan; PE stubs route `wine`/`windows-pe`
(amd64 and i386/WoW64) or `vm-later`/`wrong-arch` (arm64) with no
DOS plan. `qemu`/`wasm` are later engines, not approvable
anywhere here: a hand-assembled descriptor naming them (or any
non-`mz-dos`/`com` format) cannot plan, and a `qemu`/`wasm`
`engine_impl` override is refused — only DOSBox-family binaries
are known engines.

## Proposal (not implemented): `.COM` extension routing

Proposed only, per round-4 instruction — **not implemented**.
Today a headerless `.COM` routes to DOS only on explicit
`--format com` assertion; the `.COM` extension alone changes
nothing (pinned by the `com-unasserted-extension-only`
conformance vector). If the maintainers approve extension routing
later, it needs, in order: (1) a spec change — §4 currently says
the router never consults extension and sniffing is magic/header
only, so this is a deliberate, narrow exception to write down;
(2) router support producing a `com`/`none`/16 descriptor from a
`.com` name **only when magic sniffing found nothing** (MZ/PE/
ELF/Mach-O/Wasm bytes under a `.COM` name must still route by
magic, never to DOS); (3) the existing asserted-`.COM` guards
(non-empty, ≤65280 bytes, no MZ signature) applied unchanged;
(4) guardian unchanged (`com`/`i8086` already approvable); and
(5) conformance vectors for `.COM`-named MZ/PE/Wasm bytes proving
magic wins over extension. Until then: assertion only.

## CLI

```
engine-dos probe [--json]
engine-dos inspect <file> [--json] [--format mz-dos|com]
engine-dos config --app-dir <dir> --exe <NAME.EXE> [--machine M] [--cycles auto|max|N] [--memsize MB]
engine-dos plan (--app-dir <dir> --exe <NAME.EXE> | --file <path>)
                [--container-dir <dir>] [--format mz-dos|com]
                [--engine <name|path>] [--machine M] [--cycles C] [--memsize MB]
                [--dry-run | --execute --accept-guardian-ask]
```

`plan` prints the JSON dry-run plan, writes nothing, and launches
nothing (`--dry-run` is the explicit default). `plan --execute
--accept-guardian-ask` stages, writes the config at the plan's
`config_path`, spawns the engine, prints a summary, and exits with
the engine's exit code; `--execute` alone refuses on the unresolved
guardian asks. With `--file`, the
source dir / exe name default from its location; a PE/NE stub is
refused with its spec route, no plan emitted.

## Build & test

```
cargo test
```

Tests use synthetic MZ fixtures built byte-by-byte (plain DOS,
relocations, NE/PE/LE/LX stubs incl. PE machine routing, asserted
.COM, truncated headers/tables, config injection attempts, fake
engines on a synthetic PATH, §6 plan shape, container naming),
plus round-4 conformance vectors vs router/guardian verdicts
(`tests/conformance.rs`), plus variant-probing tests (`tests/variants.rs`: all five variants
detected with family/drivable/held classification, DOSEMU-only and
known-location-only detection never selected or launchable, PATH
hit wins over known location, `dosbox`+`dosemu2` would-use stays
`dosbox`, candidates never executed, CLI probe JSON), plus executor
tests against a fake
`dosbox-staging` script (`tests/execute.rs`: staging incl. symlink
escape skipped, atomic config, exact argv/env/cwd, exit-code
propagation, and refusal gates — unresolved guardian ask, no
engine, differing container file, hash mismatch, tampered
argv/env, source/container overlap; CLI dry-run writes nothing).
No real DOS binaries are needed.

## Roadblocks

- **DOS engine choice held (maintainers)**: DOSBox-X vs DOSEMU2 vs
  write-own is undecided. Variant probing records what is installed
  (`selection_held: true`) but selection remains the existing
  DOSBox-family PATH preference; driving DOSEMU would need its own
  CLI/config/argv shape and executor gates, not just a probe entry.
- **No engine installed in the build sandbox** (and possibly not on the
  target box yet): probing is graceful, but which DOSBox-family package
  Debian Trixie ships and under what name must be verified on-box
  (`apt-cache search dosbox`) before an install hint can name a package.
- **Execute step is minimal**: staging + config write + spawn +
  exit-code propagation are implemented behind the explicit
  `--execute --accept-guardian-ask` gate; window/fullscreen
  handling, timeouts/limits enforcement, and namespace/seccomp
  wrapping (spec §8) are not. Guardian enforcement remains
  cooperative (mount/env) — DOSBox itself is not a sandbox.
- **Config dialect differences**: Staging, X, and original DOSBox
  accept the emitted common subset, but per-engine options (e.g.
  Staging's `[cpu] cpu_cycles`, X's extra machine types) are not yet
  modelled; the generator may need engine-aware sections.
- **.COM programs**: routed only on explicit `--format com`
  assertion (no magic to sniff; extension routing is proposed
  above, not implemented). Load conventions are DOSBox's; size is
  capped at the 65280-byte single-segment limit.
- **DOS extenders** (DOS/4GW-style LE/LX payloads inside an MZ) are
  `deny`/`unknown-format` for now, though DOSBox can run many of
  them; revisit once real titles are tested.
- **Per-app state**: staging is copy-in, never-overwrite-differing
  (see Executor above); refresh-on-source-change beyond the
  per-hash container name, and garbage-collecting stale hash
  containers, are not designed yet. A changed data file with an
  unchanged exe refuses re-staging into the same container —
  remove the container to re-stage.
- **Input/display/audio**: joystick, MIDI, IPX/networking, and
  aspect/scaler choices are untouched; defaults only.

## Licence

GPL-3.0-or-later. See [LICENSE](LICENSE).

## Documentation

- [Style guide](docs/STYLE.md) — design, documentation, and code style for this project family.
