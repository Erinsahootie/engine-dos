# engine-dos

Universal DOS engine for amd64 Debian Trixie: DOS programs run through a
DOSBox-family engine (DOSBox Staging, DOSBox-X, or original DOSBox),
never directly on the host.

This round is the safe front half only — inspection, probing, config
generation, and **dry-run launch plans**. Nothing is executed yet;
`--execute` is refused.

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
- **Engine probing** (`src/probe.rs`): searches `PATH` for
  `dosbox-staging`, then `dosbox-x`, then `dosbox` (preference order).
  Absence is a normal result reported as a plan blocker, not an error.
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
  argv, allowlisted env (`HOME` mapped into the container), `cwd`,
  `container_dir`, spec §5 `guardian` defaults, `limits` 0/0, mount
  plan, proposed config path (a sibling of the container, so the DOS
  program cannot see its own config through C:), blockers, warnings.
  The default container is a per-app+hash sandbox,
  `$HOME/.universal/containers/dos/<app>-<hash>`, **not** the
  program's own folder; the executor stages `source_app_dir` into it
  so DOS writes land in the sandbox. A non-DOS route produces **no
  plan** (error), and the program file is always inspected — route
  is sniffed, never taken from `--app-dir`/`--exe`/extension.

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
conformance vector). If Erin/Joel approve extension routing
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
                [--dry-run]
```

`plan` prints the JSON dry-run plan and launches nothing
(`--dry-run` explicit; `--execute` refused). With `--file`, the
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
(`tests/conformance.rs`).
No real DOS binaries are needed.

## Roadblocks

- **No engine installed in the build sandbox** (and possibly not on the
  target box yet): probing is graceful, but which DOSBox-family package
  Debian Trixie ships and under what name must be verified on-box
  (`apt-cache search dosbox`) before an install hint can name a package.
- **Execute step not implemented**: writing the config, spawning the
  engine, window/fullscreen handling, and exit-code mapping are the
  next round. Until then `--execute` is refused by design.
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
- **Per-app state**: the plan's container is the writable sandbox;
  staging `source_app_dir` into it (copy vs overlay, refresh on
  hash change, garbage-collecting stale hash containers) is
  executor work, not designed yet.
- **Input/display/audio**: joystick, MIDI, IPX/networking, and
  aspect/scaler choices are untouched; defaults only.

## License

GPL-3.0-or-later. See [LICENSE](LICENSE).
