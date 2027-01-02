//! engine-dos: the Universal DOS engine (amd64 Debian Trixie).
//!
//! DOS programs run through a DOSBox-family engine. This crate is the
//! safe front half: parse the MZ header in AI-SPEC §4 vocabulary
//! (PE stubs route to Wine/vm-later, NE/LE/LX deny, .COM only on
//! explicit assertion), probe PATH for a drivable engine (and record
//! every detected DOS-engine variant — DOSBox family plus DOSEMU —
//! without selecting held variants), generate a config
//! that mounts only the per-app+hash container as C:, and emit a
//! dry-run AI-SPEC §6 launch plan as JSON. Execution is explicit
//! only (`execute` module): staging into the container, atomic
//! config write, guardian `ask` resolved by the user, argv spawn.
//! Headless engine: probe/plan JSON is surfaced by the launcher
//! and GUI; this crate draws no UI.

pub mod config;
pub mod execute;
pub mod json;
pub mod mz;
pub mod plan;
pub mod probe;
