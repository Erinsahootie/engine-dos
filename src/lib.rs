//! engine-dos: the Universal DOS engine (amd64 Debian Trixie).
//!
//! DOS programs run through a DOSBox-family engine. This crate is the
//! safe front half: parse the MZ header in AI-SPEC §4 vocabulary
//! (PE stubs route to Wine/vm-later, NE/LE/LX deny, .COM only on
//! explicit assertion), probe PATH for an engine, generate a config
//! that mounts only the per-app+hash container as C:, and emit a
//! dry-run AI-SPEC §6 launch plan as JSON. Nothing here executes a
//! DOS program yet.

pub mod config;
pub mod json;
pub mod mz;
pub mod plan;
pub mod probe;
