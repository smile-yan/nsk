//! # nsk-cli
//!
//! Kernel diagnostics & testing CLI (§1.3, Phase 13) — a development tool,
//! **not** the kernel itself.
//!
//! Subcommands (§ Phase 13): `doctor`, `capabilities`, `run`, `inspect`,
//! `ps`, `cancel`, `cleanup`. `run` maps SIGINT to a sandbox cancel; `ps` /
//! `inspect --id` / `cancel` operate on the cross-process run registry, so a
//! sandbox started in one shell can be inspected and cancelled from another.
//!
//! Exit codes: `0` sandbox success · `2` program exited non-zero ·
//! `3` limit exceeded · `4` kernel refused / internal error · `130` cancelled.

pub mod capabilities;
pub mod cleanup;
pub mod control;
pub mod doctor;
pub mod inspect;
pub mod report;
pub mod run;
