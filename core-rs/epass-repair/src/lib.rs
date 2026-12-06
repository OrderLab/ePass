//! Verifier-log feedback for ePass: no kernel changes, only the textual log of a
//! failed `BPF_PROG_LOAD`.
//!
//! * [`vlog`]: parser (failing instruction, error class, register state).
//! * [`plan`]: from a parsed failure to repair directives (popt strings).
//! * [`drive`]: the bounded repair loop (compile with ePass, load, parse, repeat).

pub mod difftest;
pub mod drive;
pub mod plan;
pub mod vlog;
