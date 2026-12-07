//! Verifier-log feedback for ePass: no kernel changes, only the textual log of a
//! failed `BPF_PROG_LOAD`.
//!
//! * [`vlog`]: parser (failing instruction, error class, register state).
//! * [`plan`]: from a parsed failure to repair directives (popt strings).
//! * [`drive`]: the bounded repair loop (compile with ePass, load, parse, repeat).
//! * [`kfunc`]: the facts the drivers compile with (kfunc prototypes from the kernel's BTF).
//! * [`tune`]: the search driver (verifier work as the cost oracle for `forget`/`flip`).

pub mod difftest;
pub mod drive;
pub mod kfunc;
pub mod plan;
pub mod tune;
pub mod vlog;
