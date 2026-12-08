//! Built-in passes. Each module exports an `INFO` descriptor for the
//! registry in [`crate::pm`].

pub mod arena_lower;
pub mod assert;
pub mod clamp;
pub mod const_prop;
pub mod dce;
pub mod dead_loads;
pub mod div_by_zero;
pub mod divmod_range;
pub mod dump_ir;
pub mod edge_facts;
pub mod flip;
pub mod forget;
pub mod gcc_idioms;
pub mod heap_asan;
pub mod helper_args;
pub mod helper_check;
pub mod helper_contract;
pub mod insn_budget;
pub mod loop_counter;
pub mod lower_throw;
pub mod msan;
pub mod optimize_compaction;
pub mod phi;
pub mod pointer_check;
pub mod remat;
pub mod ret_range;
pub mod rt_guard;
pub mod sdiv_lower;
pub mod stack_promote;
pub mod throw_held;
pub mod undef_init;
pub mod util;
pub mod xadd_dead;
pub mod zext_args;
pub mod zext_elim;
