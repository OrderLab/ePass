//! The search driver enumerates the `forget` candidates of a program with
//! subprograms function by function; a `set:HEX@START` selection built from
//! that list must apply exactly where the compile of the same request finds
//! the same candidates.

use epass_core::bpf::BpfInsn;
use epass_core::facts::DefaultFacts;
use epass_core::passes::forget;
use epass_repair::drive::compile;
use epass_repair::tune::list_candidates;

fn i(code: u8, dst: u8, src: u8, off: i16, imm: i32) -> BpfInsn {
    BpfInsn { code, dst, src, off, imm }
}

/// main: r6 = ctx.u32[0]; r0 = 1; if r6 > 5 goto +1; r0 = 2; r1 = r0; call sub; exit
/// sub:  r6 = r1;         r0 = 1; if r6 > 5 goto +1; r0 = 2; r0 += r6; exit
fn two_functions() -> Vec<BpfInsn> {
    vec![
        i(0x61, 6, 1, 0, 0),
        i(0xb7, 0, 0, 0, 1),
        i(0x25, 6, 0, 1, 5),
        i(0xb7, 0, 0, 0, 2),
        i(0xbf, 1, 0, 0, 0),
        i(0x85, 0, 1, 0, 1),
        i(0x95, 0, 0, 0, 0),
        i(0xbf, 6, 1, 0, 0),
        i(0xb7, 0, 0, 0, 1),
        i(0x25, 6, 0, 1, 5),
        i(0xb7, 0, 0, 0, 2),
        i(0x0f, 0, 6, 0, 0),
        i(0x95, 0, 0, 0, 0),
    ]
}

#[test]
fn candidates_of_each_function_select_the_same_phis_in_the_compile() {
    let p = two_functions();
    for base in ["", "!phi"] {
        let cands = list_candidates(&p, &DefaultFacts::default(), "", base).unwrap();
        let funcs: Vec<u32> = cands.iter().map(|c| c.func).collect();
        assert!(funcs.contains(&0) && funcs.contains(&7), "base {base:?}: a candidate in each function: {funcs:?}");
        for f in [0u32, 7] {
            let first = cands.iter().position(|c| c.func == f).unwrap();
            let n = cands.iter().filter(|c| c.func == f).count();
            assert!(n <= 4);
            let sep = if base.is_empty() { "" } else { "," };
            let popt = format!("{base}{sep}forget(set:1:x:m@{f})");
            let c = compile(&p, &DefaultFacts::default(), "", &popt).unwrap_or_else(|e| panic!("{popt}: {e}"));
            let tagged: Vec<u32> = c.origins.iter().copied().filter(|&o| forget::is_forget_origin(o)).collect();
            assert!(!tagged.is_empty(), "{popt}: the selection applies");
            // the tag is `TAG | candidate index` plus the function's start in the linked table
            assert!(tagged.iter().all(|&o| forget::directive_of(o) == f), "{popt}: {tagged:x?} (candidate {first} of function {f})");
        }
    }
}
