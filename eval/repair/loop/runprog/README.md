# runprog

Guest-only measurement helper used by the differential test without an analyser (`../scripts/nooracle_compare.py`).

    runprog OBJ PROG [--popt POPT] [--gopt GOPT] [--rawtp] INPUTS

Loads `PROG` of `OBJ` as the repair loop does (the relocated original, or the program compiled by the repair driver's own
`drive::compile` with `POPT`), runs it with `BPF_PROG_TEST_RUN` once per line of `INPUTS` (`DATAHEX CTXHEX BSSHEX`, `-` = empty;
the `.bss` map is preset from `BSSHEX` before each run) and prints `RUN i retval data_len data_hash ctx_hex bss_hex`.

It is built against the `epass-repair` crate of this repository (`core-rs/`) with the build under test, once for each of the two
builds being compared (the name of the binary is `runprog.before` / `runprog.after` in the guest). It uses the crate's
`drive::{open, compile, Config}` API as it was when the measurements were made; the field names of `Config` have to be adjusted
if the crate's API has changed since. This source has not been compiled in this tree.
