# Offset test: where each record lands in the program the kernel is given

Every join-block candidate of every program made a record (`MODE=all`), the objects written by `epass-tune`, loaded by `hpload -D` with the repository's libbpf; per record, the instruction in the `BPF_PROG_LOAD` attributes at the record's `insn_off` against the instruction the search saw (opcode, registers, offset, immediate; relocated immediates masked), with the function's start taken from the `func_info` libbpf sent (`check-mapping.py`).

| | |
|---|---|
| programs | 337 |
| of them with several functions | 177 |
| subprograms placed at different slots in different programs of one object | 301 |
| records | 22393 |
| records inside a subprogram | 6693 |
| on the instruction the search saw | 22393 |
| failures | 0 |
| checked without func_info in the load (start from the search) | 4 |
| at the same index as in the search driver's own load | 22393 |

