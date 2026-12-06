# Cross-check of the `trustframe` assumption against the verifier's own stack depth

For the objects that load on 6.12.120 (8 release objects, all 4 big programs each): ePass's trusted frame extent of every function (`epasstool read --gopt trustframe`: the lowest frame address the function touches or forms) against the stack depth the verifier reports for the complete verification of the *original* object (log line `stack depth a+b+...`). The verifier's number includes 24 bytes for every function that calls `bpf_loop` (it inlines the helper), so the expected value is round8(extent) + 24 per such function.

functions compared: 288; verifier depth == expected: 280; verifier depth smaller than expected: 8 (ePass over-estimates, harmless); **verifier depth larger than expected (a callee reaches below the frame addresses its caller forms): 0**.

counts by object: 71dc053_c18_rel 36, 71dc053_c19_rel 36, 71dc053_c20_rel 36, 71dc053_c21_rel 36, de25344_c18_rel 36, de25344_c19_rel 36, e50de2f_c18_rel 36, e50de2f_c19_rel 36

No function violates the assumption in this set.
