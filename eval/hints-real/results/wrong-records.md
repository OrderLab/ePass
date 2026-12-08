# Wrong records never turn a loading program into a failing one

| case | kernel | stock: verdict, count | with the records: verdict, count | same xlated | loads | libbpf |
|---|---|---|---|---|---|---|
| w1-contract-on-entry | hint channel | OK 127 | OK 127 | yes | 2 | kernel refused (-EINVAL), loaded again without |
| w2-stale-opcode | hint channel | OK 127 | OK 127 | yes | 1 | opcode differs |
| w3-ldimm64-second-half | hint channel | OK 127 | OK 127 | yes | 1 | second half of ld_imm64 |
| w4-past-function-end | hint channel | OK 127 | OK 127 | yes | 1 | past the function end |
| w5-no-such-function | hint channel | OK 127 | OK 127 | yes | 1 | no such function |
| w6-no-such-program | hint channel | OK 127 | OK 127 | yes | 1 | unknown program |
| w7-frame-pointer | hint channel | OK 127 | OK 127 | yes | 1 | sent and accepted |
| w8-malformed-section | hint channel | OK 127 | OK 127 | yes | 1 | malformed section ignored |
| w9-bcf001-all-candidates | hint channel | OK 106648 | OK 106648 | yes | 2 | load with records failed, loaded again without |
| w1-contract-on-entry | unmodified 6.12.120 | OK 127 | OK 127 | yes | 2 | kernel refused (-E2BIG), loaded again without |
| w2-stale-opcode | unmodified 6.12.120 | OK 127 | OK 127 | yes | 1 | opcode differs |
| w3-ldimm64-second-half | unmodified 6.12.120 | OK 127 | OK 127 | yes | 1 | second half of ld_imm64 |
| w4-past-function-end | unmodified 6.12.120 | OK 127 | OK 127 | yes | 1 | past the function end |
| w5-no-such-function | unmodified 6.12.120 | OK 127 | OK 127 | yes | 1 | no such function |
| w6-no-such-program | unmodified 6.12.120 | OK 127 | OK 127 | yes | 1 | unknown program |
| w7-frame-pointer | unmodified 6.12.120 | OK 127 | OK 127 | yes | 2 | kernel refused (-E2BIG), loaded again without |
| w8-malformed-section | unmodified 6.12.120 | OK 127 | OK 127 | yes | 1 | malformed section ignored |
| w9-bcf001-all-candidates | unmodified 6.12.120 | OK 106648 | OK 106648 | yes | 2 | kernel refused (-E2BIG), loaded again without |
