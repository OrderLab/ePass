# Portability on the repository tree (older kernels, the two lowerings, the kernel-level check, linkage flipping)

The tables `headline.md`, `lowerings.md`, `subprograms.md` and `regressions.csv` in this directory were regenerated on the code in this
repository (`core-rs/` with the libbpf of `third-party/ePass-libbpf`, default pipeline, every default-on pass on): the same compiled
corpus, the same loader (`tools/gload.c`), the same six distribution-kernel guests booted one at a time from the recorded images, the
vanilla 6.6.163 guest, `scripts/run-all.sh base`, `run-all.sh lowerings`, `run-vanilla.sh`, `run-trun.sh`, `classify.py` and the three
table scripts, unchanged. The values before this regeneration come from the tree the evaluation was first measured on (the
pre-merge tree; the merged tree gave the same numbers on 5.10, 6.1, 6.6.163 and 6.12 as far as it was run: `../../repair/results/merged_tree.md`).

Controls: the stock rows (`stock-v1` to `stock-v4`, the clang rebuilds and the v4 object) of all six distribution kernels are identical
to the recorded ones (20,106 rows, verdict and class, none differs); `trun.md` is byte-identical; the earlier-core column of `headline.md` and `subprograms.md` is the recorded one
(`PORT_EARLIER_RES`), it cannot be re-measured.

## Numbers that changed

Reference set (669 programs accepted by Debian 13, 6.12.118), ePass with both lowerings, accepted programs; "before" in brackets.

| | real tools | selftests | all populations |
|---|---|---|---|
| Ubuntu 20.04, 5.4 | 257 (257) | 139 (138) | 405 (404) |
| Debian 11, 5.10 | 347 (347) | 142 (141) | 501 (500) |
| Ubuntu 22.04, 5.15 | 353 (353) | 162 (160) | 529 (527) |
| Debian 12, 6.1 | **355 (353)** | 175 (172) | 547 (542) |
| vanilla 6.6.163 | 358 (358) | 238 (237) | 615 (614) |
| Ubuntu 24.04, 6.8 | 361 (361) | 243 (242) | 624 (623) |
| Debian 13, 6.12.118 | 366 (366) | 281 (281) | 669 (669) |

Other headline numbers:

| number | before | repository tree |
|---|---|---|
| ePass minus best rebuild, real tools (5.4, 5.10, 5.15, 6.1, 6.6.163, 6.8) | +11, +12, +0, -2, +0, +0 | +11, +12, +0, +0, +0, +0 |
| programs a rebuild loads and ePass does not, all populations (5.4, 5.10, 5.15, 6.1, 6.8, 6.12) | 7, 1, 3, 5, 1, 0 | 6, 0, 1, 0, 0, 0 |
| programs flipped by `xadd_dead` (5.4, 5.10, then 0) / by `sdiv_lower` (one per kernel below 6.6) | 54, 70 / 1 | 54, 70 / 1 (no change) |
| strict regressions (5.4, 5.10, 5.15, 6.1, 6.6.163, 6.8, 6.12) | 1, 0, 1, 1, 1, 1, 0 (0 on 6.1, 6.6, 6.8 with the spill fix) | 1, 0, 1, 0, 0, 0, 0 |
| subprogram support alone, default minus `nosubprog` (5.4, 5.10, 5.15, 6.1; 6.8 and 6.12) | 12, 16, 31, 36; -1 and 0 | 13, 17, 33, 41; 0 and 0 |
| fallbacks among the reference programs, base flow (5.4, 5.10, 5.15, 6.1, 6.8, 6.12) | 7, 13, 13, 14, 4, 4 | 1, 1, 1, 1, 0, 0 (the one is `m_sdiv`, which `sdiv_lower` handles) |
| 1,029 signed-division and 30 atomic cases equal to native 6.12 | all | all (also on vanilla 6.12.120) |

## Instances

Every program whose verdict with the default pipeline differs from the earlier tables (loaded now, rejected before):

| program | kernels | cause |
|---|---|---|
| `memleak__kmalloc_node`, `memleak__kmem_cache_alloc_node` (real tools) | 6.1 | the only reference to a function sat in code after a libbpf poison call: the earlier tree gave up ("a subprogram lost its last reference"), the repository keeps the function referenced |
| `test_l4lb_noinline:balancer_ingress` | 5.4, 5.10, 5.15, 6.1 | the earlier tree gave up with "no stack space for ePass slots"; attributed to the frame-reach analysis of the repository (what a callee can reach in its caller's frame), not isolated by an ablation |
| `test_cls_redirect_subprogs:cls_redirect` | 5.15, 6.1 | same |
| `strobemeta_bpf_loop:on_event` | 6.1, 6.6.163, 6.8 | `refine_spills` (not in the tree the tables were measured on; `results/spill-regression.md`) |
| `verifier_may_goto_1` (4 programs), `verifier_may_goto_2:may_goto_c_code` (6.12 only) | all kernels | a `may_goto` with equal edges is no longer emitted as `may_goto +0`; not in the reference set (6.12 rejects the stock objects) |

Programs that are rejected before and after (the stock kernel rejects them too, for a missing kfunc: class (i), outside the denominators) and that
were fallbacks before ("subprogram lost its last reference") and are compiled now: the first kernel error changed, for five programs on 5.4 to `unrecognized bpf_ld_imm64 insn`,
for eleven on 5.10 to `number of funcs in func_info doesn't match number of subprogs`, for two each on 5.15 and 6.1 to `callback function not static`
(the other class changes of rejected programs are of the same kind: the first error moves because ePass output is submitted instead of the
original). See the caveat in `../README.md` about the function reference ePass leaves for such a function.

## Linkage flipping (`../../repair/linkage`)

Repeated with the scripts of that directory on a 6.12.120 guest: no ePass code is involved (BTF patcher, stock `veristat`, the kernel), and
every table is unchanged: 174 programs rejected at or inside a global function, 109 load after global to static (ref 18 of 46, original
programs 8 of 11, BPFix 4 of 4, BCF 0 of 27, compiler-matrix supplement 79 of 86, 22 of 25 distinct programs); static to global: 327
programs with a static function, 95 flippable, 40 improve by more than 1%, 212,018 to 8,800 and 371,213 to 28,606 processed instructions.
Not repeated: the seven single flips of `verifier_liveness_exp` (the call-tree guard skips them), `s2_top20.md`, `kernel_66.md`, `inventory.md`.
