# Data-structure benchmark build (host side), for vanilla Linux 6.12.120.  `make` builds every BPF object and the static driver.
# Paths come from eval/env.sh (source it first); nothing is loaded on the host.
ifndef EVAL_KART
$(error EVAL_KART is not set: run `. eval/env.sh` first)
endif
CLANG   ?= $(EVAL_CLANG)
OBJDUMP ?= $(EVAL_LLVM_BIN)/llvm-objdump
ART     ?= $(EVAL_KART)/6.12
KSELF   ?= $(EVAL_KSRC)/linux-$(EVAL_KVER_6_12)/tools/testing/selftests/bpf
LB      ?= $(EVAL_LIBBPF_STOCK)
LIBBPF_INC = $(LB)/include-pub
LIBBPF_A   = $(LB)/libbpf.a
# Build output goes below $(EVAL_OBJS), never into the source tree.
B ?= $(EVAL_OBJS)/datastructures/build
$(shell mkdir -p $(B))

BPF_CFLAGS = -O2 -g -target bpf -mcpu=v3 -D__TARGET_ARCH_x86 \
	-I$(B) -Isrc -I$(ART) -I$(ART)/bpf -I$(KSELF) \
	-Wall -Wno-unused-label -Wno-unused-function -Wno-address-of-packed-member -Wno-missing-declarations

VARIANTS = A Ap Ad Ade B Bn C Cc D De N
OBJS = $(patsubst %,$(B)/bench_%.bpf.o,$(VARIANTS))

all: $(OBJS) $(B)/dsbench

# $(EVAL_KART)/6.12/vmlinux.h (bpftool 7.6.0 on the 6.12.120 BTF) minus the two arena kfunc externs, which return
# `void *` there; backend.h declares them with `void __arena *` like the 6.12 selftests' bpf_arena_common.h
$(B)/vmlinux.h: $(ART)/vmlinux.h
	grep -v 'extern .*bpf_arena_\(alloc\|free\)_pages' $< > $@

DEPS = src/common.h src/backend.h src/ds.h src/bench_progs.h src/bench.bpf.c $(B)/vmlinux.h

$(B)/bench_A.bpf.o: $(DEPS) ; $(CLANG) $(BPF_CFLAGS) -DBACKEND_A -c src/bench.bpf.c -o $@
$(B)/bench_Ap.bpf.o: $(DEPS) ; $(CLANG) $(BPF_CFLAGS) -DBACKEND_A -DCHUNK_PAGES=2048 -c src/bench.bpf.c -o $@
$(B)/bench_Ad.bpf.o: $(DEPS) ; $(CLANG) $(BPF_CFLAGS) -DBACKEND_A -DCHUNK_PAGES=2048 -DA_CHECK -c src/bench.bpf.c -o $@
$(B)/bench_Ade.bpf.o: $(DEPS) ; $(CLANG) $(BPF_CFLAGS) -DBACKEND_A -DCHUNK_PAGES=2048 -DA_CHECK -DD_ELIDE -c src/bench.bpf.c -o $@
$(B)/bench_B.bpf.o: $(DEPS) ; $(CLANG) $(BPF_CFLAGS) -DBACKEND_B -c src/bench.bpf.c -o $@
$(B)/bench_Bn.bpf.o: $(DEPS) ; $(CLANG) $(BPF_CFLAGS) -DBACKEND_B -DB_NAIVE -c src/bench.bpf.c -o $@
$(B)/bench_N.bpf.o: src/common.h src/native.bpf.c $(B)/vmlinux.h ; $(CLANG) $(BPF_CFLAGS) -c src/native.bpf.c -o $@
$(B)/bench_C.bpf.o: $(DEPS) ; $(CLANG) $(BPF_CFLAGS) -DBACKEND_C -c src/bench.bpf.c -o $@
$(B)/bench_Cc.bpf.o: $(DEPS) ; $(CLANG) $(BPF_CFLAGS) -DBACKEND_C -DC_NOINLINE -c src/bench.bpf.c -o $@
$(B)/bench_D.bpf.o: $(DEPS) ; $(CLANG) $(BPF_CFLAGS) -DBACKEND_D -c src/bench.bpf.c -o $@
$(B)/bench_De.bpf.o: $(DEPS) ; $(CLANG) $(BPF_CFLAGS) -DBACKEND_D -DD_ELIDE -c src/bench.bpf.c -o $@

# heap-size probes: B with a bigger heap (HEAP_BYTES must be a power of two)
$(B)/probe_B_%.bpf.o: $(DEPS) ; $(CLANG) $(BPF_CFLAGS) -DBACKEND_B -DHEAP_BYTES=$* -c src/bench.bpf.c -o $@
$(B)/probe_D_%.bpf.o: $(DEPS) ; $(CLANG) $(BPF_CFLAGS) -DBACKEND_D -DHEAP_BYTES=$* -c src/bench.bpf.c -o $@
PROBES = $(foreach s,16777216 67108864 134217728 268435456 536870912 1073741824,$(B)/probe_B_$(s).bpf.o) $(foreach s,67108864 268435456 536870912,$(B)/probe_D_$(s).bpf.o)
$(B)/probe_Bcmp_%.bpf.o: $(DEPS) ; $(CLANG) $(BPF_CFLAGS) -DBACKEND_B -DHEAP_CMP -DHEAP_BYTES=$* -c src/bench.bpf.c -o $@
PROBES += $(foreach s,268435456 536870912 1073741824,$(B)/probe_Bcmp_$(s).bpf.o)
probes: $(PROBES)

$(B)/dsbench: src/dsbench.c src/common.h
	$(EVAL_HOST_CC) -O2 -static -Wall -I$(LIBBPF_INC) -Isrc -o $@ src/dsbench.c $(LIBBPF_A) -lelf -lz -lzstd

dis: $(OBJS)
	for o in $(OBJS); do $(OBJDUMP) -d --no-show-raw-insn $$o > $${o%.o}.dis; done

clean:
	rm -f $(B)/*.o $(B)/*.dis $(B)/dsbench
.PHONY: all dis clean

# kernel-module baseline (F): built against the stock 6.12.120 build tree, clang/LLVM=1 like the kernel
# The module sources are copied next to the shared headers so that Kbuild's -I$(src)/../src finds them.
KMODDIR ?= $(B)/kmod-build
kmod:
	mkdir -p $(KMODDIR)/kmod $(KMODDIR)/src
	cp kmod/* $(KMODDIR)/kmod/ && cp src/*.h $(KMODDIR)/src/
	PATH=$(EVAL_LLVM_BIN):$$PATH $(MAKE) -C $(EVAL_KBUILD)/6.12 M=$(KMODDIR)/kmod LLVM=1 modules
.PHONY: kmod

# ---- extra variants (6.12 re-run) ----
# chunked list traversal: one can_loop per 64 nodes (cost of may_goto in the traversal loop)
$(B)/bench_Bch.bpf.o: $(DEPS) ; $(CLANG) $(BPF_CFLAGS) -DBACKEND_B -DLIST_CHUNK=64 -c src/bench.bpf.c -o $@
$(B)/bench_Ach.bpf.o: $(DEPS) ; $(CLANG) $(BPF_CFLAGS) -DBACKEND_A -DLIST_CHUNK=64 -c src/bench.bpf.c -o $@
EXTRA = $(B)/bench_Bch.bpf.o $(B)/bench_Ach.bpf.o
extra: $(EXTRA)
# verifier probes: the 7.2.8 workarounds E needed, one removed at a time (each must be tried on 6.12, not assumed)
$(B)/wa_B_nocanloop.bpf.o: $(DEPS) ; $(CLANG) $(BPF_CFLAGS) -DBACKEND_B -DNO_CAN_LOOP -c src/bench.bpf.c -o $@
$(B)/wa_A_nocanloop.bpf.o: $(DEPS) ; $(CLANG) $(BPF_CFLAGS) -DBACKEND_A -DNO_CAN_LOOP -c src/bench.bpf.c -o $@
$(B)/wa_A_noprologue.bpf.o: $(DEPS) ; $(CLANG) $(BPF_CFLAGS) -DBACKEND_A -DWA_NO_PROLOGUE -c src/bench.bpf.c -o $@
$(B)/wa_A_nozero.bpf.o: $(DEPS) ; $(CLANG) $(BPF_CFLAGS) -DBACKEND_A -DWA_NO_ZERO -c src/bench.bpf.c -o $@
$(B)/wa_B_nozero.bpf.o: $(DEPS) ; $(CLANG) $(BPF_CFLAGS) -DBACKEND_B -DWA_NO_ZERO -c src/bench.bpf.c -o $@
$(B)/wa_A_noctxbarrier.bpf.o: $(DEPS) ; $(CLANG) $(BPF_CFLAGS) -DBACKEND_A -DWA_NO_CTXBARRIER -c src/bench.bpf.c -o $@
$(B)/wa_B_noctxbarrier.bpf.o: $(DEPS) ; $(CLANG) $(BPF_CFLAGS) -DBACKEND_B -DWA_NO_CTXBARRIER -c src/bench.bpf.c -o $@
$(B)/wa_B_noaidx.bpf.o: $(DEPS) ; $(CLANG) $(BPF_CFLAGS) -DBACKEND_B -DWA_NO_AIDX -c src/bench.bpf.c -o $@
$(B)/wa_C_nocaddr.bpf.o: $(DEPS) ; $(CLANG) $(BPF_CFLAGS) -DBACKEND_C -DWA_NO_CADDR -c src/bench.bpf.c -o $@
WAOBJ = $(B)/wa_B_nocanloop.bpf.o $(B)/wa_A_nocanloop.bpf.o $(B)/wa_A_noprologue.bpf.o $(B)/wa_A_nozero.bpf.o $(B)/wa_B_nozero.bpf.o \
	$(B)/wa_A_noctxbarrier.bpf.o $(B)/wa_B_noctxbarrier.bpf.o $(B)/wa_B_noaidx.bpf.o $(B)/wa_C_nocaddr.bpf.o
wa: $(WAOBJ)
.PHONY: extra wa
# compare-and-trap heap with the 6.12 barrier workaround
$(B)/probe_Bcmpb_%.bpf.o: $(DEPS) ; $(CLANG) $(BPF_CFLAGS) -DBACKEND_B -DHEAP_CMP -DHEAP_CMP_BARRIER -DHEAP_BYTES=$* -c src/bench.bpf.c -o $@
$(B)/probe_Bcmp_%.bpf.o: $(DEPS) ; $(CLANG) $(BPF_CFLAGS) -DBACKEND_B -DHEAP_CMP -DHEAP_BYTES=$* -c src/bench.bpf.c -o $@
PROBES2 = $(foreach s,8388608 16777216 268435456 536870912 1073741824,$(B)/probe_Bcmpb_$(s).bpf.o) $(foreach s,8388608 16777216,$(B)/probe_Bcmp_$(s).bpf.o)
probes2: $(PROBES2)
.PHONY: probes2
# -mcpu=v4 arena object (does clang-21 v4 output load on 6.12?)
$(B)/probe_Ap_v4.bpf.o: $(DEPS) ; $(CLANG) $(subst -mcpu=v3,-mcpu=v4,$(BPF_CFLAGS)) -DBACKEND_A -DCHUNK_PAGES=2048 -c src/bench.bpf.c -o $@
$(B)/probe_B_v4.bpf.o: $(DEPS) ; $(CLANG) $(subst -mcpu=v3,-mcpu=v4,$(BPF_CFLAGS)) -DBACKEND_B -c src/bench.bpf.c -o $@
v4: $(B)/probe_Ap_v4.bpf.o $(B)/probe_B_v4.bpf.o
.PHONY: v4

# ---- Linux 6.6.163 probe (optional second data point): map-heap variants only, no may_goto, iterator loops ----
ART66 = $(EVAL_KART)/6.6
KSELF66 = $(EVAL_KSRC)/linux-$(EVAL_KVER_6_6)/tools/testing/selftests/bpf
B66 ?= $(EVAL_OBJS)/datastructures/build66
$(shell mkdir -p $(B66))
BPF_CFLAGS66 = -O2 -g -target bpf -mcpu=v3 -D__TARGET_ARCH_x86 -DKV66 -I$(B66) -Isrc -I$(ART66) -I$(ART66)/bpf -I$(KSELF66) \
	-Wall -Wno-unused-label -Wno-unused-function -Wno-address-of-packed-member -Wno-missing-declarations
$(B66)/vmlinux.h: $(ART66)/vmlinux.h ; mkdir -p $(B66) && cp $< $@
DEPS66 = src/common.h src/backend.h src/ds.h src/bench_progs.h src/bench.bpf.c $(B66)/vmlinux.h
$(B66)/bench_B.bpf.o: $(DEPS66) ; $(CLANG) $(BPF_CFLAGS66) -DBACKEND_B -c src/bench.bpf.c -o $@
$(B66)/bench_Bn.bpf.o: $(DEPS66) ; $(CLANG) $(BPF_CFLAGS66) -DBACKEND_B -DB_NAIVE -c src/bench.bpf.c -o $@
$(B66)/bench_C.bpf.o: $(DEPS66) ; $(CLANG) $(BPF_CFLAGS66) -DBACKEND_C -c src/bench.bpf.c -o $@
$(B66)/bench_Cc.bpf.o: $(DEPS66) ; $(CLANG) $(BPF_CFLAGS66) -DBACKEND_C -DC_NOINLINE -c src/bench.bpf.c -o $@
$(B66)/bench_D.bpf.o: $(DEPS66) ; $(CLANG) $(BPF_CFLAGS66) -DBACKEND_D -c src/bench.bpf.c -o $@
$(B66)/bench_De.bpf.o: $(DEPS66) ; $(CLANG) $(BPF_CFLAGS66) -DBACKEND_D -DD_ELIDE -c src/bench.bpf.c -o $@
$(B66)/bench_A.bpf.o: $(DEPS66) ; $(CLANG) $(BPF_CFLAGS66) -DBACKEND_A -c src/bench.bpf.c -o $@
OBJS66 = $(patsubst %,$(B66)/bench_%.bpf.o,B Bn C Cc D De)
k66: $(OBJS66)
.PHONY: k66
# 6.6 heap-size probes (iterator-loop build)
$(B66)/probe_B_%.bpf.o: $(DEPS66) ; $(CLANG) $(BPF_CFLAGS66) -DBACKEND_B -DHEAP_BYTES=$* -c src/bench.bpf.c -o $@
$(B66)/probe_Bcmpb_%.bpf.o: $(DEPS66) ; $(CLANG) $(BPF_CFLAGS66) -DBACKEND_B -DHEAP_CMP -DHEAP_CMP_BARRIER -DHEAP_BYTES=$* -c src/bench.bpf.c -o $@
$(B66)/probe_Bcmp_%.bpf.o: $(DEPS66) ; $(CLANG) $(BPF_CFLAGS66) -DBACKEND_B -DHEAP_CMP -DHEAP_BYTES=$* -c src/bench.bpf.c -o $@
PROBES66 = $(foreach s,268435456 536870912 1073741824,$(B66)/probe_B_$(s).bpf.o $(B66)/probe_Bcmpb_$(s).bpf.o) $(B66)/probe_Bcmp_16777216.bpf.o
probes66: $(PROBES66)
.PHONY: probes66

# ---- feature probes (probes/): small BPF programs and static loaders that print what the running kernel accepts ----
# Build lines reconstructed from the benchmark's flags; the probe sources are the ones whose outputs are in results/probes/.
PROBE_OBJS = $(B)/ps_arena_ctx.bpf.o $(B)/ps_arena_fault.bpf.o $(B)/ps_may_goto_budget.bpf.o $(B)/ps_native_missing.bpf.o
$(B)/ps_%.bpf.o: probes/%.bpf.c $(B)/vmlinux.h ; $(CLANG) $(BPF_CFLAGS) -c $< -o $@
$(B)/ps_%: probes/%.c ; $(EVAL_HOST_CC) -O2 -static -Wall -I$(LIBBPF_INC) -o $@ $< $(LIBBPF_A) -lelf -lz -lzstd
psrc: $(PROBE_OBJS) $(B)/ps_arena_fault $(B)/ps_arena_map $(B)/ps_run_ctx
.PHONY: psrc
