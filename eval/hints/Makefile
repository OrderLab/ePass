# Build the loader and the BPF test objects of the hint experiments.
#   . eval/env.sh && make -C eval/hints            (all = loader + objects + disassembly)
#   make -C eval/hints hload | hload-epass | objs | dumps | clean
# hload-epass: the same loader for the ePass kernel branch linux-6.12-epass, where the hint fields
# follow the ePass fields (offset 192); needs `kernel/build.sh uapi-epass TREE` first.
# Needs: eval/env.sh sourced, the 6.12.120 source ($EVAL_KSRC), libbpf built by corpus/matrix/build-tools.sh ($EVAL_LIBBPF_STOCK),
# and the patched uapi header from `kernel/build.sh prepare`. Nothing is loaded into a kernel here.
HERE     := $(dir $(abspath $(lastword $(MAKEFILE_LIST))))
HINTS_WORK ?= $(EVAL_WORK)/hints
LLVM     := $(EVAL_LLVM_BIN)
CLANG    := $(LLVM)/clang
OBJDUMP  := $(LLVM)/llvm-objdump
LIBBPF   := $(EVAL_LIBBPF_STOCK)
KS       := $(EVAL_KSRC)/linux-$(EVAL_KVER_6_12)
OUT      := $(HINTS_WORK)/progs/out
INC      := $(HINTS_WORK)/gen/inc
BIN      := $(HINTS_WORK)/bin
# The BPF UAPI headers come from the host's linux-libc-dev, as in the measured build; libbpf's headers from $(LIBBPF).
BPFCFLAGS := -O2 -g -target bpf -mcpu=v4 -I$(HERE)progs -I$(INC) -I$(LIBBPF)/include-pub \
	     -I/usr/include/x86_64-linux-gnu -Wall -Wno-unused-function

PROGS := $(wildcard $(HERE)progs/*.bpf.c)
OBJS  := $(patsubst $(HERE)progs/%.bpf.c,$(OUT)/%.o,$(PROGS))
DUMPS := $(OBJS:.o=.dis)

all: hload objs dumps

hload: $(BIN)/hload
hload-epass: $(BIN)/hload-epass
objs: $(OBJS)
dumps: $(DUMPS)

# The loader is compiled against the PATCHED uapi header (hint_info fields in the BPF_PROG_LOAD attr). Without -H it sends
# nothing extra, so the same binary also serves the stock-kernel runs.
$(BIN)/hload: $(HERE)harness/hload.c $(HINTS_WORK)/uapi-hints/linux/bpf.h
	mkdir -p $(BIN)
	$(EVAL_HOST_CC) -O2 -Wall -static -I$(HINTS_WORK)/uapi-hints -I$(LIBBPF)/include-pub -o $@ $< \
	    $(LIBBPF)/libbpf.a -lelf -lz -lzstd -Wl,--wrap=syscall

# The same source against the uapi header of linux-6.12-epass (hint fields at 192, BPF_F_EPASS for --epass).
$(BIN)/hload-epass: $(HERE)harness/hload.c $(HINTS_WORK)/uapi-epass/linux/bpf.h
	mkdir -p $(BIN)
	$(EVAL_HOST_CC) -O2 -Wall -static -I$(HINTS_WORK)/uapi-epass -I$(LIBBPF)/include-pub -o $@ $< \
	    $(LIBBPF)/libbpf.a -lelf -lz -lzstd -Wl,--wrap=syscall

# can_loop / cond_break come from the kernel selftests; extracted at build time, not redistributed.
$(INC)/may_goto.h: $(KS)/tools/testing/selftests/bpf/bpf_experimental.h
	mkdir -p $(INC)
	awk '/^#ifdef __BPF_FEATURE_MAY_GOTO/ {f=1; next} f && /^#else/ {exit} f {print}' $< > $@

$(OUT)/%.o: $(HERE)progs/%.bpf.c $(HERE)progs/common.h $(INC)/may_goto.h
	mkdir -p $(OUT)
	$(CLANG) $(BPFCFLAGS) -c $< -o $@

$(OUT)/%.dis: $(OUT)/%.o
	$(OBJDUMP) -d --no-show-raw-insn $< > $@

clean:
	rm -f $(BIN)/hload $(BIN)/hload-epass $(OUT)/* $(INC)/may_goto.h

.PHONY: all hload hload-epass objs dumps clean
