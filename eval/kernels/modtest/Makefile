# usage: make VER=6.12|6.6   -> $(EVAL_KERNELS)/modtest/$(VER)/evmod.ko   (same clang/LLVM=1 toolchain the kernels were built with)
# Source it as: . ../env.sh first (the variables below come from env.sh).
VER ?= 6.12
OUT := $(EVAL_KERNELS)/modtest/$(VER)
all:
	mkdir -p $(OUT) && cp $(CURDIR)/evmod.c $(CURDIR)/Kbuild $(OUT)/
	PATH=$(EVAL_LLVM_BIN):$$PATH $(MAKE) -C $(EVAL_KBUILD)/$(VER) M=$(OUT) LLVM=1 modules
