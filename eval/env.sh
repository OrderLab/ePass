# env.sh -- the one place where paths, guest ports and tool locations are set.
#
# Source it from a shell before running anything under eval/:
#     . eval/env.sh
# Every script in this tree sources it (or reads the exported variables) and never
# hard-codes a path, a port or a tool location. Override any variable by exporting it
# before sourcing, or by putting assignments in eval/env.local.sh (ignored by git).
#
# Nothing here is a secret. The guest key is generated locally by kernels/vm.sh keygen.

# ---------------------------------------------------------------- where things are
EVAL_ROOT="${EVAL_ROOT:-$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)}"
EPASS_REPO="${EPASS_REPO:-$(cd "$EVAL_ROOT/.." && pwd)}"          # repository root (core-rs/, third-party/, ...)

# Scratch space for everything large: downloads, kernel trees and build outputs, compiled
# BPF objects, raw verifier output, guest images. Plan for several tens of GB
# (see README.md); nothing under it is ever committed.
EVAL_WORK="${EVAL_WORK:-$HOME/epass-eval}"
EVAL_THIRD_PARTY="${EVAL_THIRD_PARTY:-$EVAL_WORK/third-party}"    # source checkouts made by the fetch scripts
EVAL_DOWNLOADS="${EVAL_DOWNLOADS:-$EVAL_WORK/downloads}"          # tarballs, distribution images, datasets
EVAL_OBJS="${EVAL_OBJS:-$EVAL_WORK/objs}"                         # compiled BPF objects, one directory per configuration
EVAL_RAW="${EVAL_RAW:-$EVAL_WORK/raw}"                            # raw loader and verifier output (large, not committed)
EVAL_TOOLS="${EVAL_TOOLS:-$EVAL_WORK/tools}"                      # tools built by the scripts: bpftool, veristat, loaders
EVAL_TMP="${EVAL_TMP:-${TMPDIR:-/tmp}/epass-eval}"

# ---------------------------------------------------------------- kernels and guests (kernels/)
EVAL_KERNELS="${EVAL_KERNELS:-$EVAL_WORK/kernels}"
EVAL_KSRC="${EVAL_KSRC:-$EVAL_KERNELS/src}"                       # unpacked sources: linux-<version>/
EVAL_KBUILD="${EVAL_KBUILD:-$EVAL_KERNELS/build}"                 # out-of-tree build directories: <series>/
EVAL_KHDR="${EVAL_KHDR:-$EVAL_KERNELS/hdr}"                       # make headers_install output: <series>/include
EVAL_KART="${EVAL_KART:-$EVAL_KERNELS/art}"                       # per-series artifacts: vmlinux.h, config, helper and kfunc lists
EVAL_KDL="${EVAL_KDL:-$EVAL_KERNELS/dl}"                          # kernel tarballs and their signatures
EVAL_IMAGES="${EVAL_IMAGES:-$EVAL_KERNELS/images}"                # guest base image, overlays, seeds, initramfs
EVAL_RUN="${EVAL_RUN:-$EVAL_KERNELS/run}"                         # pid files, monitor sockets
EVAL_LOGS="${EVAL_LOGS:-$EVAL_KERNELS/logs}"                      # guest console logs, build logs

# Kernel versions the evaluation uses. 6.12 is the evaluation kernel; the others appear only
# where a table compares kernels.
EVAL_KVER_6_12="${EVAL_KVER_6_12:-6.12.120}"
EVAL_KVER_6_6="${EVAL_KVER_6_6:-6.6.163}"
EVAL_KVER_6_18="${EVAL_KVER_6_18:-6.18.66}"
EVAL_KVER_7_2="${EVAL_KVER_7_2:-7.2.8}"

EVAL_GUEST_HOST="${EVAL_GUEST_HOST:-127.0.0.1}"
EVAL_GUEST_USER="${EVAL_GUEST_USER:-ubuntu}"
EVAL_GUEST_KEY="${EVAL_GUEST_KEY:-$EVAL_KERNELS/ssh/id_ed25519}"  # created by `kernels/vm.sh keygen`
EVAL_GUEST_DIR="${EVAL_GUEST_DIR:-eval}"                          # working directory inside a guest, relative to its $HOME
# SSH port of each guest (qemu user-mode forwarding to 127.0.0.1). The name says which kernel runs in it.
EVAL_PORT_g612a="${EVAL_PORT_g612a:-2240}"                        # 6.12.120, main guest
EVAL_PORT_g612b="${EVAL_PORT_g612b:-2241}"                        # 6.12.120, second guest
EVAL_PORT_g66="${EVAL_PORT_g66:-2242}"                            # 6.6.163
EVAL_PORT_g612c="${EVAL_PORT_g612c:-2243}"                        # 6.12.120, kept quiet for timing
EVAL_PORT_g612d="${EVAL_PORT_g612d:-2244}"                        # 6.12.120, extra
EVAL_PORT_g66b="${EVAL_PORT_g66b:-2245}"                          # 6.6.163, extra
EVAL_PORT_g6666="${EVAL_PORT_g6666:-2246}"                        # 6.6.66 (needs its own build, see cost/)
EVAL_PORT_g618="${EVAL_PORT_g618:-2251}"                          # 6.18.66
EVAL_PORT_g728="${EVAL_PORT_g728:-2252}"                          # 7.2.8 (vanilla; used as the newer verifier)

# guest_port <name>: the ssh port of a guest, or an error.
guest_port() {
    local v="EVAL_PORT_$1"
    [ -n "${!v:-}" ] || { echo "env.sh: unknown guest '$1' (define $v)" >&2; return 1; }
    printf '%s\n' "${!v}"
}

# ---------------------------------------------------------------- compilers
EVAL_LLVM_BIN="${EVAL_LLVM_BIN:-/usr/lib/llvm-21/bin}"            # clang 21 / LLD 21 / llvm-objdump: reference toolchain
EVAL_CLANG="${EVAL_CLANG:-$EVAL_LLVM_BIN/clang}"
EVAL_CLANG17="${EVAL_CLANG17:-/usr/lib/llvm-17/bin/clang}"
EVAL_CLANG18="${EVAL_CLANG18:-/usr/lib/llvm-18/bin/clang}"
EVAL_CLANG19="${EVAL_CLANG19:-/usr/lib/llvm-19/bin/clang}"
EVAL_CLANG20="${EVAL_CLANG20:-/usr/lib/llvm-20/bin/clang}"
EVAL_BPF_GCC="${EVAL_BPF_GCC:-bpf-gcc}"                           # GCC's BPF backend (the compiler matrix's gcc rows)
EVAL_HOST_CC="${EVAL_HOST_CC:-gcc}"                               # host compiler for tools and kernel modules built outside the kernel build
EVAL_PYTHON="${EVAL_PYTHON:-python3}"                             # always run as: "$EVAL_PYTHON" -I script.py

# ---------------------------------------------------------------- tools
# Built by corpus/matrix/build-tools.sh from the sources listed in corpus/matrix/third-party.tsv and the kernels/ sources.
EVAL_BPFTOOL="${EVAL_BPFTOOL:-$EVAL_TOOLS/bin/bpftool}"           # bpftool 7.6.0, statically linked
EVAL_VERISTAT="${EVAL_VERISTAT:-$EVAL_TOOLS/bin/veristat-stock}"  # unmodified veristat, libbpf 1.8, statically linked: the verdict source
EVAL_LIBBPF_STOCK="${EVAL_LIBBPF_STOCK:-$EVAL_TOOLS/src/libbpf-stock}"  # libbpf 1.8 built from the kernel tree (libbpf.a, include-pub/)
EVAL_VLOAD="${EVAL_VLOAD:-$EVAL_TOOLS/bin/vload}"                 # minimal loader we wrote: load one program, print the verifier log

# ePass tools; scripts refer to them only through these variables. All are built from this repository (core-rs/ and the
# third-party/ePass-libbpf submodule).
EPASS_TARGET_DIR="${EPASS_TARGET_DIR:-$EPASS_REPO/core-rs/target/release}"
EPASS_LOAD="${EPASS_LOAD:-$EPASS_TARGET_DIR/epass-load}"          # repair driver: log-driven loop, certificate variants
EPASS_TUNE="${EPASS_TUNE:-$EPASS_TARGET_DIR/epass-tune}"          # search driver for verification cost
EPASS_TOOL="${EPASS_TOOL:-$EPASS_TARGET_DIR/epasstool}"           # offline compiler: object in, object out
EPASS_LIB="${EPASS_LIB:-$EPASS_TARGET_DIR/libepass.a}"            # static library linked into the loaders
EPASS_LIBBPF_SRC="${EPASS_LIBBPF_SRC:-$EPASS_REPO/third-party/ePass-libbpf}"
EPASS_VERISTAT="${EPASS_VERISTAT:-$EVAL_TOOLS/bin/veristat-epass}"  # veristat built against the repository's libbpf (ePass hook on)
EPASS_VLOAD="${EPASS_VLOAD:-$EVAL_TOOLS/bin/vload-epass}"         # vload built against the repository's libbpf

# ---------------------------------------------------------------- locations used by one topic (defaults equal the ones in the scripts)
# object sets built by corpus/ and read by repair/, cost/
EVAL_MATRIX_DIR="${EVAL_MATRIX_DIR:-$EVAL_ROOT/corpus/matrix}"            # committed matrix results (known_good.txt, rejected.csv)
EVAL_MATRIX66_DIR="${EVAL_MATRIX66_DIR:-$EVAL_MATRIX_DIR/results-6.6}"    # the 6.6 counts
EVAL_ORIGINAL_OBJ="${EVAL_ORIGINAL_OBJ:-$EVAL_OBJS/original}"             # the original evaluation programs, built by corpus/bpfix
EVAL_BPFIX_OBJ="${EVAL_BPFIX_OBJ:-$EVAL_OBJS/bpfix}"                      # BPFix cases (fetched objects), corpus/bpfix
EVAL_BCF_OBJ="${EVAL_BCF_OBJ:-$EVAL_OBJS/bcf}"                            # BCF dataset objects, corpus/bcf
EVAL_BCF_OBJS="${EVAL_BCF_OBJS:-$EVAL_BCF_OBJ}"
EVAL_BCF_OUT="${EVAL_BCF_OUT:-$EVAL_ROOT/corpus/bcf/results}"             # where corpus/bcf scripts read and write tables
EVAL_BCF_NEWER="${EVAL_BCF_NEWER:-$EVAL_BCF_OUT/bcf_programs_7.2.csv}"    # per-program verdicts of the newer kernel (optional)
EVAL_VRUN="${EVAL_VRUN:-$EVAL_ROOT/corpus/matrix/scripts/guest/vrun.py}"  # veristat driver shipped to guests
EVAL_COST_WORK="${EVAL_COST_WORK:-$EVAL_RAW/cost}"                        # raw output of cost/ (large, not committed)
EVAL_COST_SETS="${EVAL_COST_SETS:-$EVAL_OBJS/cost-sets}"                  # object directories of cost/across-kernels
EVAL_COST_OBJS="${EVAL_COST_OBJS:-$EVAL_OBJS/cost}"                       # object sets of cost/search
# EVAL_COST_INPUTS: directory with rejected.csv known_good.txt cmp_bcf.csv bcf_programs.csv cmp_ref.csv ref_stock.csv (see cost/README.md); no default
# EPASS_LIBBPF_A, EPASS_LIBBPF_INC: libbpf.a and include directories built from $EPASS_LIBBPF_SRC with the hook (cost/tracexec/tools/build-loaders.sh); no default
EPASS_INCLUDE="${EPASS_INCLUDE:-$EPASS_REPO/core-rs/epass-core/include}"  # epass.h
EVAL_EPASS_GOPT="${EVAL_EPASS_GOPT-}"                                     # extra gopt for the tracexec runs; the measured build used a lifter option that the repository replaced by an analysis (cost/tracexec/README.md)
EVAL_PREVAIL="${EVAL_PREVAIL:-$EVAL_TOOLS/bin/prevail}"                   # PREVAIL command line (built by prevail/fetch-build.sh)
EVAL_PVCHECK="${EVAL_PVCHECK:-$EVAL_TOOLS/bin/pvcheck}"                   # our driver over libprevail (prevail/build-pvcheck.sh)
HINTS_REAL_WORK="${HINTS_REAL_WORK:-$EVAL_RAW/hints-real}"                # hints-real/: stages, raw VM output, loaders (not committed)
# HINTS_REAL_KERNEL: bzImage of ePass-kernel linux-6.12-epass (CONFIG_BPF_HINTS); HINTS_REAL_LIBBPF_STOCK_SRC: a checkout of
# ePass-libbpf from before the hint section (hints-real/README.md); no defaults
# guests by role (names are the ones in kernels/vm.sh)
EVAL_GUEST_612="${EVAL_GUEST_612:-g612a}"                                 # matrix and repair runs on 6.12
EVAL_GUEST_66="${EVAL_GUEST_66:-g66}"                                     # the same on 6.6
EVAL_GUEST_CERT612="${EVAL_GUEST_CERT612:-g612b}"                         # certificate runs, target 6.12
EVAL_GUEST_CERT66="${EVAL_GUEST_CERT66:-g66b}"                            # certificate runs, target 6.6
EVAL_GUEST_ORACLE="${EVAL_GUEST_ORACLE:-g728}"                            # the newer verifier that certifies guards
EVAL_GUEST_LINKAGE="${EVAL_GUEST_LINKAGE:-g612b}"                         # linkage flipping runs
# distribution-kernel guests of portability/ (booted one at a time by portability/scripts/vm.sh)
EVAL_PORT_u2004="${EVAL_PORT_u2004:-2231}"
EVAL_PORT_d11="${EVAL_PORT_d11:-2232}"
EVAL_PORT_u2204="${EVAL_PORT_u2204:-2233}"
EVAL_PORT_d12="${EVAL_PORT_d12:-2234}"
EVAL_PORT_u2404="${EVAL_PORT_u2404:-2235}"
EVAL_PORT_d13="${EVAL_PORT_d13:-2236}"

# ---------------------------------------------------------------- local overrides
[ -r "$EVAL_ROOT/env.local.sh" ] && . "$EVAL_ROOT/env.local.sh"

export EVAL_ROOT EPASS_REPO EVAL_WORK EVAL_THIRD_PARTY EVAL_DOWNLOADS EVAL_OBJS EVAL_RAW EVAL_TOOLS EVAL_TMP \
       EVAL_KERNELS EVAL_KSRC EVAL_KBUILD EVAL_KHDR EVAL_KART EVAL_KDL EVAL_IMAGES EVAL_RUN EVAL_LOGS \
       EVAL_KVER_6_12 EVAL_KVER_6_6 EVAL_KVER_6_18 EVAL_KVER_7_2 \
       EVAL_GUEST_HOST EVAL_GUEST_USER EVAL_GUEST_KEY EVAL_GUEST_DIR \
       EVAL_PORT_g612a EVAL_PORT_g612b EVAL_PORT_g66 EVAL_PORT_g612c EVAL_PORT_g612d EVAL_PORT_g66b \
       EVAL_PORT_g6666 EVAL_PORT_g618 EVAL_PORT_g728 \
       EVAL_LLVM_BIN EVAL_CLANG EVAL_CLANG17 EVAL_CLANG18 EVAL_CLANG19 EVAL_CLANG20 EVAL_BPF_GCC EVAL_HOST_CC EVAL_PYTHON \
       EVAL_BPFTOOL EVAL_VERISTAT EVAL_LIBBPF_STOCK EVAL_VLOAD \
       EPASS_TARGET_DIR EPASS_LOAD EPASS_TUNE EPASS_TOOL EPASS_LIB EPASS_LIBBPF_SRC EPASS_VERISTAT EPASS_VLOAD \
       EVAL_MATRIX_DIR EVAL_MATRIX66_DIR EVAL_ORIGINAL_OBJ EVAL_BPFIX_OBJ EVAL_BCF_OBJ EVAL_BCF_OBJS EVAL_BCF_OUT EVAL_BCF_NEWER EVAL_VRUN \
       EVAL_COST_WORK EVAL_COST_SETS EVAL_COST_OBJS EPASS_INCLUDE EVAL_EPASS_GOPT EVAL_PREVAIL EVAL_PVCHECK HINTS_REAL_WORK \
       EVAL_GUEST_612 EVAL_GUEST_66 EVAL_GUEST_CERT612 EVAL_GUEST_CERT66 EVAL_GUEST_ORACLE EVAL_GUEST_LINKAGE \
       EVAL_PORT_u2004 EVAL_PORT_d11 EVAL_PORT_u2204 EVAL_PORT_d12 EVAL_PORT_u2404 EVAL_PORT_d13
