# common.sh -- variables shared by the scripts in this directory. Source it, do not run it.
#   REPAIR   this directory tree (scripts, committed tables)
#   OUT      everything the scripts write: results/, results/raw/, ... (under $EVAL_RAW, never committed)
#   MATRIX   the compiler matrix directory (known-good list, rejection lists, cluster table)
#   OBJROOT  compiled object trees, one directory per configuration: $OBJROOT/<configuration>/<object>.bpf.o
. "$(dirname "${BASH_SOURCE[0]}")/../../../env.sh"
REPAIR="$EVAL_ROOT/repair/matrix"
OUT="${REPAIR_OUT:-$EVAL_RAW/repair/matrix}"
MATRIX="${EVAL_MATRIX_DIR:-$EVAL_ROOT/corpus/matrix}"
OBJROOT="${OBJROOT:-$EVAL_OBJS}"
MATRIX66="${EVAL_MATRIX66_DIR:-$MATRIX/results-6.6}"    # 6.6.163 matrix: known_good.txt, rejected.csv
OBJROOT66="${OBJROOT66:-$EVAL_OBJS/kernel-6.6}"
GUEST="${GUEST:-${EVAL_GUEST_612:-g612a}}"        # 6.12.120 guest
GUEST66="${GUEST66:-${EVAL_GUEST_66:-g66}}"       # 6.6.163 guest
GD="${GD:-$EVAL_GUEST_DIR/repair}"                # working directory below the guest's $HOME
GSSH="$EVAL_ROOT/kernels/gssh"
GSCP="$EVAL_ROOT/kernels/gscp"
mkdir -p "$OUT/results/raw"

# mkfilters <rejected.csv> <dir>: one list <dir>/rej_<configuration>.txt of "object/program" lines per configuration, from the
# rejections (status = reject) of the matrix's rejection table; the lists are the filters handed to the loader.
mkfilters() {
    mkdir -p "$2"
    "$EVAL_PYTHON" -I - "$1" "$2" <<'PY'
import csv, sys, collections
by = collections.defaultdict(list)
for r in csv.DictReader(open(sys.argv[1])):
    if r["status"] == "reject":
        by[r["cfg"]].append(f"{r['obj']}/{r['prog']}")
for cfg, l in by.items():
    open(f"{sys.argv[2]}/rej_{cfg}.txt", "w").write("\n".join(l) + "\n")
PY
}
