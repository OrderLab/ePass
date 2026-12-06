#!/usr/bin/env bash
# Run veristat on objects in a guest (Linux 6.12.120 by default), in the guest directory ~/$GD only.
# usage: gr.sh <tool> <tree> <label> <flavor> [filter] [vrun args...]
#   tool   : veristat-stock (the verdict loader, $EVAL_VERISTAT) | veristat-epass ($EPASS_VERISTAT) | a path to another build
#   tree   : object tree under $OBJROOT (ref | c21-O0 | ...)
#   label  : result files $OUT/results/raw/<label>.<flavor>.*
#   flavor : base (ePass off) | epass (LIBBPF_ENABLE_EPASS=1) | stock
#   filter : "" or a file with "obj.bpf.o/prog" lines
# extra args go to guest/vrun.py (--no-pass2, --per-prog, --popt '!name', --gopt ...)
# env: GD (guest directory), GUEST (guest name), DUMP=1 (LIBBPF_EPASS_DUMP_DIR bytecode dumps), OBJROOT
set -uo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/common.sh"
tool=$1; tree=$2; label=$3; flavor=$4; filter=${5:-}; shift 5 || shift $#
extra="$*"
g() { "$GSSH" "$GUEST" "$@"; }
GHOME=$(g 'echo $HOME')                          # absolute home directory of the guest user
case $tool in
  veristat-stock) tp=$EVAL_VERISTAT ;;
  veristat-epass) tp=$EPASS_VERISTAT ;;
  *) tp=$tool ;;
esac
[ -x "$tp" ] || { echo "gr.sh: tool not found: $tp (run repair/tools/build-loaders.sh)" >&2; exit 2; }
g "mkdir -p ~/$GD/bin ~/$GD/objs ~/$GD/res"
"$GSCP" "$GUEST" "$tp" "$REPAIR/guest/vrun.py" :~/$GD/bin/
tmp=$EVAL_TMP/gr-${GD//\//_}-$label-$flavor
mkdir -p "$EVAL_TMP"
if [ -n "$filter" ]; then
  cut -d/ -f1 "$filter" | sort -u > $tmp.objs
  (cd "$OBJROOT" && while read o; do [ -e $tree/$o ] && echo $tree/$o; done < $tmp.objs) > $tmp.list
  tar -C "$OBJROOT" -czf $tmp.tgz -T $tmp.list
else
  tar -C "$OBJROOT" -czf $tmp.tgz $tree
fi
"$GSCP" "$GUEST" $tmp.tgz :~/$GD/pkg.tgz
rm -f $tmp.tgz $tmp.objs $tmp.list
g "cd ~/$GD && rm -rf objs/$tree && tar -C objs -xzf pkg.tgz && rm pkg.tgz && rm -f res/$label.$flavor.*"
fargs=""
if [ -n "$filter" ]; then
  "$GSCP" "$GUEST" "$filter" :~/$GD/res/$label.$flavor.filter
  fargs="--filter $GHOME/$GD/res/$label.$flavor.filter"
fi
eflag=""; [ "$flavor" = epass ] && eflag="--epass"
tn=$(basename "$tp")
denv=""
if [ -n "${DUMP:-}" ]; then g "rm -rf ~/$GD/dump && mkdir -p ~/$GD/dump"; denv="LIBBPF_EPASS_DUMP_DIR=$GHOME/$GD/dump"; fi
g "cd ~/$GD && chmod +x bin/$tn && nohup sudo sh -c 'env $denv python3 bin/vrun.py bin/$tn objs/$tree res/$label.$flavor $fargs $eflag $extra > res/$label.$flavor.runlog 2>&1; echo \$? > res/$label.$flavor.done' > /dev/null 2>&1 &"
sleep 3
while true; do
  if g "test -e ~/$GD/res/$label.$flavor.done" 2>/dev/null; then break; fi
  sleep 10
done
if [ -n "${DUMP:-}" ]; then
  g "cd ~/$GD && tar -czf dump.tgz -C dump . && ls -la dump.tgz"
  mkdir -p "$OUT/results/dump"
  "$GSCP" "$GUEST" :~/$GD/dump.tgz "$OUT/results/dump/$label.tgz"
  g "rm -rf ~/$GD/dump ~/$GD/dump.tgz"
fi
for s in csv trace faillog crash trace2 openfail runlog done; do
  "$GSCP" "$GUEST" :~/$GD/res/$label.$flavor.$s "$OUT/results/raw/" 2>/dev/null || true
done
g "cd ~/$GD && rm -rf objs/$tree"
cat "$OUT/results/raw/$label.$flavor.runlog"
ls -la "$OUT/results/raw/$label.$flavor."* | head -12
