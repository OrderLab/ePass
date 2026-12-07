#!/usr/bin/env bash
# stage-objects.sh: copy the object files that the certificate lists name into the work directory ($W):
#   $W/stage_c/<configuration>/<object>   compiler-matrix builds, from $EVAL_OBJS/<configuration>/            (column 3 of lists/vlist_*.tsv is the sha256 of the object; it is checked)
#   $W/stage_t/<object>                   original evaluation programs, from $EVAL_ORIGINAL_OBJ/obj/          (built by corpus/original-programs)
#   $W/stage_h/<object>                   BPFix case objects, from $EVAL_BPFIX_OBJ/                           (fetched and built by corpus/bpfix)
#   $W/stage_p/q-c21-Oz|q-gcc-O2/...      syncookie test builds of the compiler matrix, from $EVAL_OBJS/<configuration>/
#   $W/stage_p/d-c21-Oz/...               the same test built against the 7.2.8 kernel tree: $EVAL_SYNCOOKIE_728_OBJ (optional)
# Missing sources are reported, not fatal.
set -uo pipefail
CERTIFY_NO_TOOLS=1
. "$(dirname "${BASH_SOURCE[0]}")/common.sh"
OBJ="$EVAL_OBJS"; ORIG="${EVAL_ORIGINAL_OBJ:-$EVAL_OBJS/original}"; BPFIX="${EVAL_BPFIX_OBJ:-$EVAL_OBJS/bpfix}"
miss=0
put() { # src dst
    if [ -r "$1" ]; then mkdir -p "$(dirname "$2")"; cp -f "$1" "$2"; else echo "missing: $1" >&2; miss=$((miss + 1)); fi
}
for f in "$P"/lists/vlist_*.tsv "$P"/lists/tlist_*.tsv "$P"/lists/s5list_*.tsv; do
    while IFS=$'\t' read -r path prog rest; do
        case $path in
            stage_c/*) cfg=${path#stage_c/}; cfg=${cfg%%/*}; put "$OBJ/$cfg/${path##*/}" "$W/$path" ;;
            stage_t/*) put "$ORIG/obj/${path#stage_t/}" "$W/$path" ;;
            stage_h/*) put "$BPFIX/${path#stage_h/}" "$W/$path" ;;
        esac
    done < "$f"
done
put "$OBJ/c21-Oz/st__test_tcp_custom_syncookie.bpf.o" "$W/stage_p/q-c21-Oz/st__test_tcp_custom_syncookie.bpf.o"
put "$OBJ/gcc-O2/st__test_tcp_custom_syncookie.bpf.o" "$W/stage_p/q-gcc-O2/st__test_tcp_custom_syncookie.bpf.o"
[ -n "${EVAL_SYNCOOKIE_728_OBJ:-}" ] && put "$EVAL_SYNCOOKIE_728_OBJ" "$W/stage_p/d-c21-Oz/st__test_tcp_custom_syncookie.bpf.o"
# verify the objects that carry a sha256 in the list
bad=0
while IFS=$'\t' read -r path prog sha rest; do
    [ -n "${sha:-}" ] && [ -r "$W/$path" ] || continue
    [ "$(sha256sum "$W/$path" | cut -d' ' -f1)" = "$sha" ] || { echo "sha256 mismatch: $path" >&2; bad=$((bad + 1)); }
done < <(cat "$P"/lists/vlist_6.12.tsv "$P"/lists/vlist_6.6.tsv)
echo "staged into $W ($miss source file(s) missing, $bad sha256 mismatch(es))"
[ "$bad" -eq 0 ]
