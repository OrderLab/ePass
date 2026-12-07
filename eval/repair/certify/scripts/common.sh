# common.sh -- variables shared by the certificate scripts. Source it, do not run it.
#   P  this directory tree (scripts, guest scripts, input lists, committed tables)
#   W  work directory: results/ (raw output, lists written during a run), logs/, and the object copies stage_c/ stage_t/ stage_h/ stage_p/
#   O  access to the newer-verifier guest (the analyser): oracle.sh ssh '<cmd>' | oracle.sh scp ARGS
#   G  the old-kernel guests (6.12.120 and 6.6.163) used for the old-kernel half of the protocol
. "$(dirname "${BASH_SOURCE[0]}")/../../../env.sh"
P="$EVAL_ROOT/repair/certify"
W="${CERTIFY_WORK:-$EVAL_RAW/repair/certify}"
K="$EVAL_ROOT/kernels"
O="$P/scripts/oracle.sh"
declare -A G=( [6.12]="${EVAL_GUEST_CERT612:-g612b}" [6.6]="${EVAL_GUEST_CERT66:-g66b}" )
GD="$EVAL_GUEST_DIR/certify"                      # directory below the guests' $HOME
mkdir -p "$W/results/raw" "$W/logs"
for f in "$P"/lists/*; do [ -e "$W/results/$(basename "$f")" ] || cp -r "$f" "$W/results/"; done
export P W
if [ "${CERTIFY_NO_TOOLS:-0}" != 1 ]; then
    [ -x "$EPASS_LOAD" ] || { echo "certify: $EPASS_LOAD not found (build the repair driver, see env.sh)" >&2; exit 2; }
    cp -f "$EPASS_LOAD" "$W/epass-load"
fi
