#!/usr/bin/env bash
# access to the analyser: a guest that runs the newer vanilla kernel (7.2.8). Loads and test runs only.
#   oracle.sh ssh '<cmd>' | oracle.sh scp ARGS (guest paths start with ':')
set -euo pipefail
ORACLE="${EVAL_GUEST_ORACLE:-g728}"
K="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../../kernels" && pwd)"
m=$1; shift
case $m in
ssh) exec "$K/gssh" "$ORACLE" "$@";;
scp) exec "$K/gscp" "$ORACLE" "$@";;
*) echo "usage: oracle.sh ssh CMD | oracle.sh scp ARGS" >&2; exit 2;;
esac
