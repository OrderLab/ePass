# lib.sh: shared helpers for the kernels/ scripts. Source after env.sh.
# kfull <series>: the full kernel version of a series (6.12 -> 6.12.120), or the argument itself when it already is a full version.
kfull() {
    case "$1" in
        6.12) echo "$EVAL_KVER_6_12" ;;
        6.6) echo "$EVAL_KVER_6_6" ;;
        6.18) echo "$EVAL_KVER_6_18" ;;
        7.2) echo "$EVAL_KVER_7_2" ;;
        [0-9]*.[0-9]*.[0-9]*) echo "$1" ;;
        *) echo "unknown kernel series '$1' (use 6.12, 6.6, 6.18, 7.2 or a full version)" >&2; return 1 ;;
    esac
}
# kcfgfile <series>: the committed configuration of a series (a full version falls back to the config of its series).
kcfgfile() {
    local d; d=$(cd "$(dirname "${BASH_SOURCE[0]}")/../config" && pwd)
    if [ -f "$d/$1.config" ]; then echo "$d/$1.config"; elif [ -f "$d/${1%.*}.config" ]; then echo "$d/${1%.*}.config"; else echo "no config for $1 in $d" >&2; return 1; fi
}
