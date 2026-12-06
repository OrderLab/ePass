#!/usr/bin/env bash
# check-syntax.sh [dir...]: static checks on the scripts under eval/ (default: the whole tree).
#   - bash -n on every shell script (*.sh, or any file whose first line is a bash/sh shebang)
#   - python3 -I -m py_compile on every Python file (*.py, or a python shebang), compiled into a temporary directory
#     (no __pycache__ is left behind)
# It loads nothing and runs none of the scripts.
set -uo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
[ $# -gt 0 ] || set -- "$here"
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
bad=0; nsh=0; npy=0
while IFS= read -r -d '' f; do
    first=$(head -n 1 "$f" 2>/dev/null | tr -d '\0')
    kind=
    case "$f" in *.sh) kind=sh ;; *.py) kind=py ;; esac
    if [ -z "$kind" ]; then
        case "$first" in
            '#!'*bash*|'#!/bin/sh'*|'#!/usr/bin/env sh'*) kind=sh ;;
            '#!'*python*) kind=py ;;
        esac
    fi
    case "$kind" in
        sh) nsh=$((nsh + 1)); bash -n "$f" || { echo "bash -n FAILED: $f"; bad=$((bad + 1)); } ;;
        py) npy=$((npy + 1))
            python3 -I -c 'import py_compile, sys; py_compile.compile(sys.argv[1], cfile=sys.argv[2], doraise=True)' \
                "$f" "$tmp/$npy.pyc" || { echo "py_compile FAILED: $f"; bad=$((bad + 1)); } ;;
    esac
done < <(find "$@" -type f -print0 2>/dev/null)
echo "checked $nsh shell scripts and $npy python files: $bad failure(s)"
[ "$bad" -eq 0 ]
