#!/bin/bash
# Runs in the guest as root: ./real-loop.sh <work dir> [veristat binary, default veristat-stock]
# The unmodified veristat over the real-tool objects of every compiler configuration (real/<cfg>/), one output set per configuration.
cd "${1:?usage: real-loop.sh <work dir> [veristat]}" || exit 1
vs=${2:-veristat-stock}
mkdir -p out
for c in ref c17-O2 c18-O2 c19-O2 c20-O2 c21-O0 c21-O1 c21-O3 c21-Os c21-Oz c21-v1 c21-v2 c21-v3 gcc-O1 gcc-O2 gcc-Os; do
  echo "== $c $(date +%T)"
  python3 vrun.py ./$vs real/$c out/$c --no-pass2
done
echo ALLDONE
