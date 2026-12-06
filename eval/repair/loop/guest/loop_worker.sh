#!/bin/bash
# guest side: loop_worker.sh <id> <cfg> <obj> <prog>   (cwd = loop dir with bin/epass-load, objs/<cfg>/<obj>, out/)
id=$1; cfg=$2; obj=$3; prog=$4
sudo nice -n 10 timeout ${LOOP_TIMEOUT:-240} ./bin/epass-load -p "$prog" -v --tsv --log out/$id.lastlog objs/$cfg/$obj > out/$id.out 2> out/$id.err
echo "rc=$?" >> out/$id.out
