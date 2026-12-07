#!/bin/bash
# guest side: job.sh ID PATH PROG TIMEOUT [extra epass-load args...]   (cwd = the run directory: bin/epass-load, objs/, out/ and out/raw/)
# One repair loop with the repair driver under test (-o: final program when loaded), then one raw dump of the relocated original.
id=$1; path=$2; prog=$3; to=$4; shift 4
sudo nice -n 10 timeout $to ./bin/epass-load -p "$prog" -v --tsv --log out/$id.lastlog -o out/$id.final.bin "$@" objs/$path > out/$id.out 2> out/$id.err
echo "rc=$?" >> out/$id.out
sudo nice -n 10 timeout 120 ./bin/epass-load -p "$prog" --raw -o out/raw/$id.orig.bin objs/$path > out/raw/$id.out 2>&1
echo "rc=$?" >> out/raw/$id.out
sudo chown "$(id -un)" out/$id.* out/raw/$id.* 2>/dev/null
exit 0
