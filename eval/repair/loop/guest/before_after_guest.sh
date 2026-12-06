#!/bin/bash
# guest side: before_after_guest.sh ID PATH PROG TIMEOUT [extra...]   (cwd = the run directory: bin/epass-load.{before,after}, objs/, out/{before,after,raw}/)
# Repair loop with the build before the fix and with the fixed build (-o: final program when loaded), then a raw dump of the
# relocated original (--raw -o: one load of the unmodified original, the bytes are what both loops compile from).
id=$1; path=$2; prog=$3; to=$4; shift 4
for t in before after; do
  sudo nice -n 10 timeout $to ./bin/epass-load.$t -p "$prog" -v --tsv --log out/$t/$id.lastlog -o out/$t/$id.final.bin "$@" objs/$path > out/$t/$id.out 2> out/$t/$id.err
  echo "rc=$?" >> out/$t/$id.out
done
sudo nice -n 10 timeout 120 ./bin/epass-load.after -p "$prog" --raw -o out/raw/$id.orig.bin objs/$path > out/raw/$id.out 2>&1
echo "rc=$?" >> out/raw/$id.out
sudo chown "$(id -un)" out/before/$id.* out/after/$id.* out/raw/$id.* 2>/dev/null
exit 0
