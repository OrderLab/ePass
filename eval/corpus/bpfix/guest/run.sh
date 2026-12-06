#!/bin/bash
# Runs in the guest, single-threaded and niced (as root). usage: run.sh <work dir> stock|pipe|loop|all
#   stock  every object with the stock loader (log level 1)                              -> t_stock/<case>.{out,err}
#   pipe   the default pipeline alone (loader built against the repository's libbpf)     -> t_pipe/<case>.{out,err}
#   loop   the repair loop over bin/rejected.lst ("<case> <program>" per line)           -> t_loop/<case>.{out,err,lastlog}
# Tools in <work dir>/bin: vload-stock, vload-epass, epass-load (shipped by run-bpfix.sh); objects in <work dir>/obj/<case>.o.
cd "${1:?usage: run.sh <work dir> stock|pipe|loop|all}" || exit 1
what=${2:-all}
if [ "$what" = stock ] || [ "$what" = all ]; then
  rm -rf t_stock; mkdir -p t_stock
  for f in obj/*.o; do c=$(basename "$f" .o)
    env VLOAD_LIBBPF_WARN=1 nice -n 10 timeout 300 ./bin/vload-stock -l 1 "$f" > "t_stock/$c.out" 2> "t_stock/$c.err"
  done
fi
if [ "$what" = pipe ] || [ "$what" = all ]; then
  rm -rf t_pipe; mkdir -p t_pipe
  for f in obj/*.o; do c=$(basename "$f" .o)
    env LIBBPF_ENABLE_EPASS=1 VLOAD_EPASS_TRACE=1 VLOAD_LIBBPF_WARN=1 nice -n 10 timeout 300 ./bin/vload-epass -l 1 "$f" > "t_pipe/$c.out" 2> "t_pipe/$c.err"
  done
fi
if [ "$what" = loop ] || [ "$what" = all ]; then
  rm -rf t_loop; mkdir -p t_loop
  while read -r c p; do
    nice -n 10 timeout 900 ./bin/epass-load -p "$p" -v --tsv --log "t_loop/$c.lastlog" "obj/$c.o" > "t_loop/$c.out" 2> "t_loop/$c.err"
  done < bin/rejected.lst
fi
echo finished > "t_$what.FINISHED" 2>/dev/null || true
