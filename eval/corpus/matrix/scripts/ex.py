"""ex.py <cfg> <obj> <prog> [log lines] [disasm lines before]: verifier-log tail and disassembly of one rejected program."""
import os, sys, re
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import parse_runs as P
from show import around
cfg,obj,prog=sys.argv[1:4]
nlog=int(sys.argv[4]) if len(sys.argv)>4 else 12
before=int(sys.argv[5]) if len(sys.argv)>5 else 14
run=P.load_run(cfg,"stock"); v=run[(obj,prog)]
fi=v["fail_insn"]; idx=int(fi.split(":")[0])
print(f"### {cfg} {obj} {prog}  insns_processed={v['insns']}")
lg=[l for l in v["log"] if not P.STAT_RE.match(l) or l.startswith("R")]
print("\n".join(l[:200] for l in lg[-nlog:]))
print("--- disasm", cfg)
print(around(cfg,obj,prog,idx,before))
