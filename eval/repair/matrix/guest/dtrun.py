#!/usr/bin/env python3
"""Guest-side differential test driver.  usage: dtrun.py <listfile> <outfile>
list lines: cfg obj prog progtype [popt].   Files: objs/<cfg>/<obj>, objs/ref/<obj>, inputs/*.txt, bin/difftest-{stock,epass}.
Per program: ref1, ref2 (reference build, stock loader, twice: detects non-determinism), cand (the <cfg> build through ePass, popt as given),
stock (the <cfg> build through the stock loader: must be rejected for a repaired program); cfg == ref: also candold (no compiler-fix passes)."""
import os, subprocess, sys

H = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
KIND = {"xdp": "packets", "sched_cls": "packets", "sched_act": "packets", "socket_filter": "packets", "cgroup_skb": "packets",
        "lwt_in": "packets", "lwt_out": "packets", "lwt_xmit": "packets", "flow_dissector": "packets",
        "raw_tracepoint": "rawtp", "raw_tracepoint_writable": "rawtp", "syscall": "syscall", "sk_lookup": "sklookup"}

OFF = "!stack_promote,!frame_align,!zext_args,!ptr_bool,!ctx_cse,!ext_cse,!edge_eq,!undef_init"

def run(binary, obj, prog, inp, epass, popt=None):
    env = dict(os.environ)
    env.pop("LIBBPF_ENABLE_EPASS", None)
    env.pop("LIBBPF_EPASS_POPT", None)
    if epass:
        env["LIBBPF_ENABLE_EPASS"] = "1"
    if popt:
        env["LIBBPF_EPASS_POPT"] = popt
    try:
        p = subprocess.run(["taskset", "-c", "2", "nice", "-n", "19", f"{H}/bin/{binary}", obj, prog, inp], capture_output=True, text=True, env=env, timeout=120)
        return p.stdout, p.stderr[-400:]
    except subprocess.TimeoutExpired:
        return "TIMEOUT\n", ""

def main():
    lst, out = sys.argv[1:3]
    with open(out, "w") as f:
        for line in open(lst):
            if not line.strip():
                continue
            t = line.split()
            cfg, obj, prog, ptype = t[:4]
            popt = t[4] if len(t) > 4 else None
            inp = f"{H}/inputs/{KIND[ptype]}.txt"
            f.write(f"@@T {cfg} {obj} {prog} {ptype}\n")
            runs = [("ref1", "difftest-stock", f"{H}/objs/ref/{obj}", False, None), ("ref2", "difftest-stock", f"{H}/objs/ref/{obj}", False, None),
                    ("cand", "difftest-epass", f"{H}/objs/{cfg}/{obj}", True, popt), ("stock", "difftest-stock", f"{H}/objs/{cfg}/{obj}", False, None)]
            if cfg == "ref":
                runs.append(("candold", "difftest-epass", f"{H}/objs/ref/{obj}", True, OFF))
            for tag, binary, o, ep, po in runs:
                so, se = run(binary, o, prog, inp, ep, po)
                f.write(f"@@{tag}\n{so}")
                if se.strip():
                    f.write("@@stderr " + se.replace("\n", " | ")[-300:] + "\n")
            f.flush()

main()
