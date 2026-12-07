"""Shared helpers: terminal-message extraction from a verifier log tail and a coarse error class."""
import re

STAT = re.compile(r"^(verification time|stack depth|insns processed|processed \d+ insns|processed \d+ insn|peak_states|mark_read|BPF program is too large|max_states)")
INSN = re.compile(r"^\d+: \(([0-9a-f]{2})\)|^\d+: R\d+|^from \d+ to \d+|^; |^\d+: safe|^frame\d+:|^mark_precise|^propagating|^last_idx|^parent |^regs=|^\s")

def terminal_msg(log_lines):
    """Last verifier message (not an instruction line, not a stat line)."""
    msgs = []
    for ln in log_lines:
        s = ln.rstrip("\n")
        if not s.strip():
            continue
        if STAT.match(s):
            if s.startswith("BPF program is too large"):
                msgs.append(s)
            continue
        if INSN.match(s):
            # an insn line may carry the verdict on the same line (conditional branches)
            m = re.search(r"\) (?:goto pc[+-]\d+|r\d+ = .*?|.*?)\s{2,}(?:;.*)?$", s)
            continue
        msgs.append(s)
    return msgs[-1] if msgs else ""

def norm(msg):
    s = msg.lower().strip()
    s = re.sub(r"\bargs?\s?#?\d+", "R", s)       # 'arg#0' (6.15) vs 'R1' (7.x)
    s = re.sub(r"off 0\+(?=-?\d)", "off ", s)       # 'off 0+-16+4' vs 'off -16+4'
    s = re.sub(r"0x[0-9a-f]+", "N", s)
    s = re.sub(r"-?\d+", "N", s)
    s = re.sub(r"\br#?N\b", "R", s)
    s = re.sub(r"\s+", " ", s)
    return s

KW = [
    ("pkt_bounds", ["invalid access to packet", "invalid access to flow keys"]),
    ("null_deref", ["_or_null'", "or_null' ", "possibly null", "may be null", "non-null", "pointer may be null"]),
    ("null_arith", ["pointer arithmetic on", "or_null prohibited"]),
    ("scalar_deref", ["invalid mem access 'scalar'", "invalid mem access 'inv'"]),
    ("range", ["min value is negative", "max value is outside", "unbounded memory access", "invalid access to map value",
               "variable-offset", "variable offset", "value is outside of the allowed", "math between", "pointer comparison",
               "off is outside", "invalid access to memory", "invalid access to mem"]),
    ("stack", ["from stack", "to stack", "stack access", "stack depth", "stack frame", "stack slot", "fp-", "combined stack"]),
    ("ref_leak", ["unreleased reference", "reference leak"]),
    ("kfunc_state", ["arg#", "dynptr", "irq", "iter_num", "kernel function", "kfunc", "must be referenced", "rcu pointer",
                     "must point to scalar", "no valid kptr", "expected pointer to", "cannot overwrite", "global function",
                     "sleepable", "trusted", "bpf_throw", "release kernel", "rcu_read", "while holding a lock", "bpf_spin_lock"]),
    ("ctx", ["bpf_context access", "modified ctx", "ctx ptr", "context"]),
    ("complexity", ["back-edge", "infinite loop", "too large", "too complex", "processed 1000001", "exceeds"]),
    ("uninit", ["!read_ok", "not init"]),
    ("helper_env", ["unknown func", "cannot use helper", "program of this type", "not supported", "not allowed", "attach"]),
    ("ret_range", ["at program exit", "should have been in"]),
    ("type", ["expected=", "type=", "invalid mem access", "type mismatch", "not a ptr", "must be a known constant", "arg#", "expected pointer"]),
]
def err_class(msg):
    s = msg.lower()
    for name, kws in KW:
        if any(k in s for k in kws):
            return name
    return "other" if s else "none"
