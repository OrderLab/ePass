"""Classification of a zrun.py record (verifier outcome)."""
import re

STATE = re.compile(r"^(verification time|stack depth|processed|\s*$)")
COMPLEX = re.compile(r"BPF program is too large|jumps is too complex|too many states|too complex|E2BIG|Processed \d+ insn")


def last_msg(rec):
    """last informative line of the verifier log of a failed load (the kernel's error message)"""
    tail = rec.get("tail") or []
    lines = [l for l in tail if not STATE.match(l)]
    if not lines:
        return ""
    # the message is the line after the last instruction line "N: (xx) ..." ; if the last line is itself an insn line (bpf_check
    # failed there without message), return it
    return lines[-1].strip()


def classify(rec):
    """returns (cls, msg, loc):
    cls  : accepted | verifier | loader | crash
    loc  : for verifier rejects: global_callsite | in_global | global_other | complexity | other
    """
    v = rec.get("verdict")
    if v == "success":
        return "accepted", "", ""
    if v in ("crash", "norow"):
        return "crash", " ".join(rec.get("err") or [])[:160], ""
    tail = rec.get("tail") or []
    key = rec.get("key") or []
    nonblank = [l for l in tail if l.strip()]
    if len(nonblank) <= 1 or not any(l.startswith("processed ") for l in nonblank):
        return "loader", " ".join(rec.get("err") or [])[:200], ""
    msg = last_msg(rec)
    if msg.startswith("invalid func unknown#") or re.match(r"(program of this type cannot use helper|tracing progs cannot use|program must be sleepable to call|.*not supported yet)", msg) and "Caller passes" not in msg:
        return "env", msg, "kernel_feature_missing"
    blob = "\n".join(key + tail)
    if COMPLEX.search(blob):
        return "verifier", msg, "complexity"
    if "Caller passes invalid args into func#" in "\n".join(tail[-6:]) or msg.startswith("Caller passes invalid args"):
        return "verifier", msg, "global_callsite"
    if msg == "use static function instead":
        return "verifier", msg, "global_lock"
    if re.search(r"^Validating .*\(\) func#\d+\.\.\.", blob, re.M):
        return "verifier", msg, "in_global"
    return "verifier", msg, "other"


def s2_reason(rec):
    """why was the program rejected after a static->global flip (or what is the failure about)? returns a short code."""
    cls, msg, loc = classify(rec)
    if cls == "accepted":
        return "loads"
    if cls == "crash":
        return "crash"
    if cls == "loader":
        return "loader"
    tail = rec.get("tail") or []
    key = rec.get("key") or []
    blob = "\n".join(key + tail)
    nz = [l for l in tail if l.strip() and not STATE.match(l)]
    if msg == "callback function not static":
        return "callback"
    if loc == "complexity":
        return "complexity"
    if loc == "global_callsite":
        prev = nz[-2] if len(nz) > 1 else ""
        if "doesn't return scalar" in prev:
            return "type:return"
        if "size cannot be determined" in prev:
            return "type:void_ptr_arg"
        if "is not supported yet" in prev:
            return "type:arg_kind"
        if "> 5 args" in prev:
            return "type:nargs"
        if "tags" in prev or "type tag" in prev:
            return "type:arg_tags"
        if prev.strip():
            # the line before "Caller passes invalid args" is the kernel's reason for the argument check failing: the actual argument
            # (register state at the call site) does not satisfy what the prototype demands (ctx / memory / dynptr / pointer type, size, bounds)
            return "type:arg_mismatch"
        return "type:other"
    if loc == "global_lock":
        return "lock_or_preempt"
    if loc == "in_global":
        return "callee:needs_caller_fact"
    if "is global and assumed valid" in blob:
        return "caller:lost_precision"
    return "other"
