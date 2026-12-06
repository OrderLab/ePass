// pvcheck: thin driver over libprevail (same pipeline as src/main.cpp of the CLI) that
//  * reports the program type PREVAIL assigned,
//  * optionally normalises libbpf section-name aliases PREVAIL's table does not know ("?tp", "syscall", "uprobe", ...),
//  * reports ALL errors (every label with an assertion failure), not only the first one,
//  * prints one JSON object per run.
// Written for this evaluation (not part of PREVAIL). Built without the --deferred-check variant unless PVCHECK_DEFERRED is defined.
#include <chrono>
#include <iostream>
#include <sstream>
#include <vector>
#include <string>
#include <map>

#include "ebpf_verifier.hpp"
#include "io/elf_loader.hpp"
#ifdef PVCHECK_DEFERRED
#include "deferred.hpp"   // not part of this tree (derived from PREVAIL source); --deferred-check needs it
#endif

using namespace prevail;
static bool g_normalise = false;
static std::string g_probe_json;

static std::string jesc(const std::string& s) {
    std::string o;
    for (unsigned char c : s) {
        if (c == '"' || c == '\\') { o += '\\'; o += c; }
        else if (c == '\n') o += "\\n";
        else if (c < 0x20) { char b[8]; snprintf(b, sizeof b, "\\u%04x", c); o += b; }
        else o += c;
    }
    return o;
}

// libbpf section aliases -> a section name PREVAIL's Linux table recognises.
static std::string normalise(std::string s) {
    while (!s.empty() && s[0] == '?') s.erase(0, 1);
    auto rest_after_slash = [&]() { auto i = s.find('/'); return i == std::string::npos ? std::string("x") : s.substr(i + 1); };
    auto kind = s.substr(0, s.find('/'));
    if (kind == "tp" || kind == "tracepoint") return "tracepoint/" + rest_after_slash();
    if (kind == "kprobe" || kind == "kretprobe" || kind == "uprobe" || kind == "uretprobe" || kind == "ksyscall" ||
        kind == "kretsyscall" || kind == "usdt" || kind == "kprobe.multi" || kind == "kretprobe.multi" ||
        kind == "uprobe.multi" || kind == "uretprobe.multi" || kind == "uprobe.s" || kind == "uretprobe.s" ||
        kind == "uprobe.multi.s" || kind == "uretprobe.multi.s" || kind == "kprobe.session" || kind == "uprobe.session" ||
        kind == "uprobe.session.s")
        return "kprobe/" + rest_after_slash();
    if (kind == "raw_tp" || kind == "raw_tracepoint") return "raw_tp/" + rest_after_slash();
    if (kind == "raw_tp.w" || kind == "raw_tracepoint.w") return "raw_tp.w/" + rest_after_slash();
    if (kind == "tp_btf" || kind == "tp_btf.s") return "tp_btf/" + rest_after_slash();
    if (kind == "fentry" || kind == "fsession" || kind == "fentry.multi" || kind == "fsession.multi" || kind == "fentry.multi.s")
        return "fentry/" + rest_after_slash();
    if (kind == "fentry.s" || kind == "fsession.s") return "fentry.s/" + rest_after_slash();
    if (kind == "fexit" || kind == "fexit.multi") return "fexit/" + rest_after_slash();
    if (kind == "fexit.s") return "fexit.s/" + rest_after_slash();
    if (kind == "fmod_ret" || kind == "fmod_ret.s") return kind + "/" + rest_after_slash();
    if (kind == "iter" || kind == "iter.s") return kind + "/" + rest_after_slash();
    if (kind == "syscall") return "syscall/" + rest_after_slash();
    if (kind == "sk_lookup") return "sk_lookup/" + rest_after_slash();
    if (kind == "sk_reuseport") return "sk_reuseport/" + rest_after_slash();
    if (kind == "netfilter") return "netfilter/" + rest_after_slash();
    if (kind == "freplace") return "freplace/" + rest_after_slash();
    if (kind == "lsm" || kind == "lsm.s") return kind + "/" + rest_after_slash();
    if (kind == "struct_ops" || kind == "struct_ops.s") return kind + "/" + rest_after_slash();
    if (kind == "tcx" || kind == "tc" || kind == "netkit") return "tc/" + rest_after_slash();
    return s;
}

static EbpfProgramType my_get_program_type(const std::string& section, const std::string& path) {
    EbpfProgramType t = g_ebpf_platform_linux.get_program_type(section, path);
    if (g_normalise && t.name == "unknown") {
        std::string n = normalise(section);
        if (n != section) {
            auto t2 = g_ebpf_platform_linux.get_program_type(n, path);
            if (t2.name != "unknown") return t2;
        }
    }
    return t;
}

struct ErrRec { std::string at, msg, ins, pre, src; };

// ---------------------------------------------------------------------------------------------------------
// Path-sensitivity probe (code written for this evaluation, not part of PREVAIL).  Re-runs PREVAIL's own transfer functions and
// assertion checks (ebpf_domain_transform / ebpf_domain_check) but with a different merge policy:
//   * no merging at all  (= exhaustive path enumeration like the Linux verifier, with state pruning by subsumption),
//   * merging only at a chosen set of CFG nodes S,
//   * merging at every join (must reproduce PREVAIL's verdict on acyclic programs; used as a self-check).
// Acyclic CFGs only for the S-modes; cyclic CFGs only get plain DFS enumeration with a visit budget.
#include <set>
#include <algorithm>
struct Probe { std::string verdict; long visits = 0; std::vector<std::pair<Label, std::string>> errs; };

static bool topo_order(const Cfg& cfg, std::vector<Label>& order) {
    std::map<Label, int> color;
    struct Fr { Label l; std::vector<Label> ch; size_t i; };
    std::vector<Fr> st;
    auto push = [&](const Label& l) { color[l] = 1; Fr f{l, {}, 0}; for (auto& c : cfg.children_of(l)) f.ch.push_back(c); st.push_back(std::move(f)); };
    push(cfg.entry_label());
    std::vector<Label> post;
    while (!st.empty()) {
        Fr& f = st.back();
        if (f.i < f.ch.size()) {
            Label c = f.ch[f.i++];
            int col = color.count(c) ? color[c] : 0;
            if (col == 1) return false; // back edge: cyclic
            if (col == 0) push(c);
        } else { color[f.l] = 2; post.push_back(f.l); st.pop_back(); }
    }
    order.assign(post.rbegin(), post.rend());
    return true;
}

static bool subsumed_prune(std::vector<EbpfDomain>& v) {
    std::vector<EbpfDomain> keep;
    for (auto& s : v) {
        bool dominated = false;
        for (auto& k : keep) if (s <= k) { dominated = true; break; }
        if (dominated) continue;
        keep.erase(std::remove_if(keep.begin(), keep.end(), [&](const EbpfDomain& k) { return k <= s; }), keep.end());
        keep.push_back(s);
    }
    v = std::move(keep);
    return true;
}

static EbpfDomain entry_state(const AnalysisContext& ctx) {
    const auto* cd = ctx.program_info().type.ctx_descriptor;
    return EbpfDomain::setup_entry(cd != nullptr && cd->size > 0, ctx);
}

static bool check_and_record(const AnalysisContext& ctx, const Label& n, const EbpfDomain& st, Probe& pr) {
    const auto& ins = ctx.program.instruction_at(n);
    if (std::holds_alternative<IncrementLoopCounter>(ins)) return true;
    for (const auto& a : ctx.program.assertions_at(n)) {
        if (auto e = ebpf_domain_check(st, a, n, ctx)) {
            bool seen = false; for (auto& x : pr.errs) if (x.first == n) seen = true;
            if (!seen) pr.errs.emplace_back(n, e->message);
            return false;
        }
    }
    return true;
}

// join_all: merge at every in-degree>1 node. S: merge exactly at these nodes (ignored if join_all).
static Probe run_acyclic(const AnalysisContext& ctx, const std::vector<Label>& order, bool join_all,
                         const std::set<Label>& S, long max_visits, size_t cap) {
    const Cfg& cfg = ctx.program.cfg();
    std::map<Label, std::vector<EbpfDomain>> in;
    Probe pr;
    in[cfg.entry_label()].push_back(entry_state(ctx));
    auto joined = [&](const Label& l) { return join_all ? cfg.in_degree(l) > 1 : S.count(l) > 0; };
    for (const Label& n : order) {
        auto it = in.find(n);
        if (it == in.end()) continue;
        std::vector<EbpfDomain> states = std::move(it->second);
        in.erase(it);
        if (states.size() > 1) subsumed_prune(states);
        for (auto& st : states) {
            if (st.is_bottom()) continue;
            if (++pr.visits > max_visits) { pr.verdict = "budget"; return pr; }
            if (!check_and_record(ctx, n, st, pr)) continue;
            ebpf_domain_transform(st, ctx.program.instruction_at(n), ctx);
            for (const Label& c : cfg.children_of(n)) {
                auto& v = in[c];
                if (joined(c)) { if (v.empty()) v.push_back(st); else v[0] |= st; }
                else { v.push_back(st); if (v.size() > cap) { pr.verdict = "budget"; return pr; } }
            }
        }
    }
    pr.verdict = pr.errs.empty() ? "accept" : "reject";
    return pr;
}

static Probe run_dfs(const AnalysisContext& ctx, long max_visits) {
    const Cfg& cfg = ctx.program.cfg();
    Probe pr;
    std::vector<std::pair<Label, EbpfDomain>> stack;
    stack.emplace_back(cfg.entry_label(), entry_state(ctx));
    while (!stack.empty()) {
        auto [n, st] = std::move(stack.back());
        stack.pop_back();
        if (st.is_bottom()) continue;
        if (++pr.visits > max_visits) { pr.verdict = "budget"; return pr; }
        if (!check_and_record(ctx, n, st, pr)) continue;
        ebpf_domain_transform(st, ctx.program.instruction_at(n), ctx);
        for (const Label& c : cfg.children_of(n)) stack.emplace_back(c, st);
        if (stack.size() > 200000) { pr.verdict = "budget"; return pr; }
    }
    pr.verdict = pr.errs.empty() ? "accept" : "reject";
    return pr;
}

static std::string lab(const Label& l) { std::ostringstream o; o << l; return o.str(); }

static std::string pj(const Probe& p) {
    std::ostringstream o;
    o << "{\"verdict\":\"" << p.verdict << "\",\"visits\":" << p.visits << ",\"errs\":[";
    for (size_t i = 0; i < p.errs.size() && i < 20; i++) { if (i) o << ","; o << "\"" << jesc(lab(p.errs[i].first) + ": " + p.errs[i].second) << "\""; }
    o << "]}";
    return o.str();
}

static std::string run_probe(const AnalysisContext& ctx, const AnalysisResult& res) {
    const Cfg& cfg = ctx.program.cfg();
    std::vector<Label> order;
    bool acyclic = topo_order(cfg, order);
    std::ostringstream o;
    o << "{\"acyclic\":" << (acyclic ? "true" : "false");
    const long MAXV = 3000000; const size_t CAP = 3000;
    try {
        if (!acyclic) {
            o << ",\"pe\":" << pj(run_dfs(ctx, 1500000)) << "}";
            return o.str();
        }
        std::set<Label> none;
        Probe all = run_acyclic(ctx, order, true, none, MAXV, CAP);
        // self-check: merging everywhere must give PREVAIL's verdict (same set of failing labels)
        std::set<std::string> a, b;
        for (auto& e : all.errs) a.insert(lab(e.first));
        for (const auto& [label, inv] : res.invariants) if (!inv.pre.is_bottom() && inv.error) b.insert(lab(label));
        o << ",\"all_joined\":" << pj(all) << ",\"selfcheck\":" << ((a == b) ? "true" : "false");
        Probe pe = run_acyclic(ctx, order, false, none, MAXV, CAP);
        o << ",\"pe\":" << pj(pe);
        if (pe.verdict == "accept" && a == b) {
            // joins that can reach a failing label
            std::set<Label> fail; for (auto& e : all.errs) fail.insert(e.first);
            std::set<Label> anc; std::vector<Label> w(fail.begin(), fail.end());
            while (!w.empty()) { Label l = w.back(); w.pop_back(); for (auto& p : cfg.parents_of(l)) if (anc.insert(p).second) w.push_back(p); }
            std::vector<Label> cands;
            for (auto& l : order) if (cfg.in_degree(l) > 1 && (anc.count(l) || fail.count(l))) cands.push_back(l);
            o << ",\"ncand\":" << cands.size() << ",\"culprits\":[";
            bool first = true; int tested = 0;
            for (auto& j : cands) {
                if (++tested > 120) break;
                std::set<Label> S{j};
                Probe r = run_acyclic(ctx, order, false, S, MAXV, CAP);
                if (r.verdict == "reject") {
                    if (!first) o << ","; first = false;
                    o << "{\"join\":\"" << jesc(lab(j)) << "\",\"ins\":\"" << jesc(to_string(ctx.program.instruction_at(j))) << "\",\"errs\":[";
                    for (size_t i = 0; i < r.errs.size() && i < 5; i++) { if (i) o << ","; o << "\"" << jesc(lab(r.errs[i].first) + ": " + r.errs[i].second) << "\""; }
                    o << "]}";
                }
            }
            o << "]";
            if (cands.size() > 120) o << ",\"cand_truncated\":true";
        }
    } catch (const std::exception& e) {
        o << ",\"probe_error\":\"" << jesc(e.what()) << "\"";
    }
    o << "}";
    return o.str();
}

static void emit(const std::string& obj, const std::string& sec, const std::string& fn, const std::string& type,
                 const std::string& phase, const std::string& status, long ninsn, double secs,
                 const std::vector<ErrRec>& errs, const std::string& note) {
    std::cout << "{\"obj\":\"" << jesc(obj) << "\",\"section\":\"" << jesc(sec) << "\",\"function\":\"" << jesc(fn)
              << "\",\"type\":\"" << jesc(type) << "\",\"phase\":\"" << phase << "\",\"status\":\"" << status
              << "\",\"ninsn\":" << ninsn << ",\"secs\":" << secs << ",\"nerrors\":" << errs.size() << ",\"errors\":[";
    for (size_t i = 0; i < errs.size() && i < 40; i++) {
        if (i) std::cout << ",";
        std::cout << "{\"at\":\"" << jesc(errs[i].at) << "\",\"msg\":\"" << jesc(errs[i].msg) << "\",\"ins\":\"" << jesc(errs[i].ins)
                  << "\",\"src\":\"" << jesc(errs[i].src) << "\",\"pre\":\"" << jesc(errs[i].pre) << "\"}";
    }
    std::cout << "],\"note\":\"" << jesc(note) << "\"";
    if (!g_probe_json.empty()) std::cout << ",\"probe\":" << g_probe_json;
    std::cout << "}\n";
}

int main(int argc, char** argv) {
    ThreadLocalGuard guard;
    CrabEnableWarningMsg(false);
    std::vector<std::string> pos;
    bool verbose = false, do_probe = false, all_groups = false, do_deferred = false;
    for (int i = 1; i < argc; i++) {
        std::string a = argv[i];
        if (a == "--normalise") g_normalise = true;
        else if (a == "-v") verbose = true;
        else if (a == "--probe") do_probe = true;
        else if (a == "--all-groups") all_groups = true;
        else if (a == "--deferred-check") do_deferred = true;
        else pos.push_back(a);
    }
    if (pos.size() != 3) { std::cerr << "usage: pvcheck [--normalise] [-v] obj section function\n"; return 64; }
    const std::string obj = pos[0], sec = pos[1], fn = pos[2];
    VerifierOptions opts;
    opts.verbosity_opts.print_line_info = true; // makes the ELF reader keep BTF line info
    ebpf_platform_t platform = g_ebpf_platform_linux;
    // default (CLI): default_groups only. --all-groups: also packet (LD_ABS/LD_IND) and callx, which the Linux platform table supports.
    if (all_groups) platform.supported_conformance_groups = bpf_conformance_groups_t::default_groups | bpf_conformance_groups_t::packet | bpf_conformance_groups_t::callx;
    else platform.supported_conformance_groups = bpf_conformance_groups_t::default_groups;
    platform.get_program_type = my_get_program_type;
    auto t0 = std::chrono::steady_clock::now();
    auto el = [&]() { return std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count(); };
    std::string type = "?";
    long ninsn = -1;
    std::string phase = "load";
    try {
        ElfObject elf{obj, opts, &platform};
        auto raw = elf.get_programs(sec, fn);
        if (raw.size() != 1) { emit(obj, sec, fn, type, "load", "ERROR", -1, el(), {}, "programs matched: " + std::to_string(raw.size())); return 0; }
        RawProgram rp = raw.back();
        type = rp.info.type.name;
        ninsn = (long)rp.prog.size();
        phase = "unmarshal";
        auto pe = unmarshal(rp, opts);
        if (auto s = std::get_if<std::string>(&pe)) { emit(obj, sec, fn, type, phase, "ERROR", ninsn, el(), {}, "unmarshal: " + *s); return 0; }
        auto& seq = std::get<InstructionSeq>(pe);
        phase = "cfg";
        if (verbose) opts.verbosity_opts.print_invariants = true;
        Program prog = Program::from_sequence(seq, rp.info, opts);
        phase = "analyze";
        const AnalysisContext ctx{std::move(prog), opts};
#ifdef PVCHECK_DEFERRED
        auto res = do_deferred ? deferred::Iter::run(ctx) : analyze(ctx);
#else
        if (do_deferred) {
            emit(obj, sec, fn, type, phase, "ERROR", ninsn, el(), {}, "built without PVCHECK_DEFERRED: --deferred-check is unavailable");
            return 0;
        }
        auto res = analyze(ctx);
#endif
        std::vector<ErrRec> errs;
        for (const auto& [label, inv] : res.invariants) {
            if (inv.pre.is_bottom() || !inv.error) continue;
            std::ostringstream l; l << label;
            ErrRec e; e.at = l.str(); e.msg = inv.error->message;
            try { e.ins = to_string(ctx.program.instruction_at(label)); } catch (...) {}
            if (errs.size() < 3) {
                std::ostringstream pre; pre << inv.pre;
                e.pre = pre.str().substr(0, 3000);
                auto it = rp.info.line_info.find((size_t)label.from);
                if (it != rp.info.line_info.end()) { std::ostringstream ss; ss << it->second; e.src = ss.str(); }
            }
            errs.push_back(e);
        }
        if (do_probe && res.failed) g_probe_json = run_probe(ctx, res);
        emit(obj, sec, fn, type, "analyze", res.failed ? "FAIL" : "PASS", ninsn, el(), errs, "");
        if (verbose) {
            if (res.failed) {
                auto slices = res.compute_failure_slices(ctx);
                print_failure_slices(std::cerr, ctx.program, res, slices, opts.verbosity_opts);
            } else print_invariants(std::cerr, ctx.program, res, opts.verbosity_opts);
        }
    } catch (const InternalError& e) {
        emit(obj, sec, fn, type, phase, "INTERNAL", ninsn, el(), {}, e.what());
    } catch (const std::exception& e) {
        emit(obj, sec, fn, type, phase, "ERROR", ninsn, el(), {}, e.what());
    }
    return 0;
}
