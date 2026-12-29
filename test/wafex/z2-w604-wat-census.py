import re, shutil, subprocess, sys
from collections import Counter
from pathlib import Path

sdir = Path(sys.argv[1])
label = sys.argv[2]
samples = sorted(sdir.glob("s_*.wasm"))
tops = sorted(sdir.glob("top_*.wasm"), key=lambda p: int(p.name.split("_")[1]), reverse=True)
wt = shutil.which("wasm-tools")
cmd_base = [wt, "print"] if wt else ["wasm2wat", "--enable-all", "--no-check"]
print(f"=== WAT CENSUS {label}: tool={cmd_base[0]} samples={len(samples)} tops={len(tops)} ===")

def dis(wf):
    r = subprocess.run(cmd_base + [str(wf)], capture_output=True, text=True)
    if r.returncode != 0:
        return None
    return r.stdout

ok = 0
fail = 0
f0_ops = Counter()
hlp_ops = Counter()
f0_calls = Counter()
hlp_calls = Counter()
f0_globals = Counter()
f0_bigrams = Counter()
f0_trigrams = Counter()
hlp_sizes = []
f0_op_tot = 0
hlp_op_tot = 0
hlp_sig_cnt = Counter()
hlp_func_tot = 0
f0_func_tot = 0

def parse_funcs(wat):
    funcs = []
    cur = None
    for raw in wat.splitlines():
        s = raw.strip()
        if s.startswith("(func "):
            if cur is not None:
                funcs.append(cur)
            cur = {"hdr": s, "ops": []}
            continue
        if cur is not None:
            if s.startswith(")"):
                funcs.append(cur)
                cur = None
                continue
            s = s.split(";;", 1)[0].strip()
            if not s or s.startswith("("):
                continue
            cur["ops"].append(s.split())
    if cur is not None:
        funcs.append(cur)
    return funcs

for wf in samples:
    wat = dis(wf)
    if wat is None:
        fail += 1
        continue
    ok += 1
    funcs = parse_funcs(wat)
    for fi, fn in enumerate(funcs):
        ops_only = [p[0] for p in fn["ops"]]
        if fi == 0:
            f0_func_tot += 1
            for p in fn["ops"]:
                op = p[0]
                f0_ops[op] += 1
                f0_op_tot += 1
                if op == "call" and len(p) > 1:
                    f0_calls[p[1]] += 1
                elif op in ("global.get", "global.set") and len(p) > 1:
                    f0_globals[f"{op} {p[1]}"] += 1
            for i in range(len(ops_only) - 1):
                f0_bigrams[(ops_only[i], ops_only[i+1])] += 1
            for i in range(len(ops_only) - 2):
                f0_trigrams[(ops_only[i], ops_only[i+1], ops_only[i+2])] += 1
        else:
            hlp_func_tot += 1
            hlp_sizes.append(len(ops_only))
            m = re.search(r"\(type\s+(\S+)\)", fn["hdr"])
            hlp_sig_cnt[m.group(1) if m else "?"] += 1
            for p in fn["ops"]:
                op = p[0]
                hlp_ops[op] += 1
                hlp_op_tot += 1
                if op == "call" and len(p) > 1:
                    hlp_calls[p[1]] += 1

print(f"DIS_OK={ok} DIS_FAIL={fail} F0_FUNCS={f0_func_tot} F0_OPS={f0_op_tot} HLP_FUNCS={hlp_func_tot} HLP_OPS={hlp_op_tot}")
if ok == 0:
    sys.exit(0)
if f0_op_tot + hlp_op_tot > 0:
    print(f"HLP_OP_SHARE={100*hlp_op_tot/(f0_op_tot+hlp_op_tot):.1f}% AVG_F0_OPS={f0_op_tot/max(1,f0_func_tot):.1f} AVG_HLP_OPS={hlp_op_tot/max(1,hlp_func_tot):.1f}")
print("F0_TOP_35_OPS:")
for k, v in f0_ops.most_common(35):
    print(f"  {v:7d} ({100*v/max(1,f0_op_tot):5.2f}%)  {k}")
print("F0_TOP_15_CALLS:")
for k, v in f0_calls.most_common(15):
    print(f"  {v:7d}  {k}")
print("F0_TOP_15_GLOBALS:")
for k, v in f0_globals.most_common(15):
    print(f"  {v:7d}  {k}")
print("F0_TOP_20_BIGRAMS:")
for k, v in f0_bigrams.most_common(20):
    print(f"  {v:7d}  {' ; '.join(k)}")
print("F0_TOP_20_TRIGRAMS:")
for k, v in f0_trigrams.most_common(20):
    print(f"  {v:7d}  {' ; '.join(k)}")
print("HLP_TOP_20_OPS:")
for k, v in hlp_ops.most_common(20):
    print(f"  {v:7d} ({100*v/max(1,hlp_op_tot):5.2f}%)  {k}")
print("HLP_TOP_10_CALLS:")
for k, v in hlp_calls.most_common(10):
    print(f"  {v:7d}  {k}")

if tops:
    tw = dis(tops[0])
    if tw:
        print(f"LARGEST: {tops[0].name}")
        funcs = parse_funcs(tw)
        for fi, fn in enumerate(funcs):
            print(f"  func[{fi}] ops={len(fn['ops'])} hdr={fn['hdr'][:100]}")
        for raw in tw.splitlines()[:70]:
            print("  " + raw)
