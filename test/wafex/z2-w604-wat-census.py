import subprocess, sys
from collections import Counter
from pathlib import Path

sdir = Path(sys.argv[1])
label = sys.argv[2]
samples = sorted(sdir.glob("s_*.wasm"))
tops = sorted(sdir.glob("top_*.wasm"), key=lambda p: int(p.name.split("_")[1]), reverse=True)
print(f"=== WAT CENSUS {label}: samples={len(samples)} tops={len(tops)} ===")
op_cnt = Counter()
call_cnt = Counter()
local_cnt = Counter()
global_cnt = Counter()
bigram_cnt = Counter()
trigram_cnt = Counter()
const_buckets = Counter()
total_ops = 0
for wf in samples:
    wat = subprocess.check_output(["wasm2wat", "--no-check", str(wf)], text=True)
    ops_in_file = []
    for raw in wat.splitlines():
        s = raw.strip()
        if not s or s.startswith("(") or s.startswith(";;"):
            continue
        s = s.split(";;", 1)[0].strip()
        if not s:
            continue
        parts = s.split()
        op = parts[0]
        op_cnt[op] += 1
        total_ops += 1
        ops_in_file.append(op)
        if op == "call" and len(parts) > 1:
            call_cnt[parts[1]] += 1
        elif op in ("local.get", "local.set", "local.tee") and len(parts) > 1:
            local_cnt[f"{op} {parts[1]}"] += 1
        elif op in ("global.get", "global.set") and len(parts) > 1:
            global_cnt[f"{op} {parts[1]}"] += 1
        elif op in ("i32.const", "i64.const") and len(parts) > 1:
            try:
                v = int(parts[1])
                if -64 <= v <= 63:
                    const_buckets[f"{op}_tiny"] += 1
                elif -8192 <= v <= 8191:
                    const_buckets[f"{op}_small"] += 1
                else:
                    const_buckets[f"{op}_big"] += 1
            except Exception:
                pass
    for i in range(len(ops_in_file) - 1):
        bigram_cnt[(ops_in_file[i], ops_in_file[i + 1])] += 1
    for i in range(len(ops_in_file) - 2):
        trigram_cnt[(ops_in_file[i], ops_in_file[i + 1], ops_in_file[i + 2])] += 1
print(f"TOTAL_SAMPLE_OPS={total_ops} AVG_OPS_PER_BLOCK={total_ops / max(1, len(samples)):.1f}")
print("TOP_40_OPS:")
for k, v in op_cnt.most_common(40):
    print(f"  {v:7d} ({100*v/max(1,total_ops):5.2f}%)  {k}")
print("TOP_20_CALLS:")
for k, v in call_cnt.most_common(20):
    print(f"  {v:7d}  {k}")
print("TOP_20_GLOBALS:")
for k, v in global_cnt.most_common(20):
    print(f"  {v:7d}  {k}")
print("TOP_20_LOCALS:")
for k, v in local_cnt.most_common(20):
    print(f"  {v:7d}  {k}")
print("CONST_WIDTHS:", dict(const_buckets))
print("TOP_25_BIGRAMS:")
for k, v in bigram_cnt.most_common(25):
    print(f"  {v:7d}  {' ; '.join(k)}")
print("TOP_25_TRIGRAMS:")
for k, v in trigram_cnt.most_common(25):
    print(f"  {v:7d}  {' ; '.join(k)}")
if tops:
    tf = tops[0]
    print(f"LARGEST_BLOCK: {tf.name}")
    wat = subprocess.check_output(["wasm2wat", "--no-check", str(tf)], text=True)
    top_ops = Counter()
    top_calls = Counter()
    for raw in wat.splitlines():
        s = raw.strip().split(";;", 1)[0].strip()
        if not s or s.startswith("("):
            continue
        parts = s.split()
        top_ops[parts[0]] += 1
        if parts[0] == "call" and len(parts) > 1:
            top_calls[parts[1]] += 1
    print("LARGEST_TOP_OPS:", top_ops.most_common(20))
    print("LARGEST_TOP_CALLS:", top_calls.most_common(15))
    lines = wat.splitlines()
    print(f"LARGEST_WAT_LINES={len(lines)}")
    for ln in lines[:50]:
        print("  " + ln)
