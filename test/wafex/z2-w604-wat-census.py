import re, subprocess, sys
from collections import Counter
from pathlib import Path

sdir = Path(sys.argv[1])
samples = sorted(sdir.glob("s_*.wasm"))
print(f"=== XRAY w64: samples={len(samples)} ===")

const_cnt = Counter()
offset_cnt = Counter()
br_depth_cnt = Counter()
load_store_op_cnt = Counter()
import_call_names = Counter()
# bucket by block byte size
buckets = Counter()
bucket_bytes = Counter()
# exact lines frequency inside func[0]
line_cnt = Counter()
# consecutive identical patterns / SnapshotRip / SnapshotAccessPC / SnapshotCompleted
snap_ops = Counter()
median_file = None
med_diff = 10**9

for wf in samples:
    sz = int(wf.name.split("_sz")[1].split(".")[0])
    if sz < 1024: bk = "<1K"
    elif sz < 2048: bk = "1-2K"
    elif sz < 4096: bk = "2-4K"
    elif sz < 6144: bk = "4-6K"
    elif sz < 8192: bk = "6-8K"
    else: bk = "8K+"
    buckets[bk] += 1
    bucket_bytes[bk] += sz
    if abs(sz - 4000) < med_diff:
        med_diff = abs(sz - 4000)
        median_file = wf

    wat = subprocess.check_output(["wasm-tools", "print", str(wf)], text=True)
    # map func index -> name for imports
    fnames = {}
    imp_idx = 0
    in_f0 = False
    f_seen = 0
    for raw in wat.splitlines():
        s = raw.strip()
        if s.startswith("(import ") and "(func " in s:
            m = re.search(r'"([^"]+)"\s+\(func', s)
            fnames[str(imp_idx)] = m.group(1) if m else f"imp{imp_idx}"
            imp_idx += 1
            continue
        if s.startswith("(func "):
            f_seen += 1
            in_f0 = (f_seen == 1)
            continue
        if in_f0:
            if s.startswith(")"):
                in_f0 = False
                continue
            s = s.split(";;", 1)[0].strip()
            if not s or s.startswith("("):
                continue
            line_cnt[s] += 1
            parts = s.split()
            op = parts[0]
            if op == "i64.const" and len(parts) > 1:
                v = parts[1]
                if v.startswith("0x7fff") or (v.isdigit() and int(v) > 0x7f0000000000):
                    const_cnt["<guest_va_0x7fff...>"] += 1
                elif v.isdigit() and int(v) > 0x400000 and int(v) < 0x1000000:
                    const_cnt["<guest_va_0x40xxxx>"] += 1
                else:
                    const_cnt[v] += 1
            elif op == "call" and len(parts) > 1:
                import_call_names[fnames.get(parts[1], f"helper_{parts[1]}")] += 1
            elif op in ("br", "br_if") and len(parts) > 1:
                br_depth_cnt[f"{op} {parts[1]}"] += 1
            elif "offset=" in s:
                m = re.search(r"offset=(\d+)", s)
                if m:
                    off = int(m.group(1))
                    offset_cnt[f"{op} off={off}"] += 1
                    if off in (24, 4112, 4160, 4168, 4172, 1808, 1811, 1812, 4144, 1920, 3344, 3272):
                        snap_ops[f"{op} off={off}"] += 1
            elif op.startswith(("i64.load", "i64.store", "i32.load", "i32.store")):
                offset_cnt[f"{op} off=0"] += 1

print("SIZE_BUCKETS (samples):")
for k in ["<1K", "1-2K", "2-4K", "4-6K", "6-8K", "8K+"]:
    print(f"  {k:5s}: n={buckets[k]:4d} bytes={bucket_bytes[k]:9d} ({100*bucket_bytes[k]/max(1,sum(bucket_bytes.values())):4.1f}%)")
print("TOP_25_I64_CONST:")
for k, v in const_cnt.most_common(25):
    print(f"  {v:7d}  {k}")
print("TOP_25_MEM_OFFSETS:")
for k, v in offset_cnt.most_common(25):
    print(f"  {v:7d}  {k}")
print("SNAPSHOT_FRAME_OPS:")
for k, v in snap_ops.most_common(20):
    print(f"  {v:7d}  {k}")
print("TOP_15_BR_DEPTHS:")
for k, v in br_depth_cnt.most_common(15):
    print(f"  {v:7d}  {k}")
print("TOP_20_CALL_TARGETS:")
for k, v in import_call_names.most_common(20):
    print(f"  {v:7d}  {k}")
print("TOP_30_EXACT_LINES:")
for k, v in line_cnt.most_common(30):
    print(f"  {v:7d}  {k}")

if median_file:
    print(f"=== MEDIAN_BLOCK: {median_file.name} ===")
    tw = subprocess.check_output(["wasm-tools", "print", str(median_file)], text=True)
    lines = tw.splitlines()
    print(f"TOTAL_WAT_LINES={len(lines)}")
    for i, ln in enumerate(lines[:360]):
        print(f"{i+1:4d}: {ln}")
