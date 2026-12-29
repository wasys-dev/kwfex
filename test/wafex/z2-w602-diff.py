import difflib, glob, os, re, subprocess, sys
d64, d32 = sys.argv[1], sys.argv[2]
def wat(p):
    out = subprocess.check_output(['wasm2wat', '--enable-all', p], text=True)
    return out.splitlines()
def norm32(lines):
    out = []
    for l in lines:
        s = l.strip()
        if s in ('i32.wrap_i64', 'i64.extend_i32_u') and out and 'local.get 0' in out[-1]:
            continue
        # shift local idx down by 1 for rough comparison
        s = re.sub(r'\b(local\.(?:get|set|tee)) (\d+)', lambda m: f"{m.group(1)} {max(0,int(m.group(2))-1)}", s)
        out.append(s)
    return out
for pc in ('0x402a70', '0x402b09', '0x402b18', '0x402b20', '0x402ad8'):
    f64 = sorted(glob.glob(f'{d64}/*{pc}*.wasm'))
    f32 = sorted(glob.glob(f'{d32}/*{pc}*.wasm'))
    print(f'=== COMPARE {pc}: w64={len(f64)} w32={len(f32)} ===')
    if f64 and f32:
        l64 = [l.strip() for l in wat(f64[0])]
        l32 = norm32(wat(f32[0]))
        print(f'  lines w64={len(l64)} w32={len(l32)}')
        # Print only interesting non-trivial diffs (calls, stores, loads, fs/mem ops, consts)
        diff = list(difflib.unified_diff(l64, l32, fromfile='w64', tofile='w32_norm', lineterm='', n=1))
        shown = 0
        for line in diff:
            if any(k in line for k in ('call ', 'store', 'load', 'i64.const', 'i32.const', 'sub', 'add', 'ne', 'eq', 'br', 'return', 'unreachable', 'v128', 'f64', 'f32', 'i8x16', 'i64x2')):
                if 'local.get' not in line or shown < 40:
                    print('  ' + line)
                    shown += 1
                    if shown >= 120:
                        print('  ... (truncated)')
                        break
    elif f64:
        print(f'  ONLY in w64: {os.path.basename(f64[0])}')
        l64 = wat(f64[0])
        for line in l64[200:]:
            if any(k in line for k in ('call ', 'store', 'load offset=2', 'load offset=3', 'load offset=40', '4205', '1000', 'return', 'unreachable', 'i64.const 40', 'i64.const 56', 'i64.const 41')):
                print('  ' + line.strip())
