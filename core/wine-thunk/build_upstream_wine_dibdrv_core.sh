#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Single-tree source-to-source build of ALL 6/6 verbatim pinned upstream Wine 11.0
# (db11d0fe6a169c457e23d007e20404643d067aa8) win32u/dibdrv TUs into
# `wine-dibdrv-core-w64.wasm` (wasm64 LP64, KDF1 128B -> KPF1 192B, ZERO env.*
# imports, ZERO wasi_* imports, ZERO GPL/LGPL copied into repo!).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
OUT_DIR="${1:?usage: build_upstream_wine_dibdrv_core.sh <out_dir> <wine_full_dir>}"
WINE_DIR="${2:?usage: build_upstream_wine_dibdrv_core.sh <out_dir> <wine_full_dir>}"
WINE_REF="db11d0fe6a169c457e23d007e20404643d067aa8"

mkdir -p "$OUT_DIR/obj" "$OUT_DIR/w64_inc/sys" "$OUT_DIR/full_tu/syscompat"

test -f "$WINE_DIR/dlls/win32u/dibdrv/primitives.c"
test -f "$WINE_DIR/include/winnt.h"

# 1. Minimal freestanding wasm64 LP64 stub headers (generated at build time; zero repo bloat!)
cat > "$OUT_DIR/full_tu/config.h" <<'H'
#ifndef __WINE_CONFIG_H
#define __WINE_CONFIG_H
#define HAVE_ASSERT_H 1
#define HAVE_CTYPE_H 1
#define HAVE_ERRNO_H 1
#define HAVE_FLOAT_H 1
#define HAVE_INTTYPES_H 1
#define HAVE_LIMITS_H 1
#define HAVE_MATH_H 1
#define HAVE_STDARG_H 1
#define HAVE_STDBOOL_H 1
#define HAVE_STDDEF_H 1
#define HAVE_STDINT_H 1
#define HAVE_STDIO_H 1
#define HAVE_STDLIB_H 1
#define HAVE_STRING_H 1
#define SIZEOF_INT 4
#define SIZEOF_LONG 8
#define SIZEOF_LONG_LONG 8
#define SIZEOF_PTRDIFF_T 8
#define SIZEOF_SIZE_T 8
#define SIZEOF_VOID_P 8
#define BINDIR "/usr/bin"
#define DATADIR "/usr/share"
#define LIBDIR "/usr/lib"
#define PACKAGE_VERSION "11.0"
#define SOEXT ".so"
#define HAVE_ISFINITE 1
#define HAVE_ISNAN 1
#define HAVE_FLOOR 1
#define HAVE_CEIL 1
#define HAVE_ROUND 1
#define HAVE_RINT 1
#define HAVE_SQRT 1
#define HAVE_COPYSIGN 1
#endif
H
cat > "$OUT_DIR/full_tu/syscompat/setjmp.h" <<'H'
#ifndef _WASYS_WASM_COMPAT_SETJMP_H
#define _WASYS_WASM_COMPAT_SETJMP_H
typedef unsigned long long jmp_buf[16];
typedef jmp_buf sigjmp_buf;
int setjmp(jmp_buf env);
_Noreturn void longjmp(jmp_buf env, int val);
int sigsetjmp(sigjmp_buf env, int savesigs);
_Noreturn void siglongjmp(sigjmp_buf env, int val);
#endif
H

W64_INC="$OUT_DIR/w64_inc"
cat > "$W64_INC/math.h" <<'H'
#pragma once
double fabs(double); float fabsf(float);
double floor(double); double ceil(double); double rint(double); double round(double);
double sqrt(double); double sin(double); double cos(double); double tan(double);
double atan2(double, double); double hypot(double, double); double pow(double, double);
#define M_PI 3.14159265358979323846
#define INFINITY (__builtin_inff())
#define NAN (__builtin_nanf(""))
H
cat > "$W64_INC/stdlib.h" <<'H'
#pragma once
#include <stddef.h>
void *malloc(size_t); void *calloc(size_t, size_t); void *realloc(void *, size_t); void free(void *);
void abort(void); void qsort(void *, size_t, size_t, int (*)(const void *, const void *));
long strtol(const char *, char **, int); unsigned long strtoul(const char *, char **, int);
int abs(int);
#define EXIT_FAILURE 1
#define EXIT_SUCCESS 0
H
cat > "$W64_INC/string.h" <<'H'
#pragma once
#include <stddef.h>
void *memcpy(void *, const void *, size_t); void *memmove(void *, const void *, size_t);
void *memset(void *, int, size_t); int memcmp(const void *, const void *, size_t);
size_t strlen(const char *); int strcmp(const char *, const char *);
int strncmp(const char *, const char *, size_t);
char *strcpy(char *, const char *); char *strncpy(char *, const char *, size_t);
char *strcat(char *, const char *); char *strncat(char *, const char *, size_t);
char *strchr(const char *, int); char *strrchr(const char *, int); char *strstr(const char *, const char *);
H
cat > "$W64_INC/stdio.h" <<'H'
#pragma once
#include <stdarg.h>
#include <stddef.h>
typedef struct _kwfex_file FILE;
int snprintf(char *, size_t, const char *, ...);
int vsnprintf(char *, size_t, const char *, va_list);
int sprintf(char *, const char *, ...);
H
cat > "$W64_INC/assert.h" <<'H'
#pragma once
#define assert(expr) ((void)0)
H
cat > "$W64_INC/errno.h" <<'H'
#pragma once
#define ENOMEM 12
#define EINVAL 22
H
cat > "$W64_INC/ctype.h" <<'H'
#pragma once
int isdigit(int); int isalpha(int); int isalnum(int); int isxdigit(int);
int isspace(int); int isprint(int); int islower(int); int isupper(int);
int tolower(int); int toupper(int);
H
cat > "$W64_INC/time.h" <<'H'
#pragma once
typedef long time_t;
struct timespec { time_t tv_sec; long tv_nsec; };
struct tm { int tm_sec, tm_min, tm_hour, tm_mday, tm_mon, tm_year, tm_wday, tm_yday, tm_isdst; };
H
cat > "$W64_INC/sys/types.h" <<'H'
#pragma once
#include <stddef.h>
#include <stdint.h>
typedef long ssize_t;
typedef int64_t off_t;
H
cat > "$W64_INC/pthread.h" <<'H'
#pragma once
typedef struct { int __opaque; } pthread_mutex_t;
#define PTHREAD_MUTEX_INITIALIZER { 0 }
int pthread_mutex_lock(pthread_mutex_t *);
int pthread_mutex_unlock(pthread_mutex_t *);
H

# 2. Target-ABI CONTEXT guard in include/winnt.h (NEVER touches any upstream .c file!)
WINNT_H="$WINE_DIR/include/winnt.h"
python3 - "$WINNT_H" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
text = p.read_text()
needle = "#error You need to define a CONTEXT for your CPU"
if "/* WASYS_WASM32_CONTEXT */" not in text and needle in text:
    block = (
        "#if defined(__wasm32__) || defined(__wasm64__) /* WASYS_WASM32_CONTEXT */\n"
        "#ifndef CONTEXT_FULL\n"
        "#define CONTEXT_CONTROL    0x00000001\n"
        "#define CONTEXT_INTEGER    0x00000002\n"
        "#define CONTEXT_FULL       (CONTEXT_CONTROL | CONTEXT_INTEGER)\n"
        "typedef struct _CONTEXT { DWORD ContextFlags; } CONTEXT, *PCONTEXT;\n"
        "static inline PVOID GetCurrentFiber(void) { return NULL; }\n"
        "static inline PVOID GetFiberData(void) { return NULL; }\n"
        "#endif\n"
        "#else\n"
        "#error You need to define a CONTEXT for your CPU\n"
        "#endif"
    )
    p.write_text(text.replace(needle, block, 1))
    print("WINE_DIBDRV_PATCHED_WINNT_ABI=1")
PY

# 3. Compile ALL 6/6 verbatim upstream Wine 11.0 dibdrv TUs under wasm64 LP64
W64_FLAGS=(
  --target=wasm64-unknown-unknown -std=gnu11 -O2 -ferror-limit=15
  -D_REENTRANT -D__WINESRC__ -DWINE_UNIX_LIB -D_WIN64
  -ffunction-sections -fdata-sections -mno-bulk-memory -mno-simd128 -mno-atomics
  -I"$OUT_DIR/full_tu" -I"$OUT_DIR/full_tu/syscompat" -isystem "$W64_INC"
  -I"$WINE_DIR/dlls/win32u" -I"$WINE_DIR/dlls/win32u/dibdrv"
  -I"$WINE_DIR/include" -I"$WINE_DIR/include/wine"
)
TUS=(
  "dlls/win32u/dibdrv/primitives.c"
  "dlls/win32u/dibdrv/bitblt.c"
  "dlls/win32u/dibdrv/dc.c"
  "dlls/win32u/dibdrv/graphics.c"
  "dlls/win32u/dibdrv/objects.c"
  "dlls/win32u/dib.c"
)
OBJS=()
: > "$OUT_DIR/tu_sha256.tsv"
for rel in "${TUS[@]}"; do
  base="$(basename "$rel" .c)"
  obj="$OUT_DIR/obj/${base}.o"
  sha="$(sha256sum "$WINE_DIR/$rel" | awk '{print $1}')"
  clang-22 "${W64_FLAGS[@]}" -c "$WINE_DIR/$rel" -o "$obj" 2>"$OUT_DIR/obj/${base}.err"
  printf "%s\t%s\n" "$rel" "$sha" >> "$OUT_DIR/tu_sha256.tsv"
  OBJS+=("$obj")
  echo "DIBDRV_TU_OK $rel sha=${sha:0:12} bytes=$(wc -c < "$obj" | tr -d ' ')"
done

llvm-ar-22 rcs "$OUT_DIR/libwine_dibdrv_w64.a" "${OBJS[@]}"

# 4. Compile adapter with explicit kwfex_win32u_trap.* imports (ZERO env.* imports!)
clang-22 "${W64_FLAGS[@]}" -I"${REPO_ROOT}/core/contracts" \
  -c "${SCRIPT_DIR}/dibdrv_driver_wasm64_adapter.c" \
  -o "$OUT_DIR/obj/driver_adapter.o"

wasm-ld-22 -mwasm64 --no-entry --gc-sections --allow-undefined --export-memory \
  -z stack-size=65536 --initial-memory=2621440 \
  --export=kwfex_drv_driver_ptr --export=kwfex_drv_driver_size \
  --export=kwfex_drv_physdev_size --export=kwfex_drv_call_count \
  --export=kwfex_drv_last_status --export=kwfex_drv_lmm_commits \
  --export=kwfex_drv_lmm_fault --export=kwfex_drv_lmm_step \
  --export=kwfex_drv_kdf1_req_ptr --export=kwfex_drv_dispatch_kdf1_lmm \
  --export=kwfex_drv_bitblt_overlap_lmm --export=kwfex_drv_physdev_mem0_addr \
  --export=kwfex_drv_kpf1_req_ptr --export=kwfex_drv_build_kpf1_req \
  "$OUT_DIR/obj/driver_adapter.o" "$OUT_DIR/libwine_dibdrv_w64.a" \
  -o "$OUT_DIR/wine-dibdrv-core-w64.wasm"

# 5. Validate via Node 26 WebAssembly.validate & enforce ZERO env.* / wasi_* imports!
node -e '
  const fs = require("node:fs");
  const b = fs.readFileSync(process.argv[1]);
  if (!WebAssembly.validate(b)) throw new Error("validate failed: " + process.argv[1]);
  const m = new WebAssembly.Module(b);
  const imps = WebAssembly.Module.imports(m);
  const envs = imps.filter(i => i.module === "env");
  const wasis = imps.filter(i => i.module.startsWith("wasi_"));
  if (envs.length) throw new Error("FORBIDDEN_ENV_IMPORTS: " + envs.map(i => i.module + "." + i.name).join(","));
  if (wasis.length) throw new Error("FORBIDDEN_WASI_IMPORTS: " + wasis.map(i => i.module + "." + i.name).join(","));
  console.log("WINE_DIBDRV_CORE_VALIDATE_OK bytes=" + b.length + " total_imps=" + imps.length + " env_imports=0 wasi_imports=0 trap_imports=" + imps.filter(i => i.module === "kwfex_win32u_trap").length);
' "$OUT_DIR/wine-dibdrv-core-w64.wasm"

# 6. Emit verifiable provenance chain (6/6 upstream Wine TUs -> libwine_dibdrv_w64.a -> wasm)
python3 - "$OUT_DIR" "$WINE_REF" <<'PY'
import hashlib, json, pathlib, sys
d = pathlib.Path(sys.argv[1])
ref = sys.argv[2]
tu_hashes = {}
for line in (d / "tu_sha256.tsv").read_text().splitlines():
    rel, sha = line.split("\t", 1)
    tu_hashes[rel] = sha
wasm_sha = hashlib.sha256((d / "wine-dibdrv-core-w64.wasm").read_bytes()).hexdigest()
prov = {
    "schema": "kwfex.wine-dibdrv-core-provenance.v1",
    "upstream_wine_repo": "https://github.com/wine-mirror/wine",
    "upstream_wine_sha": ref,
    "upstream_license": "LGPL-2.1-or-later",
    "compiled_tus": len(tu_hashes),
    "blocked_tus": 0,
    "tu_sha256": tu_hashes,
    "single_tree_source_to_source": True,
    "external_cross_pr_artifacts": 0,
    "contract": "KDF1 (128 B) -> KPF1 (192 B)",
    "digests": {
        "libwine_dibdrv_w64_a": hashlib.sha256((d / "libwine_dibdrv_w64.a").read_bytes()).hexdigest(),
        "wine_dibdrv_core_w64_wasm": wasm_sha,
    },
}
(d / "wine-dibdrv-core-provenance.json").write_text(json.dumps(prov, indent=2) + "\n")
print("WINE_DIBDRV_CORE_PROVENANCE_OK tus=" + str(len(tu_hashes)) + " wasm_sha=" + wasm_sha[:16])
PY
