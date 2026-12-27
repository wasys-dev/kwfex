#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Real-Linux dual-width multiblock SMC exact retirement verifier (C2 W24 / R W31 P1 #1).
//
// Builds a minimal deterministic x86-64 static ELF running N=200 iterations of a
// BB0 -> BB2 self-modifying store on an RWX page:
//   - On pre-C3-w39 kernels (e.g. v1.9.25), multiblock SnapshotSmcRedispatch
//     drops BB2's BB-local SnapshotCompleted count, so retired(M2/M3) < retired(M0)!
//   - On C3-w39 kernels (v1.9.26+), multiblock charges (consumed + completed),
//     matching the single-block Mode 0 oracle EXACTLY (delta === 0)!
//
// Also checks zero stale-code execution (every iteration returns 0x42, never 0x11),
// slotActiveEnd === 0, clean reboot: Power down, and raw serial SHA-256 provenance.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';

const STATE_ROOT = process.env.STATE_ROOT;
if (!STATE_ROOT) throw new Error('Set STATE_ROOT to the integration staging directory');
const BUNDLE_V26 = resolve(process.env.BUNDLE_V26 || join(STATE_ROOT, 'worktrees/c2/kwfex/test/wafex/track-b-abi10-v1.9.26'));
const WAFEX_V26 = resolve(process.env.WAFEX_V26 || join(STATE_ROOT, 'runtime/wafex-v1.9.26-external'));
const BUNDLE_V25 = process.env.BUNDLE_V25 ? resolve(process.env.BUNDLE_V25) : join(STATE_ROOT, 'worktrees/c2/kwfex/test/wafex/track-b-abi10-v1.9.25');
const WAFEX_V25 = process.env.WAFEX_V25 ? resolve(process.env.WAFEX_V25) : join(STATE_ROOT, 'runtime/wafex-v1.9.25-external');
const UNKERNEL = resolve(process.env.UNKERNEL || join(STATE_ROOT, 'worktrees/x86-exp/unkernel'));
const SLOT_HOST = resolve(process.env.SLOT_HOST || new URL('../../backends/wafex/wasm/slot_host.mjs', import.meta.url).pathname);
const OUT_ROOT = resolve(process.env.OUT_ROOT || '/tmp/kwfex-wafex-c2-w24-smc');
const VERIFIER = new URL('./verify-track-b-elf.mjs', import.meta.url).pathname;

rmSync(OUT_ROOT, { recursive: true, force: true });
mkdirSync(join(OUT_ROOT, 'root'), { recursive: true });

// Minimal pure-syscalls static freestanding guest (_start only) so ZERO libc
// nondeterminism (timers, ASLR heap, rand, stdio buffering) can perturb retired_instructions!
const guestSrc = `
typedef unsigned long u64;
typedef unsigned int u32;
typedef unsigned char u8;

static inline long sys1(long nr, long a1) {
  long r;
  __asm__ volatile("syscall" : "=a"(r) : "a"(nr), "D"(a1) : "rcx", "r11", "memory");
  return r;
}
static inline long sys3(long nr, long a1, long a2, long a3) {
  long r;
  __asm__ volatile("syscall" : "=a"(r) : "a"(nr), "D"(a1), "S"(a2), "d"(a3) : "rcx", "r11", "memory");
  return r;
}
static inline long sys6(long nr, long a1, long a2, long a3, long a4, long a5, long a6) {
  long r;
  register long r10 __asm__("r10") = a4;
  register long r8  __asm__("r8")  = a5;
  register long r9  __asm__("r9")  = a6;
  __asm__ volatile("syscall"
                   : "=a"(r)
                   : "a"(nr), "D"(a1), "S"(a2), "d"(a3), "r"(r10), "r"(r8), "r"(r9)
                   : "rcx", "r11", "memory");
  return r;
}

static void write_str(const char *s) {
  u64 n = 0;
  while (s[n]) n++;
  sys3(1, 1, (long)s, (long)n);
}

static void write_hex(u64 v) {
  char buf[19];
  buf[0] = '0'; buf[1] = 'x';
  for (int i = 0; i < 16; ++i) {
    u8 d = (u8)((v >> (60 - i * 4)) & 0xfu);
    buf[2 + i] = (char)(d < 10 ? ('0' + d) : ('a' + d - 10));
  }
  buf[18] = '\\n';
  sys3(1, 1, (long)buf, 19);
}

// Machine code template (32 bytes, placed at page + 0):
//   BB0 (offset 0, 6 insns before jump):
//     +0:  48 89 f8       mov %rdi, %rax          (1)
//     +3:  31 c9          xor %ecx, %ecx          (2)
//     +5:  ff c1          inc %ecx                (3)
//     +7:  ff c1          inc %ecx                (4)
//     +9:  ff c1          inc %ecx                (5)
//     +11: eb 02          jmp +2 (-> offset +15)  (6)
//     +13: 90 90          nop; nop (unreachable)
//   BB2 (offset 15, 2 insns + SMC store = completed 3):
//     +15: b9 42 00 00 00 mov $0x42, %ecx         (1)
//     +20: 48 89 c2       mov %rax, %rdx          (2)
//     +23: 88 4a 04       mov %cl, 4(%rdx)        (3: SMC writes imm byte of mov $0x11 -> $0x42!)
//   Post-store (offset 26):
//     +26: b8 11 00 00 00 mov $0x11, %eax         (offset +27 is patched to 0x42!)
//     +31: c3             ret
static const u8 smc_tmpl[] = {
  0x48, 0x89, 0xf8,
  0x31, 0xc9,
  0xff, 0xc1,
  0xff, 0xc1,
  0xff, 0xc1,
  0xeb, 0x02,
  0x90, 0x90,
  0xb9, 0x42, 0x00, 0x00, 0x00,
  0x48, 0x89, 0xc2,
  0x88, 0x4a, 0x04,
  0xb8, 0x11, 0x00, 0x00, 0x00,
  0xc3
};

void _start(void) {
  long p = sys6(9, 0, 4096, 7 /* RWX */, 0x22 /* PRIV|ANON */, -1, 0);
  if (p < 0) { write_str("MMAP_FAIL\\n"); sys1(231, 1); }
  u8 *page = (u8 *)p;
  for (u32 i = 0; i < sizeof(smc_tmpl); ++i) page[i] = smc_tmpl[i];

  typedef u32 (*smc_fn_t)(u8 *target_minus_4);
  smc_fn_t fn = (smc_fn_t)page;
  u64 ok = 0, bad = 0;
  for (u32 it = 0; it < 200u; ++it) {
    // Re-arm offset +27 back to 0x11 BEFORE invoking fn (separate basic block/page store)
    page[27] = 0x11;
    u32 r = fn(page + 23);
    if (r == 0x42u) ok++; else bad++;
  }
  if (ok == 200u && bad == 0u) write_str("MULTIBLOCK_SMC_RET_PASS ok=200 bad=0\\n");
  else { write_str("MULTIBLOCK_SMC_RET_FAIL\\n"); write_hex(ok); write_hex(bad); }
  // Reboot power off (RB_POWER_OFF = 0x4321fedc)
  sys3(169, 0xfee1deadL, 672274793L, 0x4321fedcL);
  sys1(231, bad ? 1 : 0);
}
`;

const srcPath = join(OUT_ROOT, 'guest.c');
const elfPath = join(OUT_ROOT, 'guest.elf');
const cpioPath = join(OUT_ROOT, 'smc_ret.cpio');
writeFileSync(srcPath, guestSrc);
execFileSync('gcc', [
  '-O2', '-static', '-nostdlib', '-fno-builtin', '-fno-pie', '-no-pie',
  '-fno-stack-protector', '-Wl,-e,_start', '-Wl,--build-id=none',
  srcPath, '-o', elfPath,
], { stdio: 'inherit' });
execFileSync('cp', [elfPath, join(OUT_ROOT, 'root/init')]);
execFileSync('chmod', ['0755', join(OUT_ROOT, 'root/init')]);
execFileSync('bash', ['-c', `cd "${join(OUT_ROOT, 'root')}" && find . -print0 | LC_ALL=C sort -z | cpio --quiet --null --reproducible --owner=0:0 -o -H newc > "${cpioPath}"`]);
const initrdSha256 = createHash('sha256').update(readFileSync(cpioPath)).digest('hex');

function runOne(label, bundle, wafexCpu, width, mode) {
  const rdir = join(OUT_ROOT, `${label}-w${width}-m${mode}`);
  mkdirSync(rdir, { recursive: true });
  for (const f of ['kernel32.wasm', 'track-b.link.map', 'build-evidence.txt']) {
    if (!existsSync(join(rdir, f)) && existsSync(join(bundle, f))) {
      symlinkSync(join(bundle, f), join(rdir, f));
    }
  }
  const k = width === 64 ? join(bundle, 'kernel.wasm') : join(bundle, 'kernel32.wasm');
  execFileSync('node', [VERIFIER], {
    env: {
      ...process.env,
      OUT: rdir, UNKERNEL, WAFEX_CPU: wafexCpu, SLOT_HOST, INITRD: cpioPath,
      WORKLOAD: 'multiblock_smc_retirement', CMDLINE: 'console=hvc0 rdinit=/init',
      KERNEL_WASM: k, KERNEL32_WASM: join(bundle, 'kernel32.wasm'),
      MEM32_TABLE32: width === 32 ? '1' : '0',
      WAFEX_MODE0_CACHE: '1', WAFEX_DISPATCH_MODE: String(mode),
      WAFEX_MULTIBLOCK: mode === 0 ? '0' : '1',
      WAFEX_HOIST_FAST_MEM: mode === 0 ? '0' : '1',
      EXPECTED_SLOT_POOL: '65536', BACKEND_STATS_LEN: '32',
      REQUIRED_MARKERS: 'MULTIBLOCK_SMC_RET_PASS ok=200 bad=0',
    },
    stdio: 'pipe',
    maxBuffer: 16 * 1024 * 1024,
  });
  const rep = JSON.parse(readFileSync(join(rdir, 'track-b-run.json'), 'utf8'));
  const ser = readFileSync(join(rdir, 'track-b-serial.log'));
  const powerDown = ser.includes(Buffer.from('reboot: Power down'));
  assert.equal(rep.slotActiveEnd, 0, `${label} w${width} m${mode}: slotActiveEnd=${rep.slotActiveEnd}`);
  assert.equal(powerDown, true, `${label} w${width} m${mode}: missing reboot: Power down`);
  const retired = rep.wafex?.retired ?? null;
  const persistentRetired = rep.wafex?.persistentRetired ?? null;
  const row = {
    bundle: label,
    width,
    mode,
    retired,
    persistentRetired,
    compilerWasmSha256: rep.compilerWasmSha256,
    loadedKernelSha256: rep.loadedKernelSha256,
    loadedInitrdSha256: initrdSha256,
    slotActiveEnd: rep.slotActiveEnd,
    powerDown,
    serialSha256: createHash('sha256').update(ser).digest('hex'),
    cacheCompiles: rep.wafex?.cacheCompiles,
    cacheInvalidations: rep.wafex?.cacheInvalidations,
    backendStatsKeys: Object.keys(rep),
  };
  return row;
}

const rows = [];
const comparisons = [];
for (const [label, bundle, wafex] of [
  ['v1.9.25', BUNDLE_V25, WAFEX_V25],
  ['v1.9.26', BUNDLE_V26, WAFEX_V26],
]) {
  if (!existsSync(join(bundle, 'kernel.wasm'))) continue;
  for (const width of [64, 32]) {
    const m0 = runOne(label, bundle, wafex, width, 0);
    const m2 = runOne(label, bundle, wafex, width, 2);
    const m3 = runOne(label, bundle, wafex, width, 3);
    rows.push(m0, m2, m3);
    const d2 = (m2.retired !== null && m0.retired !== null) ? m2.retired - m0.retired : null;
    const d3 = (m3.retired !== null && m0.retired !== null) ? m3.retired - m0.retired : null;
    comparisons.push({ bundle: label, width, m0: m0.retired, m2: m2.retired, m3: m3.retired, delta_m2: d2, delta_m3: d3 });
    console.log(`${label} w${width}: m0=${m0.retired} m2=${m2.retired}(d=${d2}) m3=${m3.retired}(d=${d3}) slotEnd=0`);
  }
}

const v26Comp = comparisons.filter(c => c.bundle === 'v1.9.26');
assert.equal(v26Comp.length, 2, 'expected both w64 and w32 v1.9.26 results');
for (const c of v26Comp) {
  assert.notEqual(c.m0, null, 'retired_instructions must be present in report JSON');
  assert.equal(c.delta_m2, 0, `v1.9.26 w${c.width} m2 drift=${c.delta_m2}`);
  assert.equal(c.delta_m3, 0, `v1.9.26 w${c.width} m3 drift=${c.delta_m3}`);
}

const outJson = process.env.OUT_JSON;
if (outJson) {
  writeFileSync(outJson, JSON.stringify({
    schema: 'c2-w24-real-linux-multiblock-smc-v1',
    iterations: 200,
    initrdSha256,
    comparisons,
    rows: rows.map(({ backendStatsKeys, ...rest }) => rest),
  }, null, 2) + '\n');
}
console.log('C2_W24_MULTIBLOCK_SMC_EXACT_RETIREMENT_PASS');
