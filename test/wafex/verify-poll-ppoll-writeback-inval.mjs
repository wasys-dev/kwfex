#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Real-Linux probe for 12:32 Patrol (#2542): separated SYS_poll(7) vs SYS_ppoll(271)
// write-back invalidation safety.
// Tests:
//   (a) ppoll(271) with nfds=0 and non-null tmo_p (data page + RWX exec page)
//   (b) poll(7) cross-page pollfd write-back straddling 4 KiB into an RWX exec page
//   (c) ppoll(271) cross-page tmo_p write-back straddling 4 KiB into an RWX exec page
//   (d) zero stale-code execution (checks post-write return value matches new bytes)
//   (e) clean reboot: Power down + slotActiveEnd === 0 + serial SHA-256 provenance
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdirSync, readFileSync, rmSync, symlinkSync, writeFileSync, existsSync } from 'node:fs';
import { join, resolve } from 'node:path';

const STATE_ROOT = process.env.STATE_ROOT;
if (!STATE_ROOT) throw new Error('Set STATE_ROOT to the integration staging directory');
const BUNDLE = resolve(process.env.BUNDLE || '');
const WAFEX_CPU = resolve(process.env.WAFEX_CPU || join(STATE_ROOT, 'runtime/wafex-v1.9.25-external'));
const UNKERNEL = resolve(process.env.UNKERNEL || join(STATE_ROOT, 'worktrees/x86-exp/unkernel'));
const SLOT_HOST = resolve(process.env.SLOT_HOST || new URL('../../backends/wafex/wasm/slot_host.mjs', import.meta.url).pathname);
const OUT_ROOT = resolve(process.env.OUT_ROOT || '/tmp/kwfex-wafex-poll-ppoll-probe');
const VERIFIER = new URL('./verify-track-b-elf.mjs', import.meta.url).pathname;
const EXPECTED_SLOT_POOL = process.env.EXPECTED_SLOT_POOL || '65536';
const BACKEND_STATS_LEN = process.env.BACKEND_STATS_LEN || '32';

assert(BUNDLE && existsSync(join(BUNDLE, 'kernel.wasm')), 'set BUNDLE to a Track B bundle dir containing kernel.wasm');

rmSync(OUT_ROOT, { recursive: true, force: true });
mkdirSync(join(OUT_ROOT, 'root'), { recursive: true });

const guestSrc = `
#define _GNU_SOURCE
#include <errno.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/reboot.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

typedef uint32_t (*fn_t)(void);

// Returns 0x11111111: b8 11 11 11 11 c3
static const uint8_t stub_ret1[] = { 0xb8, 0x11, 0x11, 0x11, 0x11, 0xc3 };
// Returns 0x22222222: b8 22 22 22 22 c3
static const uint8_t stub_ret2[] = { 0xb8, 0x22, 0x22, 0x22, 0x22, 0xc3 };

static int run_case_a_ppoll_nfds0_data(void) {
  struct timespec tmo = { 0, 1000000 }; // 1 ms
  long rc = syscall(SYS_ppoll, (void *)0, (unsigned long)0, &tmo, (void *)0, (unsigned long)8);
  return rc == 0 ? 1 : 0;
}

static int run_case_b_poll_crosspage_rwx(void) {
  // 2 contiguous RWX pages: [p0][p1]. Place stub at p1 + 0 (after warming it),
  // then pass pollfd at p0 + 4092 so revents (bytes 6..7) lands on p1 + 2..3!
  uint8_t *mem = mmap(NULL, 8192, PROT_READ | PROT_WRITE | PROT_EXEC,
                      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (mem == MAP_FAILED) return 0;
  uint8_t *p1 = mem + 4096;
  memcpy(p1, stub_ret1, sizeof(stub_ret1));
  fn_t f = (fn_t)p1;
  uint32_t before = f();
  // Cross-page pollfd: fd=-1 (writes revents=0), spanning [p0+4092, p1+4)
  struct pollfd *pfd = (struct pollfd *)(mem + 4092);
  pfd->fd = -1;
  pfd->events = 0;
  pfd->revents = 0x7fff;
  long rc = syscall(SYS_poll, pfd, (unsigned long)1, 0);
  // Confirm kernel wrote revents=0 across the boundary into p1
  int revents_zero = (pfd->revents == 0);
  // Now mutate code at p1 and re-execute to confirm no stale cached block survives
  memcpy(p1, stub_ret2, sizeof(stub_ret2));
  uint32_t after = f();
  munmap(mem, 8192);
  return (rc == 0 && revents_zero && before == 0x11111111u && after == 0x22222222u) ? 1 : 0;
}

static int run_case_c_ppoll_nfds0_tmop_crosspage_rwx(void) {
  // 2 contiguous RWX pages: [p0][p1]. Place tmo_p at p0 + 4088 so tv_nsec
  // lands on p1 + 0..7! Warm stub at p1 + 16 before and mutate after.
  uint8_t *mem = mmap(NULL, 8192, PROT_READ | PROT_WRITE | PROT_EXEC,
                      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (mem == MAP_FAILED) return 0;
  uint8_t *p1 = mem + 4096;
  memcpy(p1 + 16, stub_ret1, sizeof(stub_ret1));
  fn_t f = (fn_t)(p1 + 16);
  uint32_t before = f();
  struct timespec *tmo = (struct timespec *)(mem + 4088);
  tmo->tv_sec = 0;
  tmo->tv_nsec = 1000000; // 1 ms
  long rc = syscall(SYS_ppoll, (void *)0, (unsigned long)0, tmo, (void *)0, (unsigned long)8);
  // Confirm tmo_p remained accessible across the boundary and re-exec sees new bytes
  memcpy(p1 + 16, stub_ret2, sizeof(stub_ret2));
  uint32_t after = f();
  munmap(mem, 8192);
  return (rc == 0 && before == 0x11111111u && after == 0x22222222u) ? 1 : 0;
}

int main(void) {
  int a = run_case_a_ppoll_nfds0_data();
  int b = run_case_b_poll_crosspage_rwx();
  int c = run_case_c_ppoll_nfds0_tmop_crosspage_rwx();
  printf("POLL_PPOLL_CASE_A=%d\\n", a);
  printf("POLL_PPOLL_CASE_B=%d\\n", b);
  printf("POLL_PPOLL_CASE_C=%d\\n", c);
  if (a && b && c) puts("POLL_PPOLL_WRITEBACK_PASS");
  else puts("POLL_PPOLL_WRITEBACK_FAIL");
  fflush(stdout);
  sync();
  reboot(RB_POWER_OFF);
  return (a && b && c) ? 0 : 1;
}
`;

const srcPath = join(OUT_ROOT, 'init.c');
const binPath = join(OUT_ROOT, 'root/init');
const cpioPath = join(OUT_ROOT, 'poll_ppoll.cpio');
writeFileSync(srcPath, guestSrc);
execFileSync('gcc', ['-O2', '-static', '-o', binPath, srcPath], { stdio: 'inherit' });
execFileSync('bash', ['-c', `cd "${join(OUT_ROOT, 'root')}" && find . -print0 | LC_ALL=C sort -z | cpio --quiet --null --reproducible --owner=0:0 -o -H newc > "${cpioPath}"`]);

const results = [];
for (const width of [64, 32]) {
  for (const mode of [2, 3]) {
    const rdir = join(OUT_ROOT, `run-w${width}-m${mode}`);
    mkdirSync(rdir, { recursive: true });
    for (const f of ['kernel32.wasm', 'track-b.link.map', 'build-evidence.txt']) {
      if (!existsSync(join(rdir, f)) && existsSync(join(BUNDLE, f))) {
        symlinkSync(join(BUNDLE, f), join(rdir, f));
      }
    }
    const k = width === 64 ? join(BUNDLE, 'kernel.wasm') : join(BUNDLE, 'kernel32.wasm');
    execFileSync('node', [VERIFIER], {
      env: {
        ...process.env,
        OUT: rdir, UNKERNEL, WAFEX_CPU, SLOT_HOST, INITRD: cpioPath,
        WORKLOAD: 'poll_ppoll_writeback', CMDLINE: 'console=hvc0 rdinit=/init',
        KERNEL_WASM: k, KERNEL32_WASM: join(BUNDLE, 'kernel32.wasm'),
        MEM32_TABLE32: width === 32 ? '1' : '0',
        WAFEX_MODE0_CACHE: '1', WAFEX_DISPATCH_MODE: String(mode),
        WAFEX_MULTIBLOCK: '1', WAFEX_HOIST_FAST_MEM: '1',
        EXPECTED_SLOT_POOL, BACKEND_STATS_LEN,
        REQUIRED_MARKERS: 'POLL_PPOLL_CASE_A=1,POLL_PPOLL_CASE_B=1,POLL_PPOLL_CASE_C=1,POLL_PPOLL_WRITEBACK_PASS',
      },
      stdio: 'pipe',
      maxBuffer: 16 * 1024 * 1024,
    });
    const rep = JSON.parse(readFileSync(join(rdir, 'track-b-run.json'), 'utf8'));
    const ser = readFileSync(join(rdir, 'track-b-serial.log'));
    const powerDown = ser.includes(Buffer.from('reboot: Power down'));
    assert.equal(rep.slotActiveEnd, 0, `slotActiveEnd=${rep.slotActiveEnd}`);
    assert.equal(powerDown, true, 'missing reboot: Power down');
    results.push({
      width, mode, pass: true,
      compilerWasmSha256: rep.compilerWasmSha256,
      loadedKernelSha256: rep.loadedKernelSha256,
      slotActiveEnd: rep.slotActiveEnd,
      powerDown,
      serialSha256: createHash('sha256').update(ser).digest('hex'),
    });
    console.log(`POLL_PPOLL_PASS w${width}-m${mode} slotEnd=0 powerDown=true`);
  }
}

if (process.env.OUT_JSON) {
  writeFileSync(process.env.OUT_JSON, JSON.stringify({
    schema: 'poll-ppoll-writeback-inval-v1',
    results,
  }, null, 2) + '\n');
}
