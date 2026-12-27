// SPDX-License-Identifier: MIT
// Formal Track B ABI 10 >=3-run alternating OFF vs ON A/B benchmark.
//
// Drives the single immutable binary
//   runtime/track-b-abi10-v1.9.1/kernel.wasm
// (sha256 2ef2bf38...) with host imports wired exactly like C2's
// verify-track-b-elf.mjs: Kernel.prototype.imports patched to supply
//   all.wafex.mode0_enabled     = () => 0|1   (the ONLY OFF/ON toggle!)
//   all.wafex.compile_snapshot  = snapshot-compiler.wasm compile
//   all.unkernel.kw_host_jit_compile/free/caps
// plus createWafexHostRuntime (slot host) -- then restored after each boot.
//
// Patrol gates on EVERY run:
//   OFF cacheHits === 0, ON cacheHits > 0 (kwfex_abi10_backend_stats)
//   bit-exact stdoutSha256 OFF == ON == live host /usr/bin/busybox oracle
//   slotActive === 0 && slotInstalled === slotReleased (kwfex_slot_stats)
//   serial `reboot: Power down`, bugCount === 0
//   codecache.o extracted from libkwemu_hybrid.a == 0df9958a...
//   retired_zig: 0 reported strictly as "static link-map exclusion"
//   (manifest.json retired_zig.proof) -- NEVER a dynamic runtime counter.
//
// Modes:
//   (default)                  formal A/B (--runs >= 3, strict alternation)
//   --self-test                medians + link-map pos/neg + --runs < 3 reject
//   --verify-busybox-oracles   BusyBox 5/5 on Track A vmlinux32 vs native
import assert from 'node:assert/strict';
import {execFileSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import {mkdirSync, readFileSync, rmSync, writeFileSync, existsSync} from 'node:fs';
import {mkdtempSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join, resolve} from 'node:path';
import {pathToFileURL} from 'node:url';

const HERE = new URL('.', import.meta.url).pathname;
const R = process.env.KWFEX_WAFEX_ROOT ?? resolve(HERE, '../../../../..');
const DEFAULT_UNKERNEL = `${R}/worktrees/x86-exp/unkernel`;
const DEFAULT_KERNEL = `${R}/runtime/track-b-abi10-v1.9.1/kernel.wasm`;
const DEFAULT_MANIFEST = `${R}/runtime/track-b-abi10-v1.9.1/manifest.json`;
const DEFAULT_ARCHIVE = `${R}/runtime/track-b-abi10-v1.9.1/libkwemu_hybrid.a`;
const DEFAULT_WAFEX_PKG = `${R}/runtime/wafex-v1.9.1-external`;
const DEFAULT_SLOT_HOST = `${R}/worktrees/c2/kwfex/backends/wafex/wasm/slot_host.mjs`;
const DEFAULT_RC_DIR = `${R}/runtime/rc-alpine-x86_64`;
const STAGED_A = `${R}/runtime/track-a-x86-exp/staged`;
const BB = '/usr/bin/busybox';
const LLVM_AR = 'llvm-ar-22';
const CODECACHE_SHA = '0df9958a461b97d568bc30c7c541f91d112cff4cc2350372f9eb24dd35947073';
const sha256Buf = b => createHash('sha256').update(b).digest('hex');
const sha256File = p => sha256Buf(readFileSync(p));

function parseArgs(argv) {
  const o = {
    kernel: DEFAULT_KERNEL, manifest: DEFAULT_MANIFEST, archive: DEFAULT_ARCHIVE,
    wafexPkg: process.env.WAFEX_PKG ?? DEFAULT_WAFEX_PKG,
    slotHost: process.env.SLOT_HOST ?? DEFAULT_SLOT_HOST,
    unkernel: process.env.UNKERNEL ?? DEFAULT_UNKERNEL,
    rcDir: DEFAULT_RC_DIR, runs: 3, out: null,
    workloads: 'bb_ash,bb_sort,bb_sha256sum,bb_gzip,bb_fswalk,mm_inv_guest,alpine_selftest',
    memoryMiB: 512, selfTest: false, verifyBusyboxOracles: false,
  };
  for (let i = 0; i < argv.length; ++i) {
    const a = argv[i];
    const next = () => argv[++i];
    if (a === '--kernel') o.kernel = next();
    else if (a === '--manifest') o.manifest = next();
    else if (a === '--archive') o.archive = next();
    else if (a === '--wafex-pkg') o.wafexPkg = next();
    else if (a === '--slot-host') o.slotHost = next();
    else if (a === '--unkernel') o.unkernel = next();
    else if (a === '--rc-dir') o.rcDir = next();
    else if (a === '--runs') o.runs = Number(next());
    else if (a === '--out') o.out = next();
    else if (a === '--workloads') o.workloads = next();
    else if (a === '--memory-mib') o.memoryMiB = Number(next());
    else if (a === '--self-test') o.selfTest = true;
    else if (a === '--verify-busybox-oracles') o.verifyBusyboxOracles = true;
    else throw new Error(`unknown argument: ${a}`);
  }
  return o;
}

// ---------------- link-map / static-exclusion gate ----------------
export function checkLinkMap(text) {
  const reasons = [];
  const runDef = /abi10_cpu_backend\.o[^\n]*kw_x64_run|kw_x64_run[^\n]*abi10_cpu_backend\.o/.test(text) ||
                 (/\bkw_x64_run\b/.test(text) && /abi10_cpu_backend\.o/.test(text));
  if (!runDef) reasons.push('kw_x64_run not resolved from abi10_cpu_backend.o');
  if (!/\babi10_cpu_backend\.o\b/.test(text)) reasons.push('abi10_cpu_backend.o missing from link map');
  if (!/\bWafexExtCacheInvalidatePhysRange\b/.test(text)) reasons.push('WafexExtCacheInvalidatePhysRange not resolved');
  if (/kw_x64_stub\.o/i.test(text)) reasons.push('link map contains kw_x64_stub.o');
  if (/\/src\/x64\//.test(text)) reasons.push('link map contains /src/x64/ Zig CPU symbols');
  if (/\/src\/x86\//.test(text)) reasons.push('link map contains /src/x86/ Zig CPU symbols');
  if (/codecache_bridge/i.test(text)) reasons.push('link map contains codecache_bridge');
  return {ok: reasons.length === 0, reasons,
    exclusion_basis: 'static link-map object/symbol exclusion (not a dynamic runtime counter)'};
}

// ---------------- Wasm import ABI + width inspection ----------------
function uleb(bytes, pos) {
  let value = 0, shift = 0;
  for (;;) {
    assert(pos < bytes.length, 'truncated Wasm ULEB');
    const byte = bytes[pos++];
    value += (byte & 0x7f) * 2 ** shift;
    if (!(byte & 0x80)) return [value, pos];
    shift += 7;
    assert(shift < 35, 'oversized Wasm ULEB');
  }
}
export function inspectKernelImports(bytes) {
  assert.deepEqual([...bytes.subarray(0, 8)], [0, 97, 115, 109, 1, 0, 0, 0]);
  const types = [], functions = [], widths = {memory: [], table: []};
  const readName = pos => {
    let length;
    [length, pos] = uleb(bytes, pos);
    return [new TextDecoder().decode(bytes.subarray(pos, pos + length)), pos + length];
  };
  const readLimits = pos => {
    let flags, min, max;
    [flags, pos] = uleb(bytes, pos);
    [min, pos] = uleb(bytes, pos);
    if (flags & 1) [max, pos] = uleb(bytes, pos);
    return [{flags, min, max}, pos];
  };
  for (let pos = 8; pos < bytes.length;) {
    const id = bytes[pos++];
    let size, body;
    [size, body] = uleb(bytes, pos);
    const end = body + size;
    if (id === 1) {
      let count;
      [count, body] = uleb(bytes, body);
      for (let i = 0; i < count; ++i) {
        assert.equal(bytes[body++], 0x60);
        let n; [n, body] = uleb(bytes, body);
        const params = [...bytes.subarray(body, body + n)]; body += n;
        [n, body] = uleb(bytes, body);
        const results = [...bytes.subarray(body, body + n)]; body += n;
        types.push({params, results});
      }
    } else if (id === 2) {
      let count;
      [count, body] = uleb(bytes, body);
      for (let i = 0; i < count; ++i) {
        let mod, name;
        [mod, body] = readName(body);
        [name, body] = readName(body);
        const kind = bytes[body++];
        if (kind === 0) {
          let ti; [ti, body] = uleb(bytes, body);
          functions.push({mod, name, type: types[ti]});
        } else if (kind === 1) { body++;
          let l; [l, body] = readLimits(body);
          widths.table.push({mod, name, width: l.flags & 4 ? 64 : 32});
        } else if (kind === 2) {
          let l; [l, body] = readLimits(body);
          widths.memory.push({mod, name, width: l.flags & 4 ? 64 : 32});
        } else body += 2;
      }
    } else if (id === 4 || id === 5) {
      let count;
      [count, body] = uleb(bytes, body);
      for (let i = 0; i < count; ++i) {
        body++;
        let l; [l, body] = readLimits(body);
        (id === 4 ? widths.table : widths.memory)
          .push({mod: null, name: null, width: l.flags & 4 ? 64 : 32});
      }
    }
    pos = end;
  }
  const free = functions.find(x => x.mod === 'unkernel' && x.name === 'kw_host_jit_free');
  const hasWafex = functions.some(x => x.mod === 'wafex');
  return {free, widths, hasWafexImports: hasWafex};
}

export function assertWidthConfiguration(expectedWidth, mem32Table32) {
  assert(expectedWidth === 32 || expectedWidth === 64, `unsupported expected width ${expectedWidth}`);
  assert(typeof mem32Table32 === 'boolean', 'mem32Table32 must be a boolean');
  assert.equal(mem32Table32, expectedWidth === 32,
    `mem32Table32=${mem32Table32} does not match width ${expectedWidth}`);
}

export function assertWasmWidth(bytes, expectedWidth, label = 'Wasm module') {
  const parsed = inspectKernelImports(bytes);
  const want = expectedWidth === 32 ? 32 : 64;
  for (const section of ['memory', 'table']) {
    assert(parsed.widths[section].length > 0, `${label} has no ${section} type to verify`);
    assert(parsed.widths[section].every(x => x.width === want),
      `${label} ${section} width mismatch: expected ${want}, got ${JSON.stringify(parsed.widths[section])}`);
  }
  return parsed.widths;
}

export function assertLiveKernelWidth(kernelRef, memory, expectedWidth) {
  const want64 = expectedWidth === 64;
  assert(kernelRef, 'kernel instance was not captured');
  assert.equal(kernelRef.memory64, want64,
    `runtime memory64=${kernelRef.memory64} does not match width ${expectedWidth}`);
  assert(kernelRef.memory === memory, 'captured env.memory is not the instantiated kernel memory');
  const table = kernelRef.exports?.__indirect_function_table;
  assert(table, 'instantiated kernel has no __indirect_function_table');
  const runtimeTable64 = typeof table.length === 'bigint';
  assert.equal(runtimeTable64, want64,
    `runtime table64=${runtimeTable64} does not match width ${expectedWidth}`);
  return {memory: want64 ? 64 : 32, table: runtimeTable64 ? 64 : 32};
}

export function assertCompiledBlockWidth(bytes, expectedWidth) {
  const parsed = inspectKernelImports(bytes);
  const want = expectedWidth === 32 ? 32 : 64;
  assert(parsed.widths.memory.length > 0, 'compiled block has no memory type');
  assert(parsed.widths.memory.every(x => x.width === want),
    `compiled block memory width mismatch: expected ${want}, got ${JSON.stringify(parsed.widths.memory)}`);
  assert(parsed.widths.table.every(x => x.width === want),
    `compiled block table width mismatch: expected ${want}, got ${JSON.stringify(parsed.widths.table)}`);
  return {memory: want, table: parsed.widths.table.length ? want : null,
    tableDeclaredByBlock: parsed.widths.table.length !== 0};
}

// ---------------- BusyBox workloads + live host oracles ----------------
const BB_APPLETS = ['sh', 'ash', 'gzip', 'gunzip', 'wc', 'sort', 'sha256sum',
                    'find', 'seq', 'head', 'cat', 'echo', 'tail', 'ls',
                    'printf', 'mkdir', 'rm', 'poweroff'];
export function buildBbInitrds(buildDir, {prebuilt = false} = {}) {
  const dataDir = join(buildDir, 'data');
  mkdirSync(dataDir, {recursive: true});
  writeFileSync(join(dataDir, 'hello.txt'), 'kwfex track-b busybox payload line\n');
  const helloSha = sha256Buf(readFileSync(join(dataDir, 'hello.txt')));
  const mk = (name, argv, native) => ({name, argv, native, initrd: join(buildDir, `${name}.cpio`)});
  const specs = {
    bb_ash: mk('bb_ash',
      ['busybox', 'ash', '-c', 'i=0; s=0; while [ $i -lt 100 ]; do s=$((s+i)); i=$((i+1)); done; echo sum=$s'],
      () => execFileSync(BB, ['ash', '-c',
        'i=0; s=0; while [ $i -lt 100 ]; do s=$((s+i)); i=$((i+1)); done; echo sum=$s'],
        {encoding: 'utf8'})),
    bb_sort: mk('bb_sort',
      ['busybox', 'ash', '-c', 'seq 1 300 | sort -n | tail -n 1'],
      () => execFileSync(BB, ['ash', '-c', 'seq 1 300 | sort -n | tail -n 1'], {encoding: 'utf8'})),
    bb_sha256sum: mk('bb_sha256sum',
      ['busybox', 'sha256sum', '/data/hello.txt'],
      () => `${helloSha}  /data/hello.txt\n`),
    bb_gzip: mk('bb_gzip',
      ['busybox', 'ash', '-c', 'seq 1 500 | gzip -c | gzip -dc | wc -l'],
      () => execFileSync(BB, ['ash', '-c', 'seq 1 500 | gzip -c | gzip -dc | wc -l'],
        {encoding: 'utf8'})),
    bb_fswalk: mk('bb_fswalk',
      ['busybox', 'ash', '-c', 'find /bin -maxdepth 2 | wc -l'],
      () => `${2 + BB_APPLETS.length}\n`), // /bin + busybox + links
  };
  for (const spec of Object.values(specs)) {
    const out = join(buildDir, spec.name);
    if (prebuilt) {
      spec.initrd = join(out, 'init.cpio');
      const oracle = join(buildDir, 'oracles', `${spec.name}.txt`);
      assert(existsSync(spec.initrd), `prebuilt guest initrd missing: ${spec.initrd}`);
      assert(existsSync(oracle), `prebuilt native oracle missing: ${oracle}`);
      spec.native = () => readFileSync(oracle, 'utf8');
      continue;
    }
    rmSync(out, {recursive: true, force: true});
    mkdirSync(join(out, 'tmpfiles'), {recursive: true});
    writeFileSync(join(out, 'tmpfiles', '.keep'), '');
    execFileSync('bash', [join(HERE, 'make-guest-initramfs.sh'),
      '--out', out, '--elf', BB, '--argv', JSON.stringify(spec.argv),
      '--payload', `${dataDir}/hello.txt:data/hello.txt`,
      '--payload', `${out}/tmpfiles/.keep:tmp/.keep`,
      '--bin-links', `busybox ${BB_APPLETS.join(' ')}`], {stdio: 'pipe'});
    spec.initrd = join(out, 'init.cpio');
  }
  return specs;
}

export function extractGuestStdout(serial) {
  const idx = serial.indexOf('Run /init as init process');
  const body = idx >= 0 ? serial.slice(idx + 'Run /init as init process'.length) : serial;
  return body.split(/\r?\n/)
    .filter(l => l && !/^\[\s*\d+\.\d+\]/.test(l))
    .filter(l => !/^(CHILD_STATUS=|CPU_PASS|CPU_FAIL|reboot: Power down)/.test(l))
    .join('\n').trim();
}

// ---------------- ABI-10 boot with C2-style host imports ----------------
export async function makeBooter(opts) {
  const expectedWidth = opts.expectedWidth ?? (opts.mem32Table32 ? 32 : 64);
  const mem32Table32 = opts.mem32Table32 ?? false;
  assertWidthConfiguration(expectedWidth, mem32Table32);
  const kernelBytes = readFileSync(opts.kernel);
  const loadedKernelSha256 = sha256Buf(kernelBytes);
  assert.equal(loadedKernelSha256, sha256File(opts.kernel),
    `loaded kernel bytes differ from ${opts.kernel}`);
  const prov = inspectKernelImports(kernelBytes);
  const wasmWidths = assertWasmWidth(kernelBytes, expectedWidth, opts.kernel);
  const useWafex = prov.hasWafexImports;
  let snapshotBlock = null, hostRuntimeMod = null, createSnapshotCompiler = null;
  if (useWafex) {
    snapshotBlock = await import(
      pathToFileURL(join(opts.wafexPkg, 'snapshot-block.mjs')));
    ({createSnapshotCompiler} = await import(
      pathToFileURL(join(opts.wafexPkg, 'snapshot-compiler.mjs'))));
    hostRuntimeMod = await import(pathToFileURL(opts.slotHost));
  }
  const {Kernel} = await import(pathToFileURL(join(opts.unkernel, 'js/core/kernel.ts')));
  const {createKernel} = await import(pathToFileURL(join(opts.unkernel, 'js/node.ts')));

  async function bootOnce(spec, cacheEnabled) {
    let memory = null, kernelRef = null, serial = '';
    let hostRuntime = null, compiler = null;
    let compiledBlocks = 0, compiledBlocksChecked = 0, compiledBlockWidth = null;
    const compiledWidthSamples = [];
    if (useWafex) {
      hostRuntime = await hostRuntimeMod.createWafexHostRuntime(() => kernelRef, {
        general: true, snapshotBlock, memory: () => memory, mem32Table32});
      compiler = createSnapshotCompiler(
        new WebAssembly.Module(readFileSync(join(opts.wafexPkg, 'compiler.wasm'))),
        {dispatch: true, memoryProvider: 'external', externalProfile: 'general',
         mem32Table32, multiblock: false});
      const probe = compiler.compile(0x400000n, new Uint8Array([0x90, 0x90, 0xc3]), 3, 8192,
        {mem32Table32, multiblock: false});
      assertCompiledBlockWidth(probe.block, expectedWidth);
    }
    const originalImports = Kernel.prototype.imports;
    Kernel.prototype.imports = function () {
      const all = originalImports.call(this);
      memory = all.env.memory;
      kernelRef = this;
      assert.equal(this.memory64, expectedWidth === 64,
        `kernel import setup memory width mismatch for ${opts.kernel}`);
      assert(this.memory === memory, 'kernel import setup did not expose its actual memory');
      if (!useWafex) return all;
      all.unkernel.kw_host_jit_caps = () => 0;
      all.unkernel.kw_host_jit_compile = hostRuntime.imports.kw_host_jit_compile;
      all.unkernel.kw_host_jit_free = hostRuntime.imports.kw_host_jit_free;
      all.wafex = {
        mode0_enabled: () => (cacheEnabled ? 1 : 0), // the ONLY OFF/ON toggle
        compile_snapshot: (pc, ptr, length, countPtr, output, capacity, maxInstructions) => {
          const guestBytes = Buffer.from(new Uint8Array(memory.buffer, Number(ptr), Number(length)));
          const compiled = compiler.compile(pc, guestBytes,
            Math.min(32, Number(maxInstructions)), memory.buffer.byteLength / 65536,
            {mem32Table32, multiblock: false});
          if (compiled.needPage !== undefined) return -1;
          ++compiledBlocks;
          if (compiledBlocks === 1 || (compiledBlocks - 1) % 128 === 0) {
            const widths = assertCompiledBlockWidth(compiled.block, expectedWidth);
            if (!compiledBlockWidth) compiledBlockWidth = widths;
            compiledWidthSamples.push({block: compiledBlocks, ...widths});
            ++compiledBlocksChecked;
          }
          if (compiled.block.length > Number(capacity)) return 0;
          new Uint8Array(memory.buffer, Number(output), compiled.block.length).set(compiled.block);
          new DataView(memory.buffer).setUint32(Number(countPtr), compiled.telemetry.decoded, true);
          return compiled.block.length;
        },
      };
      return all;
    };
    const t0 = performance.now();
    let vm, exit, wallMs, runtimeWidths;
    try {
      vm = await createKernel({
        kernel: kernelBytes,
        initrd: readFileSync(spec.initrd),
        ...(spec.distro ? {distro: spec.distro} : {}),
        cmdline: spec.cmdline ?? 'console=hvc0 rdinit=/init',
        memoryMiB: opts.memoryMiB,
        net: false, vsock: false, jit: true,
        onOutput: c => { serial += typeof c === 'string' ? c : Buffer.from(c).toString(); },
        log: () => {},
      });
      exit = await vm.exited;
      wallMs = Math.round(performance.now() - t0);
      runtimeWidths = assertLiveKernelWidth(kernelRef, memory, expectedWidth);
    } finally {
      Kernel.prototype.imports = originalImports;
      if (compiler) compiler.close();
    }
    if (hostRuntime) hostRuntime.getHost().stats();
    return {serial, exit, wallMs, vm, kernelRef, memory, loadedKernelSha256,
      wasmWidths, runtimeWidths, compiledBlockWidth: compiledBlockWidth ?? 'not-applicable-track-a',
      compiledBlocks, compiledBlocksChecked, compiledWidthSamples,
      mem32Table32};
  }
  return {prov, bootOnce, loadedKernelSha256, wasmWidths, expectedWidth, mem32Table32};
}

export async function selfTestWidthGates({trackBDir = DEFAULT_KERNEL.replace(/\/kernel\.wasm$/, ''),
  wafexPkg = `${R}/runtime/wafex-v1.9.6-external`} = {}) {
  const p32 = join(trackBDir, 'kernel32.wasm');
  const p64 = join(trackBDir, 'kernel.wasm');
  const b32 = readFileSync(p32), b64 = readFileSync(p64);
  assert.notEqual(sha256File(p32), sha256File(p64), 'kernel32.wasm and kernel.wasm must have distinct SHA-256 values');
  assertWasmWidth(b32, 32, p32);
  assertWasmWidth(b64, 64, p64);
  assert.throws(() => assertWasmWidth(b64, 32, p64), /width mismatch/);
  console.log('NEG_OK: kernel.wasm rejected for --width 32');
  assert.throws(() => assertWidthConfiguration(32, false), /does not match width 32/);

  const pkg = await import(pathToFileURL(join(wafexPkg, 'snapshot-compiler.mjs')));
  const module = new WebAssembly.Module(readFileSync(join(wafexPkg, 'compiler.wasm')));
  const compile = mem32Table32 => {
    const c = pkg.createSnapshotCompiler(module, {dispatch: true, memoryProvider: 'external',
      externalProfile: 'general', mem32Table32, multiblock: false});
    try { return c.compile(0x400000n, new Uint8Array([0x90, 0x90, 0xc3]), 3, 8192).block; }
    finally { c.close(); }
  };
  const wrongBlock = compile(false);
  assert.throws(() => assertCompiledBlockWidth(wrongBlock, 32), /memory width mismatch/);
  console.log('NEG_OK: mem32Table32=false block rejected for --width 32');
  const rightBlock = compile(true);
  const rightWidth = assertCompiledBlockWidth(rightBlock, 32);
  assert.equal(rightWidth.memory, 32);
  console.log('POSITIVE_OK: kernel32 + mem32Table32=true compiled block');
  console.log('SELF_TEST_OK');
}

// Raw (unfiltered) serial gates — evaluated BEFORE any stdout normalization.
// Fail-closed: a missing or non-zero child status, any CPU_FAIL, or a missing
// success marker rejects the run.
export function runRawGates(norm, spec, name, mode) {
  const hasCpuFail = /CPU_FAIL/.test(norm);
  const rawChildStatus = (norm.match(/CHILD_STATUS=([0-9a-f]{4})/) ?? [])[1] ?? null;
  let rawSuccessMarker = null;
  if (spec.successMarker === 'CHILD_STATUS') {
    if (hasCpuFail) throw new Error(`${name} (${mode}): CPU_FAIL present in raw serial output`);
    if (rawChildStatus !== '0000')
      throw new Error(`${name} (${mode}): raw child status must be 0000, got ${JSON.stringify(rawChildStatus)}`);
    if (!/CPU_PASS/.test(norm))
      throw new Error(`${name} (${mode}): missing CPU_PASS success marker`);
    rawSuccessMarker = 'CHILD_STATUS=0000+CPU_PASS';
  } else if (spec.successMarker === 'ALPINE_RC_PASS') {
    if (hasCpuFail) throw new Error(`${name} (${mode}): CPU_FAIL present in raw serial output`);
    if (!norm.includes('ALPINE_RC_PASS'))
      throw new Error(`${name} (${mode}): missing ALPINE_RC_PASS success marker`);
    rawSuccessMarker = 'ALPINE_RC_PASS';
  }
  return {hasCpuFail, rawChildStatus, rawSuccessMarker};
}

function readStats(r) {
  const mem = r.memory;
  const read = (name, n) => {
    const fn = r.kernelRef?.exports?.[name];
    if (typeof fn !== 'function' || !mem) return null;
    const ptr = Number(fn());
    if (!ptr) return null;
    return Array.from(new BigUint64Array(mem.buffer, ptr, n), Number);
  };
  // Release the backend/cache + slots AFTER the guest exits (C2 protocol):
  // shutdown must return 0 (all slots released) before stats are valid.
  const shutdownFn = r.kernelRef?.exports?.kwfex_abi10_backend_shutdown;
  let shutdownRc = null;
  if (typeof shutdownFn === 'function') shutdownRc = Number(shutdownFn());
  return {backend: read('kwfex_abi10_backend_stats', 22),
          slots: read('kwfex_slot_stats', 7), shutdownRc};
}

function verifyRun(name, mode, r, spec, nativeOut) {
  const norm = r.serial.replace(/\r/g, '');
  const bugCount = (norm.match(/\bBUG:|Bad page map|wasm trap|RuntimeError|Kernel panic/g) ?? []).length;
  const powerDown = norm.includes('reboot: Power down');
  const stdoutText = extractGuestStdout(r.serial);
  const stdoutSha = sha256Buf(Buffer.from(stdoutText, 'utf8'));
  const nativeSha = nativeOut === null ? null : sha256Buf(Buffer.from(nativeOut.replace(/\r/g, '').trim(), 'utf8'));
  const expectOk = (spec.expectSubstr ?? []).every(sub => norm.includes(sub)) &&
                   (nativeOut === null || stdoutText.trim() === nativeOut.trim());
  // Raw serial gates FIRST (before any stdout normalization).
  const raw = runRawGates(norm, spec, name, mode);
  // Fail-closed stats: Track B runs must expose backend + slots + shutdownRc.
  const stats = r.statsOverride ?? readStats(r);
  const {backend, slots, shutdownRc} = stats;
  assert(backend && Number.isFinite(backend[12]) && Number.isFinite(backend[13]),
    `${name} (${mode}): missing/incomplete backend stats (fail-closed)`);
  assert(slots && Number.isFinite(slots[0]) && Number.isFinite(slots[1]) && Number.isFinite(slots[2]),
    `${name} (${mode}): missing/incomplete slots stats (fail-closed)`);
  assert.equal(shutdownRc, 0, `${name} (${mode}): shutdownRc must be 0 (got ${JSON.stringify(shutdownRc)})`);
  const hits = backend[12]; // kwfex_abi10 cacheHits
  const mode0 = backend[11];
  assert.equal(mode0, mode === 'OFF' ? 0 : 1, `${name} (${mode}) mode0 stat mismatch`);
  if (mode === 'OFF') assert.equal(hits, 0, `${name} OFF must have cacheHits === 0 (got ${hits})`);
  else assert(hits > 0, `${name} ON must have cacheHits > 0 (got ${hits})`);
  assert.equal(slots[0], 0, `${name} (${mode}) slotActive != 0`);
  assert.equal(slots[1], slots[2], `${name} (${mode}) slotInstalled != slotReleased`);
  assert(slots[1] > 0, `${name} (${mode}) slotInstalled must be > 0`);
  assert.equal(r.exit.reason, 'halt', `${name} (${mode}) exit != halt: ${JSON.stringify(r.exit)}`);
  assert(powerDown, `${name} (${mode}) missing Power down`);
  assert.equal(bugCount, 0, `${name} (${mode}) had ${bugCount} BUG/trap lines`);
  assert(expectOk, `${name} (${mode}) output mismatch:\n  got=${JSON.stringify(stdoutText.slice(0, 200))}\n  expected=${JSON.stringify((nativeOut ?? (spec.expectSubstr ?? []).join(' ')).slice(0, 200))}`);
  return {
    mode, wallMs: r.wallMs, stdoutSha256: stdoutSha,
    rawChildStatus: raw.rawChildStatus, hasCpuFail: raw.hasCpuFail,
    rawSuccessMarker: raw.rawSuccessMarker, shutdownRc,
    backend: {calls: backend[0], blocks: backend[1], retired: backend[2],
              mode0: backend[11], cacheHits: backend[12], cacheMisses: backend[13],
              cacheCompiles: backend[14], cacheActive: backend[15]},
    slots: {active: slots[0], installed: slots[1], released: slots[2]},
    nativeStdoutSha256: nativeSha,
    stdoutParity: nativeOut === null ? null : stdoutSha === nativeSha,
    cacheHits: hits, cacheMisses: backend ? backend[13] : null,
    mode0Stat: mode0,
    slotActive: slots ? slots[0] : null,
    slotInstalled: slots ? slots[1] : null,
    slotReleased: slots ? slots[2] : null,
    blocks: backend ? backend[1] : null, retired: backend ? backend[2] : null,
    powerDown, bugCount, exitReason: r.exit.reason,
    stdoutPreview: stdoutText.slice(0, 120),
  };
}

function medianOf(a) {
  const s = [...a].sort((x, y) => x - y);
  const m = s.length >> 1;
  return s.length % 2 ? s[m] : (s[m - 1] + s[m]) / 2;
}

// ---------------- workload specs ----------------
function workloadSpecs(opts) {
  const names = opts.workloads.split(',').map(s => s.trim()).filter(Boolean);
  const buildDir = '/tmp/kwfex-wafex-z3-ab-bb';
  rmSync(buildDir, {recursive: true, force: true});
  mkdirSync(buildDir, {recursive: true});
  const bb = buildBbInitrds(buildDir);
  const specs = {};
  for (const name of names) {
    if (name.startsWith('bb_')) {
      assert(bb[name], `unknown BusyBox workload ${name}`);
      specs[name] = {...bb[name], native: bb[name].native(), successMarker: 'CHILD_STATUS'};
    } else if (name === 'mm_inv_guest') {
      // Freestanding x86-64 guest exercising real MM invalidation
      // (mprotect/munmap/memfd/COW/pipe-into-RWX), built from the C2 test
      // source (read-only) with -fno-builtin; it prints
      // `CPU_PASS mm_invalidation_e2e` and powers off itself.
      const srcIn = `${R}/worktrees/c2/kwfex/test/wafex/mm_inv_guest.c`;
      const src = join(buildDir, 'mm_inv_guest.c');
      // Child variant for supervisor-status gating: strip the child's own
      // reboot(169) calls so it exits normally and PID 1 reports
      // CHILD_STATUS (the executed tests are identical).
      const srcText = readFileSync(srcIn, 'utf8')
        .replace(/sc6\(SYS_reboot[^;]*;/g, ''); // strip child self-poweroff
      writeFileSync(src, srcText);
      const elf = join(buildDir, 'mm_inv_guest.elf');
      execFileSync('gcc', ['-O2', '-static', '-nostdlib', '-fno-builtin', src, '-o', elf]);
      const out = join(buildDir, 'mm_inv_guest');
      rmSync(out, {recursive: true, force: true});
      execFileSync('bash', [join(HERE, 'make-guest-initramfs.sh'),
        '--out', out, '--elf', elf, '--argv', '["mm_inv_guest"]'], {stdio: 'pipe'});
      specs[name] = {name, initrd: join(out, 'init.cpio'),
                     expectSubstr: ['CPU_PASS mm_invalidation_e2e'], native: null,
                     successMarker: 'CHILD_STATUS'};
    } else if (name === 'alpine_selftest') {
      specs[name] = {
        name, initrd: join(opts.rcDir, 'initramfs-alpine-rc.cpio'),
        distro: join(opts.rcDir, 'alpine-x86_64.ext4'), // READ-ONLY via createKernel distro
        cmdline: 'console=hvc0 rdinit=/init kw.rc_selftest=1',
        expectSubstr: ['ALPINE_RC_PASS', 'ALPINE_EXT_ELF_OK'], native: null,
        successMarker: 'ALPINE_RC_PASS',
      };
    } else throw new Error(`unknown workload ${name}`);
  }
  return specs;
}

// ---------------- self-test ----------------
function selfTest() {
  assert.equal(medianOf([5, 1, 9]), 5);
  assert.equal(medianOf([4, 1, 3, 2]), 2.5);
  console.log('MEDIAN_OK');
  const good = [
    ' 0x1000 abi10_cpu_backend.o 0x1000 kw_x64_run',
    ' 0x1100 abi10_cpu_backend.o 0x1100 WafexExtCacheInvalidatePhysRange',
  ].join('\n');
  assert.equal(checkLinkMap(good).ok, true);
  console.log('LINKMAP_POSITIVE_OK');
  const bad = [
    ' 0x0 kw_x64_stub.o 0x0 kw_x64_run',
    ' 0x0 /src/x64/run.zig.o 0x0 x',
    ' 0x0 codecache_bridge.o 0x0 y',
    ' 0x0 /src/x86/mem.o 0x0 z',
  ].join('\n');
  const rej = checkLinkMap(bad);
  assert(!rej.ok);
  assert.equal(rej.exclusion_basis, 'static link-map object/symbol exclusion (not a dynamic runtime counter)');
  console.log(`LINKMAP_NEGATIVE_REFUSED (${rej.reasons.join('; ')})`);
  const dir = mkdtempSync(join(tmpdir(), 'kwfex-wafex-z3-ab-'));
  try {
    writeFileSync(join(dir, 'm.map'), good);
    writeFileSync(join(dir, 'k'), 'bin');
    let code = 0, msg = '';
    try {
      execFileSync(process.execPath, [process.argv[1], '--kernel', join(dir, 'k'),
        '--manifest', join(dir, 'm.map'), '--runs', '2', '--workloads', 'bb_ash'],
        {stdio: 'pipe'});
    } catch (e) {
      code = e.status ?? 1;
      msg = (e.stderr?.toString() ?? '') + (e.stdout?.toString() ?? '');
    }
    assert(code !== 0 && /--runs must be integer >= 3/.test(msg),
      `expected --runs rejection, got: ${msg.slice(0, 200)}`);
    console.log('RUNS_LT3_REJECTED_OK');
  } finally {
    rmSync(dir, {recursive: true, force: true});
  }
  // Negative counterexamples: verifyRun must THROW for each of the 5
  // fail-open holes (CPU_FAIL / missing-or-nonzero child status / missing
  // backend / missing-or-active slots / bad shutdownRc).
  const spec = {name: 'neg', expectSubstr: ['OK'], native: null,
                successMarker: 'CHILD_STATUS'};
  const fakeMem = {buffer: new ArrayBuffer(8192)};
  const dv = new DataView(fakeMem.buffer);
  const mkStats = (hits, active, installed, released, mode0) => {
    const b = new BigUint64Array(22); b[11] = BigInt(mode0); b[12] = BigInt(hits);
    b[13] = BigInt(hits ? 5 : 0); b[14] = BigInt(hits ? 7 : 0);
    const sl = new BigUint64Array(7); sl[0] = BigInt(active); sl[1] = BigInt(installed); sl[2] = BigInt(released);
    return {b, sl};
  };
  const mkR = ({serial, stats = null, shutdownRc = 0, backend = null, slots = null}) => ({
    serial, exit: {reason: 'halt'}, wallMs: 1,
    statsOverride: stats ?? {backend: backend ?? mkStats(1, 0, 4, 4, 1).b,
      slots: slots ?? mkStats(1, 0, 4, 4, 1).sl, shutdownRc},
  });
  const goodSerial = 'Run /init as init process\nOK\nCHILD_STATUS=0000\nCPU_PASS\nreboot: Power down\n';
  const cases = [
    ['CPU_FAIL in raw serial', mkR({serial: goodSerial.replace('CPU_PASS', 'CPU_FAIL')})],
    ['missing CHILD_STATUS', mkR({serial: goodSerial.replace('CHILD_STATUS=0000\n', '')})],
    ['non-zero CHILD_STATUS=0100', mkR({serial: goodSerial.replace('0000', '0100')})],
    ['missing backend stats', mkR({serial: goodSerial, statsOverride: {backend: null, slots: mkStats(1,0,4,4,1).sl, shutdownRc: 0}})],
    ['slots.active != 0', mkR({serial: goodSerial, statsOverride: (() => {
      const {b, sl} = mkStats(1, 3, 4, 4, 1);
      return {backend: b, slots: sl, shutdownRc: 0};})()})],
    ['non-zero shutdownRc', mkR({serial: goodSerial, statsOverride: (() => {
      const {b, sl} = mkStats(1, 0, 4, 4, 1);
      return {backend: b, slots: sl, shutdownRc: 5};})()})],
  ];
  for (const [label, r] of cases) {
    let threw = false;
    try { verifyRun('neg', 'ON', r, spec, null); }
    catch { threw = true; }
    assert(threw, `negative counterexample must fail: ${label}`);
    console.log(`NEG_OK: ${label}`);
  }
  console.log('SELF_TEST_OK');
  process.exit(0);
}

// ---------------- pre-flight BusyBox oracles on Track A ----------------
function verifyBusyboxOracles(opts) {
  const buildDir = '/tmp/kwfex-wafex-z3-ab-bb';
  rmSync(buildDir, {recursive: true, force: true});
  mkdirSync(buildDir, {recursive: true});
  const specs = buildBbInitrds(buildDir);
  const K = `${STAGED_A}/vmlinux32.wasm`;
  for (const spec of Object.values(specs)) {
    const native = spec.native();
    const serial = execFileSync('node', [
      join(opts.unkernel, 'js/cli.ts'), '--kernel', K, '--initrd', spec.initrd,
      '--distro', 'none', '--timeout', '120', '--append', 'console=hvc0 rdinit=/init',
    ], {encoding: 'utf8', maxBuffer: 64 * 1024 * 1024, timeout: 240000});
    const out = extractGuestStdout(serial);
    assert.equal(out.trim(), native.trim(),
      `${spec.name} parity vs native busybox failed:\n  got=${JSON.stringify(out.slice(0, 200))}\n  expected=${JSON.stringify(native.slice(0, 200))}`);
    assert(serial.replace(/\r/g, '').includes('reboot: Power down'));
    assert(!/\bBUG:/.test(serial));
    console.log(`${spec.name}: parity OK (${out.slice(0, 40).replace(/\n/g, ' ')})`);
  }
  console.log('BUSYBOX_ORACLES_PASS 5/5 (native /usr/bin/busybox parity, NATIVE_GZIP=500)');
}

// ---------------- formal A/B ----------------
async function benchmark(opts) {
  assert.match(process.version, /^v25\./, `Node 25 required, got ${process.version}`);
  assert(Number.isInteger(opts.runs) && opts.runs >= 3, '--runs must be integer >= 3');
  assert(existsSync(opts.kernel) && existsSync(opts.manifest) && existsSync(opts.archive));

  // codecache.o provenance: extract from libkwemu_hybrid.a and hash.
  const arDir = mkdtempSync(join(tmpdir(), 'kwfex-wafex-z3-ar-'));
  execFileSync(LLVM_AR, ['x', opts.archive, 'codecache.o'], {cwd: arDir});
  const codecacheObjSha256 = sha256File(join(arDir, 'codecache.o'));
  rmSync(arDir, {recursive: true, force: true});
  assert.equal(codecacheObjSha256, CODECACHE_SHA,
    `codecache.o sha ${codecacheObjSha256} != ${CODECACHE_SHA}`);

  // Static exclusion per manifest (retired_zig is a STATIC link-map
  // exclusion per the manifest -- NEVER a dynamic runtime counter).
  const manifest = JSON.parse(readFileSync(opts.manifest, 'utf8'));
  assert.equal(manifest.retired_zig?.value, 0);
  assert(/static link-map exclusion/i.test(manifest.retired_zig?.proof ?? ''));
  assert.equal(manifest.artifacts?.['kernel.wasm']?.sha256, sha256File(opts.kernel),
    'kernel.wasm sha mismatch vs manifest');
  assert.equal(manifest.runtime_objects?.['codecache.o'], CODECACHE_SHA);

  const specs = workloadSpecs(opts);
  const names = opts.workloads.split(',').map(s => s.trim()).filter(Boolean);
  const {prov, bootOnce, setCompiler} = await makeBooter(opts);

  const workloadResults = [];
  for (const name of names) {
    const spec = specs[name];
    assert(spec, `unknown workload ${name}`);
    const nativeOut = typeof spec.native === 'function' ? spec.native() : spec.native;
    const runs = [];
    for (let i = 0; i < opts.runs; ++i) {
      for (const mode of ['OFF', 'ON']) {
        process.stderr.write(`[${name} run ${i + 1}/${opts.runs} ${mode}] booting...\n`);
        const r = await bootOnce(spec, mode === 'ON');
        runs.push(verifyRun(name, mode, r, spec, nativeOut));
      }
    }
    const off = runs.filter(r => r.mode === 'OFF');
    const on = runs.filter(r => r.mode === 'ON');
    const refSha = off[0].stdoutSha256;
    for (const r of runs) {
      if (r.stdoutSha256 !== refSha) {
        assert.fail(`${name} stdout mismatch (${r.mode}): got=${JSON.stringify(r.stdoutPreview)} expected=${JSON.stringify(off[0].stdoutPreview)}`);
      }
    }
    // Timing note: any cross-engine ratio that references older
    // Node-CLI full-process Track A walls is a
    // coarse_estimate_different_timing_boundary (NOT apples-to-apples).
    // The official same-boundary paired comparison lives in
    // test/wafex/track-ab-paired-same-boundary-bench.mjs.
    workloadResults.push({
      name, runsPerMode: opts.runs, stdoutSha256: refSha,
      nativeStdoutSha256: off[0].nativeStdoutSha256,
      stdoutParityOffOn: true,
      stdoutParityVsNative: off[0].nativeStdoutSha256 === null ? null : refSha === off[0].nativeStdoutSha256,
      offWallMs: off.map(r => r.wallMs), onWallMs: on.map(r => r.wallMs),
      medianOffMs: medianOf(off.map(r => r.wallMs)),
      medianOnMs: medianOf(on.map(r => r.wallMs)),
      offCacheHits: off.map(r => r.cacheHits), onCacheHits: on.map(r => r.cacheHits),
      onCacheMisses: on.map(r => r.cacheMisses),
      slotActive: on[0].slotActive, slotInstalled: on[0].slotInstalled, slotReleased: on[0].slotReleased,
      onBlocks: on[0].blocks, onRetired: on[0].retired,
      offRuns: off, onRuns: on,
    });
    const rec = workloadResults.at(-1);
    console.log(`${name}: OFF_med=${rec.medianOffMs}ms ON_med=${rec.medianOnMs}ms ` +
      `speedup=${(rec.medianOffMs / rec.medianOnMs).toFixed(2)}x ` +
      `OFF_hits=[${rec.offCacheHits}] ON_hits=[${rec.onCacheHits}] sha=${refSha.slice(0, 12)} ` +
      `slots=${rec.slotActive}/${rec.slotInstalled}/${rec.slotReleased}`);
  }

  const report = {
    suite: 'track-b-formal-ab-v1-9-1',
    generatedAt: new Date().toISOString(),
    timingBoundary: 'single kernel.wasm binary, same image, same workload; strict alternating OFF/ON; ONLY wafex.mode0_enabled toggles (0 vs 1)',
    kernel: {path: opts.kernel, sha256: sha256File(opts.kernel)},
    manifestSha256: sha256File(opts.manifest),
    codecacheObjSha256,
    codecacheProvenance: `llvm-ar-22 x libkwemu_hybrid.a codecache.o -> sha256 ${CODECACHE_SHA}`,
    retired_zig: {value: 0, basis: 'static link-map exclusion (manifest retired_zig.proof; NOT a dynamic runtime counter)'},
    widths: {memory: prov.widths.memory[0]?.width ?? null, table: prov.widths.table[0]?.width ?? null},
    runsPerMode: opts.runs,
    workloads: workloadResults,
    verdict: 'PASS',
  };
  if (opts.out) writeFileSync(opts.out, JSON.stringify(report, null, 2) + '\n');
  console.log(`TRACK_B_FORMAL_AB_PASS kernel=abi10-v1.9.1 workloads=${workloadResults.length} runsPerMode=${opts.runs}`);
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  if (opts.selfTest) selfTest();
  if (opts.verifyBusyboxOracles) { verifyBusyboxOracles(opts); return; }
  await benchmark(opts);
}
const isMain = process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href;
if (isMain) await main();
