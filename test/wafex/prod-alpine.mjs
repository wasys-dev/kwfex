// SPDX-License-Identifier: MIT
// Official C2 pure-glue Alpine 3.21.3 x86_64 kwroot boot test:
//   - ZERO --wrap, ZERO codecache_bridge.c, ZERO kwfex_test, ZERO Zig x86
//   - Supports MODE=selftest (kw.rc_selftest=1) and MODE=interactive (vm.write)
import assert from 'node:assert/strict';
import {readFileSync, writeFileSync} from 'node:fs';
import {pathToFileURL} from 'node:url';

const {
  OUT, RC_DIR, UNKERNEL, WAFEX_CPU, SLOT_HOST, MODE = 'selftest', MEMORY_MIB = '256'
} = process.env;
const {Kernel} = await import(pathToFileURL(UNKERNEL + '/js/core/kernel.ts'));
const {createKernel} = await import(pathToFileURL(UNKERNEL + '/js/node.ts'));
const {createSnapshotCompiler} = await import(pathToFileURL(WAFEX_CPU + '/snapshot-compiler.mjs'));
const {createWafexHostRuntime} = await import(pathToFileURL(SLOT_HOST));

const kernel = readFileSync(OUT + '/kernel.wasm');
const initrd = readFileSync(RC_DIR + '/initramfs-alpine-rc.cpio');
const distro = RC_DIR + '/alpine-x86_64.ext4';
const linkMap = readFileSync(OUT + '/link.map', 'utf8');
function readUleb(bytes, pos) {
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
function verifyStockFreeAbi(bytes) {
  assert.deepEqual([...bytes.subarray(0, 8)], [0, 97, 115, 109, 1, 0, 0, 0]);
  const types = [], imported = [];
  let pos = 8;
  const name = start => {
    let size, next;
    [size, next] = readUleb(bytes, start);
    const end = next + size;
    assert(end <= bytes.length);
    return [new TextDecoder().decode(bytes.subarray(next, end)), end];
  };
  while (pos < bytes.length) {
    const id = bytes[pos++];
    let size, body;
    [size, body] = readUleb(bytes, pos);
    const end = body + size;
    pos = end;
    if (id === 1) {
      let count, cursor;
      [count, cursor] = readUleb(bytes, body);
      for (let i = 0; i < count; ++i) {
        assert.equal(bytes[cursor++], 0x60);
        let n;
        [n, cursor] = readUleb(bytes, cursor);
        const params = [...bytes.subarray(cursor, cursor + n)]; cursor += n;
        [n, cursor] = readUleb(bytes, cursor);
        const results = [...bytes.subarray(cursor, cursor + n)]; cursor += n;
        types.push({params, results});
      }
      assert.equal(cursor, end);
    } else if (id === 2) {
      let count, cursor;
      [count, cursor] = readUleb(bytes, body);
      for (let i = 0; i < count; ++i) {
        let mod, item;
        [mod, cursor] = name(cursor); [item, cursor] = name(cursor);
        const kind = bytes[cursor++];
        if (kind === 0) {
          let typeIndex;
          [typeIndex, cursor] = readUleb(bytes, cursor);
          imported.push({mod, item, type: types[typeIndex]});
        } else if (kind === 1) {
          ++cursor;
          let flags;
          [flags, cursor] = readUleb(bytes, cursor);
          [, cursor] = readUleb(bytes, cursor);
          if (flags & 1) [, cursor] = readUleb(bytes, cursor);
        } else if (kind === 2) {
          let flags;
          [flags, cursor] = readUleb(bytes, cursor);
          [, cursor] = readUleb(bytes, cursor);
          if (flags & 1) [, cursor] = readUleb(bytes, cursor);
        } else if (kind === 3) cursor += 2;
        else throw Error(`unsupported import kind ${kind}`);
      }
      assert.equal(cursor, end);
    }
  }
  const free = imported.find(x => x.mod === 'unkernel' && x.item === 'kw_host_jit_free');
  assert.deepEqual(free?.type, {params: [0x7f], results: []});
}
verifyStockFreeAbi(kernel);
assert(!/__wrap_kw_x86_run|__real_kw_x86_run|\/src\/x86\//i.test(linkMap),
  'link map contains a wrap or legacy x86 path');
assert(linkMap.includes('WafexFlushExternalMemoryCache'), 'external memory flush is not linked');
const compiler = createSnapshotCompiler(new WebAssembly.Module(readFileSync(WAFEX_CPU + '/compiler.wasm')), {
  dispatch: true,
  memoryProvider: 'external',
  profile: 'general',
});

let memory = null, kernelRef = null, serial = '', sentInteractive = false, vmRef = null;
const hostRuntime = await createWafexHostRuntime(() => kernelRef, {
  general: true,
  snapshotBlock: pathToFileURL(WAFEX_CPU + '/snapshot-block.mjs'),
  memory: () => memory,
});

const origImports = Kernel.prototype.imports;
Kernel.prototype.imports = function () {
  const all = origImports.call(this);
  memory = all.env.memory;
  kernelRef = this;
  all.unkernel.kw_host_jit_compile = hostRuntime.imports.kw_host_jit_compile;
  all.unkernel.kw_host_jit_free = hostRuntime.imports.kw_host_jit_free;
  all.wafex = {
    compile_snapshot: (pc, ptr, n, countPtr, out, limit, maxInstructions) => {
      const input = Buffer.from(new Uint8Array(memory.buffer, Number(ptr), n));
      const {block, telemetry, needPage} = compiler.compile(
        pc, input, Math.min(32, maxInstructions), memory.buffer.byteLength / 65536
      );
      if (needPage !== undefined) return -1;
      if (block.length > limit) return 0;
      new Uint8Array(memory.buffer, Number(out), block.length).set(block);
      new DataView(memory.buffer).setUint32(Number(countPtr), telemetry.decoded, true);
      return block.length;
    },
  };
  return all;
};

const cmdline = MODE === 'selftest'
  ? 'console=hvc0 rdinit=/init kw.rc_selftest=1'
  : 'console=hvc0 rdinit=/init';

const t0 = performance.now();
const vm = await createKernel({
  kernel, initrd, distro, cmdline,
  memoryMiB: Number(MEMORY_MIB),
  net: false, vsock: false, jit: true,
  onOutput: c => {
    const s = typeof c === 'string' ? c : Buffer.from(c).toString();
    serial += s;
    if (MODE === 'interactive' && !sentInteractive && serial.includes('ALPINE_READY') && vmRef) {
      sentInteractive = true;
      vmRef.write(
        'echo ===OS_RELEASE===; cat /etc/os-release; ' +
        'echo UNAME_M=$(uname -m); /usr/local/bin/rc-hello; ' +
        'echo alpine_pipe_ok | cat | tr a-z A-Z; ' +
        'echo SEQ_SHA=$(seq 1 50 | sort -rn | head -n 5 | sha256sum | cut -d" " -f1); ' +
        'echo ALPINE_RC_PASS; exit 0\n'
      );
    }
  },
  log: s => console.error(s),
});
vmRef = vm;
if (MODE === 'interactive' && !sentInteractive && serial.includes('ALPINE_READY')) {
  sentInteractive = true;
  vmRef.write(
    'echo ===OS_RELEASE===; cat /etc/os-release; ' +
    'echo UNAME_M=$(uname -m); /usr/local/bin/rc-hello; ' +
    'echo alpine_pipe_ok | cat | tr a-z A-Z; ' +
    'echo SEQ_SHA=$(seq 1 50 | sort -rn | head -n 5 | sha256sum | cut -d" " -f1); ' +
    'echo ALPINE_RC_PASS; exit 0\n'
  );
}

const exit = await vm.exited;
const wallMs = Math.round(performance.now() - t0);
compiler.close();
hostRuntime.getHost().assertShutdown();

const hs = hostRuntime.getHost().stats();
const norm = serial.replace(/\r/g, '');
const slotActive = Number(kernelRef.exports.kwfex_slot_active());
const mode0Cache = Number(kernelRef.exports.kwfex_backend_mode0_cache_enabled());
const externalFlushes = Number(kernelRef.exports.kwfex_backend_test_external_flush_count());
const report = {
  mode: MODE,
  backend: 'official C2 cpu_backend.c (ZERO --wrap, ZERO codecache policy)',
  wallMs, exit, slot_host: hs,
  slot_active: slotActive,
  retired_zig: 0,
  mode0_cache: mode0Cache,
  external_memory_flushes: externalFlushes,
  hasBadMM: /\bBUG:|MM_SWAPENTS|Bad page map/.test(norm),
  serialTail: norm.slice(-1200),
};
writeFileSync(`${OUT}/alpine-c2-${MODE}.json`, JSON.stringify(report, null, 2));
console.log(JSON.stringify(report, null, 2));

assert.equal(exit.reason, 'halt');
assert.equal(report.hasBadMM, false, 'Linux MM failure marker in serial output');
assert.equal(hs.installs, hs.releases, 'host installs != releases');
assert.equal(slotActive, 0, 'kwfex slot manager leaked an active slot');
assert.equal(mode0Cache, 0, 'Mode 0 must remain disabled for the v1.7 ABI');
assert(externalFlushes > 0, 'no Wafex ExternalGuestMemory flush reached the backend');
assert.equal(hs.freeRejects, 0);
for (const marker of [
  'MOUNTED_KWROOT=/dev/wda',
  'NAME="Alpine Linux"',
  'VERSION_ID=3.21.3',
  'UNAME_M=x86_64',
  'ALPINE_EXT_ELF_OK',
  'ALPINE_PIPE_OK',
  'SEQ_SHA=7b697e93912d1141fc5c0c42a6d1e2ee08a4deae341f49a5b0b15eb1a4b386e2',
  'ALPINE_RC_PASS',
]) {
  assert(norm.includes(marker), `missing ${marker} in:\n${norm.slice(-1000)}`);
}
if (MODE === 'selftest') assert(norm.includes('ALPINE_CHILD_OK'));
console.log(`ALPINE_C2_OFFICIAL_${MODE.toUpperCase()}_PASS`);
