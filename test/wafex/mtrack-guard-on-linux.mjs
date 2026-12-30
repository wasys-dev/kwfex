// SPDX-License-Identifier: MIT
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {resolve} from 'node:path';
import {pathToFileURL} from 'node:url';
import {createKernel} from 'wasys/unkernel';

const root = process.argv[2];
assert(root);
const sourceRoot = process.env.GITHUB_WORKSPACE;
assert(sourceRoot, 'GitHub Actions workspace path is required for pinned source imports');
const read = path => readFileSync(resolve(root, path));
const digests = new Map(read('bundle/result/mtrack-artifact-sha256.txt')
  .toString('utf8').trim().split(/\r?\n/).map(line => {
    const match = /^([0-9a-f]{64})\s+(.+)$/.exec(line);
    assert(match, 'MTrack paired artifact digest row is malformed');
    return [match[2], match[1]];
  }));
function sha(bytes) { return createHash('sha256').update(bytes).digest('hex'); }
const kernelBytes = read('bundle/result/kernel32.wasm');
const kernel64Bytes = read('bundle/result/kernel.wasm');
const compilerBytes = read('bundle/wafex-ci-external/compiler.wasm');
const guestProbeBytes = read('bundle/result/mtrack-guard-on-linux');
const kernel32Sha256 = sha(kernelBytes);
const kernel64Sha256 = sha(kernel64Bytes);
const compilerSha256 = sha(compilerBytes);
const guestProbeSha256 = sha(guestProbeBytes);
assert.equal(digests.get('result/kernel32.wasm'), kernel32Sha256);
assert.equal(digests.get('result/kernel.wasm'), kernel64Sha256);
assert.equal(digests.get('wafex-ci-external/compiler.wasm'), compilerSha256);
assert.equal(digests.get('result/mtrack-guard-on-linux'), guestProbeSha256);
assert.equal(read('bundle/wafex-ci-external/revisions.txt').toString('utf8').split(/\r?\n/)[0],
  'd2c05360341a5870d8f5a0872283f17c0e2bf824');

const kernel = await WebAssembly.compile(kernelBytes);
const compiler = await WebAssembly.compile(compilerBytes);
const c1Runtime = await import(pathToFileURL(
  resolve(sourceRoot, 'wafex-src/runtime/snapshot-compiler.mjs')));
const sdkSnapshotImports = await import(pathToFileURL(
  resolve(sourceRoot, 'sdk-src/js/trackb/snapshot-compiler.mjs')));
assert.equal(typeof c1Runtime.createSnapshotCompiler, 'function');
assert.equal(typeof sdkSnapshotImports.createSnapshotImports, 'function');
const hotPc = 0x400122n;
const decoder = new TextDecoder();

function readCounters(memory, fn, count) {
  assert.equal(typeof fn, 'function');
  const ptr = Number(fn()) >>> 0;
  assert(ptr && !(ptr % 8) && ptr + count * 8 <= memory.buffer.byteLength);
  const result = Array.from(new BigUint64Array(memory.buffer, ptr, count), Number);
  assert(result.every(Number.isSafeInteger));
  return result;
}

async function runArm(guardOn) {
  let instance, memory, vm, serial = '', pending, exit;
  let guardCompiler, guardCompilerClosed = false;
  let liveMtrackDiag;
  let runStartedAt = 0;
  let bootSamples = [];
  let shutdownStartedAt = 0;
  let shutdownStart = null;
  let shutdownSamples = [];
  let bootWatchArmed = 0;
  let stage = guardOn ? 'guard_on_setup' : 'guard_off_setup';
  const tag = guardOn ? 'ON' : 'OFF';

  function wake() {
    if (!pending) return;
    const value = pending.test();
    if (!value && !exit) return;
    const p = pending;
    pending = undefined;
    clearTimeout(p.timer);
    if (value) p.resolve(value);
    else p.reject(Error('early_exit'));
  }
  function waitFor(test, ms) {
    assert(!pending);
    return new Promise((resolve, reject) => {
      const p = {test, resolve, reject};
      pending = p;
      p.timer = setTimeout(() => {
        if (pending === p) pending = undefined;
        reject(Error('timeout'));
      }, ms);
      wake();
    });
  }

  try {
    if (guardOn) {
      // Guarded stores must enter ExternalGuestMemory's begin/commit barrier.
      // Hoisted module-local FastMem hits can issue a direct Wasm store without
      // calling WafexMemoryStore, so they are not valid for this guard proof.
      guardCompiler = c1Runtime.createSnapshotCompiler(compiler, {
        dispatch:true, memoryProvider:'external', externalProfile:'general',
        // C1 bounds external-memory compile limits at 32 unless multiblock
        // codegen is enabled; Stage 2's writer boundary still ends at the
        // first guest memory writer. Keep direct FastMem/TLB stores disabled.
        multiblock:true, hoistFastMem:false, inlineTlb:false,
        mem32Table32:true, externalMMMTrackCodegen:true,
        externalMMMTrackStage2:true,
      });
    }
    const start = performance.now();
    runStartedAt = start;
    vm = await createKernel({
      distro:resolve(root, 'test.ext4'),
      initrd:read('assets/initramfs-alpine-rc.cpio'),
      memoryMiB:512, cpus:1, net:false, vsock:false, jit:true,
      cmdline:'console=hvc0 rdinit=/init',
      wafexRuntime:{kernel, compiler, mode:'jit'},
      extraImports(imports, k) {
        instance = k;
        memory = imports.env.memory;
        const wafexImports = imports.wafex ??= {};
        // Keep the persistent dispatcher identical in both paired arms. With
        // mode0_enabled left at its host default (0), SnapshotDispatch never
        // calls the MTrack validation hooks and every hot-PC visit recompiles.
        // This is a CI harness setting only; MTrack remains OFF in the control
        // arm and its production default is unchanged.
        assert.equal(typeof wafexImports.mode0_enabled, 'function',
          'kernel is missing the mode0_enabled import');
        wafexImports.mode0_enabled = () => 1;
        const multiblockEnabled = wafexImports.multiblock_enabled;
        assert.equal(typeof multiblockEnabled, 'function',
          'kernel is missing its multiblock mode import');
        wafexImports.multiblock_enabled = () => {
          const mode = Number(multiblockEnabled()) >>> 0;
          const attestation = guardOn && guardCompiler ? 0xc0000000 : 0;
          return (mode & 0x3fffffff) | attestation;
        };
        if (!guardOn) return;
        assert(wafexImports && guardCompiler);
        const compileImports = sdkSnapshotImports.createSnapshotImports(
          guardCompiler, () => memory);
        let hasCompile = false;
        for (const [name, fn] of Object.entries(compileImports)) {
          if (typeof fn !== 'function') continue;
          if (name === 'compile_snapshot') {
            assert.equal(typeof wafexImports[name], 'function',
              'kernel is missing the compile_snapshot import');
            wafexImports[name] = fn;
            hasCompile = true;
          } else if (typeof wafexImports[name] === 'function') {
            wafexImports[name] = fn;
          }
        }
        assert(hasCompile, 'pinned C1 MTrack compiler did not bind compile_snapshot');
      },
      log() {},
      onOutput(data) {
        serial += (typeof data === 'string' ? data : decoder.decode(data, {stream:true}))
          .replaceAll('\r', '');
        if (serial.length > 2 * 1024 * 1024) throw Error('output_limit');
        wake();
      },
    });
    vm.exited.then(r => { exit = {code:r?.code}; wake(); },
      () => { exit = {code:null}; wake(); });
    const ex = instance.exports;
    const diag = () => readCounters(memory, ex.kwfex_abi10_mtrack_diag_v1, 46);
    const adapterDiag = () =>
      readCounters(memory, ex.kwfex_abi10_adapter_diagnostics, 12);
    const cacheMtrackEnabled = ex.kwfex_abi10_mtrack_cache_enabled_v1;
    assert.equal(typeof cacheMtrackEnabled, 'function',
      'missing MTrack v1 cache activation diagnostic');
    const watch = ex.kwfex_abi10_mtrack_watch_pc_v1;
    assert.equal(typeof watch, 'function');
    bootWatchArmed = Number(watch(hotPc));
    liveMtrackDiag = () => {
      const values = diag();
      return {
        schema:values[0], guard_enabled:values[1], cpu_count:values[2],
        pages_promoted:values[3], write_begin_calls:values[4],
        write_commit_calls:values[5], write_rejects:values[6],
        write_retries:values[7], grants_revoked:values[8], watched_pc:values[9],
        compile_dispatch_entries:values[10], compile_requests:values[11],
        compile_outputs:values[12], install_callbacks:values[13],
        install_deliveries:values[14], readiness_capability_mask:values[15],
        snapshot_dispatch_entries:values[16], guarded_pages:values[17],
        transient_transitions:values[18], begin_without_guard:values[19],
        begin_asid_mismatch:values[20], last_begin_path_reason:values[21],
        last_tracker_begin_reject_reason:values[22],
        last_fault_event:values[23], last_fault_stop:values[24],
        last_fault_pc:values[25], last_fault_address:values[26],
        last_fault_access:values[27], last_fault_present:values[28],
        last_exception_vector:values[29], last_exception_signal:values[30],
        last_exception_code:values[31],
        dispatch_begin_calls:values[32], last_dispatch_pc:values[33],
        last_dispatch_result:values[34],
        last_dispatch_readonly_candidate:values[35],
        last_compile_pc:values[36], last_compile_source_length:values[37],
        last_compile_requested_limit:values[38],
        last_compile_bounded_limit:values[39],
        last_compile_result_u32:values[40], last_compile_decoded:values[41],
        last_compile_span_proven:values[42], compile_calls:values[43],
        readonly_dispatch_proofs:values[44],
        transient_dispatch_returns:values[45],
      };
    };
    const sampleBoot = () => {
      try {
        const d = diag();
        const b = readCounters(memory, ex.kwfex_abi10_backend_stats, 32);
        bootSamples.push({
          elapsed_ms:+(performance.now() - start).toFixed(3),
          cache_v1_enabled:Number(cacheMtrackEnabled()),
          guard_enabled:d[1], cpu_count:d[2], pages_promoted:d[3],
          write_begin_calls:d[4], write_commit_calls:d[5],
          write_rejects:d[6], write_retries:d[7], grants_revoked:d[8],
          watched_pc:d[9], pc_dispatch_entries:d[16],
          pc_compile_dispatch_entries:d[10], pc_compile_requests:d[11],
          pc_compile_outputs:d[12], pc_install_callbacks:d[13],
          pc_install_deliveries:d[14], ready_mask:d[15],
          mode0_enabled:b[11], cache_hits:b[12], cache_misses:b[13],
          total_compiles:b[14], cache_installs:b[17],
          dispatcher_entries:b[25], slot_active:b[6],
          slot_installed:b[7], slot_released:b[8],
          dispatch_begin_calls:d[32], last_dispatch_pc:d[33],
          last_dispatch_result:d[34],
          last_dispatch_readonly_candidate:d[35],
          last_compile_pc:d[36], last_compile_source_length:d[37],
          last_compile_requested_limit:d[38],
          last_compile_bounded_limit:d[39],
          last_compile_result_u32:d[40], last_compile_decoded:d[41],
          last_compile_span_proven:d[42], compile_calls:d[43],
          readonly_dispatch_proofs:d[44], transient_dispatch_returns:d[45],
          adapter_mtrack_v1_enabled:adapterDiag()[10],
          adapter_mtrack_stage2_enabled:adapterDiag()[11],
        });
      } catch (error) {
        bootSamples.push({elapsed_ms:+(performance.now() - start).toFixed(3),
          sample_error:String(error?.message ?? error)});
      }
    };
    sampleBoot();
    const bootSampler = setInterval(sampleBoot, 5000);
    try {
      await waitFor(() => /^\/ # /m.test(serial), 120000);
    } finally {
      clearInterval(bootSampler);
      sampleBoot();
    }
    const bootMs = +(performance.now() - start).toFixed(3);
    const backend = readCounters(memory, ex.kwfex_abi10_backend_stats, 12);
    const dispatchConfig = readCounters(memory, ex.kwfex_abi10_dispatch_config, 3);
    assert.equal(backend[11], 1,
      `${tag} persistent dispatcher was not enabled for the paired MTrack arm`);
    if (guardOn)
      assert.equal(dispatchConfig[0] & 2, 2,
        'Stage-2 MTrack requires multiblock dispatch mode');
    assert.equal(dispatchConfig[2], guardOn ? 1 : 0,
      `${tag} Stage-2 dispatch attestation did not match its compiler arm`);
    if (guardOn) {
      const enable = ex.kwfex_abi10_mtrack_enable_opt_in_v1;
      assert.equal(typeof enable, 'function', 'missing MTrack opt-in export');
      assert.equal(Number(enable(1)), 1,
        'opt-in revalidation failed after startup enabled before first dispatch');
    }
    assert.equal(Number(cacheMtrackEnabled()), guardOn ? 1 : 0,
      `${tag} C1 MTrack v1 cache adapter state did not match the arm`);
    const adapterState = adapterDiag();
    assert.equal(adapterState[10], guardOn ? 1 : 0,
      `${tag} C1 adapter MTrack v1 state did not match the arm`);
    assert.equal(adapterState[11], guardOn ? 1 : 0,
      `${tag} C1 adapter Stage-2 state did not match the arm`);
    const ready = diag();
    assert.equal(ready[0], 6, 'MTrack diagnostics schema mismatch');
    assert.equal(ready[1], guardOn ? 1 : 0,
      `MTrack guard state did not match ${tag} arm after boot`);
    if (guardOn) assert.equal(ready[15], 0x0f,
      'guard-on VM did not complete all four readiness gates before guest workload');
    assert.equal(Number(watch(hotPc)), 1, `could not arm ${tag} exact-PC counters`);

    stage = guardOn ? 'guest_guard_on' : 'guest_guard_off';
    const outputStart = serial.length;
    const marker = new RegExp(`\\nKWFEX_MTRACK_GUEST_${tag}_(\\d+)\\n`);
    const hotReady = waitFor(() => serial.slice(outputStart).includes('MTRACK_GUEST_HOT_READY'), 45000);
    vm.write(`/mtrack-guard-on-linux; __rc=$?; printf 'KWFEX_MTRACK_GUEST_${tag}_%s\\n' "$__rc"\n`);
    await hotReady;
    const hot = diag();
    assert.equal(hot[1], guardOn ? 1 : 0,
      `${tag} MTrack changed state during the read-only hot loop`);
    assert(hot[16] > 0 && hot[10] > 0 && hot[11] > 0 && hot[14] > 0,
      `${tag} hot-loop per-PC counters empty: pc=0x${hot[9].toString(16)} ` +
      `snapshot_dispatch=${hot[16]} compile_dispatch=${hot[10]} ` +
      `compile=${hot[11]} outputs=${hot[12]} ` +
      `install_callbacks=${hot[13]} install_deliveries=${hot[14]}`);
    if (guardOn) assert(hot[3] > 0 && hot[17] > 0,
      'guard-on hot RWX page was not promoted before the first self-modifying write');
    if (guardOn) assert(hot[44] > 0,
      'guard-on read-only RX spans never passed the generation-checked batch path');
    else {
      assert.equal(hot[3], 0, 'default-off hot loop promoted a code page');
      assert.equal(hot[17], 0, 'default-off hot loop retained a guarded page');
    }
    const scalarPreStore = waitFor(() =>
      serial.slice(outputStart).includes('MTRACK_GUEST_STAGE scalar_pre_store'), 45000);
    vm.write('g\n');
    await scalarPreStore;
    const beforeScalarStore = diag();
    if (guardOn) assert(beforeScalarStore[17] > 0,
      `guard was lost before the same-page store: hot_guarded=${hot[17]} ` +
      `pre_store_guarded=${beforeScalarStore[17]} ` +
      `transient=${beforeScalarStore[18]} begin_no_guard=${beforeScalarStore[19]} ` +
      `asid_mismatch=${beforeScalarStore[20]}`);
    const scalarStored = waitFor(() =>
      serial.slice(outputStart).includes('MTRACK_GUEST_STAGE scalar_stored'), 45000);
    vm.write('w\n');
    await scalarStored;
    const afterScalarStore = diag();
    if (guardOn) {
      assert(afterScalarStore[4] > hot[4] && afterScalarStore[5] > hot[5],
        `same-page SMC store at 0x400123 missed begin/commit: ` +
        `hot_begin=${hot[4]} hot_commit=${hot[5]} ` +
        `post_begin=${afterScalarStore[4]} post_commit=${afterScalarStore[5]} ` +
        `promotions=${afterScalarStore[3]} retries=${afterScalarStore[7]} ` +
        `revoked=${afterScalarStore[8]} guarded=${afterScalarStore[17]} ` +
        `begin_no_guard=${afterScalarStore[19]} ` +
        `asid_mismatch=${afterScalarStore[20]} ` +
        `pre_begin=${beforeScalarStore[4]} pre_commit=${beforeScalarStore[5]} ` +
        `pre_rejects=${beforeScalarStore[6]} pre_retries=${beforeScalarStore[7]} ` +
        `pre_revoked=${beforeScalarStore[8]} post_rejects=${afterScalarStore[6]} ` +
        `post_transient=${afterScalarStore[18]} ` +
        `begin_path=${afterScalarStore[21]} ` +
        `tracker_reject_reason=${afterScalarStore[22]}`);
    }
    vm.write('s\n');
    await waitFor(() =>
      serial.slice(outputStart).includes('MTRACK_GUEST_STAGE read_uaccess_start'), 45000);
    const guestDone = waitFor(() => marker.exec(serial.slice(outputStart)), 45000);
    vm.write('x\n');
    const match = await guestDone;
    assert.equal(Number(match[1]), 0, `${tag} RWX/MM guest probe exited nonzero`);
    const guestOutput = serial.slice(outputStart).match(/MTRACK_GUEST_PASS[^\r\n]*/)?.[0];
    assert(guestOutput && guestOutput.includes('hot=1024'),
      `${tag} guest RWX/MM probe did not complete`);
    assert(guestOutput.includes('scalar=1') && guestOutput.includes('vector=1') &&
      guestOutput.includes('atomic=1') && guestOutput.includes('memop=1') &&
      guestOutput.includes('read=1') &&
      guestOutput.includes('process_vm=1') && guestOutput.includes('fork_cow=1') &&
      guestOutput.includes('mremap=1') && guestOutput.includes('mprotect=1') &&
      guestOutput.includes('munmap=1') && guestOutput.includes('shared_alias=1'),
      `${tag} guest probe missed a required write/MM case`);
    if (guardOn) assert(guestOutput.includes('cross=committed'),
      'guard-on cross-page store did not invalidate both PFNs before committing');
    else assert(guestOutput.includes('cross=committed'),
      'guard-off cross-page control store did not execute');

    const after = diag();
    assert.equal(after[1], guardOn ? 1 : 0);
    assert(after[16] > 0 && after[10] > 0 && after[11] > 0 && after[14] > 0,
      `${tag} exact-PC dispatch/compile/install proof counters were empty`);
    if (guardOn) {
      assert(after[3] > 0, 'no actual private RWX page promotion was recorded');
      assert(after[4] > 0 && after[5] > 0,
        `guard-on stores did not call begin_v1 and commit_v1: ` +
        `promotions=${after[3]} begins=${after[4]} commits=${after[5]} ` +
        `rejects=${after[6]} retries=${after[7]} grants_revoked=${after[8]}`);
      assert(after[8] > 0,
        'guard-on stale-grant revocation counter stayed zero');
    }
    const row = {
      arm:tag, mode0_persistent_dispatch:backend[11],
      dispatcher_mode:dispatchConfig[0],
      adapter_direct_chaining:dispatchConfig[1],
      stage2_dispatch_enabled:dispatchConfig[2],
      mtrack_cache_v1_enabled:Number(cacheMtrackEnabled()),
      adapter_mtrack_v1_enabled:adapterState[10],
      adapter_mtrack_stage2_enabled:adapterState[11],
      mtrack_guard_enabled:after[1], mtrack_pages_promoted:after[3],
      mtrack_write_begin_calls:after[4], mtrack_write_commit_calls:after[5],
      mtrack_write_rejects:after[6], mtrack_write_retries:after[7],
      mtrack_grants_revoked:after[8], watched_pc:after[9],
      after_scalar_store:{mtrack_pages_promoted:afterScalarStore[3],
        mtrack_write_begin_calls:afterScalarStore[4],
        mtrack_write_commit_calls:afterScalarStore[5],
        mtrack_write_rejects:afterScalarStore[6],
        mtrack_write_retries:afterScalarStore[7],
        mtrack_grants_revoked:afterScalarStore[8],
        guarded_pages:afterScalarStore[17],
        transient_transitions:afterScalarStore[18],
        begin_without_guard:afterScalarStore[19],
        begin_asid_mismatch:afterScalarStore[20],
        last_begin_path_reason:afterScalarStore[21],
        last_tracker_begin_reject_reason:afterScalarStore[22]},
      before_scalar_store:{guarded_pages:beforeScalarStore[17],
        transient_transitions:beforeScalarStore[18],
        begin_without_guard:beforeScalarStore[19],
        begin_asid_mismatch:beforeScalarStore[20],
        write_begin_calls:beforeScalarStore[4],
        write_commit_calls:beforeScalarStore[5],
        write_rejects:beforeScalarStore[6],
        write_retries:beforeScalarStore[7],
        grants_revoked:beforeScalarStore[8]},
      hot_loop:{mtrack_pages_promoted:hot[3], dispatch_entries:hot[16],
        compile_dispatch_entries:hot[10],
        compile_requests:hot[11], compile_outputs:hot[12],
        install_callbacks:hot[13], install_deliveries:hot[14],
        readonly_dispatch_proofs:hot[44],
        transient_dispatch_returns:hot[45]},
      per_pc:{dispatch_entries:after[16], compile_dispatch_entries:after[10],
        compile_requests:after[11],
        compile_outputs:after[12], install_callbacks:after[13],
        install_deliveries:after[14]},
      readiness_capability_mask:after[15], guest_output:guestOutput, boot_ms:bootMs,
      readonly_dispatch_proofs:after[44],
      transient_dispatch_returns:after[45],
    };
    console.log(JSON.stringify({stage:'mtrack_guard_arm_workload_pass', ...row}));

    stage = guardOn ? 'guard_on_shutdown' : 'guard_off_shutdown';
    const shutdownSnapshot = () => {
      const d = diag();
      const b = readCounters(memory, ex.kwfex_abi10_backend_stats, 32);
      return {
        elapsed_ms:+(performance.now() - shutdownStartedAt).toFixed(3),
        serial_bytes:serial.length,
        mtrack_pages_promoted:d[3], mtrack_write_begin_calls:d[4],
        mtrack_write_commit_calls:d[5], mtrack_write_rejects:d[6],
        mtrack_write_retries:d[7], mtrack_grants_revoked:d[8],
        watched_pc_dispatch_entries:d[16], watched_pc_compile_requests:d[11],
        guarded_pages:d[17], transient_transitions:d[18],
        dispatcher_entries:b[25], cache_misses:b[13], total_compiles:b[14],
        cache_installs:b[17], slot_active:b[6], slot_installed:b[7],
        slot_released:b[8], jit_busy:b[9], flush_all_pending:b[10],
        readonly_dispatch_proofs:d[44],
        transient_dispatch_returns:d[45],
      };
    };
    shutdownStartedAt = performance.now();
    shutdownStart = shutdownSnapshot();
    console.log(JSON.stringify({stage:'mtrack_shutdown_begin', arm:tag,
      snapshot:shutdownStart}));
    const shutdownSampler = setInterval(() => {
      try {
        const sample = shutdownSnapshot();
        shutdownSamples.push(sample);
        const counters = ['mtrack_write_begin_calls', 'mtrack_write_commit_calls',
          'mtrack_write_rejects', 'mtrack_write_retries', 'mtrack_grants_revoked',
          'watched_pc_dispatch_entries', 'watched_pc_compile_requests',
          'dispatcher_entries', 'cache_misses', 'total_compiles', 'cache_installs',
          'slot_active', 'slot_installed', 'slot_released', 'jit_busy',
          'flush_all_pending'];
        const delta = Object.fromEntries(counters.map(key =>
          [key, sample[key] - shutdownStart[key]]));
        console.log(JSON.stringify({stage:'mtrack_shutdown_sample', arm:tag,
          snapshot:sample, delta, serial_tail:serial.slice(-512)}));
      } catch (error) {
        shutdownSamples.push({sample_error:String(error?.message ?? error)});
      }
    }, 5000);
    let shutdownExit;
    try {
      vm.write("printf 'KWFEX_POWEROFF_REQUESTED\\n'\n");
      await waitFor(() => /\nKWFEX_POWEROFF_REQUESTED\n/.test(serial), 10000);
      vm.write("exec poweroff -f\n");
      shutdownExit = await waitFor(() => exit, 45000);
    } finally {
      clearInterval(shutdownSampler);
      try { shutdownSamples.push(shutdownSnapshot()); }
      catch (error) {
        shutdownSamples.push({sample_error:String(error?.message ?? error)});
      }
    }
    assert.equal(shutdownExit.code, 0, `${tag} VM did not power down cleanly`);
    assert(serial.includes('reboot: Power down'),
      `${tag} Linux kernel did not report its poweroff path`);
    await vm.close();
    if (guardCompiler && !guardCompilerClosed) {
      guardCompiler.close();
      guardCompilerClosed = true;
    }
    assert(vm.compilerClosedClean, `${tag} executor compiler did not close cleanly`);
    assert(vm.slotStats && vm.slotStats.active === 0 &&
      vm.slotStats.installed === vm.slotStats.released,
      `${tag} VM slot accounting was not balanced`);
    assert(!guardOn || guardCompilerClosed,
      'separate MTrack compiler Wasm instance was not closed');
    return {...row, shutdown:{start:shutdownStart, samples:shutdownSamples},
      exit:0, closed:true, poweredDown:true,
      active:vm.slotStats.active, installed:vm.slotStats.installed,
      released:vm.slotStats.released, executorCompilerClosed:vm.compilerClosedClean,
      codegenCompilerClosed:guardCompilerClosed};
  } catch (error) {
    let mtrackDiag = null;
    try { mtrackDiag = liveMtrackDiag?.() ?? null; } catch {}
    console.error(JSON.stringify({failure:'mtrack_guard_on_linux', arm:tag, stage,
      message:String(error?.message ?? error), exitCode:exit?.code ?? null,
      kernel32Sha256, kernel64Sha256, compilerSha256, guestProbeSha256,
      mtrackDiag,
      adapterDiagnostics:(() => {
        try { return adapterDiag(); } catch { return null; }
      })(),
      slotStats:vm?.slotStats ?? null,
      executorCompilerClosed:vm?.compilerClosedClean ?? false,
      codegenCompilerClosed:guardCompilerClosed,
      boot_elapsed_ms:runStartedAt ? +(performance.now() - runStartedAt).toFixed(3) : null,
      shutdown_elapsed_ms:shutdownStartedAt
        ? +(performance.now() - shutdownStartedAt).toFixed(3) : null,
      shutdown_start:shutdownStart, shutdown_samples:shutdownSamples,
      boot_watch_armed:bootWatchArmed,
      boot_samples:bootSamples,
      lastGuestFault:mtrackDiag ? {
        event:mtrackDiag.last_fault_event, stop:mtrackDiag.last_fault_stop,
        pc:mtrackDiag.last_fault_pc, address:mtrackDiag.last_fault_address,
        access:mtrackDiag.last_fault_access, present:mtrackDiag.last_fault_present,
        exception_vector:mtrackDiag.last_exception_vector,
        exception_signal:mtrackDiag.last_exception_signal,
        exception_code:mtrackDiag.last_exception_code,
      } : null,
      serialTail:serial.slice(-2048)}));
    if (vm) { try { await vm.close(); } catch {} }
    if (guardCompiler && !guardCompilerClosed) {
      try { guardCompiler.close(); guardCompilerClosed = true; } catch {}
    }
    throw error;
  }
}

const guardOff = await runArm(false);
const guardOn = await runArm(true);
assert.equal(guardOn.dispatcher_mode, guardOff.dispatcher_mode,
  'guard-on and guard-off dispatcher base modes differ');
assert(guardOff.hot_loop.dispatch_entries > 0 &&
  guardOn.hot_loop.dispatch_entries > 0,
  'actual watched-PC SnapshotDispatch entries were not observed in both arms');
for (const metric of ['compile_dispatch_entries', 'compile_requests',
                      'compile_outputs', 'install_callbacks',
                      'install_deliveries']) {
  assert(guardOff.hot_loop[metric] > 0,
    `guard-off watched-PC ${metric} counter was empty`);
  assert(guardOn.hot_loop[metric] <= 6 &&
    guardOn.hot_loop[metric] < guardOff.hot_loop[metric],
    `guard-on hot RWX ${metric} did not collapse: ` +
    `off=${guardOff.hot_loop[metric]} on=${guardOn.hot_loop[metric]}`);
}
console.log(JSON.stringify({stage:'mtrack_guard_on_linux_complete',
  c1WafexSha:'d2c05360341a5870d8f5a0872283f17c0e2bf824',
  kernel32Sha256, kernel64Sha256, compilerSha256, guestProbeSha256,
  compilerCodegenOption:'externalMMMTrackCodegen=true',
  compilerCodegenRequestBit:'0x02000000',
  compilerStage2Option:'externalMMMTrackStage2=true',
  compilerStage2RequestBit:'0x04000000',
  compilerStage2RuntimeAttestationBit:'0x40000000',
  startupAttestationBit:'0x80000000 in wafex.multiblock_enabled (C2 strips it before mode validation)',
  executorEnableExport:'kwfex_abi10_mtrack_enable_opt_in_v1(1), called by KWFEX before first x86 dispatch and revalidated by the runner',
  guardOff, guardOn,
  hot_loop_snapshot_dispatch_entries:{
    off:guardOff.hot_loop.dispatch_entries,
    on:guardOn.hot_loop.dispatch_entries,
  },
  hot_loop_compile_dispatch_reduction:
    guardOff.hot_loop.compile_dispatch_entries -
    guardOn.hot_loop.compile_dispatch_entries,
  hot_loop_compile_request_reduction:
    guardOff.hot_loop.compile_requests - guardOn.hot_loop.compile_requests,
  hot_loop_delivery_reduction:guardOff.hot_loop.install_deliveries -
    guardOn.hot_loop.install_deliveries,
  exit:0, closed:true, poweredDown:true}));
