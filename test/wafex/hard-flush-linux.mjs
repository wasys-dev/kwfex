// SPDX-License-Identifier: MIT
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {resolve} from 'node:path';
import {createKernel} from 'wasys/unkernel';

const root = process.argv[2];
assert(root);
const read = path => readFileSync(resolve(root, path));
const kernel64Bytes = read('bundle/result/kernel.wasm');
const kernel32Bytes = read('bundle/result/kernel32.wasm');
const artifactDigests = new Map(read('bundle/result/mtrack-artifact-sha256.txt')
  .toString('utf8').trim().split(/\r?\n/).map(line => {
    const match = /^([0-9a-f]{64})\s+(.+)$/.exec(line);
    assert(match, 'paired artifact digest row is malformed');
    return [match[2], match[1]];
  }));
const kernelSha256 = createHash('sha256').update(kernel64Bytes).digest('hex');
const kernel32Sha256 = createHash('sha256').update(kernel32Bytes).digest('hex');
assert.equal(artifactDigests.get('result/kernel.wasm'), kernelSha256);
assert.equal(artifactDigests.get('result/kernel32.wasm'), kernel32Sha256);
const kernel = await WebAssembly.compile(kernel32Bytes);
const compilerBytes = read('bundle/wafex-ci-external/compiler.wasm');
const compilerSha256 = createHash('sha256').update(compilerBytes).digest('hex');
assert.equal(artifactDigests.get('wafex-ci-external/compiler.wasm'), compilerSha256);
const compiler = await WebAssembly.compile(compilerBytes);
let instance, memory, vm, serial = '', pending, exit, stage = 'boot';
const decoder = new TextDecoder();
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
function counters(fn, n) {
  assert.equal(typeof fn, 'function');
  const ptr = Number(fn()) >>> 0;
  assert(ptr && !(ptr % 8) && ptr + n * 8 <= memory.buffer.byteLength);
  const values = Array.from(new BigUint64Array(memory.buffer, ptr, n), Number);
  assert(values.every(Number.isSafeInteger));
  return values;
}
function readKwriteProvenance() {
  const fn = instance.exports.kwfex_abi10_kwrite_provenance;
  assert.equal(typeof fn, 'function');
  const ptr = Number(fn()) >>> 0;
  assert(ptr && !(ptr % 8) && ptr + 4 * 8 <= memory.buffer.byteLength);
  const head = new BigUint64Array(memory.buffer, ptr, 4);
  const count = Number(head[1]), overflow = Number(head[2]);
  assert.equal(Number(head[0]), 1, 'wildcard KWRITE provenance schema mismatch');
  assert(count <= 512, 'wildcard KWRITE provenance buffer count is invalid');
  assert.equal(overflow, 0, 'wildcard KWRITE provenance buffer overflowed');
  const wordsPerEntry = 13;
  assert(ptr + (4 + count * wordsPerEntry) * 8 <= memory.buffer.byteLength);
  const words = new BigUint64Array(memory.buffer, ptr, 4 + count * wordsPerEntry);
  const reasons = {
    0:'unclassified', 1:'unrecorded_syscall', 2:'unhandled_syscall',
    3:'argument_validation', 4:'pfn_callback_missing', 5:'address_overflow',
    6:'length_too_large_or_unknown', 7:'unmapped_destination',
    8:'executable_pfn_overlap', 9:'redirected_return', 10:'shared_mm_safety',
    11:'pfn_table_overflow', 12:'unknown_ioctl_request', 13:'unknown_command',
    14:'rebind_guard', 15:'rebindable_wildcard', 16:'exit_cleartid_guard',
    17:'execve_replaced_mm'
  };
  const invKinds = {5:'KERNEL_WRITE', 8:'KERNEL_WRITE_REBINDABLE'};
  const events = [];
  for (let i = 0; i < count; ++i) {
    const off = 4 + i * wordsPerEntry;
    const v = Array.from(words.slice(off, off + wordsPerEntry));
    const [seq, asId, coarseCodeGen, nr, arg0, arg1, arg2, arg3, arg4,
      reasonCode, invKind, evictedEntriesDelta, supersededBySeq] = v;
    events.push({seq:Number(seq), asid:Number(asId),
      coarse_code_gen:Number(coarseCodeGen),
      syscall_nr:nr === (1n << 64n) - 1n ? null : Number(nr),
      arg0:arg0.toString(), arg1:arg1.toString(), arg2:arg2.toString(),
      arg3:arg3.toString(), arg4:arg4.toString(),
      reason_code:Number(reasonCode), reason:reasons[Number(reasonCode)] ?? `unknown_${reasonCode}`,
      invalidation:invKinds[Number(invKind)] ?? `kind_${invKind}`,
      evicted_entries_delta:Number(evictedEntriesDelta),
      superseded_by_seq:supersededBySeq ? Number(supersededBySeq) : null});
  }
  return {count, overflow, events};
}
function sample() {
  const ex = instance.exports;
  const hard = counters(ex.kwfex_abi10_hard_flush_diag, 555);
  const poll = counters(ex.kwfex_abi10_hard_poll_diag, 7);
  assert.equal(hard[0], 3);
  assert.equal(poll[0], 1);
  const flush = counters(ex.kwfex_abi10_flush_diag, 32);
  const rebindRejects = counters(ex.kwfex_abi10_rebind_reject_diag, 4);
  const backend = counters(ex.kwfex_abi10_backend_stats, 32);
  const redirect = counters(ex.kwfex_abi10_flush_nr_diag, 51);
  const signal14 = counters(ex.kwfex_abi10_signal14_stats, 5);
  const reasons = counters(ex.kwfex_abi10_inv_reason_counts, 10);
  const provenance = readKwriteProvenance();
  assert.equal(signal14[0], 1);
  const signal = [];
  for (let i = 0; i < 16; i += 2) {
    if (redirect[i + 1]) signal.push([redirect[i], redirect[i + 1]]);
  }
  return {hard, poll, signal14, reasons, rebindRejects, provenance,
    rebindHashMismatches:flush[30], rebindPermModeRejects:flush[31],
    evicted:flush[0], invalidated:flush[4],
    rebind:flush[6], installs:backend[17], jit:vm.executionStats.calls,
    redirects:flush[16], signal};
}
function ioctlAudit(hard) {
  const requests = [];
  for (let i = 0; i < 8; ++i) {
    const slot = 538 + 2 * i;
    if (hard[slot + 1]) requests.push([hard[slot], hard[slot + 1]]);
  }
  return {requests, overflow:hard[554]};
}
function diff(a, b) {
  const d = b.hard.map((n, i) => i ? n - a.hard[i] : n);
  const p = b.poll.map((n, i) => i ? n - a.poll[i] : n);
  const s = b.signal14.map((n, i) => i < 2 ? n : n - a.signal14[i]);
  const r = b.reasons.map((n, i) => n - a.reasons[i]);
  const rr = b.rebindRejects.map((n, i) => n - a.rebindRejects[i]);
  assert(d.every(n => n >= 0) && p.every(n => n >= 0));
  assert(r.every(n => n >= 0));
  assert(rr.every(n => n >= 0));
  assert.equal(b.provenance.overflow, a.provenance.overflow,
    'wildcard KWRITE provenance buffer overflowed');
  assert(b.provenance.count >= a.provenance.count,
    'wildcard KWRITE provenance counter moved backwards');
  assert.equal(d[1], d[2] + d[3]);
  const sources = {hostReset:d[4], tlb:d[5], syscallReturn:d[6],
    syscallEntry:d[7], rebindFallback:d[8]};
  const other = d[1] - Object.values(sources).reduce((x, y) => x + y, 0);
  assert(other >= 0);
  const syscallNrs = [];
  for (let nr = 0; nr < 512; ++nr) if (d[19 + nr]) syscallNrs.push([nr, d[19 + nr]]);
  assert.equal(d[6], d[531] + syscallNrs.reduce((x, [, n]) => x + n, 0));
  assert.equal(p[4], p[5] + p[6]);
  assert(s.slice(2).every(n => n >= 0));
  assert.equal(s[2], s[3] + s[4]);
  const signalNrs = b.signal.map(([nr, n]) =>
    [nr, n - (a.signal.find(([old]) => old === nr)?.[1] ?? 0)]).filter(([, n]) => n);
  assert(signalNrs.every(([, n]) => n >= 0));
  const ioctlRequests = [];
  for (let i = 0; i < 8; ++i) {
    const slot = 538 + 2 * i;
    const oldCount = a.hard[slot + 1], newCount = b.hard[slot + 1];
    if (oldCount && newCount) assert.equal(b.hard[slot], a.hard[slot]);
    if (newCount > oldCount) ioctlRequests.push([b.hard[slot], newCount - oldCount]);
  }
  return {hardEvents:d[1], flushAllEvents:d[2], kernelWriteEvents:d[3],
    sources:{...sources, other}, tlbReasons:d.slice(9, 19), syscallNrs,
    syscallOther:d[531], rangeFailures:d.slice(532, 538),
    poll:{slow:p[1], coarseChanges:p[2], overflow:p[3], hardReturned:p[4],
      hardOnChangedEpoch:p[5], hardOnSameEpoch:p[6]},
    flushAllEvictions:b.evicted-a.evicted, invalidations:b.invalidated-a.invalidated,
    rebindRejectReasons:{coarseGenerationEvictedEntries:rr[0],
      pfnUnavailable:rr[1], writableOrPermission:rr[2], otherLookupMisses:rr[3]},
    wafexRebindHashMismatches:b.rebindHashMismatches-a.rebindHashMismatches,
    wafexRebindPermModeRejects:b.rebindPermModeRejects-a.rebindPermModeRejects,
    pfnRebindHits:b.rebind-a.rebind, installs:b.installs-a.installs, jitCalls:b.jit-a.jit,
    signalRedirects:b.redirects-a.redirects, signalOtherNrs:signalNrs,
    signal14:{enabled:s[1], attempts:s[2], validated:s[3], fallback:s[4]},
    ioctlRequests, ioctlRequestOverflow:b.hard[554]-a.hard[554],
    wildcardKWriteProvenance:b.provenance.events.slice(a.provenance.count,
      b.provenance.count),
    invalidationReasons:{pureUnbindPgd:r[0], vforkSharedMm:r[1], wait4:r[2],
      kwriteRange:r[3], kwriteWildcard:r[4], rangeUpgrade:r[5],
      unsafePendingWrite:r[6], unknownFull:r[7], execHardFallback:r[8],
      scopedTlbMm:r[9]}};
}
function readForkExecTrace() {
  const traceControl = instance.exports.kwfex_abi10_fork_exec_trace_control;
  assert.equal(typeof traceControl, 'function');
  const ptr = Number(traceControl(0)) >>> 0;
  const head = new BigUint64Array(memory.buffer, ptr, 4);
  const count = Number(head[1]), overflow = Number(head[2]);
  assert(count <= 8192 && overflow === 0, 'fork/exec diagnostic trace overflowed');
  const words = new BigUint64Array(memory.buffer, ptr, 4 + count * 10);
  const traceKinds = {1:'invalidation', 2:'syscallEntry', 3:'syscallReturn', 4:'execPfn'};
  const invKinds = {1:'AS_SWITCH', 2:'FLUSH_ALL', 3:'FLUSH_RANGE',
    4:'WRITABLE_ALIAS', 5:'KERNEL_WRITE', 6:'OVERFLOW',
    7:'UNBIND_ALL_MAPPINGS', 8:'KERNEL_WRITE_REBINDABLE'};
  const records = [];
  for (let i = 0; i < count; ++i) {
    const off = 4 + i * 10;
    const v = Array.from(words.slice(off, off + 10));
    const [seq, asId, pgd, coarseCodeGen, kind, detail, vaStart, vaEnd, physPfn, aux] = v;
    const kindNum = Number(kind), detailNum = Number(detail);
    const record = {seq:Number(seq), asId:Number(asId), pgd:pgd.toString(),
      coarseCodeGen:Number(coarseCodeGen),
      kind:traceKinds[kindNum] ?? `unknown_${kindNum}`,
      detail:kindNum === 1 ? (invKinds[detailNum] ?? `inv_${detailNum}`) : detailNum,
      vaStart:vaStart.toString(), vaEnd:vaEnd.toString(),
      physPfn:physPfn.toString(), aux:aux.toString()};
    if (kindNum === 1 && detailNum === 5)
      record.physicalRange = {start:vaStart.toString(), end:vaEnd.toString()};
    if (kindNum === 2) {
      if (detailNum === 56 || detailNum === 57) record.syscallArgs = {flagsOrArg0:aux.toString()};
      else if (detailNum === 59) record.syscallArgs = {
        filenamePtr:aux.toString(), argvPtr:vaStart.toString(), envpPtr:vaEnd.toString()};
      else if (detailNum === 322) record.syscallArgs = {
        dirfd:aux.toString(), pathPtr:vaStart.toString(),
        argvPtr:vaEnd.toString(), envpPtr:physPfn.toString()};
    }
    records.push(record);
  }
  const invalidations = records.filter(r => r.kind === 'invalidation');
  const writes = invalidations.filter(r => r.detail === 'KERNEL_WRITE');
  const text = records.filter(r => r.kind === 'execPfn' && r.detail === 0);
  const byPfn = new Map();
  for (const r of text) {
    const entry = byPfn.get(r.physPfn) ?? {pfn:r.physPfn, asIds:new Set(), coarse:new Set()};
    entry.asIds.add(r.asId);
    entry.coarse.add(r.coarseCodeGen);
    byPfn.set(r.physPfn, entry);
  }
  const repeats = [...byPfn.values()].filter(x => x.asIds.size > 1)
    .map(x => ({pfn:x.pfn, asIds:[...x.asIds], coarseCodeGens:[...x.coarse]}));
  const exactWriteTouches = repeats.filter(candidate => writes.some(w => {
    if (w.physPfn === '0') return false;
    const startPfn = BigInt(w.vaStart) / 4096n;
    const endPfn = (BigInt(w.vaEnd) + 4095n) / 4096n;
    const pfn = BigInt(candidate.pfn);
    return pfn >= startPfn && pfn < endPfn;
  }));
  const textPfnStatus = [...byPfn.values()].map(x => {
    const exactWriteRanges = writes.filter(w => {
      if (w.physPfn === '0') return false;
      const startPfn = BigInt(w.vaStart) / 4096n;
      const endPfn = (BigInt(w.vaEnd) + 4095n) / 4096n;
      const pfn = BigInt(x.pfn);
      return pfn >= startPfn && pfn < endPfn;
    });
    return {pfn:x.pfn, asIds:[...x.asIds], coarseCodeGens:[...x.coarse],
      exactKWriteOverlap:exactWriteRanges.length > 0,
      exactKWriteRanges:exactWriteRanges.map(w => ({start:w.vaStart, end:w.vaEnd})),
      wildcardCoverageUnknown:writes.some(w => w.physPfn === '0')};
  });
  const coarseCodeGenSequence = [];
  for (const r of records) {
    if (coarseCodeGenSequence.at(-1) !== r.coarseCodeGen)
      coarseCodeGenSequence.push(r.coarseCodeGen);
  }
  return {count, overflow, records,
    syscallEntries:records.filter(r => r.kind === 'syscallEntry'),
    syscallReturns:records.filter(r => r.kind === 'syscallReturn'),
    unbindAllMappings:invalidations.filter(r => r.detail === 'UNBIND_ALL_MAPPINGS').length,
    fullTlbFlushes:invalidations.filter(r => r.detail === 'FLUSH_ALL').length,
    kwriteRangeEvents:writes.filter(r => r.physPfn !== '0'),
    kwriteWildcardEvents:writes.filter(r => r.physPfn === '0').length,
    readOnlyExecutedPfns:text.length,
    readOnlyExecutedPfnStatus:textPfnStatus,
    coarseCodeGenSequence,
    coarseCodeGenChanges:coarseCodeGenSequence.length - 1,
    repeatedReadOnlyPfnsAcrossAsids:repeats,
    repeatedReadOnlyPfnsWithExactWriteOverlap:exactWriteTouches};
}
try {
  const start = performance.now();
  vm = await createKernel({distro:resolve(root, 'test.ext4'),
    initrd:read('assets/initramfs-alpine-rc.cpio'), memoryMiB:512, cpus:1,
    net:false, vsock:false, jit:true, cmdline:'console=hvc0 rdinit=/init',
    wafexRuntime:{kernel, compiler, mode:'jit'},
    extraImports(imports, k) { instance = k; memory = imports.env.memory; },
    log() {},
    onOutput(data) {
      serial += (typeof data === 'string' ? data : decoder.decode(data, {stream:true})).replaceAll('\r', '');
      if (serial.length > 2 * 1024 * 1024) throw Error('output_limit');
      wake();
    }});
  vm.exited.then(r => { exit = {code:r?.code}; wake(); }, () => { exit = {code:null}; wake(); });
  await waitFor(() => /^\/ # /m.test(serial), 90000);
  const bootMs = +(performance.now() - start).toFixed(3);
  stage = 'setup';
  const setup = String.raw`__hard_work() {
  __hi=0
  while [ "$__hi" -lt 8 ]; do
    __hv=$(printf '%s\n' 'cedar 009' 'birch 004' 'cedar 009' 'oak 007' 'birch 004' |
      LC_ALL=C /bin/busybox sort | LC_ALL=C /bin/busybox uniq |
      LC_ALL=C /bin/busybox awk '{printf "%s:%s;", $1, $2}')
    __hr=$?
    [ "$__hr" -eq 0 ] && [ "$__hv" = 'birch:004;cedar:009;oak:007;' ] || return 1
    __hi=$((__hi+1))
  done
}
printf 'HARD_FLUSH_%s\n' READY`;
  let ready = waitFor(() => serial.includes('\nHARD_FLUSH_READY\n'), 10000);
  vm.write(setup + '\n');
  await ready;
  const rows = [];
  async function runRow(round, policy, measured) {
    stage = 'round_' + round + '_' + policy;
    assert.equal(instance.exports.kwfex_abi10_signal14_set(policy === 'on' ? 1 : 0), 1);
    const before = sample(), offset = serial.length;
    assert.equal(before.signal14[1], policy === 'on' ? 1 : 0);
    const end = new RegExp('\\nHARD_FLUSH_DONE_' + round + '_' + policy + '_(\\d+)\\n');
    ready = waitFor(() => end.exec(serial.slice(offset)), 45000);
    const start = performance.now();
    vm.write('__hard_work; __hr=$?; printf \'HARD_FLUSH_DONE_%s_%s_%s\\n\' ' +
      round + ' ' + policy + ' "$__hr"\n');
    const match = await ready;
    const elapsedMs = +(performance.now() - start).toFixed(3);
    assert.equal(Number(match[1]), 0);
    const after = sample();
    if (measured) {
      const row = {round, policy, elapsedMs, correct:true, ...diff(before, after)};
      rows.push(row);
      console.log(JSON.stringify({stage:'ab_row', row}));
    }
  }
  await runRow('warmup', 'off', false);
  for (let round = 0; round < 5; ++round) {
    for (const policy of round % 2 ? ['off', 'on'] : ['on', 'off'])
      await runRow(round, policy, true);
  }
  assert.equal(rows.filter(r => r.policy === 'on').length, 5);
  assert.equal(rows.filter(r => r.policy === 'off').length, 5);
  const ioctlRequests = ioctlAudit(sample().hard);
  assert.equal(ioctlRequests.overflow, 0, 'ioctl request audit table overflowed');
  assert(rows.some(r => r.policy === 'on' && r.signal14.validated > 0), 'no validated signal return');
  assert(rows.filter(r => r.policy === 'off').every(r => r.signal14.attempts === 0));
  assert.equal(instance.exports.kwfex_abi10_signal14_set(1), 1,
    'could not enable targeted invalidation for the fork/exec probe');
  const wildcardProvenance5v5 = rows.flatMap(row =>
    row.wildcardKWriteProvenance.map(event => ({round:row.round,
      policy:row.policy, ...event})));
  console.log(JSON.stringify({stage:'ab_complete', compilerSha256, rows,
    ioctlRequests, wildcardProvenance5v5}));

  // Force a fork-child exec of the same x86-64 ET_DYN BusyBox image. The
  // bounded trace records syscall/ASID events, executable PFNs, and reported
  // physical KWRITE spans without changing the invalidation policy.
  const traceControl = instance.exports.kwfex_abi10_fork_exec_trace_control;
  assert.equal(typeof traceControl, 'function');
  assert(Number(traceControl(1)) > 0);
  const probeBefore = sample(), probeOffset = serial.length;
  stage = 'fork_exec_probe';
  const probeReady = waitFor(() => /\nKWFEX_FORK_EXEC_(\d+)\n/.exec(serial.slice(probeOffset)), 15000);
  vm.write(String.raw`__fork_exec_same_pie() {
  set -- $(/bin/busybox od -An -tu2 -j16 -N2 /bin/busybox) || return 1
  [ "$1" = 3 ] || return 2
  /bin/busybox sh -c '/bin/busybox true; :'
}
__fork_exec_same_pie; __hr=$?; printf 'KWFEX_FORK_EXEC_%s\n' "$__hr"
`);
  const probeMatch = await probeReady;
  const probeAfter = sample();
  const forkExecDelta = diff(probeBefore, probeAfter);
  const forkExecTrace = readForkExecTrace();
  forkExecTrace.targetedInvalidation = 'on';
  const forkEntries = forkExecTrace.syscallEntries.filter(r =>
    r.detail === 57 || (r.detail === 56 && (BigInt(r.aux) & 0x100n) === 0n));
  const execEntries = forkExecTrace.syscallEntries.filter(r => r.detail === 59 || r.detail === 322);
  forkExecTrace.probeExit = Number(probeMatch[1]);
  forkExecTrace.forkEntryCount = forkEntries.length;
  forkExecTrace.execEntryCount = execEntries.length;
  forkExecTrace.execHardFallback = forkExecDelta.invalidationReasons.execHardFallback;
  forkExecTrace.pollCoarseChanges = forkExecDelta.poll.coarseChanges;
  forkExecTrace.pfnRebindHits = forkExecDelta.pfnRebindHits;
  forkExecTrace.rebindRejectReasons = forkExecDelta.rebindRejectReasons;
  forkExecTrace.wafexRebindHashMismatches =
    forkExecDelta.wafexRebindHashMismatches;
  forkExecTrace.wafexRebindPermModeRejects =
    forkExecDelta.wafexRebindPermModeRejects;
  forkExecTrace.wildcardKWriteProvenance =
    forkExecDelta.wildcardKWriteProvenance;
  forkExecTrace.tcsetsWildcardEvents =
    forkExecTrace.wildcardKWriteProvenance.filter(e =>
      e.syscall_nr === 16 && Number(e.arg1) === 0x5402).length;
  assert.equal(forkExecTrace.tcsetsWildcardEvents, 0,
    'targeted fork/exec probe retained a TCSETS wildcard');
  assert.equal(forkExecTrace.wildcardKWriteProvenance.filter(e =>
    e.invalidation === 'KERNEL_WRITE').length,
    forkExecTrace.kwriteWildcardEvents,
    'fork/exec trace and provenance log disagree on hard wildcard KWRITEs');
  console.log(JSON.stringify({stage:'fork_exec_trace', forkExecTrace}));
  assert.equal(Number(probeMatch[1]), 0, 'BusyBox must be ET_DYN and fork/exec must succeed');
  assert(forkEntries.length > 0, 'no separate-mm fork syscall observed');
  assert(execEntries.length > 0, 'no execve/execveat entry observed');
  assert(forkExecTrace.readOnlyExecutedPfns > 0, 'no read-only executable PFNs observed');
  assert(forkExecTrace.repeatedReadOnlyPfnsAcrossAsids.length > 0,
    'same PIE PFNs were not observed in more than one ASID');
  forkExecTrace.coarseEvictionsByWildcard =
    forkExecTrace.wildcardKWriteProvenance.filter(e => e.evicted_entries_delta > 0)
      .map(e => ({seq:e.seq, syscall_nr:e.syscall_nr, reason:e.reason,
        evicted_entries_delta:e.evicted_entries_delta}));

  assert.equal(instance.exports.kwfex_abi10_signal14_set(0), 1,
    'could not restore targeted invalidation after the fork/exec probe');
  stage = 'shutdown';
  vm.write('sync; poweroff -f\n');
  assert.equal((await waitFor(() => exit, 45000)).code, 0);
  await vm.close();
  assert(vm.compilerClosedClean);
  assert(vm.slotStats && vm.slotStats.active === 0 && vm.slotStats.installed === vm.slotStats.released);
  console.log(JSON.stringify({bootMs, kernelSha256, kernel32Sha256,
    compilerSha256, rows, ioctlRequests,
    wildcardProvenance5v5, forkExecTrace, exit:0, closed:true}));
} catch (error) {
  const category = error?.code === 'ERR_ASSERTION' ? 'assertion' :
    error instanceof WebAssembly.RuntimeError ? 'wasm_trap' :
    error?.message === 'timeout' ? 'timeout' : error?.message === 'early_exit' ? 'early_exit' : 'runtime_error';
  console.error(JSON.stringify({failure:'hard_flush_linux', stage, category,
    message:String(error?.message ?? error), exitCode:exit?.code ?? null,
    kernelSha256, kernel32Sha256, compilerSha256, serialTail:serial.slice(-2048)}));
  if (vm) { try { await vm.close(); } catch {} }
  process.exitCode = 1;
}
