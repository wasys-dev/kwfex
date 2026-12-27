// SPDX-License-Identifier: MIT
// TRUE PAIRED same-script / same-image / same-createKernel()-timing-boundary
// Track A vs Track B same-boundary benchmark.
//
// For each kernel width (32/64) and each workload, boots alternate
//   Track A (x86-exp@81da182 vmlinux32.wasm | vmlinux)
//   Track B (abi10-v1.9.1 kernel32.wasm | kernel.wasm, Mode 0 ON)
// 3 times. The timing boundary is createKernel() entry to vm.exited, before
// Track B backend shutdown/stat reads. Same script, same initramfs/Alpine ext4
// (read-only), same gates:
//   - raw serial: no CPU_FAIL; CHILD_STATUS=0000 (bb/mm) or ALPINE_RC_PASS
//     (alpine) — checked BEFORE stdout normalization;
//   - bit-exact stdoutSha256 across A and B and the live host BusyBox oracle
//     (BusyBox applets);
//   - Track B only: shutdownRc === 0, slotActive === 0, installed === released
//     (fail-closed; Track A kernels have no such exports and are not required
//     to);
//   - Power down, bugCount === 0.
// Untruncated raw serials are archived as plain .log files under
// handoffs/evidence/track-ab-paired-serials/ with SHA-256s in the report.
//
// Usage: node track-ab-paired-same-boundary-bench.mjs
//   --widths 32,64 --workloads bb_ash,... [--out FILE]
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {existsSync, mkdirSync, readFileSync, rmSync, writeFileSync} from 'node:fs';
import path, {join} from 'node:path';
import {pathToFileURL} from 'node:url';

const HERE = new URL('.', import.meta.url).pathname;
const R = process.env.KWFEX_WAFEX_ROOT ?? path.resolve(HERE, '../../../../..');
const KW_ROOT = `${R}/worktrees/x86-exp/unkernel`;
const STAGED_A = `${R}/runtime/track-a-x86-exp/staged`;
const EXPECTED_CODECACHE_SHA = {
  'track-b-abi10-v1.9.1': '0df9958a461b97d568bc30c7c541f91d112cff4cc2350372f9eb24dd35947073',
  'track-b-abi10-v1.9.6': '595c0f9bfedf90d5833bb90ab01d7d15041c19ab34df944652a7e5f61d3f4d6e',
};
const shaText = t => createHash('sha256').update(t).digest('hex');
const shaFile = p => shaText(readFileSync(p));

function archiveMemberBytes(file, wanted) {
  const archive = readFileSync(file);
  assert.equal(archive.subarray(0, 8).toString('ascii'), '!<arch>\n', `${file} is not a regular ar archive`);
  let longNames = null;
  for (let pos = 8; pos + 60 <= archive.length;) {
    const header = archive.subarray(pos, pos + 60);
    assert.equal(header.subarray(58, 60).toString('ascii'), '`\n', `bad ar header at ${pos}`);
    const rawName = header.subarray(0, 16).toString('ascii').trim();
    const size = Number(header.subarray(48, 58).toString('ascii').trim());
    assert(Number.isSafeInteger(size) && size >= 0, `bad ar member size for ${rawName}`);
    const dataStart = pos + 60, dataEnd = dataStart + size;
    assert(dataEnd <= archive.length, `truncated ar member ${rawName}`);
    if (rawName === '//') longNames = archive.subarray(dataStart, dataEnd);
    let name = rawName;
    if (/^\/\d+$/.test(rawName) && longNames) {
      const off = Number(rawName.slice(1));
      const end = longNames.indexOf('/\n', off);
      name = longNames.subarray(off, end >= 0 ? end : longNames.length).toString('ascii');
    } else if (rawName.startsWith('#1/')) {
      const nameLength = Number(rawName.slice(3));
      name = archive.subarray(dataStart, dataStart + nameLength).toString('ascii');
      if (name === wanted) return Buffer.from(archive.subarray(dataStart + nameLength, dataEnd));
    } else {
      name = rawName.replace(/\/$/, '');
    }
    if (name === wanted) return Buffer.from(archive.subarray(dataStart, dataEnd));
    pos = dataEnd + (size & 1);
  }
  throw new Error(`archive member not found: ${wanted} in ${file}`);
}

function parseArgs(argv) {
  const o = {
    out: join(HERE, 'track-ab-paired-same-boundary-bench.json'),
    trackBDir: `${R}/runtime/track-b-abi10-v1.9.1`,
    wafexPkg: `${R}/runtime/wafex-v1.9.6-external`,
    wafexPkgExplicit: false,
    slotHost: `${R}/worktrees/c2/kwfex/backends/wafex/wasm/slot_host.mjs`,
    serialDir: join(HERE, 'track-ab-paired-serials'),
    runs: 3, widths: '32,64',
    workloads: 'bb_ash,bb_gzip,bb_sort,bb_sha256sum,bb_fswalk,alpine_selftest',
    prebuiltBb: false,
    selfTest: false,
  };
  for (let i = 0; i < argv.length; ++i) {
    const a = argv[i];
    const next = () => argv[++i];
    if (a === '--out') o.out = next();
    else if (a === '--track-b-dir') {
      o.trackBDir = next().replace(/\/$/, '');
      // auto-detect the wafex package from the Track B bundle name
      const m = path.basename(o.trackBDir).match(/v([0-9.]+)$/);
      if (m && o.wafexPkg.startsWith(`${R}/runtime/`)) {
        // v1.9.1's host compiler predates mem32Table32. Its Track B kernel
        // can still be paired at true width32 by using the ABI-compatible
        // v1.9.6 host compiler, which emits and verifies mem32 JIT blocks.
        const compilerVersion = m[1] === '1.9.1' ? '1.9.6' : m[1];
        o.wafexPkg = `${R}/runtime/wafex-v${compilerVersion}-external`;
      }
    }
    else if (a === '--wafex-pkg') { o.wafexPkg = next(); o.wafexPkgExplicit = true; }
    else if (a === '--slot-host') o.slotHost = next();
    else if (a === '--serial-dir') o.serialDir = next();
    else if (a === '--runs') o.runs = Number(next());
    else if (a === '--widths') o.widths = next();
    else if (a === '--workloads') o.workloads = next();
    else if (a === '--prebuilt-bb') o.prebuiltBb = true;
    else if (a === '--self-test') o.selfTest = true;
    else throw new Error(`unknown argument: ${a}`);
  }
  return o;
}

// Pure verdict (fail-closed; shared by runs and by --self-test negatives).
export function judgeBoot(run) {
  if (run.cpuFail) return 'FAIL (CPU_FAIL present)';
  if (run.successMarker === 'CHILD_STATUS') {
    if (!run.childStatus) return 'FAIL (missing CHILD_STATUS)';
    if (run.childStatus !== '0000') return `FAIL (CHILD_STATUS ${run.childStatus} != 0000)`;
  } else if (run.successMarker === 'ALPINE_RC_PASS') {
    if (!run.rawAlpineRcPass) return 'FAIL (missing ALPINE_RC_PASS)';
  }
  if (!run.markersOk) return 'FAIL (missing workload markers)';
  if (run.stdoutSha256 !== run.expectedStdoutSha256) return 'FAIL (stdout sha mismatch)';
  if (run.trackB) {
    if (run.shutdownRc !== 0) return `FAIL (shutdownRc ${JSON.stringify(run.shutdownRc)} != 0)`;
    if (run.slotActive !== 0) return `FAIL (slotActive ${run.slotActive} != 0)`;
    if (run.slotInstalled !== run.slotReleased) return 'FAIL (slotInstalled != slotReleased)';
    if (run.cacheHits === 0) return 'FAIL (Mode 0 ON run must have cacheHits > 0)';
  }
  if (!run.powerDown) return 'FAIL (missing Power down)';
  if (run.bugCount !== 0) return `FAIL (${run.bugCount} BUG lines)`;
  if (run.exitReason !== 'halt') return `FAIL (exit ${run.exitReason})`;
  return 'PASS';
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  assert.match(process.version, /^v25\./, `Node 25 required, got ${process.version}`);
  assert(Number.isInteger(opts.runs) && opts.runs >= 1);

  // Shared helpers from the formal Track B runner.
  const formal = await import(pathToFileURL(path.join(HERE, 'run-track-b-formal-ab.mjs')))
    .catch(async e => { throw e; });
  const {buildBbInitrds, extractGuestStdout, makeBooter, selfTestWidthGates} = formal;
  if (opts.selfTest) {
    await runSelfTest(opts, selfTestWidthGates);
    return;
  }

  // codecache provenance (Track B archive).
  // Fail-closed manifest verification of the Track B bundle.
  const manifestText = readFileSync(`${opts.trackBDir}/manifest.json`, 'utf8');
  const tbManifest = JSON.parse(manifestText);
  const REQUIRED_ARTIFACTS = ['kernel.wasm', 'kernel32.wasm', 'libkwemu_hybrid.a'];
  const notStaged = [];
  for (const [f, entry] of Object.entries(tbManifest.artifacts ?? {})) {
    const want = typeof entry === 'string' ? entry : entry.sha256;
    const rel = typeof entry === 'string' ? f : (entry.path ?? f);
    const full = join(opts.trackBDir, rel);
    if (!existsSync(full)) {
      if (REQUIRED_ARTIFACTS.includes(rel)) throw new Error(`Track B artifact missing: ${rel}`);
      notStaged.push(rel);
      continue;
    }
    const got = shaFile(full);
    if (got !== want) throw new Error(`Track B artifact sha mismatch: ${rel} got=${got} want=${want}`);
  }
  if (notStaged.length)
    console.log(`manifest artifacts not staged in this bundle dir: ${notStaged.join(', ')} (recorded honestly)`);
  if (!opts.wafexPkg || !existsSync(opts.wafexPkg))
    throw new Error(`wafex pkg missing: ${opts.wafexPkg}`);

  const codecacheObjSha256 = shaText(archiveMemberBytes(
    join(opts.trackBDir, 'libkwemu_hybrid.a'), 'codecache.o'));
  const expectedCodecache = EXPECTED_CODECACHE_SHA[path.basename(opts.trackBDir)];
  if (expectedCodecache)
    assert.equal(codecacheObjSha256, expectedCodecache, 'Track B codecache.o provenance mismatch');

  // Workloads: same initrds for both tracks.
  const buildDir = '/tmp/kwfex-wafex-paired-bench/bb';
  if (!opts.prebuiltBb) {
    rmSync(buildDir, {recursive: true, force: true});
    mkdirSync(buildDir, {recursive: true});
  }
  const bb = buildBbInitrds(buildDir, {prebuilt: opts.prebuiltBb});
  const rcExt4 = `${R}/runtime/rc-alpine-x86_64/alpine-x86_64.ext4`;
  const rcInitrd = `${R}/runtime/rc-alpine-x86_64/initramfs-alpine-rc.cpio`;
  const names = opts.workloads.split(',').map(s => s.trim()).filter(Boolean);
  const specs = {};
  for (const name of names) {
    if (name.startsWith('bb_')) {
      specs[name] = {...bb[name], native: bb[name].native(),
                     successMarker: 'CHILD_STATUS', distro: null};
    } else if (name === 'alpine_selftest') {
      specs[name] = {name, initrd: rcInitrd, distro: rcExt4,
                     cmdline: 'console=hvc0 rdinit=/init kw.rc_selftest=1',
                     successMarker: 'ALPINE_RC_PASS',
                     expectSubstr: ['ALPINE_RC_PASS', 'ALPINE_EXT_ELF_OK'],
                     native: null};
    } else throw new Error(`unknown workload ${name}`);
  }
  const rcDirSha = {ext4: shaFile(rcExt4), initrd: shaFile(rcInitrd)};

  const widthMap = {
    '32': {A: `${STAGED_A}/vmlinux32.wasm`, B: `${opts.trackBDir}/kernel32.wasm`},
    '64': {A: `${STAGED_A}/vmlinux`, B: `${opts.trackBDir}/kernel.wasm`},
  };
  const widths = opts.widths.split(',').map(s => s.trim()).filter(Boolean);
  for (const track of ['A', 'B']) {
    const sha32 = shaFile(widthMap['32'][track]);
    const sha64 = shaFile(widthMap['64'][track]);
    assert.notEqual(sha32, sha64, `${track} width32 and width64 kernel binaries must differ`);
  }

  // Construct a distinct A and B booter for each actual width. This keeps
  // the width-specific kernel bytes, compiler option, and slot table probe
  // bound together instead of selecting the 64-bit B module globally.
  const booters = {};
  for (const width of widths) {
    booters[width] = {};
    for (const track of ['A', 'B']) {
      booters[width][track] = await makeBooter({
        kernel: widthMap[width][track], expectedWidth: Number(width),
        mem32Table32: width === '32', wafexPkg: opts.wafexPkg,
        slotHost: opts.slotHost, unkernel: KW_ROOT, memoryMiB: 512,
      });
    }
  }

  mkdirSync(opts.serialDir, {recursive: true});
  const allRuns = [];
  for (const name of names) {
    const spec = specs[name];
    const nativeOut = typeof spec.native === 'function' ? spec.native() : spec.native ?? null;
    const perWidth = {};
    for (const width of widths) {
      const pairs = [];
      for (let i = 0; i < opts.runs; ++i) {
        for (const track of ['A', 'B']) {
          const kernelPath = widthMap[width][track];
          const r = await booters[width][track].bootOnce(spec, track === 'B');
          const {serial, exit, wallMs, vm, kernelRef, memory} = r;
          const expectedKernelSha256 = shaFile(kernelPath);
          assert.equal(r.loadedKernelSha256, expectedKernelSha256,
            `${track}${width} loaded bytes do not match widthMap kernel file`);
          const norm = serial.replace(/\r/g, '');
          const cpuFail = /CPU_FAIL/.test(norm);
          const childStatus = (norm.match(/CHILD_STATUS=([0-9a-f]{4})/) ?? [])[1] ?? null;
          const rawAlpineRcPass = norm.includes('ALPINE_RC_PASS');
          const stdoutText = extractGuestStdout(serial);
          const stdoutSha = shaText(Buffer.from(stdoutText, 'utf8'));
          const nativeSha = nativeOut === null ? null
            : shaText(Buffer.from(nativeOut.replace(/\r/g, '').trim(), 'utf8'));
          const expectedStdoutSha256 = nativeSha ?? stdoutSha; // alpine: gate on cross-run parity below
          const markersOk = (spec.expectSubstr ?? []).every(s => norm.includes(s)) &&
            (nativeOut === null || stdoutText.trim() === nativeOut.trim());
          let shutdownRc = null, slotActive = null, slotInstalled = null,
              slotReleased = null, cacheHits = null;
          if (track === 'B') {
            const sfn = kernelRef?.exports?.kwfex_abi10_backend_shutdown;
            if (typeof sfn === 'function') shutdownRc = Number(sfn());
            const read = (n, cnt) => {
              const fn = kernelRef?.exports?.[n];
              if (typeof fn !== 'function' || !memory) return null;
              const ptr = Number(fn());
              return ptr ? Array.from(new BigUint64Array(memory.buffer, ptr, cnt), Number) : null;
            };
            const backend = read('kwfex_abi10_backend_stats', 22);
            const slots = read('kwfex_slot_stats', 7);
            cacheHits = backend ? backend[12] : null;
            slotActive = slots ? slots[0] : null;
            slotInstalled = slots ? slots[1] : null;
            slotReleased = slots ? slots[2] : null;
          }
          const bugCount = (norm.match(/\bBUG:|Bad page map|wasm trap|RuntimeError|Kernel panic/g) ?? []).length;
          const powerDown = norm.includes('reboot: Power down');
          let compiledBlockWidth = r.compiledBlockWidth;
          if (track === 'B' && r.compiledBlocksChecked > 0) {
            compiledBlockWidth = {
              memory: r.compiledBlockWidth.memory,
              table: r.runtimeWidths.table,
              tableDeclaredByBlock: r.compiledBlockWidth.tableDeclaredByBlock,
              tableWidthEvidence: r.compiledBlockWidth.tableDeclaredByBlock
                ? 'compiled block Wasm table section'
                : 'kernel WebAssembly.Table length checked by slot_host.mjs',
            };
          }
          const rec = {
            workload: name, width, track, run: i + 1,
            kernelPath, kernelSha256: shaFile(kernelPath),
            expectedKernelSha256,
            loadedKernelSha256: r.loadedKernelSha256,
            wasmMemoryWidth: r.runtimeWidths.memory,
            wasmTableWidth: r.runtimeWidths.table,
            binaryMemoryWidths: r.wasmWidths.memory.map(x => x.width),
            binaryTableWidths: r.wasmWidths.table.map(x => x.width),
            compiledBlockWidth,
            compiledBlocksCompiled: r.compiledBlocks,
            compiledBlocksChecked: r.compiledBlocksChecked,
            compiledWidthSamples: r.compiledWidthSamples,
            mem32Table32: r.mem32Table32,
            timingBoundary: 'createKernel_to_vm_exited_before_shutdown',
            cpuFail, childStatus, rawAlpineRcPass, successMarker: spec.successMarker,
            markersOk, stdoutSha256: stdoutSha, expectedStdoutSha256,
            nativeStdoutSha256: nativeSha,
            trackB: track === 'B', shutdownRc, slotActive, slotInstalled,
            slotReleased, cacheHits, powerDown, bugCount, exitReason: exit.reason,
            wallMs, stdoutPreview: stdoutText.slice(0, 120),
          };
          // NOTE: expectedStdoutSha256 for alpine is set post-hoc from the
          // first passing run of the same workload (cross-track parity).
          const v = judgeBoot(rec);
          assert.match(v, /^PASS/, `${name} ${width} ${track} run ${i + 1}: ${v}\n${norm.slice(-500)}`);
          const serialPath = path.join(opts.serialDir,
            `${name}.${width}.${track}.run${i + 1}.log`);
          writeFileSync(serialPath, serial);
          rec.serialFile = path.relative(process.cwd(), serialPath);
          rec.serialSha256 = shaText(serial);
          pairs.push(rec);
          allRuns.push(rec);
          console.log(`${name} ${width} ${track} run${i + 1}: ${wallMs}ms ` +
            (track === 'B' ? `hits=${cacheHits} ` : '') + `sha=${stdoutSha.slice(0, 10)}`);
        }
      }
      perWidth[width] = pairs;
    }
    // alpine cross-run expected sha: all runs must share one stdout sha.
    for (const width of widths) {
      const shas = new Set(perWidth[width].map(r => r.stdoutSha256));
      assert.equal(shas.size, 1, `${name}/${width}: stdout sha differs across runs/tracks`);
      for (const r of perWidth[width]) {
        r.expectedStdoutSha256 = r.stdoutSha256;
        r.stdoutParityAcrossTracks = true;
      }
    }
    specs[name].perWidth = perWidth;
  }

  const med = a => { const s = [...a].sort((x, y) => x - y); const m = s.length >> 1;
    return s.length % 2 ? s[m] : (s[m - 1] + s[m]) / 2; };
  const summary = {};
  for (const name of names) {
    summary[name] = {};
    for (const width of widths) {
      const rs = specs[name].perWidth[width];
      summary[name][width] = {
        trackA_medianMs: med(rs.filter(r => r.track === 'A').map(r => r.wallMs)),
        trackB_medianMs: med(rs.filter(r => r.track === 'B').map(r => r.wallMs)),
        trackA_walls: rs.filter(r => r.track === 'A').map(r => r.wallMs),
        trackB_walls: rs.filter(r => r.track === 'B').map(r => r.wallMs),
      };
    }
  }
  const report = {
    suite: 'track-ab-paired-same-boundary-bench',
    generatedAt: new Date().toISOString(),
    timingBoundary: 'createKernel_to_vm_exited_before_shutdown',
    mode0: 'Track B runs Mode 0 ON (wafex.mode0_enabled = 1); Track A is the production native path',
    kernels: {
      A32: {path: widthMap['32'].A, sha256: shaFile(widthMap['32'].A)},
      A64: {path: widthMap['64'].A, sha256: shaFile(widthMap['64'].A)},
      B32: {path: widthMap['32'].B, sha256: shaFile(widthMap['32'].B)},
      B64: {path: widthMap['64'].B, sha256: shaFile(widthMap['64'].B)},
    },
    codecacheObjSha256,
    manifestSha256: shaText(manifestText),
    trackBDir: opts.trackBDir,
    wafexPkg: opts.wafexPkg,
    serialDir: path.relative(process.cwd(), opts.serialDir),
    manifestArtifactsNotStaged: notStaged,
    alpineImages: rcDirSha,
    runsPerTrackPerWorkloadPerWidth: opts.runs,
    summary, runs: allRuns,
    verdict: 'PASS',
  };
  if (opts.out) writeFileSync(opts.out, JSON.stringify(report, null, 2) + '\n');
  console.log('TRACK_AB_PAIRED_SAME_BOUNDARY_PASS');
}

async function runSelfTest(opts, selfTestWidthGates) {
  // Gate the two failure modes from the width-selection regression and one
  // positive compile path before any long-running boot matrix is attempted.
  const compilerPkg = opts.wafexPkgExplicit ? opts.wafexPkg
    : `${R}/runtime/wafex-v1.9.6-external`;
  await selfTestWidthGates({trackBDir: opts.trackBDir, wafexPkg: compilerPkg});
  const good = {cpuFail: false, childStatus: '0000', successMarker: 'CHILD_STATUS',
                markersOk: true, stdoutSha256: 'aa', expectedStdoutSha256: 'aa',
                trackB: false, powerDown: true, bugCount: 0, exitReason: 'halt'};
  assert.match(judgeBoot(good), /^PASS/);
  console.log('POSITIVE_OK');
  assert.match(judgeBoot({...good, cpuFail: true}), /^FAIL \(CPU_FAIL/);
  console.log('NEG_OK: CPU_FAIL in raw serial');
  assert.match(judgeBoot({...good, childStatus: '0100'}), /^FAIL \(CHILD_STATUS/);
  assert.match(judgeBoot({...good, childStatus: null}), /^FAIL \(missing CHILD_STATUS\)/);
  console.log('NEG_OK: non-zero + missing CHILD_STATUS');
  const tb = {...good, trackB: true, shutdownRc: 0, slotActive: 3, slotInstalled: 9,
              slotReleased: 9, cacheHits: 5};
  assert.match(judgeBoot(tb), /^FAIL \(slotActive/);
  assert.match(judgeBoot({...tb, slotActive: 0, slotInstalled: 9, slotReleased: 8}),
    /^FAIL \(slotInstalled/);
  assert.match(judgeBoot({...tb, slotActive: 0, slotInstalled: 0, slotReleased: 0,
                          shutdownRc: 4}), /^FAIL \(shutdownRc/);
  assert.match(judgeBoot({...tb, slotActive: 0, slotInstalled: 9, slotReleased: 9,
                          cacheHits: 0}), /^FAIL \(Mode 0 ON/);
  console.log('NEG_OK: slot/shutdown/cacheHits Track B gates');
  assert.match(judgeBoot({...good, stdoutSha256: 'bb'}), /^FAIL \(stdout sha mismatch\)/);
  console.log('NEG_OK: stdout sha mismatch');
  const alp = {...good, successMarker: 'ALPINE_RC_PASS', rawAlpineRcPass: true};
  assert.match(judgeBoot(alp), /^PASS/);
  assert.match(judgeBoot({...alp, rawAlpineRcPass: false}), /^FAIL \(missing ALPINE_RC_PASS/);
  console.log('NEG_OK: missing ALPINE_RC_PASS');
  console.log('SELF_TEST_OK');
  console.log('PAIRED_RUNNER_SELF_TEST_OK');
}

const isMain = process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href;
if (isMain) await main();
