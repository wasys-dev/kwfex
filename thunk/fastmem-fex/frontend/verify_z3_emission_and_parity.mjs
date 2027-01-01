// SPDX-License-Identifier: MIT
// C1 -> pinned Z3 #115 generated-code + deterministic mock-TLB parity check.
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { basename } from "node:path";
import { pathToFileURL } from "node:url";

const [emitterPath, up32LayoutPath, up64LayoutPath, ordinaryRawPath, wineRawPath, simdBulkRawPath, autoD0RawPath, autoHoistRawPath, wineAutoRawPath, wineAutoSimdRawPath, portableOverD0RawPath, portableOverAutoRawPath, portableOverAutoSimdRawPath, outDir, atomicRawPath, mitLibsD0RawPath, mitLibsAutoSimdRawPath, mitReductionsD0RawPath, mitReductionsAutoSimdRawPath] = process.argv.slice(2);
if (![emitterPath, up32LayoutPath, up64LayoutPath, ordinaryRawPath, wineRawPath, simdBulkRawPath, autoD0RawPath, autoHoistRawPath, wineAutoRawPath, wineAutoSimdRawPath, portableOverD0RawPath, portableOverAutoRawPath, portableOverAutoSimdRawPath, outDir, atomicRawPath, mitLibsD0RawPath, mitLibsAutoSimdRawPath, mitReductionsD0RawPath, mitReductionsAutoSimdRawPath].every(Boolean)) {
  throw new Error("usage: verify_z3_emission_and_parity.mjs emitter.mjs up32-layout.json up64-layout.json ordinary-raw.wasm wine-raw.wasm simd-bulk-raw.wasm auto-d0-raw.wasm auto-hoist-raw.wasm wine-auto-hoist-raw.wasm wine-auto-hoist-simd-raw.wasm portable-over-d0-raw.wasm portable-over-auto-raw.wasm portable-over-auto-simd-raw.wasm out-dir guestva-atomics-raw.wasm mit-libs-d0-raw.wasm mit-libs-auto-simd-raw.wasm mit-reductions-d0-raw.wasm mit-reductions-auto-simd-raw.wasm");
}
mkdirSync(outDir, { recursive: true });

const z3 = await import(pathToFileURL(emitterPath).href);
const up32Layout = JSON.parse(readFileSync(up32LayoutPath, "utf8"));
const up64Layout = JSON.parse(readFileSync(up64LayoutPath, "utf8"));
const sha256 = (bytes) => createHash("sha256").update(bytes).digest("hex");
const same = (a, b, label) => assert.deepEqual(Buffer.from(a), Buffer.from(b), label);
ensure(up32Layout.unkernelPin === "242405bba3ba617b63044c03e6d7d8ce53bf82f1" &&
       up32Layout.profile === "up32" && up32Layout.backingMemType === "wasm32" &&
       up32Layout.pageSize === 4096 && up32Layout.entryBytes === 16 &&
       up32Layout.dtlbEntries === 16384,
       "downloaded Z3 UP32 layout does not match the pinned ABI10 GuestVA contract");
ensure(up64Layout.unkernelPin === "242405bba3ba617b63044c03e6d7d8ce53bf82f1" &&
       up64Layout.profile === "up64" && up64Layout.backingMemType === "memory64" &&
       up64Layout.backing_shared === false &&
       up64Layout.pageSize === 4096 && up64Layout.entryBytes === 16 &&
       up64Layout.dtlbEntries === 16384,
       "pinned Z3 UP64 default layout does not match the ABI10 GuestVA contract");

function ensure(ok, message) {
  if (!ok) throw new Error(message);
}

function generate(prefix, rawPath, { expectPrivateOps = true } = {}) {
  const raw = new Uint8Array(readFileSync(rawPath));
  const emitPageSliceHelpers = prefix === "auto-hoist" ||
    prefix.startsWith("wine-auto-hoist") || prefix.startsWith("portable-over-auto") ||
    prefix.startsWith("mit-libs-auto") || prefix.startsWith("mit-reductions-auto");
  const maxSpanPages = emitPageSliceHelpers ? 16 : 8;
  const variants64 = z3.emitGuestVAVariants(raw, {
    tlbLayout: up64Layout, emitCounters: true, emitPageSliceHelpers, maxSpanPages,
  });
  const variants32 = z3.emitGuestVAVariants(raw, {
    tlbLayout: up32Layout, emitCounters: true, emitPageSliceHelpers, maxSpanPages,
  });
  const c = variants64.c;
  const c32 = variants32.c;
  const d64 = variants64.d;
  const d32 = variants32.d;
  ensure(c.report.mode === "C" && c.report.verification.ok, `${prefix}: Mode C post-emit verification failed`);
  ensure(c32.report.mode === "C" && c32.report.verification.ok,
         `${prefix}: UP32 Mode C post-emit verification failed`);
  const cImports = WebAssembly.Module.imports(new WebAssembly.Module(c.wasm));
  ensure(!cImports.some((item) => item.module === "kwfex_guestva_raw" ||
                                item.module === "kwfex_backing_raw"),
         `${prefix}: Mode C raw imports remain after Z3 lowering`);
  if (prefix === "simd-bulk") {
    ensure(c.report.mem1SimdLoadsLowered > 0 && c.report.mem1SimdStoresLowered > 0,
           `${prefix}: Mode C did not lower memory1 v128 loads/stores`);
    ensure(c.report.mem1BulkOpsLowered > 0, `${prefix}: Mode C did not lower memory1 bulk operations`);
  }
  for (const [label, d] of [["UP64", d64], ["UP32", d32]]) {
    ensure(d.report.mode === "D" && d.report.verification.ok, `${prefix}: ${label} Mode D post-emit verification failed`);
    if (emitPageSliceHelpers)
      ensure(d.report.maxSpanPages === 16,
             `${prefix}: ${label} emitter span cap is ${d.report.maxSpanPages}, expected 16`);
    if (prefix === "simd-bulk") {
      ensure(d.report.verification.backingDirectSimdLoads > 0,
             `${prefix}: ${label} has no verified direct backing v128 loads`);
      ensure(d.report.verification.backingDirectSimdStores > 0,
             `${prefix}: ${label} has no verified direct backing v128 stores`);
      ensure(d.report.verification.backingDirectBulkOps > 0,
             `${prefix}: ${label} has no checked backing memory.copy/fill helper`);
    } else {
      ensure(d.report.verification.backingDirectLoads > 0, `${prefix}: ${label} has no verified direct backing loads`);
      ensure(d.report.verification.backingDirectStores > 0, `${prefix}: ${label} has no verified direct backing stores`);
    }
    if (expectPrivateOps) {
      ensure(d.report.verification.privateMemOps > 0,
             `${prefix}: ${label} private memory operations were not retained`);
    } else {
      ensure(d.report.verification.privateMemOps === 0,
             `${prefix}: ${label} unexpectedly contains private memory operations`);
    }
    const imported = WebAssembly.Module.imports(new WebAssembly.Module(d.wasm));
    ensure(!imported.some((item) => item.module === "kwfex_guestva_raw" ||
                                   item.module === "kwfex_backing_raw"),
           `${prefix}: ${label} raw imports remain after Z3 lowering`);
  }
  if (prefix === "wine-auto-hoist" || prefix === "wine-auto-hoist-simd") {
    const requiredExports = [
      "kwfex_c1_preflight_rect_rw",
      "kwfex_c1_preflight_rect_write",
      "kwfex_c1_atomic_blend_8888",
      "kwfex_wine_blend_8888_runtime_alpha",
      "kwfex_c1_atomic_blend_8888_runtime_alpha",
      "kwfex_c1_atomic_blend_32",
      "kwfex_c1_atomic_blend_555",
      "kwfex_c1_atomic_blend_565",
      "kwfex_wine_blend_555_src_alpha_255",
      "kwfex_wine_blend_555_src_alpha_200",
      "kwfex_wine_blend_565_src_alpha_255",
      "kwfex_wine_blend_565_src_alpha_200",
      "kwfex_c1_atomic_blend_555_src_alpha_255",
      "kwfex_c1_atomic_blend_555_src_alpha_200",
      "kwfex_c1_atomic_blend_565_src_alpha_255",
      "kwfex_c1_atomic_blend_565_src_alpha_200",
      "kwfex_wine_blend_8888_src_alpha_255",
      "kwfex_wine_blend_8888_src_alpha_200",
      "kwfex_wine_blend_32_src_alpha_255",
      "kwfex_wine_blend_32_src_alpha_200",
      "kwfex_c1_atomic_blend_8888_src_alpha_255",
      "kwfex_c1_atomic_blend_8888_src_alpha_200",
      "kwfex_c1_atomic_blend_32_src_alpha_255",
      "kwfex_c1_atomic_blend_32_src_alpha_200",
      "kwfex_c1_atomic_solid_32",
      "kwfex_c1_atomic_copy_rect_32",
      "kwfex_wine_m1_solid_rects_8888",
      "kwfex_wine_m1_copy_rect_8888",
      "kwfex_wine_m1_blend_rects_8888",
      "kwfex_c1_m1_solid_rects_8888",
      "kwfex_c1_m1_copy_rect_8888",
      "kwfex_c1_m1_blend_rects_8888",
      "kwfex_wine_dib_prim_dispatch_v1",
    ];
    for (const [label, bytes] of [["UP64", d64.wasm], ["UP32", d32.wasm]]) {
      const module = new WebAssembly.Module(bytes);
      const functionImports = WebAssembly.Module.imports(module)
        .filter((item) => item.kind === "function");
      ensure(functionImports.length === 12,
             `${prefix} ${label}: expected exactly 12 C2 function imports, found ${functionImports.length}`);
      const exports = new Set(WebAssembly.Module.exports(module).map((item) => item.name));
      for (const name of requiredExports)
        ensure(exports.has(name), `${prefix} ${label}: missing fused export ${name}`);
    }
  }
  if (prefix.startsWith("mit-libs-") || prefix.startsWith("mit-reductions-")) {
    for (const [label, bytes] of [["UP64", d64.wasm], ["UP32", d32.wasm]]) {
      const imports = WebAssembly.Module.imports(new WebAssembly.Module(bytes))
        .filter((item) => item.kind === "function");
      ensure(imports.length === 12,
        `${prefix} ${label}: expected exactly 12 C2 function imports, found ${imports.length}`);
    }
  }
  if (prefix.startsWith("mit-libs-auto") ||
      prefix.startsWith("mit-reductions-auto")) {
    ensure(d64.report.verification.backingDirectSimdLoads > 0 &&
           d64.report.verification.backingDirectSimdStores > 0 &&
           d32.report.verification.backingDirectSimdLoads > 0 &&
           d32.report.verification.backingDirectSimdStores > 0,
      `${prefix}: SIMD backing memory operations are missing on UP32/UP64`);
  }
  if (emitPageSliceHelpers) {
    ensure(d64.report.verification.backingDirectLoads > 0 &&
           d64.report.verification.backingDirectStores > 0,
           "auto-hoist: UP64 page-slice backing load/store lowering missing");
    ensure(d32.report.verification.backingDirectLoads > 0 &&
           d32.report.verification.backingDirectStores > 0,
           "auto-hoist: UP32 page-slice backing load/store lowering missing");
  }
  writeFileSync(`${outDir}/${prefix}-mode-c.wasm`, c.wasm);
  writeFileSync(`${outDir}/${prefix}-mode-c-up32.wasm`, c32.wasm);
  writeFileSync(`${outDir}/${prefix}-mode-d-up64.wasm`, d64.wasm);
  writeFileSync(`${outDir}/${prefix}-mode-d-up32.wasm`, d32.wasm);
  if (prefix === "wine-auto-hoist" || prefix === "wine-auto-hoist-simd") {
    const variant = prefix === "wine-auto-hoist" ? "scalar" : "simd";
    writeFileSync(`${outDir}/wine_primitives_group_e_${variant}_up64.wasm`, d64.wasm);
    writeFileSync(`${outDir}/wine_primitives_group_e_${variant}_up32.wasm`, d32.wasm);
  }
  const report = {
    schema: "kwfex.c1-z3-guestva-e2e.v1",
    input: prefix,
    evidenceLabel: "generated_code_and_mock_tlb_parity_only",
    liveLinuxIntegration: false,
    c: c.report,
    d_up64: d64.report,
    d_up32: d32.report,
    output_sha256: {
      mode_c: sha256(c.wasm),
      mode_d_up64: sha256(d64.wasm),
      mode_d_up32: sha256(d32.wasm),
    },
  };
  writeFileSync(`${outDir}/${prefix}-z3-report.json`, `${JSON.stringify(report, null, 2)}\n`);
  console.log(`GUESTVA_Z3_POST_EMIT_VERIFY=PASS input=${prefix} mode_c=1 mode_d_up64=1 mode_d_up32=1`);
  return { rawSha256: sha256(raw),
           c: c.wasm, c32: c32.wasm, d64: d64.wasm, d32: d32.wasm,
           d64Report: d64.report, d32Report: d32.report };
}

// The mock, baseline UP and rows variants keep their original shims. The extra
// multi-rectangle variant changes only the UP preflight shim.
function generateC1M1WriteProbe(rawPath, base) {
  const c1CheckoutCommit = process.env.KWFEX_C1_CHECKOUT_COMMIT;
  ensure(/^[0-9a-f]{40}$/.test(c1CheckoutCommit ?? ""),
         "M1 write-probe manifest requires the C1 checkout commit");
  const raw = new Uint8Array(readFileSync(rawPath));
  ensure(sha256(raw) === base.rawSha256,
         "M1 write-probe input differs from the mock SIMD input");
  const multiRawPath = `${outDir}/wine-auto-hoist-simd-up-multirect-guestva-marked.wasm`;
  const multiRaw = new Uint8Array(readFileSync(multiRawPath));
  ensure(sha256(multiRaw) !== base.rawSha256,
         "M1 opt-in WP must contain the UP multi-rectangle shim");
  const rowsRawPath = `${outDir}/wine-auto-hoist-simd-up-fault-unwind-rows-guestva-marked.wasm`;
  const rowsRaw = new Uint8Array(readFileSync(rowsRawPath));
  ensure(sha256(rowsRaw) !== base.rawSha256,
         "M1 rows experiment must contain a distinct preflight shim");
  const copyRunsRawPath = `${outDir}/wine-auto-hoist-simd-up-copy-runs-guestva-marked.wasm`;
  const copyRunsRaw = new Uint8Array(readFileSync(copyRunsRawPath));
  ensure(![raw, rowsRaw, multiRaw].some((bytes) => sha256(bytes) === sha256(copyRunsRaw)),
         "M1 copy-runs experiment must contain a distinct preflight shim");
  const imports = (module) => WebAssembly.Module.imports(module)
    .map(({ module: mod, name, kind }) => JSON.stringify([mod, name, kind])).sort();
  const exports = (module) => WebAssembly.Module.exports(module)
    .map(({ name, kind }) => JSON.stringify([name, kind])).sort();
  const checkWrite = JSON.stringify(["kwfex_guestva", "check_write", "function"]);
  const profiles = [
    { rows: false, path: rawPath, bytes: raw },
    { rows: true, path: rowsRawPath, bytes: rowsRaw },
    { multi: true, path: multiRawPath, bytes: multiRaw },
    { copyRuns: true, path: copyRunsRawPath, bytes: copyRunsRaw },
  ];
  let baseline, baselineModules;
  const baselineWasm = {};
  for (const profile of profiles) {
    const modules = {};
    for (const [width, layout, baseBytes, baseReport] of [
      ["up64", up64Layout, base.d64, base.d64Report],
      ["up32", up32Layout, base.d32, base.d32Report],
    ]) {
      ensure(baseReport.mode === "D" && baseReport.verification.ok &&
             baseReport.emitPageSliceHelpers && baseReport.maxSpanPages === 16 &&
             !baseReport.emitWriteProbeImport,
             `M1 ${width}: unexpected mock emission profile`);
      const baseFile = `wine-m1-vtable-auto-simd-${width}.wasm`;
      same(readFileSync(`${outDir}/${baseFile}`), baseBytes,
           `M1 ${width}: mock artifact differs from its emitted bytes`);
      const live = z3.emitGuestVAVariants(profile.bytes, {
        tlbLayout: layout, emitCounters: true, emitPageSliceHelpers: true,
        maxSpanPages: 16, emitWriteProbeImport: true,
      }).d;
      ensure(live.report.mode === "D" && live.report.verification.ok &&
             live.report.emitWriteProbeImport && live.report.emitPageSliceHelpers &&
             live.report.maxSpanPages === 16 && live.report.backingShared === false,
             `M1 ${width}: write-probe emission verification failed`);
      const baseModule = new WebAssembly.Module(baseBytes);
      const liveModule = new WebAssembly.Module(live.wasm);
      const baseImports = WebAssembly.Module.imports(baseModule);
      const liveImports = WebAssembly.Module.imports(liveModule);
      ensure(baseImports.filter((item) => item.kind === "function").length === 12 &&
             liveImports.filter((item) => item.kind === "function").length === 13,
             `M1 ${width}: expected 12 mock and 13 write-probe function imports`);
      assert.deepEqual(imports(liveModule), [...imports(baseModule), checkWrite].sort(),
                       `M1 ${width}: write probe must add only check_write`);
      assert.deepEqual(exports(liveModule), exports(baseModule),
                       `M1 ${width}: write probe changed the exported ABI`);
      if (!profile.rows && !profile.multi && !profile.copyRuns) baselineWasm[width] = live.wasm;
      if (profile.multi) verifyC1M1Multi(width, layout, baselineWasm[width], live.wasm);
      if (profile.copyRuns) verifyC1M1CopyRuns(width, layout, baselineWasm[width], live.wasm);
      const file = `wine-m1-vtable-auto-simd-${width}-wp${profile.rows ? "-rows" : profile.multi ? "-multi" : profile.copyRuns ? "-copy-runs" : ""}.wasm`;
      writeFileSync(`${outDir}/${file}`, live.wasm);
      modules[width] = { file, sha256: sha256(live.wasm), baseFile,
        baseSha256: sha256(baseBytes), functionImports: 13 };
      if (profile.rows || profile.multi || profile.copyRuns) {
        modules[width].baselineFile = baselineModules[width].file;
        modules[width].baselineSha256 = baselineModules[width].sha256;
      }
    }
    const manifest = {
      schema: profile.rows ? "kwfex.c1.wine-m1-vtable-live-rows.v1" : profile.multi
        ? "kwfex.c1.wine-m1-vtable-live-multi.v1" : profile.copyRuns
          ? "kwfex.c1.wine-m1-vtable-live-copy-runs.v1" : "kwfex.c1.wine-m1-vtable-live.v1",
      evidenceLabel: "write_probe_enabled_generated_code_only",
      liveLinuxIntegration: false,
      c1CheckoutCommit,
      raw: { file: basename(profile.path), sha256: sha256(profile.bytes) },
      ...(profile.rows || profile.multi || profile.copyRuns ? {
        baseRaw: { file: basename(rawPath), sha256: sha256(raw) },
        preflightProfile: profile.rows ? "up-fault-unwind-rows" : profile.multi
          ? "up-multirect-reuse" : "up-copy-runs",
        baselineManifest: baseline,
      } : {}),
      emitter: { pr: 115, commit: "cab9dcb72203d8d272fdd285e645e56ad4e88662",
        artifactId: 18356069211,
        artifactDigest: "sha256:d818533cab969c15b1ca9856c0bd8c7178bb2e68ae42d6e68f131f07f89c33a1",
        sourceSha256: sha256(readFileSync(emitterPath)) },
      layouts: {
        up64: { file: basename(up64LayoutPath), sha256: sha256(readFileSync(up64LayoutPath)) },
        up32: { file: basename(up32LayoutPath), sha256: sha256(readFileSync(up32LayoutPath)) },
      },
      options: { emitCounters: true, emitPageSliceHelpers: true, maxSpanPages: 16,
        emitWriteProbeImport: true },
      addedImport: { module: "kwfex_guestva", name: "check_write", kind: "function" },
      dispatcher: { contract: "KPF1", export: "kwfex_wine_dib_prim_dispatch_v1",
        requestBytes: 192 },
      modules,
    };
    const file = profile.rows ? "wine-m1-vtable-live-rows-manifest.json" : profile.multi
      ? "wine-m1-vtable-live-multi-manifest.json" : profile.copyRuns
        ? "wine-m1-vtable-live-copy-runs-manifest.json" : "wine-m1-vtable-live-manifest.json";
    const json = `${JSON.stringify(manifest, null, 2)}\n`;
    writeFileSync(`${outDir}/${file}`, json);
    if (!profile.rows && !profile.multi && !profile.copyRuns) {
      baseline = { file, sha256: sha256(json) };
      baselineModules = modules;
    }
  }
  console.log("KWFEX_C1_M1_WRITE_PROBE=PASS widths=UP32,UP64 base_imports=12 live_imports=13 added=kwfex_guestva.check_write liveLinuxIntegration=false");
  return baseline;
}

function generateC2WineModeD(rawPath, variant = "scalar") {
  const c2Layout = {
    ...up64Layout,
    backing_shared: false,
    backing_min_pages: 46,
    backing_max_pages: 262144,
  };
  const variants = z3.emitGuestVAVariants(new Uint8Array(readFileSync(rawPath)), {
    tlbLayout: c2Layout,
    emitCounters: true,
    emitPageSliceHelpers: true,
    maxSpanPages: 16,
  });
  const d = variants.d;
  ensure(d.report.mode === "D" && d.report.verification.ok,
         "C2 Wine UP64 Mode D post-emit verification failed");
  ensure(d.report.backingShared === false,
         "C2 Wine module unexpectedly requests shared backing memory");
  ensure(d.report.verification.backingDirectLoads > 0 &&
         d.report.verification.backingDirectStores > 0,
         "C2 Wine module lacks in-place page-slice backing lowering");
  if (variant === "simd") {
    ensure(d.report.verification.backingDirectSimdLoads > 0 &&
           d.report.verification.backingDirectSimdStores > 0,
           "C2 Wine SIMD module lacks direct backing v128 loads/stores");
  }
  const stem = variant === "simd" ? "wine-auto-hoist-simd" : "wine-auto-hoist";
  const path = `${outDir}/${stem}-mode-d-up64-c2.wasm`;
  writeFileSync(path, d.wasm);

  const requestedMemory = new WebAssembly.Memory({
    initial: 46n,
    maximum: 32768n,
    address: "i64",
    shared: false,
  });
  const host = new GuestMemory(c2Layout, requestedMemory);
  const module = new WebAssembly.Module(d.wasm);
  const memoryImport = WebAssembly.Module.imports(module).find((item) =>
    item.kind === "memory" && item.module === c2Layout.backing_import_module &&
    item.name === c2Layout.backing_import_name);
  ensure(memoryImport, "C2 Wine module is missing the expected non-shared backing import");
  const instance = new WebAssembly.Instance(module, host.imports(true));
  const bind = instance.exports.kwfex_inline_bind_tlb;
  const unbind = instance.exports.kwfex_inline_unbind_tlb;
  const stats = instance.exports.kwfex_inline_stats;
  ensure(typeof bind === "function" && typeof unbind === "function",
         "C2 Wine module is missing the pinned Z3 TLB bind/unbind exports");
  ensure(typeof stats === "function", "C2 Wine module is missing inline counters");
  bind(host.readBase, host.writeBase, host.tlbValid);
  host.bindCalls = 0;
  host.loadCalls = 0;
  host.storeCalls = 0;
  const prepared8888 = prepareWineBlend(host, instance, 64, 64, "kwfex_wine_blend_8888");
  host.primeRange(prepared8888.srcBase, prepared8888.byteLength, { read: true, write: false });
  host.primeRange(prepared8888.dstBase, prepared8888.byteLength, { read: true, write: true });
  prepared8888.run();
  const digest = sha256(prepared8888.output());

  const prepared32 = prepareWineBlend(host, instance, 64, 64, "kwfex_wine_blend_32");
  host.primeRange(prepared32.srcBase, prepared32.byteLength, { read: true, write: false });
  host.primeRange(prepared32.dstBase, prepared32.byteLength, { read: true, write: true });
  prepared32.run();
  const digest32 = sha256(prepared32.output());

  const preparedSolid = prepareWineSolid32(host, instance, 64, 64);
  host.primeRange(preparedSolid.dstBase, preparedSolid.byteLength, { read: true, write: true });
  preparedSolid.run();
  const solidDigest = sha256(preparedSolid.output());

  const preparedCopy = prepareWineCopy32(host, instance, 64, 64);
  host.primeRange(preparedCopy.srcBase, preparedCopy.byteLength, { read: true, write: false });
  host.primeRange(preparedCopy.dstBase, preparedCopy.byteLength, { read: true, write: true });
  preparedCopy.run();
  const copyDigest = sha256(preparedCopy.output());
  const bindCalls = host.bindCalls;
  const cCalls = host.loadCalls + host.storeCalls;
  const inlineWriteHits = Number(stats(INLINE_STATS_WRITE_HITS));
  unbind();
  ensure(bindCalls === 0 && cCalls === 0 && inlineWriteHits > 0,
         `C2 bound warm Wine calls counters: bindCalls=${bindCalls} cCalls=${cCalls} inlineWriteHits=${inlineWriteHits}`);
  const metadata = {
    schema: "kwfex.c1-c2-wine-mode-d.v1",
    variant,
    z3_artifact_id: 18356069211,
    z3_artifact_digest: "sha256:d818533cab969c15b1ca9856c0bd8c7178bb2e68ae42d6e68f131f07f89c33a1",
    z3_workflow_run_id: 53032268612,
    z3_commit: "cab9dcb72203d8d272fdd285e645e56ad4e88662",
    max_span_pages: 16,
    profile: "up64",
    backing_memory: {
      address: "i64",
      shared: false,
      emitted_min_pages: 46,
      emitted_max_pages: 262144,
      linked_test_min_pages: 46,
      linked_test_max_pages: 32768,
    },
    c2_wasm_sha256: sha256(d.wasm),
    backing_simd_memory_ops: variant === "simd" ? {
      v128_loads: d.report.verification.backingDirectSimdLoads,
      v128_stores: d.report.verification.backingDirectSimdStores,
    } : null,
    warm_blend_8888: { rect: "64x64", digest, bindCalls, cCalls, inlineWriteHits },
    warm_blend_32: { rect: "64x64", digest: digest32, bindCalls, cCalls, inlineWriteHits },
    warm_solid_32: { rect: "64x64", digest: solidDigest, bindCalls, cCalls, inlineWriteHits },
    warm_copy_rect_32: { rect: "64x64", digest: copyDigest, bindCalls, cCalls, inlineWriteHits },
    evidenceLabel: "generated_code_and_mock_tlb_parity_only",
    liveLinuxIntegration: false,
  };
  writeFileSync(`${outDir}/${stem}-mode-d-up64-c2.json`,
                `${JSON.stringify(metadata, null, 2)}\n`);
  console.log(`WINE_C2_NONSHARED_LINK=PASS file=${stem}-mode-d-up64-c2.wasm memory=memory64 shared=false min_pages=46 max_pages=262144 linked_max_pages=32768`);
  if (variant === "simd") {
    console.log(`WINE_C2_SIMD_V128=PASS file=${stem}-mode-d-up64-c2.wasm v128_loads=${d.report.verification.backingDirectSimdLoads} v128_stores=${d.report.verification.backingDirectSimdStores}`);
  }
  console.log(`WINE_C2_BOUND_TLB_HOT_CALL=PASS variant=${variant} bindCalls=${bindCalls} cCalls=${cCalls} inlineWriteHits=${inlineWriteHits} rect=64x64 blend_8888_sha256=${digest} blend_32_sha256=${digest32} solid_32_sha256=${solidDigest} copy_rect_32_sha256=${copyDigest}`);
  return { digest, digest32, solidDigest, copyDigest, metadata };
}

const PAGE = 4096n;
const PAGE_MASK = PAGE - 1n;
const U64_MASK = 0xffffffffffffffffn;
const TLB_CODE_FLAG = 0x8000000000000000n;
const DTLB_ENTRIES = 16384;
const DTLB_MASK = BigInt(DTLB_ENTRIES - 1);
const TLB_INVALID = U64_MASK;
const INLINE_STATS_READ_HITS = 0;
const INLINE_STATS_WRITE_HITS = 1;
const INLINE_STATS_CODE_SLOW_WRITES = 3;
const INLINE_STATS_PAGE_SLICE_HITS = 8;
const INLINE_STATS_PAGE_SLICE_MISSES = 9;

class GuestMemory {
  constructor(layout, backingMemory = null, { trapOnUnmapped = true } = {}) {
    this.layout = layout;
    this.is64 = layout.backingMemType === "memory64";
    this.trapOnUnmapped = trapOnUnmapped;
    this.memory = backingMemory ?? (this.is64
      ? new WebAssembly.Memory({ initial: 64n, address: "i64" })
      : new WebAssembly.Memory({ initial: 64 }));
    ensure(this.memory instanceof WebAssembly.Memory, "guest backing memory is not a WebAssembly.Memory");
    this.dv = new DataView(this.memory.buffer);
    this.bytes = new Uint8Array(this.memory.buffer);
    this.readBase = 64n;
    this.writeBase = this.readBase + BigInt(DTLB_ENTRIES * 16);
    this.nextFrame = this.writeBase + BigInt(DTLB_ENTRIES * 16) + 0x10000n;
    this.pages = new Map();
    this.status = 0;
    this.loadCalls = 0;
    this.storeCalls = 0;
    this.bindCalls = 0;
    this.codeSlowWrites = 0;
    this.tlbValid = 1;
    this.flushTlb();
  }

  flushTlb() {
    for (let i = 0; i < DTLB_ENTRIES; i++) {
      const r = Number(this.readBase) + i * 16;
      const w = Number(this.writeBase) + i * 16;
      this.dv.setBigUint64(r, TLB_INVALID, true);
      this.dv.setBigUint64(r + 8, 0n, true);
      this.dv.setBigUint64(w, TLB_INVALID, true);
      this.dv.setBigUint64(w + 8, 0n, true);
    }
  }

  mapPage(va) {
    const base = BigInt(va) & ~PAGE_MASK;
    if (this.pages.has(base)) return this.pages.get(base).host;
    const host = this.nextFrame;
    this.nextFrame += 0x3000n; // make guest-adjacent pages host-noncontiguous
    if (this.nextFrame + PAGE > BigInt(this.bytes.byteLength)) throw new Error("mock backing memory exhausted");
    this.pages.set(base, { host, readable: true, writable: true, codeGuard: false });
    return host;
  }

  mapAliasPage(aliasVa, backingVa) {
    const alias = BigInt(aliasVa) & ~PAGE_MASK;
    const backing = BigInt(backingVa) & ~PAGE_MASK;
    const source = this.pages.get(backing);
    if (!source) throw new Error("alias backing page must be mapped first");
    this.pages.set(alias, { host: source.host, readable: source.readable,
                            writable: source.writable, codeGuard: source.codeGuard });
    return source.host;
  }

  markCodePage(va) {
    const page = BigInt(va) & ~PAGE_MASK;
    const entry = this.pages.get(page);
    if (!entry) throw new Error("code guard page must be mapped first");
    entry.codeGuard = true;
  }

  setWritable(va, writable) {
    const page = BigInt(va) & ~PAGE_MASK;
    const entry = this.pages.get(page);
    if (!entry) throw new Error("permission page must be mapped first");
    entry.writable = writable;
  }

  primeRange(va, length, { read = true, write = true } = {}) {
    const start = BigInt(va) & ~PAGE_MASK;
    if (length <= 0) return;
    const end = (BigInt(va) + BigInt(length) - 1n) & ~PAGE_MASK;
    for (let page = start; page <= end; page += PAGE) {
      const entry = this.pages.get(page);
      if (!entry) continue;
      if (read) this.fillTlb(page, false);
      if (write) this.fillTlb(page, true);
    }
  }

  mapRange(va, length) {
    const start = BigInt(va) & ~PAGE_MASK;
    const end = (BigInt(va) + BigInt(length) - 1n) & ~PAGE_MASK;
    for (let page = start; page <= end; page += PAGE) this.mapPage(page);
  }

  mapContiguousRange(va, length) {
    if (length <= 0) return;
    const start = BigInt(va) & ~PAGE_MASK;
    const end = (BigInt(va) + BigInt(length) - 1n) & ~PAGE_MASK;
    const pageCount = Number((end - start) / PAGE) + 1;
    const firstFrame = this.nextFrame;
    const nextFrame = firstFrame + BigInt(pageCount) * PAGE + 0x3000n;
    if (nextFrame + PAGE > BigInt(this.bytes.byteLength))
      throw new Error("contiguous mock backing range exceeds Wasm memory");
    for (let index = 0; index < pageCount; index++) {
      const guestPage = start + BigInt(index) * PAGE;
      if (this.pages.has(guestPage))
        throw new Error(`contiguous mock GuestVA already mapped 0x${guestPage.toString(16)}`);
      this.pages.set(guestPage, {
        host: firstFrame + BigInt(index) * PAGE,
        readable: true,
        writable: true,
        codeGuard: false,
      });
    }
    this.nextFrame = nextFrame;
  }

  fillTlb(base, writing) {
    const page = BigInt(base) & ~PAGE_MASK;
    const entry = this.pages.get(page);
    if (!entry) return;
    const slot = Number((page >> 12n) & DTLB_MASK);
    const table = writing ? this.writeBase : this.readBase;
    const off = Number(table) + slot * 16;
    if (writing && !entry.writable) {
      this.dv.setBigUint64(off, TLB_INVALID, true);
      this.dv.setBigUint64(off + 8, 0n, true);
      return;
    }
    // kwemu stores code_flag in the write-TLB tag; add remains the plain VA bias.
    let tag = page >> 12n;
    if (writing && entry.codeGuard) tag |= TLB_CODE_FLAG;
    this.dv.setBigUint64(off, tag, true);
    let translated = (entry.host - page) & U64_MASK;
    this.dv.setBigUint64(off + 8, translated, true);
  }

  access(va, length, writeBytes = null) {
    const address = BigInt(va) & U64_MASK;
    if (writeBytes && writeBytes.length !== length) throw new Error("mock write width mismatch");
    if (!writeBytes) this.status = 0;
    const out = writeBytes ? null : new Uint8Array(length);
    const resolved = new Array(length);
    for (let i = 0; i < length; i++) {
      const cur = (address + BigInt(i)) & U64_MASK;
      const page = cur & ~PAGE_MASK;
      const entry = this.pages.get(page);
      // The preflight ABI reports unmapped reads through last_status and a
      // zero value; ordinary checked accesses retain the guest-trap behavior.
      if (!entry) {
        if (!writeBytes && !this.trapOnUnmapped) {
          this.status = 1; // FAULT_UNMAPPED
          return out;
        }
        throw new WebAssembly.RuntimeError(`unmapped mock GuestVA 0x${cur.toString(16)}`);
      }
      if (writeBytes && !entry.writable)
        throw new WebAssembly.RuntimeError(`mock GuestVA not writable 0x${cur.toString(16)}`);
      if (!writeBytes && !entry.readable)
        throw new WebAssembly.RuntimeError(`mock GuestVA not readable 0x${cur.toString(16)}`);
      resolved[i] = Number(entry.host + (cur & PAGE_MASK));
    }
    if (writeBytes) for (let i = 0; i < length; i++) this.bytes[resolved[i]] = writeBytes[i];
    else for (let i = 0; i < length; i++) out[i] = this.bytes[resolved[i]];
    return out;
  }

  writeGuest(va, data) {
    const bytes = data instanceof Uint8Array ? data : new Uint8Array(data);
    this.mapRange(va, bytes.length);
    for (let i = 0; i < bytes.length; i++) {
      const cur = BigInt(va) + BigInt(i);
      const entry = this.pages.get(cur & ~PAGE_MASK);
      this.bytes[Number(entry.host + (cur & PAGE_MASK))] = bytes[i];
    }
  }

  readGuest(va, length) {
    const out = new Uint8Array(length);
    for (let i = 0; i < length; i++) {
      const cur = BigInt(va) + BigInt(i);
      const entry = this.pages.get(cur & ~PAGE_MASK);
      if (!entry) throw new Error(`read from unmapped mock GuestVA 0x${cur.toString(16)}`);
      out[i] = this.bytes[Number(entry.host + (cur & PAGE_MASK))];
    }
    return out;
  }

  encode(va, width, value) {
    const bytes = new Uint8Array(width);
    const view = new DataView(bytes.buffer);
    if (width === 1) view.setUint8(0, Number(value) & 0xff);
    else if (width === 2) view.setUint16(0, Number(value) & 0xffff, true);
    else if (width === 4) view.setUint32(0, Number(value) >>> 0, true);
    else view.setBigUint64(0, BigInt.asUintN(64, BigInt(value)), true);
    return bytes;
  }

  decode(bytes) {
    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    if (bytes.length === 1) return view.getUint8(0);
    if (bytes.length === 2) return view.getUint16(0, true);
    if (bytes.length === 4) return view.getUint32(0, true);
    return view.getBigUint64(0, true);
  }

  imports(forD) {
    const gva = {
      load_u8: (va) => { this.loadCalls++; this.fillTlb(va, false); return this.decode(this.access(va, 1)); },
      load_u16: (va) => { this.loadCalls++; this.fillTlb(va, false); return this.decode(this.access(va, 2)); },
      load_u32: (va) => { this.loadCalls++; this.fillTlb(va, false); return this.decode(this.access(va, 4)); },
      load_u64: (va) => { this.loadCalls++; this.fillTlb(va, false); return this.decode(this.access(va, 8)); },
      store_u8: (va, value) => { this.storeCalls++; this.access(va, 1, this.encode(va, 1, value)); this.fillTlb(va, true); return 0; },
      store_u16: (va, value) => { this.storeCalls++; this.access(va, 2, this.encode(va, 2, value)); this.fillTlb(va, true); return 0; },
      store_u32: (va, value) => {
        this.storeCalls++;
        const entry = this.pages.get(BigInt(va) & ~PAGE_MASK);
        if (entry?.codeGuard) this.codeSlowWrites++;
        this.access(va, 4, this.encode(va, 4, value));
        this.fillTlb(va, true);
        return 0;
      },
      store_u64: (va, value) => { this.storeCalls++; this.access(va, 8, this.encode(va, 8, value)); this.fillTlb(va, true); return 0; },
      store_u128: (va, low, high) => {
        const address = BigInt(va) & U64_MASK;
        const payload = new Uint8Array(16);
        const view = new DataView(payload.buffer);
        view.setBigUint64(0, BigInt.asUintN(64, BigInt(low)), true);
        view.setBigUint64(8, BigInt.asUintN(64, BigInt(high)), true);
        const indices = [];
        for (let i = 0; i < payload.length; i++) {
          const cur = address + BigInt(i);
          const page = this.pages.get(cur & ~PAGE_MASK);
          if (!page || !page.writable) {
            this.status = 3;
            return this.status;
          }
          indices.push(Number(page.host + (cur & PAGE_MASK)));
        }
        this.storeCalls++;
        for (let i = 0; i < payload.length; i++) this.bytes[indices[i]] = payload[i];
        this.fillTlb(address, true);
        this.fillTlb(address + 15n, true);
        this.status = 0;
        return 0;
      },
      last_status: () => this.status,
    };
    const imports = { kwfex_guestva: gva };
    if (forD) {
      gva.tlb_r_base = () => { this.bindCalls++; return this.readBase; };
      gva.tlb_w_base = () => { this.bindCalls++; return this.writeBase; };
      gva.tlb_valid = () => { this.bindCalls++; return this.tlbValid; };
      imports[this.layout.backing_import_module] = {
        [this.layout.backing_import_name]: this.memory,
      };
    }
    return imports;
  }
}

function instantiate(bytes, host, forD) {
  return new WebAssembly.Instance(new WebAssembly.Module(bytes), host.imports(forD));
}

// Exercise the actual WP artifacts against the original WP module. Each
// request has two rectangles; a later page fault must leave the first one
// untouched. The success case also checks that preflight probes are reused.
function verifyC1M1Multi(width, layout, baseline, multi) {
  function run(wasm, op, scenario, local = false) {
    const host = new GuestMemory(layout, null, { trapOnUnmapped: false });
    const imports = host.imports(true);
    let firstFault = null;
    const recordFault = (kind, va) => {
      firstFault ??= { kind, va: BigInt(va) };
    };
    for (const name of ["load_u8", "load_u16", "load_u32", "load_u64"]) {
      const load = imports.kwfex_guestva[name];
      imports.kwfex_guestva[name] = (va) => {
        const entry = host.pages.get(BigInt(va) & ~PAGE_MASK);
        if (!entry || !entry.readable) recordFault("read", va);
        return load(va);
      };
    }
    imports.kwfex_guestva.check_write = (va) => {
      const entry = host.pages.get(BigInt(va) & ~PAGE_MASK);
      if (!entry || !entry.writable) { recordFault("write", va); return 2; }
      if (entry.codeGuard) { recordFault("write", va); return 6; }
      host.fillTlb(va, true);
      return 0;
    };
    const instance = new WebAssembly.Instance(new WebAssembly.Module(wasm), imports);
    const src = 0x99_0000_0000n, dst = 0x99_0200_0000n, rects = 0x99_0400_0000n;
    const long = scenario === "long-range", gap = scenario.startsWith("gap-");
    const stride = long || gap ? Number(PAGE) : 4128;
    const height = long ? 40 : gap ? 3 : 2;
    const surfaceWidth = long || gap ? 1024 : 1032;
    const length = stride * height;
    const source = scenario === "alias" ? dst : src;
    host.mapRange(dst, length);
    if (scenario === "physical-alias") {
      for (let off = 0n; off < BigInt(length); off += PAGE)
        host.mapAliasPage(src + off, dst + off);
    } else if (source !== dst) host.mapRange(src, length);
    const rectCount = gap ? 3 : 2;
    host.mapRange(rects, rectCount * 16);
    host.writeGuest(dst, Uint8Array.from({ length }, (_, i) => (i * 11 + 93) & 255));
    if (source !== dst && scenario !== "physical-alias")
      host.writeGuest(src, Uint8Array.from({ length }, (_, i) => (i * 29 + 17) & 255));
    const rectBytes = new Uint8Array(rectCount * 16), rv = new DataView(rectBytes.buffer);
    const crossing = ["cow-ro", "code", "unmapped-src", "fault-order"].includes(scenario);
    // Pages 0 and 2 are authorized first. Page 1 must still be checked when
    // the third rectangle reaches it, even if the ranges on either side hit.
    const coords = gap ? [0, 0, 4, 1, 0, 2, 4, 3, 0, 1, 4, 2] :
      long ? [0, 0, 4, height, 4, 0, 8, height] :
      [0, 0, 4, 1, ...(crossing ? [1022, 0, 1028, 1] : [4, 0, 8, 1])];
    coords.forEach((n, i) => rv.setInt32(i * 4, n, true));
    host.writeGuest(rects, rectBytes);
    if (scenario === "cow-ro" || scenario === "fault-order") host.setWritable(dst + PAGE, false);
    if (scenario === "gap-cow") host.setWritable(dst + PAGE, false);
    if (scenario === "code") host.markCodePage(dst + PAGE);
    if (scenario === "unmapped-src" || scenario === "fault-order") host.pages.delete(src + PAGE);
    if (scenario === "gap-src" || (scenario === "gap-cow" && op === 3)) host.pages.delete(src + PAGE);
    const view = privateView(instance), request = new DataView(view.buffer, 4096, 192);
    request.setUint32(0, 0x4b504631, true); request.setUint32(4, 1, true);
    request.setUint32(8, op, true); request.setUint32(16, rectCount, true);
    request.setUint32(28, 13, true); request.setBigUint64(32, rects, true);
    if (op === 1) request.setUint32(40, 0x00ff00ff, true);
    request.setUint32(44, 0x7f31a5c9, true);
    request.setUint8(50, 137); request.setUint8(51, 1);
    const surface = (offset, bits) => {
      request.setBigUint64(offset, bits, true);
      request.setInt32(offset + 16, surfaceWidth, true); request.setInt32(offset + 20, height, true);
      request.setInt32(offset + 24, stride, true); request.setUint32(offset + 28, 32, true);
      request.setUint8(offset + 52, 16); request.setUint8(offset + 53, 8);
      request.setUint8(offset + 55, 8); request.setUint8(offset + 56, 8);
      request.setUint8(offset + 57, 8);
    };
    surface(64, dst); surface(128, source);
    instance.exports.kwfex_inline_bind_tlb(host.readBase, host.writeBase, host.tlbValid);
    host.primeRange(dst, length);
    host.primeRange(source, length, { read: true, write: false });
    host.primeRange(rects, rectCount * 16, { read: true, write: false });
    const before = host.readGuest(dst, length);
    const stats = instance.exports.kwfex_inline_stats;
    const hits = Number(stats(INLINE_STATS_PAGE_SLICE_HITS));
    if (local) {
      ensure(rectCount === 2, "local fixture requires two rectangles");
      request.setBigUint64(32, 0n, true);
    }
    const returned = local
      ? instance.exports.kwfex_wine_dib_prim_local_v1(4096n, 4304n, ...coords)
      : instance.exports.kwfex_wine_dib_prim_dispatch_v1(4096n, 4304n);
    const status = view.getInt32(4304, true);
    const sliceHits = Number(stats(INLINE_STATS_PAGE_SLICE_HITS)) - hits;
    const output = host.readGuest(dst, length);
    instance.exports.kwfex_inline_unbind_tlb();
    if (crossing || gap) {
      ensure(returned !== 0 && status !== 0, `M1 ${width} ${scenario}: expected rejection`);
      same(output, before, `M1 ${width} ${scenario}: partial destination write`);
    } else {
      ensure(returned === 0 && status === 0, `M1 ${width} ${scenario}: dispatch failed`);
    }
    return { returned, status, sliceHits, output, firstFault };
  }
  for (const op of [1, 3]) for (const scenario of ["same-page", "cow-ro", "code", "unmapped-src", "fault-order", "alias", "physical-alias", "gap-cow", "gap-src", "long-range"]) {
    if (op === 1 && ["unmapped-src", "fault-order", "alias", "physical-alias", "gap-src"].includes(scenario)) continue;
    const base = run(baseline, op, scenario), candidate = run(multi, op, scenario);
    ensure(base.returned === candidate.returned && base.status === candidate.status,
           `M1 ${width} op=${op} ${scenario}: status differs from baseline`);
    same(candidate.output, base.output, `M1 ${width} op=${op} ${scenario}: output differs`);
    assert.deepEqual(candidate.firstFault, base.firstFault,
                     `M1 ${width} op=${op} ${scenario}: first fault differs`);
    if (!scenario.startsWith("gap-")) {
      for (const module of [baseline, multi]) {
        const local = run(module, op, scenario, true);
        ensure(local.returned === base.returned && local.status === base.status,
               `local rectangles ${width} op=${op} ${scenario}: status differs`);
        same(local.output, base.output, "local rectangles: pixel mismatch");
        assert.deepEqual(local.firstFault, base.firstFault, "local rectangles: fault order differs");
      }
    }
    if (scenario === "gap-cow" || scenario === "gap-src") {
      const expected = scenario === "gap-cow"
        ? { kind: "write", va: 0x99_0200_0000n + PAGE }
        : { kind: "read", va: 0x99_0000_0000n + PAGE };
      assert.deepEqual(base.firstFault, expected, `M1 ${width} ${scenario}: unexpected first fault`);
    }
    if (scenario === "same-page")
      ensure(candidate.sliceHits < base.sliceHits,
             `M1 ${width} op=${op}: expected fewer page probes, got ${candidate.sliceHits}/${base.sliceHits}`);
    if (scenario === "long-range") {
      // The second rectangle revisits 40 pages, beyond the old 16-page
      // cache. Count slice probes only; this is not a timing measurement.
      ensure(base.sliceHits - candidate.sliceHits >= 40,
             `M1 ${width} op=${op}: expected range reuse, probes=${candidate.sliceHits}/${base.sliceHits}`);
      console.log(`KWFEX_C1_M1_MULTI_PROBES width=${width} op=${op} pages=40 baseline=${base.sliceHits} multi=${candidate.sliceHits}`);
    }
  }
  console.log(`KWFEX_C1_M1_MULTI_PREFLIGHT=PASS width=${width} ops=solid,blend cases=same-page,cow-ro,code,unmapped-src,fault-order,alias,physical-alias,gap-cow,gap-src,long-range baseline_parity=1`);
}

function verifyC1M1CopyRuns(width, layout, baseline, copyRuns) {
  const dst = 0x9a_0000_0000n, other = 0x9a_0200_0000n, rects = 0x9a_0400_0000n;
  const cases = [
    { name: "down", x: 4, y: 5, dx: 0, dy: -1 },
    { name: "up", x: 4, y: 4, dx: 0, dy: 1 },
    { name: "right", x: 5, y: 4, dx: -1, dy: 0 },
    { name: "left", x: 4, y: 4, dx: 1, dy: 0 },
    { name: "packed-down", x: 0, y: 1, dx: 0, dy: -1, packed: true },
    { name: "packed-up", x: 0, y: 0, dx: 0, dy: 1, packed: true },
    { name: "60-down-right", x: 4, y: 4, dx: -4, dy: -4, large: true },
    { name: "60-up-left", x: 0, y: 0, dx: 4, dy: 4, large: true },
    { name: "separate", x: 4, y: 4, dx: 0, dy: 0, separate: true },
    ...[-1, 1].flatMap((dy) => ["cow", "code"].map((fault) =>
      ({ name: `${fault}-${dy}`, x: 4, y: dy < 0 ? 5 : 4, dx: 0, dy, fault }))),
    ...[false, true].flatMap((reverse) => ["cow", "code"].map((fault) =>
      ({ name: `60-unaligned-${reverse ? "up" : "down"}-${fault}`,
         x: reverse ? 0 : 4, y: reverse ? 0 : 4, dx: reverse ? 4 : -4,
         dy: reverse ? 4 : -4, large: true, bias: 12, fault }))),
    { name: "252-down", x: 0, y: 4, dx: 0, dy: -4, wide: true },
    { name: "252-up", x: 0, y: 0, dx: 0, dy: 4, wide: true },
    { name: "252-right", x: 4, y: 0, dx: -4, dy: 0, wide: true },
    { name: "252-left", x: 0, y: 0, dx: 4, dy: 0, wide: true },
    { name: "252-down-right", x: 4, y: 4, dx: -4, dy: -4, wide: true },
    { name: "252-up-left", x: 0, y: 0, dx: 4, dy: 4, wide: true },
    ...[false, true].flatMap((reverse) => ["cow", "code"].map((fault) =>
      ({ name: `252-${reverse ? "up" : "down"}-${fault}`,
         x: reverse ? 0 : 4, y: reverse ? 0 : 4, dx: reverse ? 4 : -4,
         dy: reverse ? 4 : -4, wide: true, fault }))),
    { name: "negative-down-right", x: 4, y: 4, dx: -4, dy: -4, negative: true },
    { name: "negative-up-left", x: 0, y: 0, dx: 4, dy: 4, negative: true },
    { name: "negative-right", x: 4, y: 0, dx: -4, dy: 0, negative: true },
    { name: "negative-left", x: 0, y: 0, dx: 4, dy: 0, negative: true },
    ...[false, true].flatMap((reverse) => [
      { name: `negative-padded-${reverse ? "up" : "down"}`,
        x: reverse ? 0 : 4, y: reverse ? 0 : 4, dx: reverse ? 4 : -4,
        dy: reverse ? 4 : -4, negative: true, padding: true, bias: 12 },
      ...["cow", "code"].map((fault) => ({
        name: `negative-padded-${reverse ? "up" : "down"}-${fault}`,
        x: reverse ? 0 : 4, y: reverse ? 0 : 4, dx: reverse ? 4 : -4,
        dy: reverse ? 4 : -4, negative: true, padding: true, bias: 12, fault })),
    ]),
    ...[false, true].map((reverse) => ({
      name: `252-negative-${reverse ? "up" : "down"}`,
      x: reverse ? 0 : 4, y: reverse ? 0 : 4, dx: reverse ? 4 : -4,
      dy: reverse ? 4 : -4, wide: true, negative: true })),
    { name: "252-negative-cow", x: 4, y: 4, dx: -4, dy: -4,
      wide: true, negative: true, fault: "cow" },
  ];
  for (const contiguous of [true, false]) for (const test of cases) {
    const surfaceWidth = test.wide ? 256 : 64, height = surfaceWidth;
    const stride = surfaceWidth * 4 + (test.padding ? 32 : 0);
    const length = stride * height;
    const rowBytes = test.wide ? 252 * 4 : test.packed ? stride : test.large || test.negative ? 60 * 4 : 224;
    const rows = test.wide ? 252 : test.packed ? 63 : test.large || test.negative ? 60 : 56;
    const bias = BigInt(test.bias ?? 0), surfaceDst = dst + bias;
    const surfaceSrc = test.separate ? other + bias : surfaceDst;
    const initial = Uint8Array.from({ length }, (_, i) =>
      Math.imul(i ^ (i >>> 11), 0x9e3779b1) >>> 24);
    const source = test.separate
      ? Uint8Array.from(initial, (v) => v ^ 0x5a) : initial;
    const expected = initial.slice();
    if (!test.fault) for (let row = 0; row < rows; row++) {
      // Work from the original physical snapshot, including untouched padding.
      const physicalRow = (y) => test.negative ? height - 1 - y : y;
      const from = physicalRow(test.y + test.dy + row) * stride + (test.x + test.dx) * 4;
      const to = physicalRow(test.y + row) * stride + test.x * 4;
      expected.set(source.subarray(from, from + rowBytes), to);
    }
    function run(wasm) {
      const host = new GuestMemory(layout, null, { trapOnUnmapped: false });
      const map = contiguous ? host.mapContiguousRange.bind(host) : host.mapRange.bind(host);
      if (test.wide) host.mapRange(dst - 16n, 16);
      map(dst, length + Number(bias) + (bias || test.wide ? 16 : 0));
      if (test.separate) map(surfaceSrc, length);
      host.mapRange(rects, 16);
      const edge = new Uint8Array(Number(bias) + 16).fill(0xa7);
      if (bias) {
        host.writeGuest(dst, edge.subarray(0, Number(bias)));
        host.writeGuest(surfaceDst + BigInt(length), edge.subarray(Number(bias)));
      }
      const wideGuard = new Uint8Array(16).fill(0x6d);
      if (test.wide) {
        host.writeGuest(dst - 16n, wideGuard);
        host.writeGuest(surfaceDst + BigInt(length), wideGuard);
      }
      host.writeGuest(surfaceDst, initial);
      if (test.separate) host.writeGuest(surfaceSrc, source);
      const rect = new Uint8Array(16), rv = new DataView(rect.buffer);
      [test.x, test.y, test.x + rowBytes / 4, test.y + rows]
        .forEach((v, i) => rv.setInt32(i * 4, v, true));
      host.writeGuest(rects, rect);
      const faultPage = dst + (test.wide ? 32n : 2n) * PAGE;
      if (test.fault === "cow") host.setWritable(faultPage, false);
      if (test.fault === "code") host.markCodePage(faultPage);
      const imports = host.imports(true);
      let firstFault = null;
      const record = (kind, va) => { firstFault ??= { kind, va: BigInt(va) }; };
      for (const name of ["load_u8", "load_u16", "load_u32", "load_u64"]) {
        const load = imports.kwfex_guestva[name];
        imports.kwfex_guestva[name] = (va) => {
          const entry = host.pages.get(BigInt(va) & ~PAGE_MASK);
          if (!entry || !entry.readable) record("read", va);
          return load(va);
        };
      }
      imports.kwfex_guestva.check_write = (va) => {
        const entry = host.pages.get(BigInt(va) & ~PAGE_MASK);
        if (!entry || !entry.writable) { record("write", va); return 2; }
        if (entry.codeGuard) { record("write", va); return 6; }
        host.fillTlb(va, true);
        return 0;
      };
      const instance = new WebAssembly.Instance(new WebAssembly.Module(wasm), imports);
      const view = privateView(instance);
      new Uint8Array(view.buffer, 4096, 192).fill(0);
      const request = new DataView(view.buffer, 4096, 192);
      request.setUint32(0, 0x4b504631, true); request.setUint32(4, 1, true);
      request.setUint32(8, 2, true); request.setUint32(16, 1, true);
      request.setInt32(20, test.dx, true); request.setInt32(24, test.dy, true);
      request.setUint32(28, 13, true); request.setBigUint64(32, rects, true);
      request.setUint32(52, test.separate ? 0 : 2, true);
      const surface = (offset, bits) => {
        // Negative stride points at logical row zero, the highest physical row.
        request.setBigUint64(offset, bits + (test.negative ? BigInt((height - 1) * stride) : 0n), true);
        request.setInt32(offset + 16, surfaceWidth, true);
        request.setInt32(offset + 20, height, true);
        request.setInt32(offset + 24, test.negative ? -stride : stride, true);
        request.setUint32(offset + 28, 32, true);
        request.setUint8(offset + 52, 16); request.setUint8(offset + 53, 8);
        request.setUint8(offset + 55, 8); request.setUint8(offset + 56, 8);
        request.setUint8(offset + 57, 8);
      };
      surface(64, surfaceDst); surface(128, surfaceSrc);
      instance.exports.kwfex_inline_bind_tlb(host.readBase, host.writeBase, host.tlbValid);
      host.primeRange(surfaceDst, length);
      host.primeRange(surfaceSrc, length, { read: true, write: false });
      host.primeRange(rects, 16, { read: true, write: false });
      const stats = instance.exports.kwfex_inline_stats;
      const hitsBefore = Number(stats(INLINE_STATS_PAGE_SLICE_HITS));
      const returned = instance.exports.kwfex_wine_dib_prim_dispatch_v1(4096n, 4304n);
      const status = view.getInt32(4304, true);
      const sliceHits = Number(stats(INLINE_STATS_PAGE_SLICE_HITS)) - hitsBefore;
      instance.exports.kwfex_inline_unbind_tlb();
      if (test.separate) same(host.readGuest(surfaceSrc, length), source, "copy source changed");
      if (bias) {
        same(host.readGuest(dst, Number(bias)), edge.subarray(0, Number(bias)), "copy prefix changed");
        same(host.readGuest(surfaceDst + BigInt(length), 16), edge.subarray(Number(bias)), "copy suffix changed");
      }
      if (test.wide) {
        same(host.readGuest(dst - 16n, 16), wideGuard, "wide copy prefix changed");
        same(host.readGuest(surfaceDst + BigInt(length), 16), wideGuard, "wide copy suffix changed");
      }
      return { returned, status, firstFault, sliceHits, output: host.readGuest(surfaceDst, length) };
    }
    const base = run(baseline), candidate = run(copyRuns);
    const label = `M1 copy-runs ${width} ${test.name} contiguous=${contiguous}`;
    ensure(base.returned === candidate.returned && base.status === candidate.status,
           `${label}: status differs`);
    // A primed code_flag is rejected inside the inline write helper.
    // Only a missing write translation (COW) must reach check_write.
    if (test.fault === "code") {
      assert.deepEqual([base.returned, base.status, base.firstFault], [-1, -6, null],
                       `${label}: expected inline code-page rejection`);
    } else if (test.fault === "cow") {
      ensure(base.returned === -1 && base.status < 0 && base.firstFault?.kind === "write" &&
             (base.firstFault.va & ~PAGE_MASK) === dst + (test.wide ? 32n : 2n) * PAGE,
             `${label}: expected a write probe on the protected page, status=${base.status}`);
    } else {
      assert.deepEqual([base.returned, base.status, base.firstFault], [0, 0, null],
                       `${label}: unexpected status or fault`);
    }
    assert.deepEqual(candidate.firstFault, base.firstFault, `${label}: fault differs`);
    same(base.output, expected, `${label}: baseline differs from snapshot`);
    same(candidate.output, expected, `${label}: copy-runs differs from snapshot`);
    if (!contiguous && test.wide && !test.fault) {
      // A plan that exhausts its capacity and replays the checked per-row
      // loop still beats the baseline on preflight alone. Exclude that case.
      ensure(candidate.sliceHits > 0 && candidate.sliceHits < 2 * rows,
             `${label}: fragmented plan replayed per-row copies, slices=${candidate.sliceHits}`);
      console.log(`KWFEX_C1_FRAGMENTED_COPY width=${width} case=${test.name} baseline=${base.sliceHits} candidate=${candidate.sliceHits}`);
    }
    if (contiguous && !test.fault && !test.separate) {
      // The original copy acquires slices per row; the run helper batches
      // them. These counters establish path entry, not a timing result.
      ensure(candidate.sliceHits < base.sliceHits,
             `${label}: run helper not observed, slices=${candidate.sliceHits}/${base.sliceHits}`);
      if (test.negative)
        ensure(candidate.sliceHits > 0 && candidate.sliceHits < rows,
               `${label}: negative-stride copy did not batch its pixel slices, slices=${candidate.sliceHits}`);
      if (test.large)
        ensure(candidate.sliceHits < 32,
               `${label}: 60x60 preflight was not reduced to page probes, slices=${candidate.sliceHits}`);
      console.log(`KWFEX_C1_M1_COPY_RUNS_SLICES width=${width} case=${test.name} baseline=${base.sliceHits} candidate=${candidate.sliceHits}`);
    }
  }
  console.log(`KWFEX_C1_M1_COPY_RUNS_PREFLIGHT=PASS width=${width} rects=60x60,252x252 directions=up,down,left,right,diagonal strides=positive,negative layouts=contiguous,fragmented faults=cow,code padding=checked baseline_parity=1`);
}

function verifyC1GuestVaAtomics(rawPath) {
  const raw = new Uint8Array(readFileSync(rawPath));
  const variants = [
    ["up64", up64Layout, false],
    ["up64_shared", up64Layout, true],
    ["up32", up32Layout, false],
    ["up32_shared", up32Layout, true],
  ];
  const summaries = {};
  const exported = (ex, operation, width) => {
    const fn = ex[`kwfex_guestva_atomic_${operation}_u${width}`];
    ensure(typeof fn === "function", `C1 atomics missing ${operation} u${width} export`);
    return fn;
  };
  const expectTrap = (fn, label) => {
    let error = null;
    try { fn(); } catch (caught) { error = caught; }
    ensure(error instanceof WebAssembly.RuntimeError,
           `${label}: expected a guest runtime trap, caught ${error?.name ?? "no exception"}: ${error?.message ?? ""}`);
  };

  for (const [label, baseLayout, shared] of variants) {
    const isMem64 = baseLayout.backingMemType === "memory64";
    const layout = shared
      ? { ...baseLayout, backing_shared: true, backing_min_pages: 64, backing_max_pages: 128 }
      : { ...baseLayout, backing_shared: false };
    const { d } = z3.emitGuestVAVariants(raw, { tlbLayout: layout, emitCounters: true });
    const module = new WebAssembly.Module(d.wasm);
    const functionImports = WebAssembly.Module.imports(module).filter((item) => item.kind === "function");
    ensure(functionImports.length === 12,
           `${label}: expected exactly 12 default imports, found ${functionImports.length}`);
    ensure(!functionImports.some((item) => item.module === "kwfex_guestva_raw" ||
                                           item.module === "kwfex_backing_raw"),
           `${label}: raw atomic imports remained after Z3 lowering`);
    if (shared) {
      ensure(d.report.verification.backingDirectAtomicOps >= 18,
             `${label}: missing direct shared-memory atomic instructions`);
    } else {
      ensure(d.report.verification.backingDirectAtomicOps === 0,
             `${label}: unshared module unexpectedly contains Wasm atomic instructions`);
    }

    const memory = isMem64
      ? new WebAssembly.Memory({ initial: 64n, address: "i64", ...(shared ? { maximum: 128n, shared: true } : {}) })
      : new WebAssembly.Memory({ initial: 64, ...(shared ? { maximum: 128, shared: true } : {}) });
    const host = new GuestMemory(layout, memory);
    const ex = instantiate(d.wasm, host, true).exports;
    const base = isMem64 ? 0x80_0100_0000n : 0x8001_0000n;
    host.mapRange(base, 4096);
    host.primeRange(base, 4096, { read: true, write: true });

    const load32 = exported(ex, "load", 32);
    const store32 = exported(ex, "store", 32);
    const add32 = exported(ex, "rmw_add", 32);
    const sub32 = exported(ex, "rmw_sub", 32);
    const and32 = exported(ex, "rmw_and", 32);
    const or32 = exported(ex, "rmw_or", 32);
    const xor32 = exported(ex, "rmw_xor", 32);
    const xchg32 = exported(ex, "rmw_xchg", 32);
    const cas32 = exported(ex, "cmpxchg", 32);
    const va32 = base + 0x100n;
    store32(va32, 10);
    ensure(load32(va32) === 10 && add32(va32, 5) === 10 && load32(va32) === 15,
           `${label}: u32 load/store/add old-value behavior mismatch`);
    ensure(sub32(va32, 3) === 15 && or32(va32, 0x80) === 12 &&
           and32(va32, 0x7f) === 0x8c && xor32(va32, 3) === 0x0c &&
           xchg32(va32, 0xa5) === 0x0f && load32(va32) === 0xa5,
           `${label}: u32 sub/and/or/xor/xchg behavior mismatch`);
    ensure(cas32(va32, 0x77, 0x99) === 0xa5 && load32(va32) === 0xa5 &&
           cas32(va32, 0xa5, 0x1234) === 0xa5 && load32(va32) === 0x1234,
           `${label}: u32 cmpxchg mismatch/failure old values mismatch`);

    const load64 = exported(ex, "load", 64);
    const store64 = exported(ex, "store", 64);
    const add64 = exported(ex, "rmw_add", 64);
    const sub64 = exported(ex, "rmw_sub", 64);
    const and64 = exported(ex, "rmw_and", 64);
    const or64 = exported(ex, "rmw_or", 64);
    const xor64 = exported(ex, "rmw_xor", 64);
    const xchg64 = exported(ex, "rmw_xchg", 64);
    const cas64 = exported(ex, "cmpxchg", 64);
    const asU64 = (value) => BigInt.asUintN(64, value);
    const va64 = base + 0x108n;
    store64(va64, 0x1_0000_0000n);
    ensure(asU64(load64(va64)) === 0x1_0000_0000n &&
           asU64(add64(va64, 5n)) === 0x1_0000_0000n &&
           asU64(load64(va64)) === 0x1_0000_0005n &&
           asU64(sub64(va64, 2n)) === 0x1_0000_0005n &&
           asU64(load64(va64)) === 0x1_0000_0003n,
           `${label}: u64 load/store/add/sub behavior mismatch`);
    ensure(asU64(or64(va64, 0x100n)) === 0x1_0000_0003n &&
           asU64(and64(va64, 0x1_0000_00ffn)) === 0x1_0000_0103n &&
           asU64(xor64(va64, 3n)) === 0x1_0000_0003n &&
           asU64(xchg64(va64, 0xdeadbeefcafebaben)) === 0x1_0000_0000n &&
           asU64(load64(va64)) === 0xdeadbeefcafebaben,
           `${label}: u64 and/or/xor/xchg behavior mismatch`);
    ensure(asU64(cas64(va64, 1n, 2n)) === 0xdeadbeefcafebaben &&
           asU64(load64(va64)) === 0xdeadbeefcafebaben &&
           asU64(cas64(va64, 0xdeadbeefcafebaben, 0x123456789abcdef0n)) ===
             0xdeadbeefcafebaben &&
           asU64(load64(va64)) === 0x123456789abcdef0n,
           `${label}: u64 cmpxchg mismatch/failure old values mismatch`);

    const beforeMisaligned = host.readGuest(va32, 32);
    expectTrap(() => store32(va32 + 1n, 0xffffffff), `${label} misaligned u32`);
    expectTrap(() => add64(va64 + 4n, 1n), `${label} misaligned u64`);
    same(host.readGuest(va32, 32), beforeMisaligned,
         `${label}: misaligned atomic operation mutated guest bytes`);

    const cow = base + 0x2000n;
    host.mapRange(cow, 4096);
    host.setWritable(cow, false);
    host.fillTlb(cow, false);
    host.fillTlb(cow, true);
    const cowBefore = host.readGuest(cow, 16);
    expectTrap(() => store32(cow, 0x55), `${label} COW_RO u32`);
    same(host.readGuest(cow, 16), cowBefore, `${label}: COW_RO atomic mutated bytes`);

    const code = base + 0x3000n;
    host.mapRange(code, 4096);
    host.markCodePage(code);
    host.fillTlb(code, false);
    host.fillTlb(code, true);
    const codeBefore = host.readGuest(code, 16);
    expectTrap(() => add64(code, 1n), `${label} code_flag u64`);
    same(host.readGuest(code, 16), codeBefore, `${label}: code_flag atomic mutated bytes`);

    const unmapped = base + 0x5000n;
    ensure(!host.pages.has(unmapped), `${label}: unmapped test address was unexpectedly mapped`);
    const beforeUnmapped = host.readGuest(va32, 32);
    expectTrap(() => load32(unmapped), `${label} unmapped u32 load`);
    expectTrap(() => store64(unmapped, 1n), `${label} unmapped u64 store`);
    same(host.readGuest(va32, 32), beforeUnmapped,
         `${label}: unmapped atomic fault changed mapped guest bytes`);

    const wasmPath = `${outDir}/guestva-c1-atomics-mode-d-${label}.wasm`;
    writeFileSync(wasmPath, d.wasm);
    summaries[label] = {
      shared,
      operations: 18,
      default_function_imports: functionImports.length,
      backing_direct_atomic_ops: d.report.verification.backingDirectAtomicOps,
      output_sha256: sha256(d.wasm),
      fail_closed: { misaligned: "trap/-3/0-bytes", cow_ro: "trap/-5/0-bytes",
                     code_flag: "trap/-6/0-bytes", unmapped: "trap/-1/0-bytes" },
    };
  }
  const report = {
    schema: "kwfex.c1-guestva-atomics.v1",
    evidenceLabel: "generated_code_and_mock_tlb_only",
    liveLinuxIntegration: false,
    operations: 18,
    variants: summaries,
  };
  writeFileSync(`${outDir}/guestva-c1-atomics-report.json`, `${JSON.stringify(report, null, 2)}\n`);
  console.log("KWFEX_GUESTVA_C11_ATOMICS_E2E=PASS ops=18 variants=up64,up64_shared,up32,up32_shared imports=12 fault_traps=misaligned,cow_ro,code_flag,unmapped bytes_mutated=0 liveLinuxIntegration=false");
  return report;
}

function setPrivateBytes(instance, offset, bytes) {
  const memory = instance.exports.memory;
  ensure(memory instanceof WebAssembly.Memory, "private memory export missing");
  new Uint8Array(memory.buffer, offset, bytes.length).set(bytes);
}

function privateView(instance) {
  const memory = instance.exports.memory;
  ensure(memory instanceof WebAssembly.Memory, "private memory export missing");
  return new DataView(memory.buffer);
}

function ordinaryInput(host, instance) {
  const base = 0x80_0000_0000n;
  const root = base + 0x100n;
  const child = base + 0x180n;
  const pixel = base + 0x500n;
  host.mapRange(base, 4096);
  const node = new Uint8Array(40);
  const ndv = new DataView(node.buffer);
  ndv.setBigUint64(0, child, true);
  ndv.setInt8(8, -7);
  ndv.setUint16(10, 0x9234, true);
  ndv.setUint32(12, 0x12345678, true);
  ndv.setBigUint64(16, 0x1234567887654321n, true);
  ndv.setUint8(24, 0x7e);
  ndv.setInt16(26, -1234, true);
  ndv.setInt32(28, -0x1234567, true);
  ndv.setBigInt64(32, -0x123456789abcdn, true);
  host.writeGuest(root, node);
  host.writeGuest(child, node);
  host.writeGuest(pixel, new Uint8Array([0x42, 0x12, 0x83, 0x44]));
  const info = new Uint8Array(16);
  const idv = new DataView(info.buffer);
  idv.setBigUint64(0, pixel, true);
  idv.setBigInt64(8, 3n, true);
  setPrivateBytes(instance, 1024, info);
  const result = instance.exports.kwfex_guestva_frontend_case(root, 1024n, 1);
  const modified = host.readGuest(root, 40);
  const modifiedChild = host.readGuest(child, 40);
  const modifiedPixel = host.readGuest(pixel, 1);
  const unalignedBase = base + 0x900n;
  const unalignedBytes = new Uint8Array(24);
  const udv = new DataView(unalignedBytes.buffer);
  udv.setUint16(1, 0x8137, true);
  udv.setUint32(5, 0xdeadbeef, true);
  udv.setBigUint64(9, 0x8123456789abcdefn, true);
  host.writeGuest(unalignedBase, unalignedBytes);
  const unalignedResult = instance.exports.kwfex_guestva_unaligned_roundtrip(unalignedBase, 0x1234);
  const unalignedAfter = host.readGuest(unalignedBase, 24);
  return { result, modified, modifiedChild, modifiedPixel, unalignedResult, unalignedAfter };
}

function fpRoundTrip(host, instance) {
  const va = 0x80_0000_0800n;
  host.mapRange(va, 64);
  const f32va = va + 4n;
  const f64va = va + 16n;
  const stores = new DataView(new ArrayBuffer(16));
  stores.setUint32(0, 0x80000000, true);
  stores.setBigUint64(8, 0x400921fb54442d18n, true);
  host.writeGuest(f32va, new Uint8Array(stores.buffer, 0, 4));
  host.writeGuest(f64va, new Uint8Array(stores.buffer, 8, 8));
  const loaded32 = instance.exports.kwfex_guestva_load_f32(f32va);
  const loaded64 = instance.exports.kwfex_guestva_load_f64(f64va);
  ensure(Object.is(loaded32, -0), "f32 GuestVA load did not preserve negative zero bits");
  ensure(Object.is(loaded64, Math.PI), "f64 GuestVA load did not preserve the exact seeded value");
  instance.exports.kwfex_guestva_store_f32(f32va + 4n, -0.0);
  instance.exports.kwfex_guestva_store_f64(f64va + 8n, 1.25);
  const output = host.readGuest(f32va + 4n, 24);
  const outView = new DataView(output.buffer, output.byteOffset, output.byteLength);
  ensure(outView.getUint32(0, true) === 0x80000000, "f32 GuestVA store lost negative-zero bits");
  ensure(outView.getBigUint64(16, true) === 0x3ff4000000000000n, "f64 GuestVA store bits mismatch");
  return { loaded32Bits: 0x80000000, loaded64, output };
}

function putDib(view, offset, bits, color, stride, bitCount, shifts, lens,
                width = 8, height = 2) {
  view.setBigUint64(offset, bits, true);
  view.setBigUint64(offset + 8, color, true);
  view.setInt32(offset + 16, bitCount, true);
  view.setInt32(offset + 20, width, true);
  view.setInt32(offset + 24, height, true);
  view.setInt32(offset + 28, stride, true);
  view.setUint32(offset + 32, 0, true);
  view.setUint32(offset + 36, 0, true);
  view.setUint32(offset + 40, 0, true);
  view.setUint32(offset + 44, 0, true);
  view.setInt32(offset + 48, shifts[0], true);
  view.setInt32(offset + 52, shifts[1], true);
  view.setInt32(offset + 56, shifts[2], true);
  view.setInt32(offset + 60, lens[0], true);
  view.setInt32(offset + 64, lens[1], true);
  view.setInt32(offset + 68, lens[2], true);
  view.setUint32(offset + 72, 3, true);
  view.setUint32(offset + 76, 0, true);
}

function wineCase(host, instance, negativeStride) {
  const srcBase = 0x90_0000_0000n;
  const dstBase = 0x90_0000_2000n;
  const colorVa = 0x90_0000_4000n;
  host.mapRange(srcBase, 4096);
  host.mapRange(dstBase, 4096);
  host.mapRange(colorVa, 4096);
  const srcBytes = new Uint8Array(64);
  const dstBytes = new Uint8Array(64);
  for (let i = 0; i < srcBytes.length; i++) {
    srcBytes[i] = (i * 29 + 17) & 0xff;
    dstBytes[i] = (i * 11 + 93) & 0xff;
  }
  host.writeGuest(srcBase, srcBytes);
  host.writeGuest(dstBase, dstBytes);
  host.writeGuest(colorVa, new Uint8Array([1, 2, 0x33, 0, 4, 5, 0x66, 0]));

  const view = privateView(instance);
  const srcBits32 = negativeStride ? srcBase + 32n : srcBase;
  const dstBits32 = negativeStride ? dstBase + 32n : dstBase;
  const stride32 = negativeStride ? -32 : 32;
  putDib(view, 2048, srcBits32, colorVa, stride32, 32, [16, 8, 0], [8, 8, 8]);
  putDib(view, 2176, dstBits32, colorVa, stride32, 32, [16, 8, 0], [8, 8, 8]);
  const rect = new DataView(view.buffer, 2304, 16);
  rect.setInt32(0, 0, true); rect.setInt32(4, 0, true);
  rect.setInt32(8, 4, true); rect.setInt32(12, 2, true);
  const point = new DataView(view.buffer, 2336, 8);
  point.setInt32(0, 0, true); point.setInt32(4, 0, true);

  instance.exports.kwfex_wine_blend_8888(2176n, 2304n, 2048n, 2336n);
  const out8888 = host.readGuest(dstBase, 64);

  host.writeGuest(dstBase, dstBytes);
  putDib(view, 2048, srcBits32, colorVa, stride32, 32, [16, 8, 0], [8, 8, 8]);
  putDib(view, 2176, dstBits32, colorVa, stride32, 32, [16, 8, 0], [8, 8, 8]);
  instance.exports.kwfex_wine_blend_32(2176n, 2304n, 2048n, 2336n);
  const out32 = host.readGuest(dstBase, 64);

  host.writeGuest(dstBase, dstBytes);
  const dstBits16 = negativeStride ? dstBase + 16n : dstBase;
  const stride16 = negativeStride ? -16 : 16;
  putDib(view, 2176, dstBits16, colorVa, stride16, 16, [10, 5, 0], [5, 5, 5]);
  instance.exports.kwfex_wine_blend_555(2176n, 2304n, 2048n, 2336n);
  const out555 = host.readGuest(dstBase, 64);

  host.writeGuest(dstBase, dstBytes);
  putDib(view, 2176, dstBits16, colorVa, stride16, 16, [11, 5, 0], [5, 6, 5]);
  instance.exports.kwfex_wine_blend_565(2176n, 2304n, 2048n, 2336n);
  const out565 = host.readGuest(dstBase, 64);
  const tableRed = instance.exports.kwfex_wine_color_table_probe(2048n, 1);
  return { out8888, out32, out555, out565, tableRed };
}

function prepareWineBlend(host, instance, width, height, exportName,
                          { contiguous = false, negativeStride = false } = {}) {
  const srcBase = 0x92_0000_0000n;
  const dstBytesPerPixel = /blend_(?:555|565)/.test(exportName) ? 2 : 4;
  const srcByteLength = width * height * 4;
  const dstByteLength = width * height * dstBytesPerPixel;
  const byteLength = Math.max(srcByteLength, dstByteLength);
  const rangeSpacing = BigInt(Math.ceil(byteLength / 4096) * 4096 + 0x10000);
  const dstBase = srcBase + rangeSpacing;
  const colorVa = dstBase + rangeSpacing;
  const mapPixelRange = contiguous
    ? host.mapContiguousRange.bind(host) : host.mapRange.bind(host);
  mapPixelRange(srcBase, byteLength);
  mapPixelRange(dstBase, byteLength);
  host.mapRange(colorVa, 4096);

  const srcBytes = new Uint8Array(byteLength);
  const dstBytes = new Uint8Array(byteLength);
  for (let i = 0; i < byteLength; i++) {
    srcBytes[i] = (i * 29 + 17) & 0xff;
    dstBytes[i] = (i * 11 + 93) & 0xff;
  }
  host.writeGuest(srcBase, srcBytes);
  host.writeGuest(dstBase, dstBytes);
  host.writeGuest(colorVa, new Uint8Array([1, 2, 0x33, 0, 4, 5, 0x66, 0]));

  const view = privateView(instance);
  const srcRowStride = width * 4;
  const dstRowStride = width * dstBytesPerPixel;
  const srcStride = negativeStride ? -srcRowStride : srcRowStride;
  const dstStride = negativeStride ? -dstRowStride : dstRowStride;
  const srcBits = negativeStride ? srcBase + BigInt((height - 1) * srcRowStride) : srcBase;
  const dstBits = negativeStride ? dstBase + BigInt((height - 1) * dstRowStride) : dstBase;
  putDib(view, 2048, srcBits, colorVa, srcStride, 32,
         [16, 8, 0], [8, 8, 8], width, height);
  const is565 = /blend_565/.test(exportName);
  putDib(view, 2176, dstBits, colorVa, dstStride, dstBytesPerPixel * 8,
         dstBytesPerPixel === 2
           ? (is565 ? [11, 5, 0] : [10, 5, 0]) : [16, 8, 0],
         dstBytesPerPixel === 2
           ? (is565 ? [5, 6, 5] : [5, 5, 5]) : [8, 8, 8], width, height);
  const rect = new DataView(view.buffer, 2304, 16);
  rect.setInt32(0, 0, true); rect.setInt32(4, 0, true);
  rect.setInt32(8, width, true); rect.setInt32(12, height, true);
  const point = new DataView(view.buffer, 2336, 8);
  point.setInt32(0, 0, true); point.setInt32(4, 0, true);

  return {
    srcBase,
    dstBase,
    byteLength,
    srcByteLength,
    dstByteLength,
    run: () => instance.exports[exportName](2176n, 2304n, 2048n, 2336n),
    runWith: (name, ...args) =>
      instance.exports[name](2176n, 2304n, 2048n, 2336n, ...args),
    output: () => host.readGuest(dstBase, byteLength),
    reset: () => host.writeGuest(dstBase, dstBytes),
  };
}

function prepareWineSolid32(host, instance, width, height,
                            { exportName = "kwfex_wine_solid_32", negativeStride = false,
                              contiguous = false } = {}) {
  const dstBase = 0x93_0000_0000n;
  const byteLength = width * height * 4;
  const colorVa = dstBase + BigInt(Math.ceil(byteLength / 4096) * 4096 + 0x10000);
  (contiguous ? host.mapContiguousRange.bind(host) : host.mapRange.bind(host))(
    dstBase, byteLength);
  host.mapRange(colorVa, 4096);
  const dstBytes = Uint8Array.from({ length: byteLength }, (_, i) => (i * 17 + 0x61) & 0xff);
  host.writeGuest(dstBase, dstBytes);
  const view = privateView(instance);
  const rowStride = width * 4;
  const dstBits = negativeStride ? dstBase + BigInt((height - 1) * rowStride) : dstBase;
  putDib(view, 2176, dstBits, colorVa, negativeStride ? -rowStride : rowStride, 32,
         [16, 8, 0], [8, 8, 8], width, height);
  const rect = new DataView(view.buffer, 2304, 16);
  rect.setInt32(0, 0, true); rect.setInt32(4, 0, true);
  rect.setInt32(8, width, true); rect.setInt32(12, height, true);
  return {
    dstBase,
    byteLength,
    run: () => instance.exports[exportName](2176n, 2304n, 0x7f31a5c9),
    runWith: (name) => instance.exports[name](2176n, 2304n, 0x7f31a5c9),
    output: () => host.readGuest(dstBase, byteLength),
    reset: () => host.writeGuest(dstBase, dstBytes),
  };
}

function prepareWineCopy32(host, instance, width, height,
                           { alias = false, exportName = "kwfex_wine_copy_rect_32",
                             negativeStride = false, contiguous = false } = {}) {
  const srcBase = 0x94_0000_0000n;
  const byteLength = width * height * 4;
  const rangeSpacing = BigInt(Math.ceil(byteLength / 4096) * 4096 + 0x10000);
  const dstBase = srcBase + rangeSpacing;
  const colorVa = dstBase + rangeSpacing;
  const mapPixelRange = contiguous
    ? host.mapContiguousRange.bind(host) : host.mapRange.bind(host);
  if (alias) {
    host.mapPage(srcBase);
    host.mapAliasPage(dstBase, srcBase);
  } else {
    mapPixelRange(srcBase, byteLength);
    mapPixelRange(dstBase, byteLength);
  }
  host.mapRange(colorVa, 4096);
  const srcBytes = Uint8Array.from({ length: byteLength }, (_, i) => (i * 23 + 0x37) & 0xff);
  const dstBytes = Uint8Array.from({ length: byteLength }, (_, i) => (i * 13 + 0x95) & 0xff);
  host.writeGuest(srcBase, srcBytes);
  host.writeGuest(dstBase, dstBytes);
  const view = privateView(instance);
  const rowStride = width * 4;
  const sourceBits = negativeStride ? srcBase + BigInt((height - 1) * rowStride) : srcBase;
  const destinationBits = negativeStride ? dstBase + BigInt((height - 1) * rowStride) : dstBase;
  putDib(view, 2048, sourceBits, colorVa, negativeStride ? -rowStride : rowStride, 32,
         [16, 8, 0], [8, 8, 8], width, height);
  putDib(view, 2176, destinationBits, colorVa, negativeStride ? -rowStride : rowStride, 32,
         [16, 8, 0], [8, 8, 8], width, height);
  const rect = new DataView(view.buffer, 2304, 16);
  rect.setInt32(0, 0, true); rect.setInt32(4, 0, true);
  rect.setInt32(8, width, true); rect.setInt32(12, height, true);
  const origin = new DataView(view.buffer, 2336, 8);
  origin.setInt32(0, 0, true); origin.setInt32(4, 0, true);
  return {
    srcBase,
    dstBase,
    byteLength,
    run: () => instance.exports[exportName](2176n, 2304n, 2048n, 2336n),
    runWith: (name) => instance.exports[name](2176n, 2304n, 2048n, 2336n),
    output: () => host.readGuest(dstBase, byteLength),
    reset: () => {
      host.writeGuest(srcBase, srcBytes);
      host.writeGuest(dstBase, dstBytes);
    },
  };
}

function verifyC1AtomicWinePreflight(scalar, simd) {
  const kernels = [
    {
      name: "blend_8888",
      mode: "const_alpha",
      normal: "kwfex_wine_blend_8888",
      atomic: "kwfex_c1_atomic_blend_8888",
      prepare: (host, instance, width, height, exportName, options) =>
        prepareWineBlend(host, instance, width, height, exportName, options),
      readsSource: true,
    },
    {
      name: "blend_32",
      mode: "const_alpha",
      normal: "kwfex_wine_blend_32",
      atomic: "kwfex_c1_atomic_blend_32",
      prepare: (host, instance, width, height, exportName, options) =>
        prepareWineBlend(host, instance, width, height, exportName, options),
      readsSource: true,
    },
    {
      name: "blend_555",
      mode: "mixed_width_16_32",
      normal: "kwfex_wine_blend_555",
      atomic: "kwfex_c1_atomic_blend_555",
      prepare: (host, instance, width, height, exportName, options) =>
        prepareWineBlend(host, instance, width, height, exportName, options),
      readsSource: true,
    },
    {
      name: "blend_565",
      mode: "mixed_width_16_32",
      normal: "kwfex_wine_blend_565",
      atomic: "kwfex_c1_atomic_blend_565",
      prepare: (host, instance, width, height, exportName, options) =>
        prepareWineBlend(host, instance, width, height, exportName, options),
      readsSource: true,
    },
    {
      name: "blend_555_src_alpha_255",
      mode: "src_alpha_255",
      normal: "kwfex_wine_blend_555_src_alpha_255",
      atomic: "kwfex_c1_atomic_blend_555_src_alpha_255",
      prepare: (host, instance, width, height, exportName, options) =>
        prepareWineBlend(host, instance, width, height, exportName, options),
      readsSource: true,
    },
    {
      name: "blend_555_src_alpha_200",
      mode: "src_alpha_const",
      normal: "kwfex_wine_blend_555_src_alpha_200",
      atomic: "kwfex_c1_atomic_blend_555_src_alpha_200",
      prepare: (host, instance, width, height, exportName, options) =>
        prepareWineBlend(host, instance, width, height, exportName, options),
      readsSource: true,
    },
    {
      name: "blend_565_src_alpha_255",
      mode: "src_alpha_255",
      normal: "kwfex_wine_blend_565_src_alpha_255",
      atomic: "kwfex_c1_atomic_blend_565_src_alpha_255",
      prepare: (host, instance, width, height, exportName, options) =>
        prepareWineBlend(host, instance, width, height, exportName, options),
      readsSource: true,
    },
    {
      name: "blend_565_src_alpha_200",
      mode: "src_alpha_const",
      normal: "kwfex_wine_blend_565_src_alpha_200",
      atomic: "kwfex_c1_atomic_blend_565_src_alpha_200",
      prepare: (host, instance, width, height, exportName, options) =>
        prepareWineBlend(host, instance, width, height, exportName, options),
      readsSource: true,
    },
    {
      name: "blend_8888_src_alpha_255",
      mode: "src_alpha_255",
      normal: "kwfex_wine_blend_8888_src_alpha_255",
      atomic: "kwfex_c1_atomic_blend_8888_src_alpha_255",
      prepare: (host, instance, width, height, exportName, options) =>
        prepareWineBlend(host, instance, width, height, exportName, options),
      readsSource: true,
    },
    {
      name: "blend_8888_src_alpha_200",
      mode: "src_alpha_const",
      normal: "kwfex_wine_blend_8888_src_alpha_200",
      atomic: "kwfex_c1_atomic_blend_8888_src_alpha_200",
      prepare: (host, instance, width, height, exportName, options) =>
        prepareWineBlend(host, instance, width, height, exportName, options),
      readsSource: true,
    },
    {
      name: "blend_32_src_alpha_255",
      mode: "src_alpha_255",
      normal: "kwfex_wine_blend_32_src_alpha_255",
      atomic: "kwfex_c1_atomic_blend_32_src_alpha_255",
      prepare: (host, instance, width, height, exportName, options) =>
        prepareWineBlend(host, instance, width, height, exportName, options),
      readsSource: true,
    },
    {
      name: "blend_32_src_alpha_200",
      mode: "src_alpha_const",
      normal: "kwfex_wine_blend_32_src_alpha_200",
      atomic: "kwfex_c1_atomic_blend_32_src_alpha_200",
      prepare: (host, instance, width, height, exportName, options) =>
        prepareWineBlend(host, instance, width, height, exportName, options),
      readsSource: true,
    },
    {
      name: "solid_32",
      normal: "kwfex_wine_solid_32",
      atomic: "kwfex_c1_atomic_solid_32",
      prepare: (host, instance, width, height, exportName, options) =>
        prepareWineSolid32(host, instance, width, height, { ...options, exportName }),
      readsSource: false,
    },
    {
      name: "copy_rect_32",
      normal: "kwfex_wine_copy_rect_32",
      atomic: "kwfex_c1_atomic_copy_rect_32",
      prepare: (host, instance, width, height, exportName, options) =>
        prepareWineCopy32(host, instance, width, height, { ...options, exportName }),
      readsSource: true,
    },
  ];
  const variants = [
    ["scalar", scalar, up64Layout, scalar.c, scalar.d64],
    ["scalar", scalar, up32Layout, scalar.c32, scalar.d32],
    ["simd", simd, up64Layout, simd.c, simd.d64],
    ["simd", simd, up32Layout, simd.c32, simd.d32],
  ];
  const bindWarmTlb = (host, instance) => {
    const bind = instance.exports.kwfex_inline_bind_tlb;
    const unbind = instance.exports.kwfex_inline_unbind_tlb;
    ensure(typeof bind === "function" && typeof unbind === "function",
           "Wine Group E module lacks the Z3 bind/unbind TLB exports");
    bind(host.readBase, host.writeBase, host.tlbValid);
    host.bindCalls = 0;
    return unbind;
  };
  const fixtureOptions = (negativeStride) => ({
    negativeStride,
    contiguous: true,
  });
  const primeFixture = (host, prepared, readsSource) => {
    if (readsSource)
      host.primeRange(prepared.srcBase, prepared.srcByteLength ?? prepared.byteLength,
                      { read: true, write: false });
    host.primeRange(prepared.dstBase, prepared.dstByteLength ?? prepared.byteLength,
                    { read: true, write: true });
  };
  const run = (wasm, layout, isD, kernel, exportName, width, height,
               negativeStride) => {
    const host = new GuestMemory(layout);
    const instance = instantiate(wasm, host, isD);
    const unbind = isD ? bindWarmTlb(host, instance) : null;
    const prepared = kernel.prepare(host, instance, width, height, exportName,
                                    fixtureOptions(negativeStride));
    if (isD) primeFixture(host, prepared, kernel.readsSource);
    const callsBefore = host.loadCalls + host.storeCalls;
    const status = prepared.run();
    const callbackDelta = host.loadCalls + host.storeCalls - callsBefore;
    const bytes = prepared.output();
    if (unbind) unbind();
    return { status, bytes, digest: sha256(bytes), callbackDelta };
  };

  const rows = [];
  const cReferenceCache = new Map();
  for (const [variant, _bundle, layout, cWasm, dWasm] of variants) {
    const widthLabel = layout.backingMemType === "memory64" ? "UP64" : "UP32";
    for (const kernel of kernels) {
      const rectCases = [
        [64, 64, false], [256, 256, false], [64, 64, true], [256, 256, true],
      ];
      if (kernel.name.startsWith("blend_"))
        rectCases.push([63, 17, false], [63, 17, true]);
      for (const [width, height, negativeStride] of rectCases) {
        const key = `${variant}:${widthLabel}:${kernel.name}:${width}:${height}:${negativeStride}`;
        let reference = cReferenceCache.get(key);
        if (!reference) {
          reference = run(cWasm, layout, false, kernel, kernel.normal,
                          width, height, negativeStride);
          cReferenceCache.set(key, reference);
        }
        const ordinary = run(dWasm, layout, true, kernel, kernel.normal,
                             width, height, negativeStride);
        const fused = run(dWasm, layout, true, kernel, kernel.atomic,
                          width, height, negativeStride);
        same(reference.bytes, ordinary.bytes,
             `C1 atomic Wine ${variant} ${widthLabel} ${kernel.name} Mode C/D kernel parity ${width}x${height} negativeStride=${negativeStride}`);
        same(reference.bytes, fused.bytes,
             `C1 atomic Wine ${variant} ${widthLabel} ${kernel.name} fused parity ${width}x${height} negativeStride=${negativeStride}`);
        ensure(fused.status === 0,
               `C1 atomic Wine ${variant} ${widthLabel} ${kernel.name} returned ${fused.status}`);
        ensure(ordinary.callbackDelta === 0 && fused.callbackDelta === 0,
               `C1 atomic Wine ${variant} ${widthLabel} ${kernel.name} was not warm/zero-C-call: ordinary=${ordinary.callbackDelta} fused=${fused.callbackDelta}`);
        rows.push({ variant, width: widthLabel, kernel: kernel.name,
                    mode: kernel.mode ?? "not_applicable",
                    rect: `${width}x${height}`, negative_stride: negativeStride,
                    sha256: fused.digest, warm_0_c_calls: true });
      }
    }
  }

  const spanProbeRows = [];
  for (const [variant, _bundle, layout, _cWasm, dWasm] of variants) {
    const host = new GuestMemory(layout);
    const instance = instantiate(dWasm, host, true);
    const unbind = bindWarmTlb(host, instance);
    const prepared = prepareWineBlend(host, instance, 256, 256,
                                      "kwfex_wine_blend_8888",
                                      fixtureOptions(false));
    primeFixture(host, prepared, true);
    const stats = instance.exports.kwfex_inline_stats;
    const beforeRw = Number(stats(INLINE_STATS_PAGE_SLICE_HITS));
    const rwStatus = instance.exports.kwfex_c1_preflight_rect_rw(
      prepared.dstBase, 1024, prepared.srcBase, 1024, 1024, 256);
    const rwProbes = Number(stats(INLINE_STATS_PAGE_SLICE_HITS)) - beforeRw;
    const beforeWrite = Number(stats(INLINE_STATS_PAGE_SLICE_HITS));
    const writeStatus = instance.exports.kwfex_c1_preflight_rect_write(
      prepared.dstBase, 1024, 1024, 256);
    const writeProbes = Number(stats(INLINE_STATS_PAGE_SLICE_HITS)) - beforeWrite;
    ensure(rwStatus === 0 && rwProbes <= 8,
           `C1 256x256 rw span preflight ${variant}: status=${rwStatus} probes=${rwProbes}, expected <=8`);
    ensure(writeStatus === 0 && writeProbes <= 4,
           `C1 256x256 write span preflight ${variant}: status=${writeStatus} probes=${writeProbes}, expected <=4`);
    spanProbeRows.push({ variant,
      width: layout.backingMemType === "memory64" ? "UP64" : "UP32",
      rect: "256x256", page_count: 64, rw_span_probes: rwProbes,
      write_span_probes: writeProbes });
    unbind();
  }

  const faultRows = [];
  const expectedFaults = {
    "cow-ro": -5,
    "code-flag": -6,
    "unmapped-dst": -1,
    "unmapped-src": -1,
  };
  const snapshotGuestRange = (host, base, length) => {
    const bytes = new Uint8Array(length);
    const mapped = new Uint8Array(length);
    for (let offset = 0; offset < length;) {
      const address = base + BigInt(offset);
      const pageOffset = Number(address & PAGE_MASK);
      const chunk = Math.min(length - offset, Number(PAGE) - pageOffset);
      const entry = host.pages.get(address & ~PAGE_MASK);
      if (entry) {
        mapped.fill(1, offset, offset + chunk);
        const backingStart = Number(entry.host) + pageOffset;
        bytes.set(host.bytes.subarray(backingStart, backingStart + chunk), offset);
      }
      offset += chunk;
    }
    return { bytes, mapped };
  };
  for (const [variant, _bundle, layout, _cWasm, dWasm] of variants) {
    const widthLabel = layout.backingMemType === "memory64" ? "UP64" : "UP32";
    for (const kernel of kernels) {
      const faults = kernel.readsSource
        ? ["cow-ro", "code-flag", "unmapped-dst", "unmapped-src"]
        : ["cow-ro", "code-flag", "unmapped-dst"];
      for (const fault of faults) {
        const host = new GuestMemory(layout, null, { trapOnUnmapped: false });
        const instance = instantiate(dWasm, host, true);
        const unbind = bindWarmTlb(host, instance);
        const prepared = kernel.prepare(host, instance, 256, 256, kernel.atomic,
                                        fixtureOptions(false));
        const dstExtent = prepared.dstByteLength ?? prepared.byteLength;
        const srcExtent = prepared.srcByteLength ?? prepared.byteLength;
        const dstLastPage = (prepared.dstBase + BigInt(dstExtent - 4096)) & ~PAGE_MASK;
        const srcLastPage = kernel.readsSource
          ? (prepared.srcBase + BigInt(srcExtent - 4096)) & ~PAGE_MASK
          : 0n;
        const removedDstEntry = fault === "unmapped-dst"
          ? host.pages.get(dstLastPage) : null;
        const removedDstBacking = removedDstEntry
          ? host.bytes.slice(Number(removedDstEntry.host),
                             Number(removedDstEntry.host) + 4096)
          : null;
        if (fault === "cow-ro") host.setWritable(dstLastPage, false);
        if (fault === "code-flag") host.markCodePage(dstLastPage);
        if (fault === "unmapped-dst") host.pages.delete(dstLastPage);
        if (fault === "unmapped-src") host.pages.delete(srcLastPage);
        if (kernel.readsSource && fault === "unmapped-src") {
          host.primeRange(prepared.srcBase, srcExtent - 4096,
                          { read: true, write: false });
        } else if (kernel.readsSource) {
          host.primeRange(prepared.srcBase, srcExtent,
                          { read: true, write: false });
        }
        if (fault === "unmapped-dst") {
          host.primeRange(prepared.dstBase, dstExtent - 4096,
                          { read: true, write: true });
        } else {
          host.primeRange(prepared.dstBase, dstExtent,
                          { read: true, write: true });
        }
        const before = snapshotGuestRange(host, prepared.dstBase,
                                          prepared.byteLength);
        const loadCallsBefore = host.loadCalls;
        const storeCallsBefore = host.storeCalls;
        const status = prepared.run();
        const loadDelta = host.loadCalls - loadCallsBefore;
        const storeDelta = host.storeCalls - storeCallsBefore;
        const callbackDelta = loadDelta + storeDelta;
        const after = snapshotGuestRange(host, prepared.dstBase,
                                         prepared.byteLength);
        same(after.bytes, before.bytes,
             `C1 atomic Wine ${variant} ${widthLabel} ${kernel.name} ${fault} changed destination bytes`);
        same(after.mapped, before.mapped,
             `C1 atomic Wine ${variant} ${widthLabel} ${kernel.name} ${fault} changed destination mapping`);
        if (removedDstBacking) {
          same(host.bytes.slice(Number(removedDstEntry.host),
                                Number(removedDstEntry.host) + 4096),
               removedDstBacking,
               `C1 atomic Wine ${variant} ${widthLabel} ${kernel.name} unmapped-dst changed detached backing page`);
        }
        ensure(status === expectedFaults[fault],
               `C1 atomic Wine ${variant} ${widthLabel} ${kernel.name} ${fault}: status=${status}, expected=${expectedFaults[fault]}`);
        ensure(storeDelta === 0,
               `C1 atomic Wine ${variant} ${widthLabel} ${kernel.name} ${fault} issued store helpers=${storeDelta}`);
        ensure(loadDelta <= 1 && callbackDelta <= 1,
               `C1 atomic Wine ${variant} ${widthLabel} ${kernel.name} ${fault} exceeded bounded fault probe: loads=${loadDelta} stores=${storeDelta}`);
        faultRows.push({ variant, width: widthLabel, kernel: kernel.name,
                         mode: kernel.mode ?? "not_applicable",
                         fault, status, bytes_mutated: 0, callbacks: callbackDelta,
                         status_probe_calls: loadDelta, dummy_writes: storeDelta,
                         source_last_page: fault === "unmapped-src" ? srcLastPage.toString() : null });
        unbind();
      }
    }
  }

  // Public preflight exports reject malformed dimensions before any GuestVA
  // access, while the packed successful path is exercised by each fused call.
  for (const [variant, _bundle, layout, _cWasm, dWasm] of variants) {
    const host = new GuestMemory(layout);
    const instance = instantiate(dWasm, host, true);
    const unbind = bindWarmTlb(host, instance);
    const bad = instance.exports.kwfex_c1_preflight_rect_write(0n, 0, -4, 1);
    ensure(bad === -1, `C1 preflight ${variant} bad dimensions returned ${bad}`);
    unbind();
  }

  const report = {
    schema: "kwfex.c1.atomic-wine-preflight.v1",
    evidenceLabel: "generated_code_and_mock_tlb_parity_only",
    liveLinuxIntegration: false,
    variants: ["scalar", "simd"],
    widths: ["UP32", "UP64"],
    imports: 12,
    kernels: 6,
    kernel_entries: kernels.length,
    success_cases: rows,
    fault_cases: faultRows,
    fault_codes: expectedFaults,
    contiguous_256x256_span_probe_cases: spanProbeRows,
    bytes_mutated_on_fault: 0,
  };
  writeFileSync(`${outDir}/c1-atomic-wine-preflight-report.json`,
                `${JSON.stringify(report, null, 2)}\n`);
  console.log(`KWFEX_C1_ATOMIC_WINE_PREFLIGHT=PASS kernels=6 kernel_entries=${kernels.length} variants=scalar,simd widths=UP32,UP64 faults=cow_ro,code_flag,unmapped_dst,unmapped_src bytes_mutated=0 dummy_writes=0 imports=12 extract_lane=0 replace_lane=0 liveLinuxIntegration=false`);
  console.log("KWFEX_C1_MIXED_WIDTH_WINE=PASS functions=blend_555,blend_565 dst_bytes=2 src_bytes=4 modes=const_alpha,src_alpha_255,src_alpha_const odd_width=63 negative_stride=1 widths=UP32,UP64 fault_before_write=1 bytes_mutated=0 dummy_writes=0 imports=12 liveLinuxIntegration=false");
  console.log("KWFEX_C1_WINE_AC_SRC_ALPHA=PASS modes=const_alpha,src_alpha_255,src_alpha_const widths=UP32,UP64 atomic_preflight=1 bytes_mutated=0 extract_lane=0 replace_lane=0 imports=12 pixel_math_changes=0 liveLinuxIntegration=false");
  console.log("KWFEX_C1_ATOMIC_WINE_PREFLIGHT_SPANS=PASS rect=256x256 pages=64 rw_probes_le_8=1 write_probes_le_4=1 max_span_pages=16");
  return report;
}

function verifyC1M1Vtable(scalar, simd) {
  const variants = [
    ["scalar", up64Layout, scalar.c, scalar.d64],
    ["scalar", up32Layout, scalar.c32, scalar.d32],
    ["simd", up64Layout, simd.c, simd.d64],
    ["simd", up32Layout, simd.c32, simd.d32],
  ];
  const bindAndPrime = (host, instance, fixture) => {
    const bind = instance.exports.kwfex_inline_bind_tlb;
    const unbind = instance.exports.kwfex_inline_unbind_tlb;
    ensure(typeof bind === "function" && typeof unbind === "function",
           "M1 Group E module lacks bind/unbind TLB exports");
    bind(host.readBase, host.writeBase, host.tlbValid);
    host.bindCalls = 0;
    host.primeRange(fixture.srcBase, fixture.srcLength,
                    { read: true, write: false });
    host.primeRange(fixture.dstBase, fixture.dstLength,
                    { read: true, write: true });
    for (const range of fixture.extraReadRanges ?? [])
      host.primeRange(range.va, range.length, { read: true, write: false });
    return unbind;
  };
  const makeRectsFixture = (host, instance) => {
    const srcBase = 0x97_0000_0000n;
    const dstBase = 0x97_0001_0000n;
    const length = 8192;
    host.mapRange(srcBase, length);
    host.mapRange(dstBase, length);
    const srcBytes = Uint8Array.from({ length }, (_, i) => (i * 29 + 17) & 0xff);
    const dstBytes = Uint8Array.from({ length }, (_, i) => (i * 11 + 93) & 0xff);
    host.writeGuest(srcBase, srcBytes);
    host.writeGuest(dstBase, dstBytes);
    const view = privateView(instance);
    putDib(view, 2048, srcBase, 0n, 4096, 32, [16, 8, 0], [8, 8, 8], 8, 2);
    putDib(view, 2176, dstBase, 0n, 4096, 32, [16, 8, 0], [8, 8, 8], 8, 2);
    const rects = new DataView(view.buffer, 2304, 32);
    rects.setInt32(0, 0, true); rects.setInt32(4, 0, true);
    rects.setInt32(8, 1, true); rects.setInt32(12, 1, true);
    rects.setInt32(16, 0, true); rects.setInt32(20, 1, true);
    rects.setInt32(24, 1, true); rects.setInt32(28, 2, true);
    const point = new DataView(view.buffer, 2384, 8);
    point.setInt32(0, 0, true); point.setInt32(4, 0, true);
    return { srcBase, dstBase, srcLength: length, dstLength: length,
      dibSrc: 2048n, dibDst: 2176n, rects: 2304n, point: 2384n,
      output: () => host.readGuest(dstBase, length) };
  };
  const makeCopyFixture = (host, instance, shape) => {
    const dstBase = 0x98_0000_0000n;
    const srcBase = shape === "disjoint" ? 0x98_0001_0000n : dstBase;
    host.mapRange(dstBase, 4096);
    if (srcBase !== dstBase) host.mapRange(srcBase, 4096);
    const dstBytes = Uint8Array.from({ length: 4096 }, (_, i) => (i * 17 + 41) & 0xff);
    const srcBytes = Uint8Array.from({ length: 4096 }, (_, i) => (i * 23 + 7) & 0xff);
    host.writeGuest(dstBase, dstBytes);
    if (srcBase !== dstBase) host.writeGuest(srcBase, srcBytes);
    const view = privateView(instance);
    putDib(view, 2048, srcBase, 0n, 32, 32, [16, 8, 0], [8, 8, 8], 8, 2);
    putDib(view, 2176, dstBase, 0n, 32, 32, [16, 8, 0], [8, 8, 8], 8, 2);
    const rect = new DataView(view.buffer, 2304, 16);
    const point = new DataView(view.buffer, 2384, 8);
    let overlap = 0;
    if (shape === "disjoint") {
      rect.setInt32(0, 0, true); rect.setInt32(4, 0, true);
      rect.setInt32(8, 4, true); rect.setInt32(12, 2, true);
      point.setInt32(0, 0, true); point.setInt32(4, 0, true);
    } else if (shape === "overlap-right") {
      rect.setInt32(0, 1, true); rect.setInt32(4, 0, true);
      rect.setInt32(8, 8, true); rect.setInt32(12, 1, true);
      point.setInt32(0, 0, true); point.setInt32(4, 0, true);
      overlap = 2;
    } else {
      rect.setInt32(0, 0, true); rect.setInt32(4, 1, true);
      rect.setInt32(8, 4, true); rect.setInt32(12, 2, true);
      point.setInt32(0, 0, true); point.setInt32(4, 0, true);
      overlap = 1;
    }
    return { srcBase, dstBase, srcLength: 4096, dstLength: 4096,
      dibSrc: 2048n, dibDst: 2176n, rect: 2304n, point: 2384n, overlap,
      output: () => host.readGuest(dstBase, 4096) };
  };
  const putM1Surface = (view, offset, bits, stride) => {
    view.setBigUint64(offset + 0, bits, true);
    view.setBigUint64(offset + 8, 0n, true);
    view.setInt32(offset + 16, 8, true);
    view.setInt32(offset + 20, 2, true);
    view.setInt32(offset + 24, stride, true);
    view.setUint32(offset + 28, 32, true);
    view.setUint32(offset + 32, 0, true);
    view.setUint32(offset + 36, 0, true);
    view.setUint32(offset + 40, 0, true);
    view.setUint32(offset + 44, 0, true);
    view.setUint32(offset + 48, 0, true);
    view.setUint8(offset + 52, 16);
    view.setUint8(offset + 53, 8);
    view.setUint8(offset + 54, 0);
    view.setUint8(offset + 55, 8);
    view.setUint8(offset + 56, 8);
    view.setUint8(offset + 57, 8);
    view.setUint16(offset + 58, 0, true);
    view.setUint32(offset + 60, 0, true);
  };
  const makeKpf1Fixture = (host, instance, alpha, alphaFormat, op = 3) => {
    const srcBase = 0x99_0000_0000n;
    const dstBase = 0x99_0001_0000n;
    const rectsVa = 0x99_0002_0000n;
    const length = 8192;
    host.mapRange(srcBase, length);
    host.mapRange(dstBase, length);
    host.mapRange(rectsVa, PAGE);
    host.writeGuest(srcBase,
      Uint8Array.from({ length }, (_, i) => (i * 29 + 17) & 0xff));
    host.writeGuest(dstBase,
      Uint8Array.from({ length }, (_, i) => (i * 11 + 93) & 0xff));
    const rectBytes = new Uint8Array(32);
    const rectView = new DataView(rectBytes.buffer);
    rectView.setInt32(0, 0, true); rectView.setInt32(4, 0, true);
    rectView.setInt32(8, 1, true); rectView.setInt32(12, 1, true);
    rectView.setInt32(16, 0, true); rectView.setInt32(20, 1, true);
    rectView.setInt32(24, 1, true); rectView.setInt32(28, 2, true);
    host.writeGuest(rectsVa, rectBytes);

    const requestPtr = 4096n;
    const statusPtr = 4304n;
    const view = privateView(instance);
    const request = new DataView(view.buffer, Number(requestPtr), 192);
    request.setUint32(0, 0x4b504631, true);
    request.setUint32(4, 1, true);
    request.setUint32(8, op, true);
    request.setUint16(12, 0, true);
    request.setUint16(14, 0, true);
    request.setUint32(16, 2, true);
    request.setInt32(20, 0, true);
    request.setInt32(24, 0, true);
    request.setInt32(28, 13, true);
    request.setBigUint64(32, rectsVa, true);
    request.setUint32(40, 0, true);
    request.setUint32(44, 0x7f31a5c9, true);
    request.setUint8(48, 0);
    request.setUint8(49, 0);
    request.setUint8(50, alpha);
    request.setUint8(51, alphaFormat);
    request.setUint32(52, 0, true);
    request.setBigUint64(56, 0n, true);
    putM1Surface(request, 64, dstBase, 4096);
    putM1Surface(request, 128, srcBase, 4096);
    view.setInt32(Number(statusPtr), 0x7fffffff, true);
    return { srcBase, dstBase, srcLength: length, dstLength: length,
      extraReadRanges: [{ va: rectsVa, length: 32 }], requestPtr, statusPtr,
      alpha, alphaFormat, output: () => host.readGuest(dstBase, length) };
  };
  const rawRun = (wasm, layout, makeFixture, exportName, argsFor) => {
    const host = new GuestMemory(layout);
    const instance = instantiate(wasm, host, false);
    const fixture = makeFixture(host, instance);
    instance.exports[exportName](...argsFor(fixture));
    return fixture.output();
  };
  const checkedRun = (wasm, layout, makeFixture, exportName, argsFor,
                      { fault = null, retryCow = false } = {}) => {
    const host = new GuestMemory(layout, null, { trapOnUnmapped: false });
    const instance = instantiate(wasm, host, true);
    const fixture = makeFixture(host, instance);
    const faultPage = fixture.dstBase + PAGE;
    if (fault === "cow-ro") host.setWritable(faultPage, false);
    if (fault === "code-flag") host.markCodePage(faultPage);
    const unbind = bindAndPrime(host, instance, fixture);
    const before = fixture.output();
    const loadsBefore = host.loadCalls;
    const storesBefore = host.storeCalls;
    const firstStatus = instance.exports[exportName](...argsFor(fixture));
    const firstLoadDelta = host.loadCalls - loadsBefore;
    const firstStoreDelta = host.storeCalls - storesBefore;
    const afterFirst = fixture.output();
    if (fault) same(afterFirst, before,
      `M1 ${exportName} ${fault} on rect[1] mutated rect[0] or destination bytes`);
    let retryStatus = null;
    let retryCallbacks = null;
    if (retryCow) {
      host.setWritable(faultPage, true);
      host.primeRange(faultPage, Number(PAGE), { read: true, write: true });
      const retryLoads = host.loadCalls + host.storeCalls;
      retryStatus = instance.exports[exportName](...argsFor(fixture));
      retryCallbacks = host.loadCalls + host.storeCalls - retryLoads;
    }
    const bytes = fixture.output();
    unbind();
    return { firstStatus, firstLoadDelta, firstStoreDelta, afterFirst,
      retryStatus, retryCallbacks, bytes };
  };
  const makeKpf1CopyFixture = (host, instance, shape) => {
    const dstBase = 0x98_0000_0000n;
    const srcBase = shape === "disjoint" ? 0x98_0001_0000n : dstBase;
    const rectsVa = 0x98_0002_0000n;
    host.mapRange(dstBase, 4096);
    if (srcBase !== dstBase) host.mapRange(srcBase, 4096);
    host.mapRange(rectsVa, PAGE);
    const dstBytes = Uint8Array.from({ length: 4096 }, (_, i) => (i * 17 + 41) & 0xff);
    const srcBytes = Uint8Array.from({ length: 4096 }, (_, i) => (i * 23 + 7) & 0xff);
    host.writeGuest(dstBase, dstBytes);
    if (srcBase !== dstBase) host.writeGuest(srcBase, srcBytes);
    let left = 0, top = 0, right = 4, bottom = 2;
    let offsetX = 0, offsetY = 0, flags = 0;
    if (shape === "overlap-right") {
      left = 1; top = 0; right = 8; bottom = 1;
      offsetX = -1; flags = 2;
    } else if (shape === "overlap-below") {
      left = 0; top = 1; right = 4; bottom = 2;
      offsetY = -1; flags = 2;
    }
    const rectBytes = new Uint8Array(16);
    const rectView = new DataView(rectBytes.buffer);
    rectView.setInt32(0, left, true); rectView.setInt32(4, top, true);
    rectView.setInt32(8, right, true); rectView.setInt32(12, bottom, true);
    host.writeGuest(rectsVa, rectBytes);
    const requestPtr = 4096n;
    const statusPtr = 4304n;
    const view = privateView(instance);
    const request = new DataView(view.buffer, Number(requestPtr), 192);
    request.setUint32(0, 0x4b504631, true);
    request.setUint32(4, 1, true);
    request.setUint32(8, 2, true);
    request.setUint16(12, 0, true);
    request.setUint16(14, 0, true);
    request.setUint32(16, 1, true);
    request.setInt32(20, offsetX, true);
    request.setInt32(24, offsetY, true);
    request.setInt32(28, 13, true);
    request.setBigUint64(32, rectsVa, true);
    request.setUint32(40, 0, true);
    request.setUint32(44, 0, true);
    request.setUint8(48, 0); request.setUint8(49, 0);
    request.setUint8(50, 255); request.setUint8(51, 0);
    request.setUint32(52, flags, true);
    request.setBigUint64(56, 0n, true);
    putM1Surface(request, 64, dstBase, 32);
    putM1Surface(request, 128, srcBase, 32);
    view.setInt32(Number(statusPtr), 0x7fffffff, true);
    return { srcBase, dstBase, srcLength: 4096, dstLength: 4096,
      extraReadRanges: [{ va: rectsVa, length: 16 }], requestPtr, statusPtr,
      output: () => host.readGuest(dstBase, 4096) };
  };
  const dispatchRun = (wasm, layout, alpha, alphaFormat,
                       { fault = null, retryCow = false, op = 3,
                         fixtureMaker = (host, instance) =>
                           makeKpf1Fixture(host, instance, alpha, alphaFormat, op) } = {}) => {
    const host = new GuestMemory(layout, null, { trapOnUnmapped: false });
    const instance = instantiate(wasm, host, true);
    const fixture = fixtureMaker(host, instance);
    const faultPage = fixture.dstBase + PAGE;
    if (fault === "cow-ro") host.setWritable(faultPage, false);
    if (fault === "code-flag") host.markCodePage(faultPage);
    const unbind = bindAndPrime(host, instance, fixture);
    const requestView = new DataView(privateView(instance).buffer,
      Number(fixture.requestPtr), 192);
    const requestSnapshot = {
      magic: requestView.getUint32(0, true),
      version: requestView.getUint32(4, true),
      op: requestView.getUint32(8, true),
      fmt_id: requestView.getUint16(12, true),
      reserved0: requestView.getUint16(14, true),
      num_rects: requestView.getUint32(16, true),
      rects_va: `0x${requestView.getBigUint64(32, true).toString(16)}`,
      and_mask: requestView.getUint32(40, true),
      xor_mask: requestView.getUint32(44, true),
      blend_op: requestView.getUint8(48),
      blend_flags: requestView.getUint8(49),
      const_alpha: requestView.getUint8(50),
      alpha_fmt: requestView.getUint8(51),
      flags: requestView.getUint32(52, true),
      dst_bits_va: `0x${requestView.getBigUint64(64, true).toString(16)}`,
      dst_bit_count: requestView.getUint32(92, true),
      dst_fmt_id: requestView.getUint16(122, true),
      dst_reserved: requestView.getUint32(124, true),
      src_bits_va: `0x${requestView.getBigUint64(128, true).toString(16)}`,
      src_bit_count: requestView.getUint32(156, true),
      src_fmt_id: requestView.getUint16(186, true),
      src_reserved: requestView.getUint32(188, true),
    };
    ensure(requestSnapshot.magic === 0x4b504631 &&
           requestSnapshot.version === 1 && requestSnapshot.op === op &&
           requestSnapshot.fmt_id === 0 && requestSnapshot.reserved0 === 0 &&
           requestSnapshot.num_rects > 0 && requestSnapshot.num_rects <= 256 &&
           requestSnapshot.rects_va !== "0x0" &&
           requestSnapshot.dst_bit_count === 32 &&
           requestSnapshot.src_bit_count === 32 &&
           requestSnapshot.dst_fmt_id === 0 && requestSnapshot.src_fmt_id === 0 &&
           requestSnapshot.dst_reserved === 0 && requestSnapshot.src_reserved === 0,
      `KPF1 fixture encoded a rejected header/surface: ${JSON.stringify(requestSnapshot)}`);
    const guardProbe = instance.exports.kwfex_c1_m1_dispatch_guard_v1;
    ensure(typeof guardProbe === "function",
      "KPF1 diagnostic guard export is missing");
    const guardReason = guardProbe(fixture.requestPtr);
    const guardNames = {
      0: "none",
      10: "magic", 11: "version", 12: "reserved0", 13: "request_fmt_id",
      14: "dst_fmt_id", 15: "src_fmt_id", 16: "dst_reserved",
      17: "src_reserved", 18: "flags", 20: "rect_count_cap",
      21: "missing_rects_va", 31: "solid_dst_bit_count",
      40: "copy_rect_count", 41: "copy_rop2", 42: "copy_bit_count",
      50: "blend_fields", 52: "blend_bit_count", 90: "unknown_op",
    };
    ensure(guardReason === 0,
      `KPF1 ${op} request hit unsupported guard ${guardReason}:${guardNames[guardReason] ?? "unclassified"} request=${JSON.stringify(requestSnapshot)}`);
    const before = fixture.output();
    const loadsBefore = host.loadCalls;
    const storesBefore = host.storeCalls;
    const returned = instance.exports.kwfex_wine_dib_prim_dispatch_v1(
      fixture.requestPtr, fixture.statusPtr);
    const firstLoadDelta = host.loadCalls - loadsBefore;
    const firstStoreDelta = host.storeCalls - storesBefore;
    const firstCalls = firstLoadDelta + firstStoreDelta;
    const status = privateView(instance).getInt32(Number(fixture.statusPtr), true);
    const afterFirst = fixture.output();
    if (fault) same(afterFirst, before,
      `KPF1 ${fault} on rect[1] mutated rect[0] or destination bytes`);
    let retryStatus = null;
    let retryCalls = null;
    if (retryCow) {
      host.setWritable(faultPage, true);
      host.primeRange(faultPage, Number(PAGE), { read: true, write: true });
      const retryBefore = host.loadCalls + host.storeCalls;
      const retryReturn = instance.exports.kwfex_wine_dib_prim_dispatch_v1(
        fixture.requestPtr, fixture.statusPtr);
      retryCalls = host.loadCalls + host.storeCalls - retryBefore;
      retryStatus = {
        returned: retryReturn,
        status: privateView(instance).getInt32(Number(fixture.statusPtr), true),
      };
    }
    const bytes = fixture.output();
    const bindCallDelta = host.bindCalls;
    unbind();
    return { returned, status, firstCalls, firstLoadDelta, firstStoreDelta,
      afterFirst, retryStatus, retryCalls, bindCallDelta, requestSnapshot,
      guardReason, bytes };
  };

  const successRows = [];
  const faultRows = [];
  const alphaCases = [
    { name: "const_alpha", alpha: 173, alphaFormat: 0 },
    { name: "src_alpha_255", alpha: 255, alphaFormat: 1 },
    { name: "src_alpha", alpha: 137, alphaFormat: 1 },
  ];
  const rectCalls = [
    { slot: "solid_rects_8888", raw: "kwfex_wine_m1_solid_rects_8888",
      checked: "kwfex_c1_m1_solid_rects_8888",
      args: (f) => [f.dibDst, 2, f.rects, 0, 0x7f31a5c9] },
    { slot: "blend_rects_8888", raw: "kwfex_wine_m1_blend_rects_8888",
      checked: "kwfex_c1_m1_blend_rects_8888", alpha: true,
      args: (f, alpha) => [f.dibDst, 2, f.rects, f.dibSrc, f.point,
                           alpha.alpha, alpha.alphaFormat] },
  ];
  for (const [variant, layout, cWasm, dWasm] of variants) {
    const widthLabel = layout.backingMemType === "memory64" ? "UP64" : "UP32";
    for (const call of rectCalls) {
      const modes = call.alpha ? alphaCases : [null];
      for (const mode of modes) {
        const argsFor = (fixture) => call.alpha
          ? call.args(fixture, mode) : call.args(fixture);
        const expected = rawRun(cWasm, layout, makeRectsFixture,
                                call.raw, argsFor);
        const checked = checkedRun(dWasm, layout, makeRectsFixture,
                                   call.checked, argsFor);
        same(expected, checked.bytes,
          `M1 ${variant} ${widthLabel} ${call.slot} ${mode?.name ?? "fill"} two-rect parity`);
        ensure(checked.firstStatus === 0 && checked.firstStoreDelta === 0 &&
               checked.firstLoadDelta === 0,
          `M1 ${variant} ${widthLabel} ${call.slot} ${mode?.name ?? "fill"} status=${checked.firstStatus} callbacks=${checked.firstLoadDelta + checked.firstStoreDelta}`);
        successRows.push({ variant, width: widthLabel, slot: call.slot,
          mode: mode?.name ?? "fill", rects: 2,
          sha256: sha256(checked.bytes), warm_0_c_calls: true });
      }
    }
    for (const shape of ["disjoint", "overlap-right", "overlap-below"]) {
      const argsFor = (f) => [f.dibDst, f.rect, f.dibSrc, f.point, 13, f.overlap];
      const expected = rawRun(cWasm, layout,
        (host, instance) => makeCopyFixture(host, instance, shape),
        "kwfex_wine_m1_copy_rect_8888", argsFor);
      const checked = checkedRun(dWasm, layout,
        (host, instance) => makeCopyFixture(host, instance, shape),
        "kwfex_c1_m1_copy_rect_8888", argsFor);
      same(expected, checked.bytes,
        `M1 ${variant} ${widthLabel} copy_rect_8888 ${shape} parity`);
      ensure(checked.firstStatus === 0 && checked.firstStoreDelta === 0 &&
             checked.firstLoadDelta === 0,
        `M1 ${variant} ${widthLabel} copy_rect_8888 ${shape} status=${checked.firstStatus} callbacks=${checked.firstLoadDelta + checked.firstStoreDelta}`);
      successRows.push({ variant, width: widthLabel, slot: "copy_rect_8888",
        mode: shape, rects: 1, sha256: sha256(checked.bytes),
        warm_0_c_calls: true });
    }

    for (const call of [
      { slot: "solid_rects_8888", name: "kwfex_c1_m1_solid_rects_8888",
        args: (f) => [f.dibDst, 2, f.rects, 0, 0x7f31a5c9] },
      { slot: "blend_rects_8888", name: "kwfex_c1_m1_blend_rects_8888",
        args: (f) => [f.dibDst, 2, f.rects, f.dibSrc, f.point, 255, 1] },
    ]) {
      for (const fault of ["cow-ro", "code-flag"]) {
        const retryCow = fault === "cow-ro";
        const checked = checkedRun(dWasm, layout, makeRectsFixture,
          call.name, call.args, { fault, retryCow });
        const expectedStatus = fault === "cow-ro" ? -5 : -6;
        ensure(checked.firstStatus === expectedStatus &&
               checked.firstStoreDelta === 0 && checked.firstLoadDelta <= 1,
          `M1 ${variant} ${widthLabel} ${call.slot} rect[1] ${fault}: status=${checked.firstStatus} expected=${expectedStatus} loads=${checked.firstLoadDelta} stores=${checked.firstStoreDelta}`);
        let retryExact = false;
        if (retryCow) {
          const expected = rawRun(cWasm, layout, makeRectsFixture,
            call.slot === "solid_rects_8888"
              ? "kwfex_wine_m1_solid_rects_8888"
              : "kwfex_wine_m1_blend_rects_8888",
            call.slot === "solid_rects_8888"
              ? (f) => [f.dibDst, 2, f.rects, 0, 0x7f31a5c9]
              : (f) => [f.dibDst, 2, f.rects, f.dibSrc, f.point, 255, 1]);
          same(expected, checked.bytes,
            `M1 ${variant} ${widthLabel} ${call.slot} COW retry single-pass parity`);
          ensure(checked.retryStatus === 0 && checked.retryCallbacks === 0,
            `M1 ${variant} ${widthLabel} ${call.slot} COW retry status=${checked.retryStatus} callbacks=${checked.retryCallbacks}`);
          retryExact = true;
        }
        faultRows.push({ variant, width: widthLabel, slot: call.slot,
          fault, status: checked.firstStatus, rect0_bytes_mutated: 0,
          destination_bytes_mutated: 0, dummy_writes: checked.firstStoreDelta,
          cow_retry_single_pass_exact: retryExact });
      }
    }

    const capHost = new GuestMemory(layout, null, { trapOnUnmapped: false });
    const capInstance = instantiate(dWasm, capHost, true);
    const capFixture = makeRectsFixture(capHost, capInstance);
    const capBefore = capFixture.output();
    const capStatus = capInstance.exports.kwfex_c1_m1_blend_rects_8888(
      capFixture.dibDst, 257, capFixture.rects, capFixture.dibSrc,
      capFixture.point, 255, 1);
    same(capBefore, capFixture.output(),
      `M1 ${variant} ${widthLabel} 257-rect request changed bytes`);
    ensure(capStatus === 1,
      `M1 ${variant} ${widthLabel} 257-rect request returned ${capStatus}, expected unsupported fallback 1`);

    const kpf1Cases = [
      { name: "solid", op: 1, alpha: 0, alphaFormat: 0,
        rawName: "kwfex_wine_m1_solid_rects_8888",
        rawArgs: (f) => [f.dibDst, 2, f.rects, 0, 0x7f31a5c9] },
      ...alphaCases.map((mode) => ({ name: mode.name, op: 3,
        alpha: mode.alpha, alphaFormat: mode.alphaFormat,
        rawName: "kwfex_wine_m1_blend_rects_8888",
        rawArgs: (f) => [f.dibDst, 2, f.rects, f.dibSrc, f.point,
                         mode.alpha, mode.alphaFormat] })),
    ];
    for (const mode of kpf1Cases) {
      const expected = rawRun(cWasm, layout, makeRectsFixture,
        mode.rawName, mode.rawArgs);
      const dispatched = dispatchRun(dWasm, layout, mode.alpha,
                                     mode.alphaFormat, { op: mode.op });
      ensure(dispatched.returned === 0 && dispatched.status === 0 &&
             dispatched.firstLoadDelta === 0 &&
             dispatched.firstStoreDelta === 0 && dispatched.bindCallDelta === 0,
        `KPF1 ${variant} ${widthLabel} ${mode.name} dispatch rejected request: op=${mode.op} returned=${dispatched.returned} status=${dispatched.status} guard_reason=${dispatched.guardReason} load_callbacks=${dispatched.firstLoadDelta} store_callbacks=${dispatched.firstStoreDelta} bind_calls=${dispatched.bindCallDelta} request=${JSON.stringify(dispatched.requestSnapshot)}`);
      same(expected, dispatched.bytes,
        `KPF1 ${variant} ${widthLabel} ${mode.name} dispatch parity op=${mode.op} returned=${dispatched.returned} status=${dispatched.status} callbacks=${dispatched.firstCalls}`);
      successRows.push({ variant, width: widthLabel,
        slot: "kwfex_wine_dib_prim_dispatch_v1", mode: mode.name, rects: 2,
        sha256: sha256(dispatched.bytes), warm_0_c_calls: true });
    }
    for (const shape of ["disjoint", "overlap-right", "overlap-below"]) {
      const expected = rawRun(cWasm, layout,
        (host, instance) => makeCopyFixture(host, instance, shape),
        "kwfex_wine_m1_copy_rect_8888",
        (f) => [f.dibDst, f.rect, f.dibSrc, f.point, 13, f.overlap]);
      const dispatched = dispatchRun(dWasm, layout, 255, 0, {
        op: 2, fixtureMaker: (host, instance) =>
          makeKpf1CopyFixture(host, instance, shape),
      });
      ensure(dispatched.returned === 0 && dispatched.status === 0 &&
             dispatched.firstLoadDelta === 0 &&
             dispatched.firstStoreDelta === 0 && dispatched.bindCallDelta === 0,
        `KPF1 ${variant} ${widthLabel} copy ${shape} dispatch rejected request: op=2 returned=${dispatched.returned} status=${dispatched.status} guard_reason=${dispatched.guardReason} load_callbacks=${dispatched.firstLoadDelta} store_callbacks=${dispatched.firstStoreDelta} bind_calls=${dispatched.bindCallDelta} request=${JSON.stringify(dispatched.requestSnapshot)}`);
      same(expected, dispatched.bytes,
        `KPF1 ${variant} ${widthLabel} copy ${shape} dispatch parity op=2 returned=${dispatched.returned} status=${dispatched.status} callbacks=${dispatched.firstCalls}`);
      successRows.push({ variant, width: widthLabel,
        slot: "kwfex_wine_dib_prim_dispatch_v1", mode: `copy-${shape}`,
        rects: 1, sha256: sha256(dispatched.bytes), warm_0_c_calls: true });
    }
    for (const mode of [
      { name: "solid", op: 1, alpha: 0, alphaFormat: 0,
        rawName: "kwfex_wine_m1_solid_rects_8888",
        rawArgs: (f) => [f.dibDst, 2, f.rects, 0, 0x7f31a5c9] },
      { name: "blend", op: 3, alpha: 255, alphaFormat: 1,
        rawName: "kwfex_wine_m1_blend_rects_8888",
        rawArgs: (f) => [f.dibDst, 2, f.rects, f.dibSrc, f.point, 255, 1] },
    ]) {
      for (const fault of ["cow-ro", "code-flag"]) {
        const retryCow = fault === "cow-ro";
        const dispatched = dispatchRun(dWasm, layout, mode.alpha,
          mode.alphaFormat, { fault, retryCow, op: mode.op });
        const expectedStatus = fault === "cow-ro" ? -5 : -6;
        ensure(dispatched.returned === -1 &&
               dispatched.status === expectedStatus &&
               dispatched.firstLoadDelta <= 1 && dispatched.firstStoreDelta === 0,
          `KPF1 ${variant} ${widthLabel} ${mode.name} rect[1] ${fault}: return=${dispatched.returned} status=${dispatched.status} callbacks=${dispatched.firstCalls}`);
        if (retryCow) {
          const expected = rawRun(cWasm, layout, makeRectsFixture,
            mode.rawName, mode.rawArgs);
          same(expected, dispatched.bytes,
            `KPF1 ${variant} ${widthLabel} ${mode.name} COW retry single-pass parity`);
          ensure(dispatched.retryStatus?.returned === 0 &&
                 dispatched.retryStatus?.status === 0 &&
                 dispatched.retryCalls === 0,
            `KPF1 ${variant} ${widthLabel} ${mode.name} COW retry returned=${dispatched.retryStatus?.returned} status=${dispatched.retryStatus?.status} callbacks=${dispatched.retryCalls}`);
        }
        faultRows.push({ variant, width: widthLabel,
          slot: "kwfex_wine_dib_prim_dispatch_v1", mode: mode.name, fault,
          status: dispatched.status, rect0_bytes_mutated: 0,
          destination_bytes_mutated: 0,
          dummy_writes: dispatched.firstStoreDelta,
          read_status_callbacks: dispatched.firstLoadDelta,
          cow_retry_single_pass_exact: retryCow });
      }
    }
  }

  const artifactBytes = {
    "wine-m1-vtable-scalar-up64.wasm": scalar.d64,
    "wine-m1-vtable-scalar-up32.wasm": scalar.d32,
    "wine-m1-vtable-auto-simd-up64.wasm": simd.d64,
    "wine-m1-vtable-auto-simd-up32.wasm": simd.d32,
  };
  const outputSha256 = {};
  for (const [file, bytes] of Object.entries(artifactBytes)) {
    const module = new WebAssembly.Module(bytes);
    const imports = WebAssembly.Module.imports(module)
      .filter((item) => item.kind === "function");
    ensure(imports.length === 12,
      `M1 artifact ${file} import count ${imports.length}, expected 12`);
    writeFileSync(`${outDir}/${file}`, bytes);
    outputSha256[file] = sha256(bytes);
  }
  const manifest = {
    schema: "kwfex.c1.wine-m1-vtable-artifact.v1",
    evidenceLabel: "generated_code_and_mock_tlb_parity_only",
    liveLinuxIntegration: false,
    upstreamWine: {
      commit: "db11d0fe6a169c457e23d007e20404643d067aa8",
      file: "dlls/win32u/dibdrv/primitives.c",
      pixel_math_changes: 0,
    },
    slots: [
      { slot: "solid_rects_8888", export: "kwfex_c1_m1_solid_rects_8888",
        max_rects: 256, request_wide_preflight: true },
      { slot: "copy_rect_8888", export: "kwfex_c1_m1_copy_rect_8888",
        overlap_modes: ["disjoint", "right", "below"], request_wide_preflight: true },
      { slot: "blend_rects_8888", export: "kwfex_c1_m1_blend_rects_8888",
        max_rects: 256, runtime_source_alpha: true, runtime_alpha_format: true,
        request_wide_preflight: true },
    ],
    dispatcher: { contract: "KPF1", export: "kwfex_wine_dib_prim_dispatch_v1",
      request_bytes: 192, guestva_rects: true, request_wide_preflight: true },
    scalar_control_and_auto_simd: outputSha256,
    default_function_imports_per_module: 12,
    success_cases: successRows.length,
    rect1_fault_cases: faultRows.length,
    rect0_bytes_mutated_on_fault: 0,
    cow_retry_single_pass_exact: true,
  };
  writeFileSync(`${outDir}/wine-m1-vtable-artifact-manifest.json`,
                `${JSON.stringify(manifest, null, 2)}\n`);
  console.log(`KWFEX_C1_M1_VTABLE_SLOTS=PASS slots=solid_rects_8888,copy_rect_8888,blend_rects_8888 variants=scalar,simd widths=UP32,UP64 blend_alpha=runtime max_rects=256 copy_overlap=disjoint,right,below kpf1_dispatch=1 imports=12 pixel_math_changes=0 liveLinuxIntegration=false`);
  console.log(`KWFEX_C1_M1_WHOLE_REQUEST_PREFLIGHT=PASS kernels=solid_rects_8888,blend_rects_8888 rects=2 rect1_faults=cow_ro,code_flag rect0_bytes_mutated=0 cow_retry_single_pass_exact=1 fault_cases=${faultRows.length} dummy_writes=0`);
  console.log(`KWFEX_C1_M1_ARTIFACT_MANIFEST=PASS files=${Object.keys(artifactBytes).length} up64=1 up32=1 scalar_control=1 auto_simd=1 exact_sha256=1 imports=12`);
  return manifest;
}

function verifyC1WineRuntimeAlpha(scalar, simd) {
  const modes = [
    { name: "const_alpha", alpha: 173, alphaFormat: 0 },
    { name: "src_alpha_255", alpha: 255, alphaFormat: 1 },
    { name: "src_alpha_const", alpha: 137, alphaFormat: 1 },
  ];
  const variants = [
    ["scalar", up64Layout, scalar.c, scalar.d64],
    ["scalar", up32Layout, scalar.c32, scalar.d32],
    ["simd", up64Layout, simd.c, simd.d64],
    ["simd", up32Layout, simd.c32, simd.d32],
  ];
  const run = (wasm, layout, isD, mode, width, height, negativeStride,
               exportName) => {
    const host = new GuestMemory(layout);
    const instance = instantiate(wasm, host, isD);
    if (isD) {
      ensure(typeof instance.exports.kwfex_inline_bind_tlb === "function" &&
             typeof instance.exports.kwfex_inline_unbind_tlb === "function",
             "runtime-alpha Group E module lacks bind/unbind TLB exports");
      instance.exports.kwfex_inline_bind_tlb(
        host.readBase, host.writeBase, host.tlbValid);
      host.bindCalls = 0;
    }
    const prepared = prepareWineBlend(host, instance, width, height,
      "kwfex_wine_blend_8888_runtime_alpha",
      { contiguous: true, negativeStride });
    if (isD) {
      host.primeRange(prepared.srcBase, prepared.srcByteLength,
                      { read: true, write: false });
      host.primeRange(prepared.dstBase, prepared.dstByteLength,
                      { read: true, write: true });
    }
    const before = host.loadCalls + host.storeCalls;
    const status = prepared.runWith(exportName, mode.alpha, mode.alphaFormat);
    const callbacks = host.loadCalls + host.storeCalls - before;
    const bytes = prepared.output();
    if (isD) instance.exports.kwfex_inline_unbind_tlb();
    return { status, callbacks, bytes, sha256: sha256(bytes) };
  };
  const rows = [];
  for (const [variant, layout, cWasm, dWasm] of variants) {
    const widthLabel = layout.backingMemType === "memory64" ? "UP64" : "UP32";
    for (const mode of modes) {
      for (const [width, height, negativeStride] of [
        [64, 64, false], [63, 17, true], [256, 256, false],
      ]) {
        const reference = run(cWasm, layout, false, mode, width, height,
          negativeStride, "kwfex_wine_blend_8888_runtime_alpha");
        const ordinary = run(dWasm, layout, true, mode, width, height,
          negativeStride, "kwfex_wine_blend_8888_runtime_alpha");
        const atomic = run(dWasm, layout, true, mode, width, height,
          negativeStride, "kwfex_c1_atomic_blend_8888_runtime_alpha");
        same(reference.bytes, ordinary.bytes,
          `runtime-alpha ${variant} ${widthLabel} ${mode.name} ordinary ${width}x${height} negativeStride=${negativeStride}`);
        same(reference.bytes, atomic.bytes,
          `runtime-alpha ${variant} ${widthLabel} ${mode.name} atomic ${width}x${height} negativeStride=${negativeStride}`);
        ensure(ordinary.callbacks === 0 && atomic.status === 0 &&
               atomic.callbacks === 0,
          `runtime-alpha ${variant} ${widthLabel} ${mode.name} ordinary_callbacks=${ordinary.callbacks} atomic_status=${atomic.status} atomic_callbacks=${atomic.callbacks}`);
        rows.push({ variant, width: widthLabel, mode: mode.name,
          rect: `${width}x${height}`, negative_stride: negativeStride,
          sha256: atomic.sha256, warm_0_c_calls: true });
      }
    }
  }

  const snapshot = (host, base, length) => {
    const bytes = new Uint8Array(length);
    const mapped = new Uint8Array(length);
    for (let offset = 0; offset < length;) {
      const address = base + BigInt(offset);
      const pageOffset = Number(address & PAGE_MASK);
      const chunk = Math.min(length - offset, Number(PAGE) - pageOffset);
      const entry = host.pages.get(address & ~PAGE_MASK);
      if (entry) {
        mapped.fill(1, offset, offset + chunk);
        const start = Number(entry.host) + pageOffset;
        bytes.set(host.bytes.subarray(start, start + chunk), offset);
      }
      offset += chunk;
    }
    return { bytes, mapped };
  };
  const faultRows = [];
  for (const [variant, layout, _cWasm, dWasm] of variants) {
    for (const fault of ["cow-ro", "code-flag", "unmapped-dst", "unmapped-src"]) {
      const host = new GuestMemory(layout, null, { trapOnUnmapped: false });
      const instance = instantiate(dWasm, host, true);
      instance.exports.kwfex_inline_bind_tlb(
        host.readBase, host.writeBase, host.tlbValid);
      const prepared = prepareWineBlend(host, instance, 256, 256,
        "kwfex_wine_blend_8888_runtime_alpha", { contiguous: true });
      const dstLast = (prepared.dstBase + BigInt(prepared.dstByteLength - 4096)) & ~PAGE_MASK;
      const srcLast = (prepared.srcBase + BigInt(prepared.srcByteLength - 4096)) & ~PAGE_MASK;
      if (fault === "cow-ro") host.setWritable(dstLast, false);
      if (fault === "code-flag") host.markCodePage(dstLast);
      if (fault === "unmapped-dst") host.pages.delete(dstLast);
      if (fault === "unmapped-src") host.pages.delete(srcLast);
      host.primeRange(prepared.srcBase, fault === "unmapped-src"
        ? prepared.srcByteLength - 4096 : prepared.srcByteLength,
        { read: true, write: false });
      host.primeRange(prepared.dstBase, fault === "unmapped-dst"
        ? prepared.dstByteLength - 4096 : prepared.dstByteLength,
        { read: true, write: true });
      const before = snapshot(host, prepared.dstBase, prepared.dstByteLength);
      const loads = host.loadCalls;
      const stores = host.storeCalls;
      const status = prepared.runWith(
        "kwfex_c1_atomic_blend_8888_runtime_alpha", 255, 1);
      const loadDelta = host.loadCalls - loads;
      const storeDelta = host.storeCalls - stores;
      const after = snapshot(host, prepared.dstBase, prepared.dstByteLength);
      same(after.bytes, before.bytes,
        `runtime-alpha ${variant} ${fault} mutated destination bytes`);
      same(after.mapped, before.mapped,
        `runtime-alpha ${variant} ${fault} changed destination mapping`);
      const expected = { "cow-ro": -5, "code-flag": -6,
        "unmapped-dst": -1, "unmapped-src": -1 }[fault];
      ensure(status === expected && storeDelta === 0 && loadDelta <= 1,
        `runtime-alpha ${variant} ${fault} status=${status} expected=${expected} loads=${loadDelta} stores=${storeDelta}`);
      faultRows.push({ variant, fault, status, bytes_mutated: 0,
        status_probe_calls: loadDelta, dummy_writes: storeDelta });
      instance.exports.kwfex_inline_unbind_tlb();
    }
  }
  ensure(rows.length === 36 && faultRows.length === 16,
    `runtime-alpha coverage rows=${rows.length} fault_rows=${faultRows.length}`);
  console.log(`KWFEX_C1_WINE_RUNTIME_ALPHA=PASS modes=const_alpha,src_alpha_255,src_alpha_const cases=${rows.length} fault_cases=${faultRows.length} variants=scalar,simd widths=UP32,UP64 faults=cow_ro,code_flag,unmapped_dst,unmapped_src bytes_mutated=0 dummy_writes=0 imports=12 pixel_math_changes=0 liveLinuxIntegration=false`);
  return { rows, fault_rows: faultRows, runtime_inputs: modes,
    liveLinuxIntegration: false };
}

function wineBlendDigest(wasm, layout, width, height, exportName) {
  const host = new GuestMemory(layout);
  const instance = instantiate(wasm, host, false);
  const prepared = prepareWineBlend(host, instance, width, height, exportName);
  prepared.run();
  return sha256(prepared.output());
}

function winePrimitiveDigest(wasm, layout, prepare) {
  const host = new GuestMemory(layout);
  const instance = instantiate(wasm, host, false);
  const prepared = prepare(host, instance, 64, 64);
  prepared.run();
  return sha256(prepared.output());
}

// Time D0, scalar and SIMD together on independent fixtures. Fixed counts and
// rotating order keep tiering and scheduling from favoring one variant.
function wineShortBenches(wasms, layout, prepare, iterationsPerSample) {
  const warmupRuns = 4096;
  const sampleCount = 15;
  const cases = wasms.map((wasm) => {
    const host = new GuestMemory(layout);
    const instance = instantiate(wasm, host, true);
    const prepared = prepare(host, instance);
    prepared.run();
    const firstDigest = sha256(prepared.output());
    prepared.reset();
    return { host, instance, prepared, firstDigest, samples: [] };
  });
  const order = (round, slot) => (round % 3 + (round % 2 ? 3 - slot : slot)) % 3;
  const warmupBatch = 64;
  for (let batch = 0; batch < warmupRuns / warmupBatch; batch++) {
    for (let slot = 0; slot < 3; slot++) {
      const { prepared } = cases[order(batch, slot)];
      for (let i = 0; i < warmupBatch; i++) prepared.run();
    }
  }
  for (const item of cases) {
    const stats = item.instance.exports.kwfex_inline_stats;
    item.callbacksBefore = item.host.loadCalls + item.host.storeCalls;
    item.pageSliceBefore = typeof stats === "function"
      ? Number(stats(INLINE_STATS_PAGE_SLICE_HITS)) : 0;
  }
  for (let sample = 0; sample < sampleCount; sample++) {
    for (let slot = 0; slot < 3; slot++) {
      const item = cases[order(sample, slot)];
      const start = performance.now();
      for (let i = 0; i < iterationsPerSample; i++) item.prepared.run();
      item.samples.push(((performance.now() - start) * 1000) / iterationsPerSample);
    }
  }
  return cases.map(({ host, instance, prepared, firstDigest, samples,
                       callbacksBefore, pageSliceBefore }) => {
    const stats = instance.exports.kwfex_inline_stats;
    const sorted = [...samples].sort((a, b) => a - b);
    return {
      median_us: sorted[Math.floor(sorted.length / 2)],
      min_us: sorted[0], max_us: sorted[sorted.length - 1],
      warmup_runs: warmupRuns, sample_count: sampleCount,
      iterations_per_sample: iterationsPerSample,
      callback_delta: host.loadCalls + host.storeCalls - callbacksBefore,
      timed_page_slice_hits: typeof stats === "function"
        ? Number(stats(INLINE_STATS_PAGE_SLICE_HITS)) - pageSliceBefore : 0,
      first_digest: firstDigest, digest: sha256(prepared.output()),
    };
  });
}

function reportWineAutoESimd(target, cDigest, d0Bench, eBench, eSimdBench,
                             vectorMemoryOps) {
  same(cDigest, d0Bench.first_digest, `${target} Mode C/D0 first-output parity`);
  same(cDigest, eBench.first_digest, `${target} Mode C/AUTO_E first-output parity`);
  same(cDigest, eSimdBench.first_digest,
       `${target} Mode C/AUTO_E_SIMD first-output parity`);
  same(d0Bench.digest, eBench.digest, `${target} D0/AUTO_E final digest parity`);
  same(d0Bench.digest, eSimdBench.digest,
       `${target} D0/AUTO_E_SIMD final digest parity`);
  ensure(d0Bench.callback_delta === 0 && eBench.callback_delta === 0 &&
         eSimdBench.callback_delta === 0,
         `${target} warm D0/AUTO_E/AUTO_E_SIMD calls must have zero C callbacks`);
  ensure(eBench.timed_page_slice_hits === eSimdBench.timed_page_slice_hits,
         `${target} scalar/SIMD Group E timed span probes differ: scalar=${eBench.timed_page_slice_hits} simd=${eSimdBench.timed_page_slice_hits}`);
  const eSpeedup = d0Bench.median_us / eBench.median_us;
  const simdSpeedup = d0Bench.median_us / eSimdBench.median_us;
  console.log(`WINE_AUTO_E_SIMD_V8_MICROBENCH label=v8_mock_tlb_microbench_only liveLinuxIntegration=false target=${target} rect=64x64 warmup=${d0Bench.warmup_runs} samples=${d0Bench.sample_count} iterations_per_sample=${d0Bench.iterations_per_sample} stat=median d0_us=${d0Bench.median_us.toFixed(3)} auto_e_us=${eBench.median_us.toFixed(3)} auto_e_simd_us=${eSimdBench.median_us.toFixed(3)} d0_speedup=${eSpeedup.toFixed(3)} simd_speedup=${simdSpeedup.toFixed(3)} vector_memory_ops=${vectorMemoryOps} timed_callback_delta_d0=${d0Bench.callback_delta} timed_callback_delta_auto_e=${eBench.callback_delta} timed_callback_delta_auto_e_simd=${eSimdBench.callback_delta} timed_page_slice_hits_d0=${d0Bench.timed_page_slice_hits} timed_page_slice_hits_auto_e=${eBench.timed_page_slice_hits} timed_page_slice_hits_auto_e_simd=${eSimdBench.timed_page_slice_hits} warm_0_c_calls=true all_sha256_parity=true`);
  return {
    rect: { width: 64, height: 64 },
    warmup_runs: d0Bench.warmup_runs,
    sample_count: d0Bench.sample_count,
    iterations_per_sample: d0Bench.iterations_per_sample,
    d0_us: d0Bench.median_us,
    auto_e_us: eBench.median_us,
    auto_e_simd_us: eSimdBench.median_us,
    d0_min_us: d0Bench.min_us,
    auto_e_min_us: eBench.min_us,
    auto_e_simd_min_us: eSimdBench.min_us,
    auto_e_speedup: eSpeedup,
    auto_e_simd_speedup: simdSpeedup,
    vector_memory_ops: vectorMemoryOps,
    timed_callback_delta: {
      d0: d0Bench.callback_delta,
      auto_e: eBench.callback_delta,
      auto_e_simd: eSimdBench.callback_delta,
    },
    timed_page_slice_hits: {
      d0: d0Bench.timed_page_slice_hits,
      auto_e: eBench.timed_page_slice_hits,
      auto_e_simd: eSimdBench.timed_page_slice_hits,
    },
    warm_0_c_calls: true,
    sha256_parity: true,
  };
}

function wineGuardCase(wasm, layout, forD, which, exportName) {
  const host = new GuestMemory(layout);
  const instance = instantiate(wasm, host, forD);
  const srcBase = 0x91_0000_0000n;
  const dstBase = 0x91_0000_2000n;
  const colorVa = 0x91_0000_4000n;
  host.mapPage(srcBase);
  if (which === "same-physical-alias") host.mapAliasPage(dstBase, srcBase);
  else host.mapPage(dstBase);
  host.mapPage(colorVa);
  const srcBytes = Uint8Array.from({ length: 64 }, (_, i) => (i * 29 + 17) & 0xff);
  const dstBytes = Uint8Array.from({ length: 64 }, (_, i) => (i * 11 + 93) & 0xff);
  host.writeGuest(srcBase, srcBytes);
  host.writeGuest(dstBase, dstBytes);
  host.writeGuest(colorVa, new Uint8Array([1, 2, 0x33, 0, 4, 5, 0x66, 0]));
  const view = privateView(instance);
  putDib(view, 2048, srcBase, colorVa, 32, 32, [16, 8, 0], [8, 8, 8]);
  putDib(view, 2176, dstBase, colorVa, 32, 32, [16, 8, 0], [8, 8, 8]);
  const rect = new DataView(view.buffer, 2304, 16);
  rect.setInt32(0, 0, true); rect.setInt32(4, 0, true);
  rect.setInt32(8, 4, true); rect.setInt32(12, 2, true);
  const point = new DataView(view.buffer, 2336, 8);
  point.setInt32(0, 0, true); point.setInt32(4, 0, true);
  if (which === "code-flag") host.markCodePage(dstBase);
  if (which === "cow-ro") host.setWritable(dstBase, false);
  host.primeRange(srcBase, 64, { read: true, write: false });
  host.primeRange(dstBase, 64, { read: true, write: true });
  let fault = false;
  try { instance.exports[exportName](2176n, 2304n, 2048n, 2336n); }
  catch { fault = true; }
  const output = host.readGuest(dstBase, 64);
  if (which === "cow-ro") {
    same(output, dstBytes, "Wine COW_RO must reject before modifying any byte");
    ensure(fault, "Wine COW_RO did not fault");
  }
  let inlineCodeSlowWrites = 0;
  let directCodeWriteViolations = 0;
  if (which === "code-flag") {
    ensure(host.codeSlowWrites > 0, "Wine guarded code page bypassed checked write fallback");
    if (forD) {
      const stats = instance.exports.kwfex_inline_stats;
      ensure(typeof stats === "function", "Wine code-flag D module lacks inline counters");
      inlineCodeSlowWrites = Number(stats(INLINE_STATS_CODE_SLOW_WRITES));
      directCodeWriteViolations = Number(stats(INLINE_STATS_WRITE_HITS));
      ensure(inlineCodeSlowWrites > 0 && directCodeWriteViolations === 0,
             "Wine code-flag write bypassed checked D fallback");
    }
  }
  return { sha256: sha256(output), fault, code_slow_writes: host.codeSlowWrites,
           inline_code_slow_writes: inlineCodeSlowWrites,
           code_flag_direct_write_violations: directCodeWriteViolations };
}

function wineGuardParityFor(wine, wineAuto, exportNames) {
  for (const exportName of exportNames) {
    for (const which of ["code-flag", "cow-ro", "same-physical-alias"]) {
      const c = wineGuardCase(wine.c, up64Layout, false, which, exportName);
      const d064 = wineGuardCase(wine.d64, up64Layout, true, which, exportName);
      const d032 = wineGuardCase(wine.d32, up32Layout, true, which, exportName);
      const e64 = wineGuardCase(wineAuto.d64, up64Layout, true, which, exportName);
      const e32 = wineGuardCase(wineAuto.d32, up32Layout, true, which, exportName);
      const observable = ({ sha256: digest, fault }) => ({ sha256: digest, fault });
      same(JSON.stringify(observable(c)), JSON.stringify(observable(d064)),
           `Wine ${exportName} ${which} baseline D UP64 parity`);
      same(JSON.stringify(observable(c)), JSON.stringify(observable(d032)),
           `Wine ${exportName} ${which} baseline D UP32 parity`);
      same(JSON.stringify(observable(c)), JSON.stringify(observable(e64)),
           `Wine ${exportName} ${which} UP64 fallback parity`);
      same(JSON.stringify(observable(c)), JSON.stringify(observable(e32)),
           `Wine ${exportName} ${which} UP32 fallback parity`);
      console.log(`WINE_AUTO_E_FALLBACK_PARITY=PASS function=${exportName} case=${which} up32=1 up64=1`);
    }
  }
}

function wineAuxGuardCase(wasm, layout, forD, which, kind) {
  const host = new GuestMemory(layout);
  const instance = instantiate(wasm, host, forD);
  const inlineStats = forD ? instance.exports.kwfex_inline_stats : null;
  if (forD) ensure(typeof inlineStats === "function", `Wine ${kind} D module lacks inline counters`);
  const prepare = kind === "solid_32" ? prepareWineSolid32 : prepareWineCopy32;
  const prepared = prepare(host, instance, 4, 2,
                           { alias: kind === "copy_rect_32" && which === "same-physical-alias" });
  const before = prepared.output();
  if (which === "code-flag") host.markCodePage(prepared.dstBase);
  if (which === "cow-ro") host.setWritable(prepared.dstBase, false);
  if (kind === "copy_rect_32")
    host.primeRange(prepared.srcBase, prepared.byteLength, { read: true, write: false });
  host.primeRange(prepared.dstBase, prepared.byteLength, { read: true, write: true });
  let fault = false;
  try { prepared.run(); } catch { fault = true; }
  const output = prepared.output();
  if (which === "cow-ro") {
    same(output, before, `Wine ${kind} COW_RO must reject before modifying any byte`);
    ensure(fault, `Wine ${kind} COW_RO did not fault`);
  }
  if (which === "code-flag") {
    ensure(host.codeSlowWrites > 0, `Wine ${kind} guarded page bypassed checked write fallback`);
    if (forD) {
      const inlineSlow = Number(inlineStats(INLINE_STATS_CODE_SLOW_WRITES));
      const directWrites = Number(inlineStats(INLINE_STATS_WRITE_HITS));
      ensure(inlineSlow > 0 && directWrites === 0,
             `Wine ${kind} code-flag slow=${inlineSlow} direct=${directWrites}`);
    }
  }
  const inlineReadHits = forD ? Number(inlineStats(INLINE_STATS_READ_HITS)) : 0;
  const inlineWriteHits = forD ? Number(inlineStats(INLINE_STATS_WRITE_HITS)) : 0;
  const pageSliceHits = forD ? Number(inlineStats(INLINE_STATS_PAGE_SLICE_HITS)) : 0;
  const pageSliceMisses = forD ? Number(inlineStats(INLINE_STATS_PAGE_SLICE_MISSES)) : 0;
  return {
    sha256: sha256(output),
    fault,
    callbacks: host.loadCalls + host.storeCalls,
    code_slow_writes: host.codeSlowWrites,
    inline_read_hits: inlineReadHits,
    inline_write_hits: inlineWriteHits,
    page_slice_hits: pageSliceHits,
    page_slice_misses: pageSliceMisses,
  };
}

function wineAuxGuardParityFor(wine, wineAuto, wineAutoSimd) {
  for (const kind of ["solid_32", "copy_rect_32"]) {
    const cases = kind === "copy_rect_32"
      ? ["code-flag", "cow-ro", "same-physical-alias"]
      : ["code-flag", "cow-ro"];
    for (const which of cases) {
      const c = wineAuxGuardCase(wine.c, up64Layout, false, which, kind);
      const candidates = [
        ["D0 UP64", wineAuxGuardCase(wine.d64, up64Layout, true, which, kind)],
        ["D0 UP32", wineAuxGuardCase(wine.d32, up32Layout, true, which, kind)],
        ["AUTO_E UP64", wineAuxGuardCase(wineAuto.d64, up64Layout, true, which, kind)],
        ["AUTO_E UP32", wineAuxGuardCase(wineAuto.d32, up32Layout, true, which, kind)],
        ["AUTO_E_SIMD UP64", wineAuxGuardCase(wineAutoSimd.d64, up64Layout, true, which, kind)],
        ["AUTO_E_SIMD UP32", wineAuxGuardCase(wineAutoSimd.d32, up32Layout, true, which, kind)],
      ];
      for (const [label, result] of candidates)
        same(JSON.stringify({ sha256: c.sha256, fault: c.fault }),
             JSON.stringify({ sha256: result.sha256, fault: result.fault }),
             `Wine ${kind} ${which} ${label} parity`);
      if (which === "same-physical-alias") {
        // Mode D's checked per-element fallback is inline, so a zero host
        // callback count does not distinguish it from an unsafe fast path.
        // Require the page-slice rejection and observed inline access instead.
        for (const [label, result] of candidates.slice(2))
          ensure(result.page_slice_hits === 0 && result.page_slice_misses > 0 &&
                 result.inline_read_hits > 0 && result.inline_write_hits > 0,
                 `Wine ${kind} ${label} alias fallback evidence: page_slice_hits=${result.page_slice_hits} page_slice_misses=${result.page_slice_misses} inline_read_hits=${result.inline_read_hits} inline_write_hits=${result.inline_write_hits} callbacks=${result.callbacks}`);
        const fallbackEvidence = candidates.slice(2).map(([label, result]) =>
          `${label.replaceAll(" ", "_")}:hits=${result.page_slice_hits},misses=${result.page_slice_misses},inline_rw=${result.inline_read_hits + result.inline_write_hits}`);
        console.log(`WINE_COPY_RECT_ALIAS_REJECT=PASS ${fallbackEvidence.join(" ")} output_parity=1`);
      }
      console.log(`WINE_AUTO_E_FALLBACK_PARITY=PASS function=${kind} case=${which} up32=1 up64=1`);
    }
  }
}

function wineBench(wasm, layout) {
  const host = new GuestMemory(layout);
  const instance = instantiate(wasm, host, true);
  const run = () => wineCase(host, instance, false);
  for (let i = 0; i < 3; i++) run();
  const before = host.loadCalls + host.storeCalls;
  const start = performance.now();
  let result;
  for (let i = 0; i < 20; i++) result = run();
  const elapsedUsPerCall = ((performance.now() - start) * 1000) / 20;
  return { us_per_call: elapsedUsPerCall,
           digest: sha256(Buffer.from(JSON.stringify(result))),
           callback_delta: host.loadCalls + host.storeCalls - before };
}

function wineRuntimeAlphaBench(wasm, layout, isD, width = 256, height = 256) {
  const host = new GuestMemory(layout);
  const instance = instantiate(wasm, host, isD);
  const prepared = prepareWineBlend(host, instance, width, height,
    "kwfex_wine_blend_8888_runtime_alpha", { contiguous: true });
  if (isD) {
    instance.exports.kwfex_inline_bind_tlb(host.readBase, host.writeBase,
                                           host.tlbValid);
    host.bindCalls = 0;
    host.primeRange(prepared.srcBase, prepared.srcByteLength,
                    { read: true, write: false });
    host.primeRange(prepared.dstBase, prepared.dstByteLength,
                    { read: true, write: true });
  }
  const run = () => prepared.runWith(
    "kwfex_wine_blend_8888_runtime_alpha", 137, 1);
  run();
  const firstDigest = sha256(prepared.output());
  prepared.reset();
  const warmupRuns = 30;
  const sampleCount = 9;
  const iterationsPerSample = 20;
  for (let i = 0; i < warmupRuns; i++) run();
  const stats = instance.exports.kwfex_inline_stats;
  const resetStats = instance.exports.kwfex_inline_reset_stats;
  if (isD) {
    ensure(typeof stats === "function" && typeof resetStats === "function",
      "runtime-alpha large-rect benchmark requires inline span counters");
    resetStats();
  }
  const callbacksBefore = host.loadCalls + host.storeCalls;
  const samples = [];
  for (let sample = 0; sample < sampleCount; sample++) {
    const start = performance.now();
    for (let iteration = 0; iteration < iterationsPerSample; iteration++) run();
    samples.push(((performance.now() - start) * 1000) / iterationsPerSample);
  }
  const sorted = [...samples].sort((a, b) => a - b);
  const result = {
    median_us: sorted[Math.floor(sorted.length / 2)],
    min_us: sorted[0],
    max_us: sorted.at(-1),
    warmup_runs: warmupRuns,
    sample_count: sampleCount,
    iterations_per_sample: iterationsPerSample,
    callback_delta: host.loadCalls + host.storeCalls - callbacksBefore,
    page_slice_hits: isD ? Number(stats(INLINE_STATS_PAGE_SLICE_HITS)) : 0,
    first_digest: firstDigest,
    digest: sha256(prepared.output()),
  };
  if (isD) instance.exports.kwfex_inline_unbind_tlb();
  return result;
}

function wineBlendSpanProbe(wasm, layout, width, height, exportName,
                            expectedDigest) {
  const host = new GuestMemory(layout);
  const instance = instantiate(wasm, host, true);
  const prepared = prepareWineBlend(host, instance, width, height, exportName,
                                    { contiguous: true });
  host.primeRange(prepared.srcBase, prepared.byteLength,
                  { read: true, write: false });
  host.primeRange(prepared.dstBase, prepared.byteLength,
                  { read: true, write: true });
  ensure(typeof instance.exports.kwfex_inline_stats === "function" &&
         typeof instance.exports.kwfex_inline_reset_stats === "function",
         "Wine span probe requires pinned Z3 page-slice counters");
  instance.exports.kwfex_inline_reset_stats();
  const callbacksBefore = host.loadCalls + host.storeCalls;
  prepared.run();
  const callbacks = host.loadCalls + host.storeCalls - callbacksBefore;
  const pageSliceHits = Number(
    instance.exports.kwfex_inline_stats(INLINE_STATS_PAGE_SLICE_HITS));
  const pageSliceMisses = Number(
    instance.exports.kwfex_inline_stats(INLINE_STATS_PAGE_SLICE_MISSES));
  const digest = sha256(prepared.output());
  ensure(digest === expectedDigest,
         `${exportName} ${width}x${height} contiguous-span output differs from Mode C`);
  ensure(pageSliceHits > 0 && pageSliceHits <= 8 && pageSliceMisses === 0,
         `${exportName} ${width}x${height} span count ${pageSliceHits} exceeds 8 or missed: misses=${pageSliceMisses}`);
  ensure(callbacks === 0,
         `${exportName} ${width}x${height} warm span probe used ${callbacks} callbacks`);
  return {
    width,
    height,
    byte_length: prepared.byteLength,
    page_count: prepared.byteLength / 4096,
    page_slice_hits: pageSliceHits,
    page_slice_misses: pageSliceMisses,
    callbacks,
    sha256: digest,
  };
}

function simdBulkCase(host, instance) {
  const src = 0xa0_0000_0000n;
  const dst = src + 0x1000n;
  const fill = src + 0x2000n;
  host.mapRange(src, 4096);
  host.mapRange(dst, 4096);
  host.mapRange(fill, 4096);
  const sourceBytes = new Uint8Array(384);
  const destinationBytes = new Uint8Array(384).fill(0xcc);
  for (let i = 0; i < sourceBytes.length; i++) sourceBytes[i] = (i * 37 + 19) & 0xff;
  host.writeGuest(src, sourceBytes);
  host.writeGuest(dst, destinationBytes);
  host.writeGuest(fill, destinationBytes);
  const privateMemory = instance.exports.memory;
  ensure(privateMemory instanceof WebAssembly.Memory, "simd/bulk private memory missing");
  const heapOffset = 8192;
  const result = instance.exports.kwfex_guestva_simd_bulk_case(src, dst, fill,
                                                                BigInt(heapOffset), 37n, 37n);
  const privateBytes = new Uint8Array(privateMemory.buffer, heapOffset, 2).slice();
  const vectors = host.readGuest(dst, 96);
  const copied = host.readGuest(dst + 128n, 37);
  const filled = host.readGuest(fill + 256n, 37);
  same(vectors, sourceBytes.slice(0, 96), "GuestVA v128 load/store bytes");
  same(copied, sourceBytes.slice(128, 165), "GuestVA memory.copy bytes");
  ensure(filled.every((byte) => byte === 0xa5), "GuestVA memory.fill bytes mismatch");
  same(privateBytes, new Uint8Array([0x9b, 0xe0]), "private memory0 heap bytes");
  return {
    result,
    vectors,
    copied,
    filled,
    private_heap: privateBytes,
  };
}

function parityFor(input, bytes) {
  const cHost = new GuestMemory(up64Layout);
  const d64Host = new GuestMemory(up64Layout);
  const d32Host = new GuestMemory(up32Layout);
  const cInstance = instantiate(bytes.c, cHost, false);
  const d64Instance = instantiate(bytes.d64, d64Host, true);
  const d32Instance = instantiate(bytes.d32, d32Host, true);
  const run = input === "ordinary"
    ? (host, instance) => ({ main: ordinaryInput(host, instance), fp: fpRoundTrip(host, instance) })
    : input === "simd-bulk"
      ? (host, instance) => simdBulkCase(host, instance)
      : (host, instance) => ({
      top_down_negative_stride: wineCase(host, instance, true),
      bottom_up_positive_stride: wineCase(host, instance, false),
    });
  const cFirst = run(cHost, cInstance);
  const cSecond = run(cHost, cInstance);
  const d64Before = d64Host.loadCalls + d64Host.storeCalls;
  let d64First;
  try {
    d64First = run(d64Host, d64Instance);
  } catch (error) {
    if (input === "wine-auto-hoist-simd") {
      const unmapped = /unmapped mock GuestVA 0x([0-9a-f]+)/i.exec(
        String(error?.message ?? error));
      if (unmapped) {
        const address = BigInt(`0x${unmapped[1]}`);
        const owner = [...d64Host.pages.entries()].find(([, entry]) =>
          address >= entry.host && address < entry.host + PAGE);
        if (owner) {
          const [guestPage, entry] = owner;
          console.error(
            `C1_Z3_V64_BACKING_OFFSET_MISROUTE=CONFIRMED ` +
            `resolver_address=0x${address.toString(16)} ` +
            `backing_base=0x${entry.host.toString(16)} ` +
            `owner_guest_page=0x${guestPage.toString(16)} ` +
            "mode=UP64-D expected=backing-memory-access");
        }
      }
    }
    throw error;
  }
  const d64AfterFirst = d64Host.loadCalls + d64Host.storeCalls;
  const d64Second = run(d64Host, d64Instance);
  const d32Before = d32Host.loadCalls + d32Host.storeCalls;
  const d32First = run(d32Host, d32Instance);
  const d32AfterFirst = d32Host.loadCalls + d32Host.storeCalls;
  const d32Second = run(d32Host, d32Instance);
  const stringify = (value) => JSON.stringify(value, (_, item) => typeof item === "bigint" ? item.toString() : item);
  same(stringify(cFirst), stringify(d64First), `${input} first C/UP64 parity`);
  same(stringify(cFirst), stringify(d32First), `${input} first C/UP32 parity`);
  same(stringify(cSecond), stringify(d64Second), `${input} warmed C/UP64 parity`);
  same(stringify(cSecond), stringify(d32Second), `${input} warmed C/UP32 parity`);
  ensure(cHost.loadCalls > 0 && cHost.storeCalls > 0, `${input}: checked C path did not execute guest accesses`);
  ensure(d64Host.loadCalls + d64Host.storeCalls > 0, `${input}: UP64 D checked cold edges did not execute`);
  ensure(d32Host.loadCalls + d32Host.storeCalls > 0, `${input}: UP32 D checked cold edges did not execute`);
  ensure(d64AfterFirst > d64Before, `${input}: UP64 D did not use a checked cold resolver on first execution`);
  ensure(d32AfterFirst > d32Before, `${input}: UP32 D did not use a checked cold resolver on first execution`);
  ensure(d64Host.loadCalls + d64Host.storeCalls === d64AfterFirst,
         `${input}: UP64 D did not stay on warmed direct TLB paths`);
  ensure(d32Host.loadCalls + d32Host.storeCalls === d32AfterFirst,
         `${input}: UP32 D did not stay on warmed direct TLB paths`);
  console.log(`GUESTVA_Z3_MOCK_TLB_PARITY=PASS input=${input} mode_c=1 mode_d_up64=1 mode_d_up32=1 checked_cold_edges=1 warmed_callback_delta=0`);
  return {
    mode_c: [cFirst, cSecond],
    mode_d_up64: [d64First, d64Second],
    mode_d_up32: [d32First, d32Second],
  };
}

function u32Pattern(count, value) {
  const bytes = new Uint8Array(count * 4);
  const view = new DataView(bytes.buffer);
  for (let i = 0; i < count; i++) view.setUint32(i * 4, value >>> 0, true);
  return bytes;
}

const PORTABLE_OVER_COUNT = 1024;
const PORTABLE_OVER_BENCH_COUNT = 4096;
const PORTABLE_COPY_WIDTH = 64;
const PORTABLE_COPY_ROWS = 16;
const PORTABLE_COPY_COUNT = PORTABLE_COPY_WIDTH * PORTABLE_COPY_ROWS;

function portableOverSeed(count = PORTABLE_OVER_COUNT) {
  const source = new Uint8Array(count * 4);
  const destination = new Uint8Array(count * 4);
  const sourceView = new DataView(source.buffer);
  const destinationView = new DataView(destination.buffer);
  for (let i = 0; i < count; i++) {
    const sourceAlpha = (i * 37 + 11) & 0xff;
    const destinationAlpha = (i * 19 + 83) & 0xff;
    const sourceBlue = (i * 7 + 3) % (sourceAlpha + 1);
    const sourceGreen = (i * 11 + 5) % (sourceAlpha + 1);
    const sourceRed = (i * 13 + 9) % (sourceAlpha + 1);
    const destinationBlue = (i * 17 + 1) % (destinationAlpha + 1);
    const destinationGreen = (i * 23 + 7) % (destinationAlpha + 1);
    const destinationRed = (i * 29 + 15) % (destinationAlpha + 1);
    sourceView.setUint32(i * 4,
      sourceBlue | (sourceGreen << 8) | (sourceRed << 16) | (sourceAlpha << 24), true);
    destinationView.setUint32(i * 4,
      destinationBlue | (destinationGreen << 8) | (destinationRed << 16) |
        (destinationAlpha << 24), true);
  }
  return { source, destination };
}

function portableOverExpected(source, destination) {
  const count = source.length / 4;
  const src = new DataView(source.buffer, source.byteOffset, source.byteLength);
  const dst = new DataView(destination.buffer, destination.byteOffset, destination.byteLength);
  const expected = new Uint8Array(source.length);
  const out = new DataView(expected.buffer);
  for (let i = 0; i < count; i++) {
    const s = src.getUint32(i * 4, true);
    const d = dst.getUint32(i * 4, true);
    const sa = s >>> 24;
    const inv = 255 - sa;
    const channel = (shift) => ((s >>> shift) & 255) +
      (Math.floor((((d >>> shift) & 255) * inv + 127) / 255));
    const result = channel(0) | (channel(8) << 8) |
      (channel(16) << 16) | (channel(24) << 24);
    out.setUint32(i * 4, result >>> 0, true);
  }
  return expected;
}

function preparePortableOver(host, instance,
                             { alias = false, count = PORTABLE_OVER_COUNT } = {}) {
  const srcBase = 0x96_0000_0000n;
  const dstBase = 0x96_0001_0000n;
  const { source, destination } = portableOverSeed(count);
  host.mapRange(srcBase, source.length);
  if (alias) {
    host.mapPage(srcBase);
    host.mapAliasPage(dstBase, srcBase);
  } else {
    host.mapRange(dstBase, destination.length);
  }
  host.writeGuest(srcBase, source);
  if (!alias) host.writeGuest(dstBase, destination);
  const activeDestination = alias ? source : destination;
  return {
    srcBase,
    dstBase,
    source,
    destination: activeDestination,
    expected: portableOverExpected(source, activeDestination),
    run: () => instance.exports.kwfex_guestva_portable_over_u32(
      dstBase, srcBase, count),
    output: () => host.readGuest(dstBase, source.length),
    reset: () => {
      host.writeGuest(srcBase, source);
      if (!alias) host.writeGuest(dstBase, destination);
    },
  };
}

function portableOverRun(wasm, layout, forD, scenario = "normal",
                         count = PORTABLE_OVER_COUNT) {
  const host = new GuestMemory(layout);
  const instance = instantiate(wasm, host, forD);
  const prepared = preparePortableOver(host, instance,
    { alias: scenario === "same-physical-alias", count });
  if (scenario === "code-flag") host.markCodePage(prepared.dstBase);
  if (scenario === "cow-ro") host.setWritable(prepared.dstBase, false);
  host.primeRange(prepared.srcBase, prepared.source.length,
                  { read: true, write: false });
  host.primeRange(prepared.dstBase, prepared.destination.length,
                  { read: true, write: true });
  instance.exports.kwfex_inline_reset_stats?.();
  let trapped = false;
  try {
    prepared.run();
  } catch {
    trapped = true;
  }
  const output = prepared.output();
  const sliceHits = forD ? Number(instance.exports.kwfex_inline_stats(INLINE_STATS_PAGE_SLICE_HITS)) : 0;
  const sliceMisses = forD ? Number(instance.exports.kwfex_inline_stats(INLINE_STATS_PAGE_SLICE_MISSES)) : 0;
  const directWrites = forD ? Number(instance.exports.kwfex_inline_stats(INLINE_STATS_WRITE_HITS)) : 0;
  const codeSlow = forD ? Number(instance.exports.kwfex_inline_stats(INLINE_STATS_CODE_SLOW_WRITES)) : 0;
  if (scenario === "normal") {
    same(output, prepared.expected, "portable ordinary-C over expected output");
  } else if (scenario === "same-physical-alias") {
    same(output, prepared.expected, "portable over same-physical-alias checked fallback");
    ensure(sliceHits === 0 && sliceMisses > 0,
      `portable over alias must reject page slice: hits=${sliceHits} misses=${sliceMisses}`);
  } else if (scenario === "code-flag") {
    same(output, prepared.expected, "portable over code-flag checked fallback");
    ensure(sliceHits === 0 && sliceMisses > 0 && codeSlow > 0 && directWrites === 0,
      `portable over code-flag evidence: hits=${sliceHits} misses=${sliceMisses} codeSlow=${codeSlow} directWrites=${directWrites}`);
  } else if (scenario === "cow-ro") {
    same(output, prepared.destination, "portable over COW_RO rejection preserves bytes");
    ensure(trapped && sliceHits === 0 && sliceMisses > 0,
      `portable over COW_RO must fault without a successful slice: trapped=${trapped} hits=${sliceHits} misses=${sliceMisses}`);
  }
  return {
    digest: sha256(output),
    expected_digest: sha256(scenario === "cow-ro" ? prepared.destination : prepared.expected),
    trapped,
    callbacks: host.loadCalls + host.storeCalls,
    page_slice_hits: sliceHits,
    page_slice_misses: sliceMisses,
    code_slow_writes: codeSlow,
    direct_write_hits: directWrites,
  };
}

function portableCopySeed() {
  const source = new Uint8Array(PORTABLE_COPY_COUNT * 4);
  const destination = new Uint8Array(PORTABLE_COPY_COUNT * 4);
  const src = new DataView(source.buffer);
  const dst = new DataView(destination.buffer);
  for (let i = 0; i < PORTABLE_COPY_COUNT; i++) {
    src.setUint32(i * 4, (i * 0x9e3779b9 + 0x13579bdf) >>> 0, true);
    dst.setUint32(i * 4, (i * 0x85ebca6b + 0x2468ace0) >>> 0, true);
  }
  return { source, destination };
}

function preparePortableCopy(host, instance, { alias = false } = {}) {
  const srcBase = 0x98_0000_0000n;
  const dstBase = 0x98_0001_0000n;
  const { source, destination } = portableCopySeed();
  host.mapRange(srcBase, source.length);
  if (alias) {
    host.mapPage(srcBase);
    host.mapAliasPage(dstBase, srcBase);
  } else {
    host.mapRange(dstBase, destination.length);
  }
  host.writeGuest(srcBase, source);
  if (!alias) host.writeGuest(dstBase, destination);
  return {
    srcBase,
    dstBase,
    source,
    destination: alias ? source : destination,
    run: () => instance.exports.kwfex_guestva_portable_copy_u32(
      dstBase, srcBase, PORTABLE_COPY_WIDTH, PORTABLE_COPY_ROWS),
    output: () => host.readGuest(dstBase, source.length),
    reset: () => {
      host.writeGuest(srcBase, source);
      if (!alias) host.writeGuest(dstBase, destination);
    },
  };
}

function portableCopyRun(wasm, layout, forD, scenario = "normal") {
  const host = new GuestMemory(layout);
  const instance = instantiate(wasm, host, forD);
  const prepared = preparePortableCopy(host, instance,
    { alias: scenario === "same-physical-alias" });
  if (scenario === "code-flag") host.markCodePage(prepared.dstBase);
  if (scenario === "cow-ro") host.setWritable(prepared.dstBase, false);
  host.primeRange(prepared.srcBase, prepared.source.length,
                  { read: true, write: false });
  host.primeRange(prepared.dstBase, prepared.destination.length,
                  { read: true, write: true });
  instance.exports.kwfex_inline_reset_stats?.();
  let trapped = false;
  try { prepared.run(); } catch { trapped = true; }
  const output = prepared.output();
  const pageSliceHits = forD
      ? Number(instance.exports.kwfex_inline_stats(INLINE_STATS_PAGE_SLICE_HITS)) : 0;
  const pageSliceMisses = forD
      ? Number(instance.exports.kwfex_inline_stats(INLINE_STATS_PAGE_SLICE_MISSES)) : 0;
  const directWriteHits = forD
      ? Number(instance.exports.kwfex_inline_stats(INLINE_STATS_WRITE_HITS)) : 0;
  const codeSlowWrites = forD
      ? Number(instance.exports.kwfex_inline_stats(INLINE_STATS_CODE_SLOW_WRITES)) : 0;
  if (scenario === "normal") {
    same(output, prepared.source, "portable identity-copy exact output");
  } else if (scenario === "same-physical-alias") {
    same(output, prepared.source, "portable identity-copy alias fallback output");
    ensure(pageSliceHits === 0 && pageSliceMisses > 0,
      `portable identity-copy alias must reject slice: hits=${pageSliceHits} misses=${pageSliceMisses}`);
  } else if (scenario === "code-flag") {
    same(output, prepared.source, "portable identity-copy code-flag fallback output");
    ensure(pageSliceHits === 0 && pageSliceMisses > 0 &&
           codeSlowWrites > 0 && directWriteHits === 0,
      `portable identity-copy code-flag evidence: hits=${pageSliceHits} misses=${pageSliceMisses} codeSlow=${codeSlowWrites} directWrites=${directWriteHits}`);
  } else if (scenario === "cow-ro") {
    same(output, prepared.destination, "portable identity-copy COW_RO preserves destination");
    ensure(trapped && pageSliceHits === 0 && pageSliceMisses > 0,
      `portable identity-copy COW_RO evidence: trapped=${trapped} hits=${pageSliceHits} misses=${pageSliceMisses}`);
  }
  return {
    digest: sha256(output),
    expected_digest: sha256(scenario === "cow-ro" ? prepared.destination : prepared.source),
    trapped,
    callbacks: host.loadCalls + host.storeCalls,
    page_slice_hits: pageSliceHits,
    page_slice_misses: pageSliceMisses,
    code_slow_writes: codeSlowWrites,
    direct_write_hits: directWriteHits,
  };
}

function portableOverBench(wasm, layout, count = PORTABLE_OVER_COUNT) {
  const host = new GuestMemory(layout);
  const instance = instantiate(wasm, host, true);
  const prepared = preparePortableOver(host, instance, { count });
  host.primeRange(prepared.srcBase, prepared.source.length,
                  { read: true, write: false });
  host.primeRange(prepared.dstBase, prepared.destination.length,
                  { read: true, write: true });
  const warmupRuns = 30;
  const sampleCount = 9;
  const iterationsPerSample = 20;
  prepared.run();
  const firstDigest = sha256(prepared.output());
  same(prepared.output(), prepared.expected, "portable over first-call expected output");
  prepared.reset();
  for (let i = 0; i < warmupRuns; i++) prepared.run();
  const before = host.loadCalls + host.storeCalls;
  const stats = instance.exports.kwfex_inline_stats;
  const pageSliceBefore = typeof stats === "function"
    ? Number(stats(INLINE_STATS_PAGE_SLICE_HITS)) : 0;
  const samples = [];
  for (let sample = 0; sample < sampleCount; sample++) {
    const start = performance.now();
    for (let iteration = 0; iteration < iterationsPerSample; iteration++) prepared.run();
    samples.push(((performance.now() - start) * 1000) / iterationsPerSample);
  }
  const timedPageSliceHits = typeof stats === "function"
    ? Number(stats(INLINE_STATS_PAGE_SLICE_HITS)) - pageSliceBefore : 0;
  const sorted = [...samples].sort((a, b) => a - b);
  return {
    median_us: sorted[Math.floor(sorted.length / 2)],
    min_us: sorted[0],
    warmup_runs: warmupRuns,
    sample_count: sampleCount,
    iterations_per_sample: iterationsPerSample,
    callback_delta: host.loadCalls + host.storeCalls - before,
    timed_page_slice_hits: timedPageSliceHits,
    first_digest: firstDigest,
    digest: sha256(prepared.output()),
  };
}

const PREMUL_COUNT = 1024;

function premulSeed() {
  const source = new Uint8Array(PREMUL_COUNT * 4);
  const destination = new Uint8Array(PREMUL_COUNT * 4);
  const src = new DataView(source.buffer);
  const dst = new DataView(destination.buffer);
  for (let i = 0; i < PREMUL_COUNT; i++) {
    const alpha = (i * 43 + 19) & 0xff;
    const blue = (i * 17 + 251) & 0xff;
    const green = (i * 31 + 137) & 0xff;
    const red = (i * 47 + 73) & 0xff;
    src.setUint32(i * 4, blue | (green << 8) | (red << 16) | (alpha << 24), true);
    dst.setUint32(i * 4, (i * 0x9e3779b9) >>> 0, true);
  }
  return { source, destination };
}

function premulExpected(source) {
  const input = new DataView(source.buffer, source.byteOffset, source.byteLength);
  const expected = new Uint8Array(source.length);
  const output = new DataView(expected.buffer);
  for (let i = 0; i < PREMUL_COUNT; i++) {
    const pixel = input.getUint32(i * 4, true);
    const alpha = pixel >>> 24;
    const channel = (shift) => Math.floor((((pixel >>> shift) & 255) * alpha + 127) / 255);
    output.setUint32(i * 4,
      (channel(0) | (channel(8) << 8) | (channel(16) << 16) | (alpha << 24)) >>> 0,
      true);
  }
  return expected;
}

function preparePremul(host, instance, { alias = false } = {}) {
  const srcBase = 0x97_0000_0000n;
  const dstBase = 0x97_0001_0000n;
  const { source, destination } = premulSeed();
  host.mapRange(srcBase, source.length);
  if (alias) {
    host.mapPage(srcBase);
    host.mapAliasPage(dstBase, srcBase);
  } else {
    host.mapRange(dstBase, destination.length);
  }
  host.writeGuest(srcBase, source);
  if (!alias) host.writeGuest(dstBase, destination);
  return {
    srcBase,
    dstBase,
    source,
    destination: alias ? source : destination,
    expected: premulExpected(source),
    run: () => instance.exports.kwfex_guestva_premul_alpha_u32(
      dstBase, srcBase, PREMUL_COUNT),
    output: () => host.readGuest(dstBase, source.length),
    reset: () => {
      host.writeGuest(srcBase, source);
      if (!alias) host.writeGuest(dstBase, destination);
    },
  };
}

function premulRun(wasm, layout, forD, scenario = "normal") {
  const host = new GuestMemory(layout);
  const instance = instantiate(wasm, host, forD);
  const prepared = preparePremul(host, instance,
    { alias: scenario === "same-physical-alias" });
  if (scenario === "code-flag") host.markCodePage(prepared.dstBase);
  if (scenario === "cow-ro") host.setWritable(prepared.dstBase, false);
  host.primeRange(prepared.srcBase, prepared.source.length,
                  { read: true, write: false });
  host.primeRange(prepared.dstBase, prepared.destination.length,
                  { read: true, write: true });
  instance.exports.kwfex_inline_reset_stats?.();
  let trapped = false;
  try { prepared.run(); } catch { trapped = true; }
  const output = prepared.output();
  const sliceHits = forD ? Number(instance.exports.kwfex_inline_stats(INLINE_STATS_PAGE_SLICE_HITS)) : 0;
  const sliceMisses = forD ? Number(instance.exports.kwfex_inline_stats(INLINE_STATS_PAGE_SLICE_MISSES)) : 0;
  const directWrites = forD ? Number(instance.exports.kwfex_inline_stats(INLINE_STATS_WRITE_HITS)) : 0;
  const codeSlow = forD ? Number(instance.exports.kwfex_inline_stats(INLINE_STATS_CODE_SLOW_WRITES)) : 0;
  if (scenario === "normal") {
    same(output, prepared.expected, "ordinary-C premul-alpha expected output");
  } else if (scenario === "same-physical-alias") {
    same(output, prepared.expected, "premul-alpha same-physical-alias checked fallback");
    ensure(sliceHits === 0 && sliceMisses > 0,
      `premul alias must reject page slice: hits=${sliceHits} misses=${sliceMisses}`);
  } else if (scenario === "code-flag") {
    same(output, prepared.expected, "premul-alpha code-flag checked fallback");
    ensure(sliceHits === 0 && sliceMisses > 0 && codeSlow > 0 && directWrites === 0,
      `premul code-flag evidence: hits=${sliceHits} misses=${sliceMisses} codeSlow=${codeSlow} directWrites=${directWrites}`);
  } else if (scenario === "cow-ro") {
    same(output, prepared.destination, "premul-alpha COW_RO preserves bytes");
    ensure(trapped && sliceHits === 0 && sliceMisses > 0,
      `premul COW_RO must fault without slice: trapped=${trapped} hits=${sliceHits} misses=${sliceMisses}`);
  }
  return {
    digest: sha256(output),
    callbacks: host.loadCalls + host.storeCalls,
    page_slice_hits: sliceHits,
    page_slice_misses: sliceMisses,
    code_slow_writes: codeSlow,
    direct_write_hits: directWrites,
  };
}

function premulBench(wasm, layout) {
  const host = new GuestMemory(layout);
  const instance = instantiate(wasm, host, true);
  const prepared = preparePremul(host, instance);
  host.primeRange(prepared.srcBase, prepared.source.length,
                  { read: true, write: false });
  host.primeRange(prepared.dstBase, prepared.destination.length,
                  { read: true, write: true });
  const warmupRuns = 30;
  const sampleCount = 9;
  const iterationsPerSample = 20;
  prepared.run();
  const firstDigest = sha256(prepared.output());
  same(prepared.output(), prepared.expected, "premul-alpha first-call expected output");
  prepared.reset();
  for (let i = 0; i < warmupRuns; i++) prepared.run();
  const before = host.loadCalls + host.storeCalls;
  const samples = [];
  for (let sample = 0; sample < sampleCount; sample++) {
    const start = performance.now();
    for (let iteration = 0; iteration < iterationsPerSample; iteration++) prepared.run();
    samples.push(((performance.now() - start) * 1000) / iterationsPerSample);
  }
  const sorted = [...samples].sort((a, b) => a - b);
  return {
    median_us: sorted[Math.floor(sorted.length / 2)],
    min_us: sorted[0],
    warmup_runs: warmupRuns,
    sample_count: sampleCount,
    iterations_per_sample: iterationsPerSample,
    callback_delta: host.loadCalls + host.storeCalls - before,
    first_digest: firstDigest,
    digest: sha256(prepared.output()),
  };
}

function autoMainRun(wasm, layout, forD) {
  const host = new GuestMemory(layout);
  const instance = instantiate(wasm, host, forD);
  const count = 5 * 1024;
  const length = count * 4;
  const src = 0xb000000000n;
  const dst = 0xb001000000n;
  const fill = 0xb002000000n;
  const source = Uint8Array.from({ length }, (_, i) => (i * 43 + 17) & 0xff);
  const initial = new Uint8Array(length).fill(0xcc);
  host.writeGuest(src, source);
  host.writeGuest(dst, initial);
  host.writeGuest(fill, initial);
  host.primeRange(src, length, { read: true, write: false });
  host.primeRange(dst, length, { read: true, write: true });
  host.primeRange(fill, length, { read: false, write: true });
  const before = host.loadCalls + host.storeCalls;
  instance.exports.kwfex_guestva_auto_fill(fill, count, 0xa1b2c3d4);
  const filledIndexed = host.readGuest(fill, length);
  instance.exports.kwfex_guestva_auto_fill_pointer(fill, count, 0xa1b2c3d4);
  const filledPointer = host.readGuest(fill, length);
  instance.exports.kwfex_guestva_auto_copy_xor(dst, src, count, 0x5a3cc396);
  const copied = host.readGuest(dst, length);
  const after = host.loadCalls + host.storeCalls;
  const expectedCopy = Uint8Array.from(source, (byte, i) =>
    byte ^ ([0x96, 0xc3, 0x3c, 0x5a][i & 3] & 0xff));
  same(filledIndexed, u32Pattern(count, 0xa1b2c3d4), "auto-hoist indexed fill expected bytes");
  same(filledPointer, u32Pattern(count, 0xa1b2c3d4), "auto-hoist pointer-IV fill expected bytes");
  same(copied, expectedCopy, "auto-hoist copy-xor expected bytes");
  const physicalPagesScattered = [src, dst, fill].every((base) => {
    let previous = null;
    for (let i = 0; i < 5; i++) {
      const entry = host.pages.get(base + BigInt(i) * PAGE);
      if (!entry || (previous !== null && entry.host === previous + PAGE)) return false;
      previous = entry.host;
    }
    return true;
  });
  return {
    fill_sha256: sha256(filledIndexed),
    pointer_fill_sha256: sha256(filledPointer),
    copy_xor_sha256: sha256(copied),
    callback_delta: after - before,
    mapped_pages: host.pages.size,
    physical_pages_scattered: physicalPagesScattered,
  };
}

function autoFallbackRun(wasm, layout, forD, which) {
  const host = new GuestMemory(layout);
  const instance = instantiate(wasm, host, forD);
  let result;
  if (which === "unaligned-cross-page") {
    const count = 32, length = count * 4;
    const src = 0xb003000000n + PAGE - 3n;
    const dst = 0xb004000000n + PAGE - 3n;
    const source = Uint8Array.from({ length }, (_, i) => (i * 19 + 0x31) & 0xff);
    host.writeGuest(src, source);
    host.writeGuest(dst, new Uint8Array(length).fill(0xdd));
    host.primeRange(src, length, { read: true, write: false });
    host.primeRange(dst, length, { read: true, write: true });
    const before = host.loadCalls + host.storeCalls;
    instance.exports.kwfex_guestva_auto_copy_xor(dst, src, count, 0x10203040);
    const output = host.readGuest(dst, length);
    same(output, Uint8Array.from(source, (byte, i) => byte ^ ([0x40, 0x30, 0x20, 0x10][i & 3])),
         "unaligned cross-page checked fallback bytes");
    result = { sha256: sha256(output), callback_delta: host.loadCalls + host.storeCalls - before };
  } else if (which === "cross-page-cow") {
    const dst = 0xb00c000000n + PAGE - 2n;
    const before = new Uint8Array([0x31, 0x42, 0x53, 0x64]);
    host.writeGuest(dst, before);
    host.setWritable(dst + 2n, false);
    host.primeRange(dst, before.length, { read: true, write: true });
    let fault = false;
    try { instance.exports.kwfex_guestva_auto_fill(dst, 1, 0xdeadbeef); }
    catch { fault = true; }
    const after = host.readGuest(dst, before.length);
    same(after, before, "cross-page COW_RO fault must write zero bytes");
    result = { sha256: sha256(after), fault, zero_write: true };
  } else if (which === "same-physical-alias") {
    const count = 8, length = count * 4;
    const src = 0xb005000000n, dst = 0xb006000000n;
    host.mapPage(src);
    host.mapAliasPage(dst, src);
    const source = Uint8Array.from({ length }, (_, i) => (i * 23 + 9) & 0xff);
    host.writeGuest(src, source);
    host.primeRange(src, length, { read: true, write: true });
    host.primeRange(dst, length, { read: true, write: true });
    instance.exports.kwfex_guestva_auto_copy_xor(dst, src, count, 0x33221100);
    const output = host.readGuest(dst, length);
    const expected = Uint8Array.from(source, (byte, i) => byte ^ ([0, 0x11, 0x22, 0x33][i & 3]));
    same(output, expected, "same-physical-page alias fallback bytes");
    result = { sha256: sha256(output), callbacks: host.loadCalls + host.storeCalls };
  } else if (which === "code-flag") {
    const count = 16, length = count * 4, dst = 0xb007000000n;
    host.writeGuest(dst, new Uint8Array(length).fill(0x77));
    host.markCodePage(dst);
    host.primeRange(dst, length, { read: true, write: true });
    instance.exports.kwfex_guestva_auto_fill(dst, count, 0x01020304);
    const output = host.readGuest(dst, length);
    same(output, u32Pattern(count, 0x01020304), "code-flag checked fallback bytes");
    const inlineStats = forD ? instance.exports.kwfex_inline_stats : null;
    if (forD) ensure(typeof inlineStats === "function", "code-flag D module lacks inline counters");
    result = {
      sha256: sha256(output),
      code_slow_writes: host.codeSlowWrites,
      inline_code_slow_writes: forD ? Number(inlineStats(INLINE_STATS_CODE_SLOW_WRITES)) : 0,
      // In this isolated case, every inline write hit targets the code-marked page.
      code_flag_direct_write_violations: forD ? Number(inlineStats(INLINE_STATS_WRITE_HITS)) : 0,
    };
  } else if (which === "cow-ro") {
    const dst = 0xb008000000n;
    const before = Uint8Array.from({ length: 16 }, (_, i) => 0x80 + i);
    host.writeGuest(dst, before);
    host.setWritable(dst, false);
    host.primeRange(dst, before.length, { read: true, write: true });
    let fault = false;
    try { instance.exports.kwfex_guestva_auto_fill(dst, 4, 0xdeadbeef); }
    catch { fault = true; }
    const after = host.readGuest(dst, before.length);
    same(after, before, "COW_RO failed write must preserve every byte");
    result = { sha256: sha256(after), fault, zero_write: true };
  } else if (which === "tlb-valid-zero") {
    const count = 16, length = count * 4, dst = 0xb009000000n;
    host.writeGuest(dst, new Uint8Array(length).fill(0xee));
    host.primeRange(dst, length, { read: true, write: true });
    host.tlbValid = 0;
    instance.exports.kwfex_guestva_auto_fill(dst, count, 0x76543210);
    const output = host.readGuest(dst, length);
    same(output, u32Pattern(count, 0x76543210), "tlb_valid=0 checked fallback bytes");
    result = { sha256: sha256(output), callback_delta: host.storeCalls };
  } else {
    throw new Error(`unknown auto-hoist fallback scenario ${which}`);
  }
  return result;
}

function autoBench(wasm, layout) {
  const host = new GuestMemory(layout);
  const instance = instantiate(wasm, host, true);
  const count = 5 * 1024, length = count * 4;
  const src = 0xb00a000000n, dst = 0xb00b000000n;
  const source = Uint8Array.from({ length }, (_, i) => (i * 7 + 3) & 0xff);
  host.writeGuest(src, source);
  host.writeGuest(dst, new Uint8Array(length));
  host.primeRange(src, length, { read: true, write: false });
  host.primeRange(dst, length, { read: true, write: true });
  for (let i = 0; i < 5; i++) instance.exports.kwfex_guestva_auto_copy_xor(dst, src, count, 0x5a5a5a5a);
  const before = host.loadCalls + host.storeCalls;
  const start = performance.now();
  for (let i = 0; i < 80; i++) instance.exports.kwfex_guestva_auto_copy_xor(dst, src, count, 0x5a5a5a5a);
  const elapsedUsPerCall = ((performance.now() - start) * 1000) / 80;
  const output = host.readGuest(dst, length);
  same(output, Uint8Array.from(source, (byte) => byte ^ 0x5a), "auto-hoist V8 benchmark parity");
  return { us_per_call: elapsedUsPerCall, sha256: sha256(output), callback_delta: host.loadCalls + host.storeCalls - before };
}

function autoHoistParityFor(d0, e) {
  const checked = autoMainRun(d0.c, up64Layout, false);
  const d0_64 = autoMainRun(d0.d64, up64Layout, true);
  const e_64 = autoMainRun(e.d64, up64Layout, true);
  const d0_32 = autoMainRun(d0.d32, up32Layout, true);
  const e_32 = autoMainRun(e.d32, up32Layout, true);
  for (const candidate of [d0_64, e_64, d0_32, e_32]) {
    same(checked.fill_sha256, candidate.fill_sha256, "auto fill hash parity");
    same(checked.pointer_fill_sha256, candidate.pointer_fill_sha256,
         "auto pointer-IV fill hash parity");
    same(checked.copy_xor_sha256, candidate.copy_xor_sha256, "auto copy-xor hash parity");
    ensure(candidate.callback_delta === 0, "warm D Group E workload must have 0 checked C callbacks");
  }
  ensure(checked.callback_delta > 0, "Mode C auto Group E must exercise checked callbacks");
  ensure(e_64.physical_pages_scattered && e_64.mapped_pages === 15,
         "auto Group E scenario did not cover scattered 5-page mappings");
  const lowered = e.d64Report.verification.backingDirectLoads +
                  e.d64Report.verification.backingDirectStores +
                  e.d32Report.verification.backingDirectLoads +
                  e.d32Report.verification.backingDirectStores;
  ensure(lowered > 0, "auto Group E has no pinned-Z3 backing_raw calls lowered");
  console.log(`LLVM_AUTO_HOIST_GROUP_E=PASS hoisted_loops=3 backing_raw_lowered=${lowered} remaining_raw_imports=0 pointer_iv=1`);
  const rows = {};
  for (const name of ["unaligned-cross-page", "cross-page-cow", "same-physical-alias", "code-flag", "cow-ro", "tlb-valid-zero"]) {
    const c = autoFallbackRun(d0.c, up64Layout, false, name);
    const d0u64 = autoFallbackRun(d0.d64, up64Layout, true, name);
    const eu64 = autoFallbackRun(e.d64, up64Layout, true, name);
    const d0u32 = autoFallbackRun(d0.d32, up32Layout, true, name);
    const eu32 = autoFallbackRun(e.d32, up32Layout, true, name);
    for (const candidate of [d0u64, eu64, d0u32, eu32])
      same(JSON.stringify({ sha256: c.sha256, fault: c.fault, zero_write: c.zero_write }),
           JSON.stringify({ sha256: candidate.sha256, fault: candidate.fault, zero_write: candidate.zero_write }),
           `${name} UP32/UP64 C/D parity`);
    if (name === "code-flag") ensure(c.code_slow_writes > 0, "code_flag must use checked fallback");
    if (name === "cow-ro") ensure(c.fault && c.zero_write, "COW_RO must fault before modifying bytes");
    if (name === "cross-page-cow") ensure(c.fault && c.zero_write, "cross-page COW_RO must fault before any byte changes");
    if (name === "same-physical-alias") ensure(c.callbacks > 0, "Mode C alias must use checked fallback");
    if (name === "code-flag") {
      const codeFlagD = { d0_up64: d0u64, e_up64: eu64, d0_up32: d0u32, e_up32: eu32 };
      const safe = Object.values(codeFlagD).every((candidate) =>
        candidate.code_slow_writes > 0 && candidate.inline_code_slow_writes > 0 &&
        candidate.code_flag_direct_write_violations === 0);
      ensure(safe, `code_flag safety mismatch: ${JSON.stringify(Object.fromEntries(
        Object.entries(codeFlagD).map(([name, candidate]) => [name, {
          checked_slow_callbacks: candidate.code_slow_writes,
          inline_code_slow_writes: candidate.inline_code_slow_writes,
          direct_write_violations: candidate.code_flag_direct_write_violations,
        }]),
      ))}`);
    }
    rows[name] = c;
    console.log(`AUTO_E_FALLBACK_PARITY=PASS case=${name} up32=1 up64=1`);
  }
  const d0Bench = autoBench(d0.d64, up64Layout);
  const eBench = autoBench(e.d64, up64Layout);
  same(d0Bench.sha256, eBench.sha256, "V8 D0/AUTO_E benchmark output hash");
  ensure(d0Bench.callback_delta === 0 && eBench.callback_delta === 0,
         "warm D0/AUTO_E benchmark must have zero C callbacks");
  const speedup = d0Bench.us_per_call / eBench.us_per_call;
  console.log(`AUTO_E_V8_MICROBENCH label=v8_mock_tlb_microbench_only d0_us=${d0Bench.us_per_call.toFixed(3)} e_us=${eBench.us_per_call.toFixed(3)} speedup=${speedup.toFixed(3)} all_sha256_parity=true`);
  console.log("AUTO_E_WARM_CALLBACKS=PASS warm_0_c_calls=true scattered_pages=5");
  return { checked, mode_d0_up64: d0_64, mode_e_up64: e_64,
           mode_d0_up32: d0_32, mode_e_up32: e_32,
           fallbacks: rows, v8_bench: { d0: d0Bench, e: eBench, speedup } };
}

const MIT_CORPUS_KERNELS = [
  { name: "kwfex_mit_png_up_u8", kind: "u8", bytes: 1 },
  { name: "kwfex_mit_dsp_mix_f32", kind: "f32", bytes: 4 },
  { name: "kwfex_mit_pcm_mix_u16", kind: "u16", bytes: 2 },
];

function mitCorpusSeeds(kind, count) {
  const bytes = kind === "u8" ? 1 : kind === "u16" ? 2 : 4;
  const source = new Uint8Array(count * bytes);
  const destination = new Uint8Array(count * bytes);
  const sourceView = new DataView(source.buffer);
  const destinationView = new DataView(destination.buffer);
  for (let i = 0; i < count; i++) {
    if (kind === "u8") {
      sourceView.setUint8(i, (i * 37 + 11) & 0xff);
      destinationView.setUint8(i, (i * 19 + 0x53) & 0xff);
    } else if (kind === "u16") {
      sourceView.setUint16(i * 2, (i * 977 + 0x321) & 0xffff, true);
      destinationView.setUint16(i * 2, (i * 613 + 0x713) & 0xffff, true);
    } else {
      sourceView.setFloat32(i * 4, ((i % 29) - 14) / 8, true);
      destinationView.setFloat32(i * 4, ((i % 31) - 15) / 16, true);
    }
  }
  return { source, destination };
}

function mitCorpusExpected(kind, source, destination) {
  const output = new Uint8Array(destination.length);
  const sourceView = new DataView(source.buffer, source.byteOffset, source.byteLength);
  const destinationView = new DataView(destination.buffer,
    destination.byteOffset, destination.byteLength);
  const outputView = new DataView(output.buffer);
  const count = kind === "u8" ? output.length : output.length / (kind === "u16" ? 2 : 4);
  for (let i = 0; i < count; i++) {
    if (kind === "u8") {
      outputView.setUint8(i, (destinationView.getUint8(i) + sourceView.getUint8(i)) & 0xff);
    } else if (kind === "u16") {
      outputView.setUint16(i * 2,
        (destinationView.getUint16(i * 2, true) + sourceView.getUint16(i * 2, true)) & 0xffff,
        true);
    } else {
      const prior = destinationView.getFloat32(i * 4, true);
      const input = sourceView.getFloat32(i * 4, true);
      const left = Math.fround(prior * 0.625);
      const right = Math.fround(input * 0.375);
      outputView.setFloat32(i * 4, Math.fround(left + right), true);
    }
  }
  return output;
}

function prepareMitCorpus(host, instance, kernel, count, scenario = "normal") {
  const sourceBase = 0xa100000000n;
  // Keep page-index sets distinct in the mock direct-mapped TLB.
  const destinationBase = 0xa100100000n;
  const seeds = mitCorpusSeeds(kernel.kind, count);
  const alias = scenario === "same-physical-alias";
  const unmapped = scenario === "unmapped-dst";
  host.mapRange(sourceBase, seeds.source.length);
  if (!unmapped && alias) {
    const pages = Math.ceil(seeds.source.length / Number(PAGE));
    for (let page = 0; page < pages; page++)
      host.mapAliasPage(destinationBase + BigInt(page) * PAGE,
                        sourceBase + BigInt(page) * PAGE);
  } else if (!unmapped) {
    host.mapRange(destinationBase, seeds.destination.length);
  }
  host.writeGuest(sourceBase, seeds.source);
  const destination = alias ? seeds.source : seeds.destination;
  if (!alias && !unmapped) host.writeGuest(destinationBase, destination);
  const expected = mitCorpusExpected(kernel.kind, seeds.source, destination);
  if (scenario === "cow-ro") host.setWritable(destinationBase, false);
  if (scenario === "code-flag") host.markCodePage(destinationBase);
  host.primeRange(sourceBase, seeds.source.length, { read: true, write: false });
  if (!unmapped)
    host.primeRange(destinationBase, destination.length, { read: true, write: true });
  const run = () => {
    if (kernel.kind === "f32")
      instance.exports[kernel.name](destinationBase, sourceBase, count, 0.625, 0.375);
    else instance.exports[kernel.name](destinationBase, sourceBase, count);
  };
  return {
    sourceBase,
    destinationBase,
    source: seeds.source,
    destination,
    expected,
    run,
    output: () => unmapped ? null : host.readGuest(destinationBase, destination.length),
  };
}

function runMitCorpus(wasm, layout, forD, kernel, scenario = "normal", count = 8192,
                      expectPageSlice = false) {
  const host = new GuestMemory(layout);
  const instance = instantiate(wasm, host, forD);
  const prepared = prepareMitCorpus(host, instance, kernel, count, scenario);
  instance.exports.kwfex_inline_reset_stats?.();
  let trapped = false;
  try { prepared.run(); } catch { trapped = true; }
  const output = prepared.output();
  const sliceHits = forD
    ? Number(instance.exports.kwfex_inline_stats(INLINE_STATS_PAGE_SLICE_HITS)) : 0;
  const sliceMisses = forD
    ? Number(instance.exports.kwfex_inline_stats(INLINE_STATS_PAGE_SLICE_MISSES)) : 0;
  const directWrites = forD
    ? Number(instance.exports.kwfex_inline_stats(INLINE_STATS_WRITE_HITS)) : 0;
  const result = {
    output,
    digest: output ? sha256(output) : null,
    expected: prepared.expected,
    trapped,
    callbacks: host.loadCalls + host.storeCalls,
    slice_hits: sliceHits,
    slice_misses: sliceMisses,
    direct_write_hits: directWrites,
    code_slow_writes: host.codeSlowWrites,
    unmapped_destination: !host.pages.has(prepared.destinationBase),
  };
  if (scenario === "normal") {
    same(output, prepared.expected, `${kernel.name} expected output`);
    ensure(!trapped, `${kernel.name} normal input unexpectedly trapped`);
  } else if (scenario === "same-physical-alias") {
    same(output, prepared.expected, `${kernel.name} alias checked fallback output`);
    ensure(!trapped, `${kernel.name} alias fallback unexpectedly trapped`);
  } else if (scenario === "code-flag") {
    same(output, prepared.expected, `${kernel.name} code-flag checked output`);
    ensure(!trapped && directWrites === 0 && host.storeCalls > 0,
      `${kernel.name} code-flag fallback evidence: trapped=${trapped} direct=${directWrites} stores=${host.storeCalls}`);
  } else if (scenario === "cow-ro") {
    same(output, prepared.destination, `${kernel.name} COW_RO must preserve all bytes`);
    ensure(trapped, `${kernel.name} COW_RO did not fault`);
  } else if (scenario === "unmapped-dst") {
    ensure(trapped && output === null && result.unmapped_destination && host.storeCalls === 0,
      `${kernel.name} unmapped destination must trap before any store`);
    same(host.readGuest(prepared.sourceBase, prepared.source.length), prepared.source,
      `${kernel.name} unmapped destination changed source bytes`);
  }
  if (forD && expectPageSlice && scenario !== "normal")
    ensure(sliceMisses > 0,
      `${kernel.name} ${scenario} did not reject a page slice: hits=${sliceHits} misses=${sliceMisses}`);
  if (forD && scenario === "same-physical-alias")
    ensure(sliceHits === 0,
      `${kernel.name} alias unexpectedly entered a direct slice: hits=${sliceHits}`);
  return result;
}

function mitCorpusBench(wasm, layout, kernel) {
  const count = 4096;
  const host = new GuestMemory(layout);
  const instance = instantiate(wasm, host, true);
  const prepared = prepareMitCorpus(host, instance, kernel, count);
  const invoke = prepared.run;
  invoke();
  const first = prepared.output();
  same(first, prepared.expected, `${kernel.name} benchmark first output`);
  for (let i = 0; i < 12; i++) invoke();
  const before = host.loadCalls + host.storeCalls;
  const samples = [];
  for (let sample = 0; sample < 5; sample++) {
    const start = performance.now();
    for (let iteration = 0; iteration < 12; iteration++) invoke();
    samples.push(((performance.now() - start) * 1000) / 12);
  }
  const sorted = [...samples].sort((a, b) => a - b);
  return {
    median_us: sorted[Math.floor(sorted.length / 2)],
    min_us: sorted[0],
    warmup_runs: 12,
    sample_count: 5,
    iterations_per_sample: 12,
    callback_delta: host.loadCalls + host.storeCalls - before,
    first_digest: sha256(first),
    digest: sha256(prepared.output()),
  };
}

function verifyMitCorpus(d0, autoSimd) {
  const rows = {};
  const modes = [
    ["Mode C UP64", d0.c, up64Layout, false],
    ["Mode C UP32", d0.c32, up32Layout, false],
    ["SIMD Mode C UP64", autoSimd.c, up64Layout, false],
    ["SIMD Mode C UP32", autoSimd.c32, up32Layout, false],
    ["D0 UP64", d0.d64, up64Layout, true],
    ["D0 UP32", d0.d32, up32Layout, true],
    ["AUTO_E_SIMD UP64", autoSimd.d64, up64Layout, true],
    ["AUTO_E_SIMD UP32", autoSimd.d32, up32Layout, true],
  ];
  for (const kernel of MIT_CORPUS_KERNELS) {
    const normal = new Map();
    for (const [label, wasm, layout, forD] of modes) {
      const result = runMitCorpus(wasm, layout, forD, kernel);
      normal.set(label, result);
      ensure(result.callbacks === 0 || !forD,
        `${kernel.name} ${label} warm path used host callbacks=${result.callbacks}`);
      if (label.startsWith("AUTO_E_SIMD"))
        ensure(result.slice_hits > 0,
          `${kernel.name} ${label} did not use a validated page slice`);
      same(normal.get("Mode C UP64").output, result.output,
        `${kernel.name} ${label} UP32/UP64 Mode C/D byte parity`);
    }

    const fallbacks = {};
    for (const scenario of ["code-flag", "cow-ro", "unmapped-dst", "same-physical-alias"]) {
      const checked = runMitCorpus(d0.c, up64Layout, false, kernel, scenario, 256);
      const candidates = [
        ["D0 UP64", d0.d64, up64Layout],
        ["D0 UP32", d0.d32, up32Layout],
        ["AUTO_E_SIMD UP64", autoSimd.d64, up64Layout],
        ["AUTO_E_SIMD UP32", autoSimd.d32, up32Layout],
      ];
      const results = {};
      for (const [label, wasm, layout] of candidates) {
        const candidate = runMitCorpus(wasm, layout, true, kernel, scenario, 256,
                                       label.startsWith("AUTO_E_SIMD"));
        ensure(candidate.trapped === checked.trapped,
          `${kernel.name} ${scenario} ${label} trap parity mismatch`);
        if (checked.output) same(checked.output, candidate.output,
          `${kernel.name} ${scenario} ${label} byte parity`);
        if (scenario === "same-physical-alias" && label.startsWith("AUTO_E_SIMD"))
          ensure(candidate.slice_hits === 0 && candidate.slice_misses > 0,
            `${kernel.name} ${label} alias did not use checked fallback: hits=${candidate.slice_hits} misses=${candidate.slice_misses}`);
        if (scenario === "code-flag")
          ensure(candidate.direct_write_hits === 0,
            `${kernel.name} ${label} wrote code-flag memory directly`);
        results[label] = {
          digest: candidate.digest,
          trapped: candidate.trapped,
          slice_hits: candidate.slice_hits,
          slice_misses: candidate.slice_misses,
          callbacks: candidate.callbacks,
          direct_write_hits: candidate.direct_write_hits,
        };
      }
      fallbacks[scenario] = { mode_c_trapped: checked.trapped, candidates: results };
    }

    const d0Bench = mitCorpusBench(d0.d64, up64Layout, kernel);
    const simdBench = mitCorpusBench(autoSimd.d64, up64Layout, kernel);
    same(d0Bench.first_digest, simdBench.first_digest,
      `${kernel.name} D0/AUTO_E_SIMD first-call parity`);
    same(d0Bench.digest, simdBench.digest,
      `${kernel.name} D0/AUTO_E_SIMD repeated benchmark parity`);
    ensure(d0Bench.callback_delta === 0 && simdBench.callback_delta === 0,
      `${kernel.name} benchmark warm callback count must be zero`);
    rows[kernel.kind] = { normal: Object.fromEntries([...normal].map(([label, result]) =>
      [label, { digest: result.digest, callbacks: result.callbacks,
        page_slice_hits: result.slice_hits }])), fallbacks,
      benchmark: { d0: d0Bench, auto_e_simd: simdBench } };
    console.log(`MIT_LIB_${kernel.kind.toUpperCase()}_V8_MOCK_TLB label=v8_mock_tlb_only liveLinuxIntegration=false count=4096 warmup=${d0Bench.warmup_runs} samples=${d0Bench.sample_count} iterations_per_sample=${d0Bench.iterations_per_sample} d0_us=${d0Bench.median_us.toFixed(3)} auto_e_simd_us=${simdBench.median_us.toFixed(3)} speedup=${(d0Bench.median_us / simdBench.median_us).toFixed(3)} warm_0_c_calls=true sha256_parity=true`);
  }
  const report = {
    schema: "kwfex.c1-generic-mit-libs.v1",
    evidenceLabel: "generated_code_and_mock_tlb_parity_only",
    liveLinuxIntegration: false,
    kernels: rows,
  };
  writeFileSync(`${outDir}/mit-libs-z3-cross-check.json`,
    `${JSON.stringify(report, null, 2)}\n`);
  return report;
}

const REDUCTION_F64_KERNELS = [
  { name: "kwfex_mit_sum_u32", kind: "sum_u32", bytes: 4 },
  { name: "kwfex_mit_dot_f32", kind: "dot_f32", bytes: 4 },
  { name: "kwfex_mit_axpy_f64", kind: "axpy_f64", bytes: 8 },
];

function reductionSeeds(kernel, count) {
  const bytes = count * kernel.bytes;
  const primary = new Uint8Array(bytes);
  const secondary = new Uint8Array(bytes);
  const primaryView = new DataView(primary.buffer);
  const secondaryView = new DataView(secondary.buffer);
  const destination = kernel.kind === "axpy_f64" ? new Uint8Array(bytes) : null;
  const destinationView = destination
    ? new DataView(destination.buffer) : null;
  let expectedScalar = null;
  let expectedBytes = null;
  if (kernel.kind === "sum_u32") {
    let sum = 0;
    for (let i = 0; i < count; i++) {
      const value = (Math.imul(i + 7, 0x9e3779b1) ^ (i >>> 3)) >>> 0;
      primaryView.setUint32(i * 4, value, true);
      sum = (sum + value) >>> 0;
    }
    expectedScalar = sum;
  } else if (kernel.kind === "dot_f32") {
    let sum = 0;
    for (let i = 0; i < count; i++) {
      const left = ((i % 17) - 8) / 8;
      const right = ((i % 9) - 4) / 16;
      primaryView.setFloat32(i * 4, left, true);
      secondaryView.setFloat32(i * 4, right, true);
      sum = Math.fround(sum + Math.fround(left * right));
    }
    expectedScalar = sum;
  } else {
    const scale = 0.5;
    for (let i = 0; i < count; i++) {
      const source = ((i % 19) - 9) / 16;
      const prior = ((i % 23) - 11) / 8;
      primaryView.setFloat64(i * 8, source, true);
      destinationView.setFloat64(i * 8, prior, true);
    }
    expectedBytes = new Uint8Array(destination.length);
    const expectedView = new DataView(expectedBytes.buffer);
    for (let i = 0; i < count; i++) {
      const prior = destinationView.getFloat64(i * 8, true);
      const source = primaryView.getFloat64(i * 8, true);
      expectedView.setFloat64(i * 8, prior + scale * source, true);
    }
  }
  return { primary, secondary, destination, expectedScalar, expectedBytes };
}

function prepareReductionCase(host, kernel, count) {
  const seeds = reductionSeeds(kernel, count);
  const baseByKind = {
    sum_u32: [0xb101000000n],
    dot_f32: [0xb102000000n, 0xb103000000n],
    axpy_f64: [0xb104000000n, 0xb105000000n],
  };
  const bases = baseByKind[kernel.kind];
  if (kernel.kind === "sum_u32") {
    host.mapContiguousRange(bases[0], seeds.primary.length);
    host.writeGuest(bases[0], seeds.primary);
    host.primeRange(bases[0], seeds.primary.length, { read: true, write: false });
  } else if (kernel.kind === "dot_f32") {
    host.mapContiguousRange(bases[0], seeds.primary.length);
    host.mapContiguousRange(bases[1], seeds.secondary.length);
    host.writeGuest(bases[0], seeds.primary);
    host.writeGuest(bases[1], seeds.secondary);
    host.primeRange(bases[0], seeds.primary.length, { read: true, write: false });
    host.primeRange(bases[1], seeds.secondary.length, { read: true, write: false });
  } else {
    host.mapContiguousRange(bases[0], seeds.destination.length);
    host.mapContiguousRange(bases[1], seeds.primary.length);
    host.writeGuest(bases[0], seeds.destination);
    host.writeGuest(bases[1], seeds.primary);
    host.primeRange(bases[0], seeds.destination.length, { read: true, write: true });
    host.primeRange(bases[1], seeds.primary.length, { read: true, write: false });
  }
  return {
    bases,
    seeds,
    byteLength: count * kernel.bytes,
    invoke(instance, checked = false) {
      if (kernel.kind === "sum_u32")
        return instance.exports[kernel.name](bases[0], count);
      if (kernel.kind === "dot_f32")
        return instance.exports[kernel.name](bases[0], bases[1], count);
      if (checked)
        return instance.exports.kwfex_mit_axpy_f64_checked(
          bases[0], bases[1], count, 0.5);
      instance.exports[kernel.name](bases[0], bases[1], count, 0.5);
      return 0;
    },
    output(host, result) {
      if (kernel.kind === "axpy_f64") return host.readGuest(bases[0], seeds.destination.length);
      const scalarBytes = new Uint8Array(4);
      const view = new DataView(scalarBytes.buffer);
      if (kernel.kind === "sum_u32") view.setUint32(0, Number(result) >>> 0, true);
      else view.setFloat32(0, Number(result), true);
      return scalarBytes;
    },
    expected() {
      if (kernel.kind === "axpy_f64") return seeds.expectedBytes;
      const scalarBytes = new Uint8Array(4);
      const view = new DataView(scalarBytes.buffer);
      if (kernel.kind === "sum_u32") view.setUint32(0, seeds.expectedScalar, true);
      else view.setFloat32(0, seeds.expectedScalar, true);
      return scalarBytes;
    },
  };
}

function bindReductionTlb(host, instance, forD) {
  if (!forD) return null;
  const bind = instance.exports.kwfex_inline_bind_tlb;
  const unbind = instance.exports.kwfex_inline_unbind_tlb;
  ensure(typeof bind === "function" && typeof unbind === "function",
    "reduction Mode D module lacks bind/unbind TLB exports");
  bind(host.readBase, host.writeBase, host.tlbValid);
  host.bindCalls = 0;
  return unbind;
}

function runReductionCase(wasm, layout, forD, kernel, count, checked = false) {
  const host = new GuestMemory(layout);
  const instance = instantiate(wasm, host, forD);
  const unbind = bindReductionTlb(host, instance, forD);
  const prepared = prepareReductionCase(host, kernel, count);
  instance.exports.kwfex_inline_reset_stats?.();
  const callbacksBefore = host.loadCalls + host.storeCalls;
  const status = prepared.invoke(instance, checked);
  const callbackDelta = host.loadCalls + host.storeCalls - callbacksBefore;
  const output = prepared.output(host,
    kernel.kind === "axpy_f64" && checked ? undefined : status);
  const sliceHits = forD
    ? Number(instance.exports.kwfex_inline_stats(INLINE_STATS_PAGE_SLICE_HITS)) : 0;
  const readHits = forD
    ? Number(instance.exports.kwfex_inline_stats(INLINE_STATS_READ_HITS)) : 0;
  const writeHits = forD
    ? Number(instance.exports.kwfex_inline_stats(INLINE_STATS_WRITE_HITS)) : 0;
  if (unbind) unbind();
  return { status, output, expected: prepared.expected(), callbackDelta,
    sliceHits, readHits, writeHits, storeCalls: host.storeCalls };
}

function snapshotGuestRange(host, base, length) {
  const bytes = new Uint8Array(length);
  const mapped = new Uint8Array(length);
  for (let offset = 0; offset < length;) {
    const address = base + BigInt(offset);
    const pageOffset = Number(address & PAGE_MASK);
    const chunk = Math.min(length - offset, Number(PAGE) - pageOffset);
    const entry = host.pages.get(address & ~PAGE_MASK);
    if (entry) {
      mapped.fill(1, offset, offset + chunk);
      const backingStart = Number(entry.host) + pageOffset;
      bytes.set(host.bytes.subarray(backingStart, backingStart + chunk), offset);
    }
    offset += chunk;
  }
  return { bytes, mapped };
}

function runReductionUnmapped(wasm, layout, forD, kernel) {
  const count = Math.floor(Number(PAGE) / kernel.bytes) + 32;
  const host = new GuestMemory(layout);
  const instance = instantiate(wasm, host, forD);
  const unbind = bindReductionTlb(host, instance, forD);
  const seeds = reductionSeeds(kernel, count);
  const bases = kernel.kind === "dot_f32"
    ? [0xb202000000n, 0xb203000000n] : [0xb201000000n];
  const sources = kernel.kind === "dot_f32"
    ? [seeds.primary, seeds.secondary] : [seeds.primary];
  for (let stream = 0; stream < bases.length; stream++) {
    host.mapContiguousRange(bases[stream], Number(PAGE));
    host.writeGuest(bases[stream], sources[stream].subarray(0, Number(PAGE)));
    host.primeRange(bases[stream], Number(PAGE), { read: true, write: false });
  }
  let error = null;
  try {
    if (kernel.kind === "dot_f32")
      instance.exports[kernel.name](bases[0], bases[1], count);
    else instance.exports[kernel.name](bases[0], count);
  } catch (caught) {
    error = caught;
  }
  ensure(error instanceof WebAssembly.RuntimeError,
    `${kernel.name} unmapped read did not fault cleanly: ${error?.message ?? "no trap"}`);
  ensure(host.storeCalls === 0, `${kernel.name} read-only fault issued a store callback`);
  if (forD) ensure(Number(instance.exports.kwfex_inline_stats(INLINE_STATS_WRITE_HITS)) === 0,
    `${kernel.name} read-only fault recorded a write hit`);
  if (unbind) unbind();
  return { count, trapped: true, stores: host.storeCalls };
}

function runAxpyPreflightFault(wasm, layout, forD, fault, count = 5000) {
  const kernel = REDUCTION_F64_KERNELS.find((entry) => entry.kind === "axpy_f64");
  const host = new GuestMemory(layout, null, { trapOnUnmapped: false });
  const instance = instantiate(wasm, host, forD);
  const unbind = bindReductionTlb(host, instance, forD);
  const prepared = prepareReductionCase(host, kernel, count);
  const dstLast = (prepared.bases[0] + BigInt(prepared.byteLength - 1)) & ~PAGE_MASK;
  const srcLast = (prepared.bases[1] + BigInt(prepared.byteLength - 1)) & ~PAGE_MASK;
  const removedDstEntry = fault === "unmapped_dst" ? host.pages.get(dstLast) : null;
  const removedDstBytes = removedDstEntry
    ? host.bytes.slice(Number(removedDstEntry.host), Number(removedDstEntry.host) + Number(PAGE))
    : null;
  if (fault === "cow_ro") host.setWritable(dstLast, false);
  if (fault === "code_flag") host.markCodePage(dstLast);
  if (fault === "unmapped_dst") host.pages.delete(dstLast);
  if (fault === "unmapped_src") host.pages.delete(srcLast);
  host.flushTlb();
  host.primeRange(prepared.bases[0], prepared.byteLength,
    { read: true, write: true });
  host.primeRange(prepared.bases[1], prepared.byteLength,
    { read: true, write: false });
  const before = snapshotGuestRange(host, prepared.bases[0], prepared.byteLength);
  const loadsBefore = host.loadCalls;
  const storesBefore = host.storeCalls;
  const status = prepared.invoke(instance, true);
  const loadDelta = host.loadCalls - loadsBefore;
  const storeDelta = host.storeCalls - storesBefore;
  const after = snapshotGuestRange(host, prepared.bases[0], prepared.byteLength);
  const expectedStatus = {
    cow_ro: -5,
    code_flag: -6,
    unmapped_dst: -1,
    unmapped_src: -1,
  }[fault];
  ensure(status === expectedStatus,
    `f64 AXPY ${fault} status=${status}, expected=${expectedStatus}`);
  same(after.bytes, before.bytes, `f64 AXPY ${fault} mutated destination bytes`);
  same(after.mapped, before.mapped, `f64 AXPY ${fault} changed destination mapping`);
  if (removedDstBytes) {
    same(host.bytes.slice(Number(removedDstEntry.host),
                          Number(removedDstEntry.host) + Number(PAGE)),
      removedDstBytes, "f64 AXPY unmapped destination changed detached backing bytes");
  }
  ensure(storeDelta === 0,
    `f64 AXPY ${fault} issued dummy or partial store callbacks=${storeDelta}`);
  ensure(loadDelta <= 3,
    `f64 AXPY ${fault} exceeded the bounded read-status probes=${loadDelta}`);
  if (unbind) unbind();
  return { fault, status, bytes_mutated: 0, dummy_writes: storeDelta,
    status_probe_calls: loadDelta };
}

function reductionBench(wasm, layout, kernel, count = 4096) {
  const host = new GuestMemory(layout);
  const instance = instantiate(wasm, host, true);
  const unbind = bindReductionTlb(host, instance, true);
  const prepared = prepareReductionCase(host, kernel, count);
  const invoke = () => prepared.invoke(instance, false);
  const firstResult = invoke();
  const first = prepared.output(host, firstResult);
  same(first, prepared.expected(), `${kernel.name} benchmark initial output`);
  let lastResult = firstResult;
  for (let i = 0; i < 10; i++) lastResult = invoke();
  const before = host.loadCalls + host.storeCalls;
  const samples = [];
  for (let sample = 0; sample < 5; sample++) {
    const start = performance.now();
    for (let iteration = 0; iteration < 8; iteration++) lastResult = invoke();
    samples.push(((performance.now() - start) * 1000) / 8);
  }
  const sorted = [...samples].sort((a, b) => a - b);
  const final = prepared.output(host, lastResult);
  if (unbind) unbind();
  return { median_us: sorted[Math.floor(sorted.length / 2)], min_us: sorted[0],
    callback_delta: host.loadCalls + host.storeCalls - before,
    first_digest: sha256(first), digest: sha256(final),
    warmup_runs: 10, sample_count: 5, iterations_per_sample: 8 };
}

function verifyC1ReductionAndF64(d0, autoSimd) {
  const count = 5000;
  const modes = [
    ["Mode C D0 UP64", d0.c, up64Layout, false, false],
    ["Mode C D0 UP32", d0.c32, up32Layout, false, false],
    ["Mode C SIMD UP64", autoSimd.c, up64Layout, false, false],
    ["Mode C SIMD UP32", autoSimd.c32, up32Layout, false, false],
    ["D0 UP64", d0.d64, up64Layout, true, false],
    ["D0 UP32", d0.d32, up32Layout, true, false],
    ["AUTO_E_SIMD UP64", autoSimd.d64, up64Layout, true, true],
    ["AUTO_E_SIMD UP32", autoSimd.d32, up32Layout, true, true],
  ];
  const rows = {};
  for (const kernel of REDUCTION_F64_KERNELS) {
    const parity = {};
    for (const [label, wasm, layout, forD, expectPageSlice] of modes) {
      const result = runReductionCase(wasm, layout, forD, kernel, count);
      same(result.output, result.expected, `${kernel.name} ${label} expected result`);
      if (forD) {
        ensure(result.callbackDelta === 0,
          `${kernel.name} ${label} warm path callbacks=${result.callbackDelta}`);
        if (expectPageSlice) {
          ensure(result.sliceHits > 0,
            `${kernel.name} ${label} failed to acquire a page slice`);
        } else {
          ensure(result.sliceHits === 0,
            `${kernel.name} ${label} D0 unexpectedly acquired page slices=${result.sliceHits}`);
          ensure(result.readHits > 0,
            `${kernel.name} ${label} D0 did not use inline TLB reads`);
        }
        if (kernel.kind !== "axpy_f64")
          ensure(result.writeHits === 0 && result.storeCalls === 0,
            `${kernel.name} read-only loop recorded writes=${result.writeHits}/${result.storeCalls}`);
      }
      parity[label] = { digest: sha256(result.output), callback_delta: result.callbackDelta,
        page_slice_hits: result.sliceHits, inline_read_hits: result.readHits,
        write_hits: result.writeHits };
    }
    const unmapped = [];
    for (const [label, wasm, layout, forD] of modes) {
      if (kernel.kind === "axpy_f64") continue;
      unmapped.push({ label, ...runReductionUnmapped(wasm, layout, forD, kernel) });
    }
    let benchmark = null;
    if (kernel.kind === "axpy_f64") {
      const faults = [];
      const faultVariants = [
        ["D0 UP64", d0.d64, up64Layout], ["D0 UP32", d0.d32, up32Layout],
        ["AUTO_E_SIMD UP64", autoSimd.d64, up64Layout],
        ["AUTO_E_SIMD UP32", autoSimd.d32, up32Layout],
      ];
      for (const [label, wasm, layout] of faultVariants) {
        for (const fault of ["cow_ro", "code_flag", "unmapped_dst", "unmapped_src"])
          faults.push({ label, ...runAxpyPreflightFault(wasm, layout, true, fault) });
      }
      const d0Bench = reductionBench(d0.d64, up64Layout, kernel);
      const simdBench = reductionBench(autoSimd.d64, up64Layout, kernel);
      same(d0Bench.first_digest, simdBench.first_digest,
        "f64 AXPY D0/AUTO_E_SIMD initial output parity");
      same(d0Bench.digest, simdBench.digest,
        "f64 AXPY D0/AUTO_E_SIMD repeated output parity");
      ensure(d0Bench.callback_delta === 0 && simdBench.callback_delta === 0,
        "f64 AXPY warm benchmark used host callbacks");
      benchmark = { d0: d0Bench, auto_e_simd: simdBench,
        speedup: d0Bench.median_us / simdBench.median_us };
      console.log(`REDUCTION_F64_V8_MOCK_TLB kernel=kwfex_mit_axpy_f64 label=v8_mock_tlb_only liveLinuxIntegration=false count=4096 d0_us=${d0Bench.median_us.toFixed(3)} auto_e_simd_us=${simdBench.median_us.toFixed(3)} speedup=${benchmark.speedup.toFixed(3)} warm_0_c_calls=true exact_sha256_parity=true`);
      rows[kernel.kind] = { parity, faults, benchmark };
    } else {
      const d0Bench = reductionBench(d0.d64, up64Layout, kernel);
      const simdBench = reductionBench(autoSimd.d64, up64Layout, kernel);
      same(d0Bench.first_digest, simdBench.first_digest,
        `${kernel.name} D0/AUTO_E_SIMD initial reduction parity`);
      same(d0Bench.digest, simdBench.digest,
        `${kernel.name} D0/AUTO_E_SIMD repeated reduction parity`);
      ensure(d0Bench.callback_delta === 0 && simdBench.callback_delta === 0,
        `${kernel.name} warm benchmark used host callbacks`);
      benchmark = { d0: d0Bench, auto_e_simd: simdBench,
        speedup: d0Bench.median_us / simdBench.median_us };
      console.log(`REDUCTION_V8_MOCK_TLB kernel=${kernel.name} label=v8_mock_tlb_only liveLinuxIntegration=false count=4096 d0_us=${d0Bench.median_us.toFixed(3)} auto_e_simd_us=${simdBench.median_us.toFixed(3)} speedup=${benchmark.speedup.toFixed(3)} warm_0_c_calls=true exact_sha256_parity=true`);
      rows[kernel.kind] = { parity, unmapped, benchmark };
    }
  }
  const report = { schema: "kwfex.c1.reduction-f64.v1",
    evidenceLabel: "generated_code_and_mock_tlb_parity_only",
    liveLinuxIntegration: false, kernels: rows };
  writeFileSync(`${outDir}/mit-reductions-z3-cross-check.json`,
    `${JSON.stringify(report, null, 2)}\n`);
  console.log("KWFEX_C1_REDUCTION_AND_F64_AUTO_HOIST=PASS kernels=3 types=u32,f32,f64 reductions=2 write_probes=0 axpy_faults=cow_ro,code_flag,unmapped_dst,unmapped_src bytes_mutated=0 dummy_writes=0 widths=UP32,UP64 imports=12 hot_vector_loop_extract_lane=0 hot_vector_loop_replace_lane=0 reduction_extract_lane_le_4=1 reduction_replace_lane_le_4=1 liveLinuxIntegration=false");
  return report;
}

const ordinary = generate("ordinary-c", ordinaryRawPath);
const wine = generate("wine-primitives", wineRawPath);
const wineAuto = generate("wine-auto-hoist", wineAutoRawPath);
const wineC2 = generateC2WineModeD(wineAutoRawPath);
const wineAutoSimd = generate("wine-auto-hoist-simd", wineAutoSimdRawPath);
const wineC2Simd = generateC2WineModeD(wineAutoSimdRawPath, "simd");
const portableOverD0 = generate("portable-over-d0", portableOverD0RawPath,
                                { expectPrivateOps: false });
const portableOverAuto = generate("portable-over-auto", portableOverAutoRawPath,
                                  { expectPrivateOps: true });
const portableOverAutoSimd = generate("portable-over-auto-simd", portableOverAutoSimdRawPath,
                                      { expectPrivateOps: true });
const mitLibsD0 = generate("mit-libs-d0", mitLibsD0RawPath,
                           { expectPrivateOps: false });
const mitLibsAutoSimd = generate("mit-libs-auto-simd", mitLibsAutoSimdRawPath,
                                 { expectPrivateOps: true });
const mitReductionsD0 = generate("mit-reductions-d0", mitReductionsD0RawPath,
                                 { expectPrivateOps: false });
const mitReductionsAutoSimd = generate("mit-reductions-auto-simd",
                                       mitReductionsAutoSimdRawPath,
                                       { expectPrivateOps: true });
for (const [width, report] of [["UP64", portableOverAutoSimd.d64Report],
                               ["UP32", portableOverAutoSimd.d32Report]]) {
  ensure(report.verification.backingDirectSimdLoads > 0 &&
         report.verification.backingDirectSimdStores > 0,
    `portable over ${width} SIMD accesses did not lower to checked backing v128 operations`);
}
const simdBulk = generate("simd-bulk", simdBulkRawPath);
const autoHoistD0 = generate("auto-hoist-d0", autoD0RawPath, { expectPrivateOps: false });
const autoHoistE = generate("auto-hoist", autoHoistRawPath, { expectPrivateOps: true });
const wineAutoSimdVectorMemoryOps = Number(readFileSync(
  `${outDir}/wine-auto-hoist-simd-vector-memory-ops.txt`, "utf8").trim());
ensure(Number.isSafeInteger(wineAutoSimdVectorMemoryOps) && wineAutoSimdVectorMemoryOps >= 0,
       "Wine SIMD vector-memory-op count is missing or invalid");
const wineAutoSimdLowering = JSON.parse(readFileSync(
  `${outDir}/wine-auto-hoist-simd-provenance.json`, "utf8"));
const wineAutoSimdBackingCounts = {
  v128_loads: wineAutoSimdLowering.totals.backing_raw_v128_loads,
  v128_stores: wineAutoSimdLowering.totals.backing_raw_v128_stores,
  v64_vector_loads: wineAutoSimdLowering.totals.backing_raw_v64_vector_loads,
  v64_vector_stores: wineAutoSimdLowering.totals.backing_raw_v64_vector_stores,
  memory_copies: wineAutoSimdLowering.totals.backing_raw_memory_copies,
  memory_fills: wineAutoSimdLowering.totals.backing_raw_memory_fills,
};
ensure(Object.values(wineAutoSimdBackingCounts).every((count) =>
  Number.isSafeInteger(count) && count >= 0),
  "Wine SIMD backing lowering counts are missing or invalid");
ensure(wineAutoSimdBackingCounts.v64_vector_loads > 0 &&
       wineAutoSimdBackingCounts.v64_vector_stores > 0,
       "Wine mixed-width SIMD must retain backing-aware v64 loads and stores");
ensure(wineAutoSimdVectorMemoryOps > 0,
       "Wine AUTO_E_SIMD must contain vector memory operations in hoisted backing loops");
for (const [label, report] of [["UP64", wineAutoSimd.d64Report],
                               ["UP32", wineAutoSimd.d32Report]]) {
  ensure(report.verification.backingDirectSimdLoads > 0 &&
         report.verification.backingDirectSimdStores > 0,
         `Wine AUTO_E_SIMD ${label} vector memory ops did not lower to checked backing v128 accesses`);
}
console.log(`WINE_AUTO_E_SIMD_Z3_BACKING=PASS vector_memory_ops=${wineAutoSimdVectorMemoryOps} vector_loads=${wineAutoSimd.d64Report.verification.backingDirectSimdLoads}/${wineAutoSimd.d32Report.verification.backingDirectSimdLoads} vector_stores=${wineAutoSimd.d64Report.verification.backingDirectSimdStores}/${wineAutoSimd.d32Report.verification.backingDirectSimdStores} v64_loads=${wineAutoSimdBackingCounts.v64_vector_loads} v64_stores=${wineAutoSimdBackingCounts.v64_vector_stores}`);
const ordinaryParity = parityFor("ordinary", ordinary);
const wineParity = parityFor("wine", wine);
const wineAutoParity = parityFor("wine-auto-hoist", wineAuto);
const wineAutoSimdParity = parityFor("wine-auto-hoist-simd", wineAutoSimd);
const stringifyParity = (value) => JSON.stringify(value, (_, item) =>
  typeof item === "bigint" ? item.toString() : item);
same(stringifyParity(wineParity), stringifyParity(wineAutoParity),
     "Wine Mode C/D0 and auto-hoisted Mode C/D output parity");
same(stringifyParity(wineParity), stringifyParity(wineAutoSimdParity),
     "Wine Mode C/D0 and auto-hoisted SIMD-candidate output parity");
wineGuardParityFor(wine, wineAuto,
                   ["kwfex_wine_blend_8888", "kwfex_wine_blend_32"]);
wineAuxGuardParityFor(wine, wineAuto, wineAutoSimd);
const wineTinyD0Bench = wineBench(wine.d64, up64Layout);
const wineTinyAutoBench = wineBench(wineAuto.d64, up64Layout);
same(wineTinyD0Bench.digest, wineTinyAutoBench.digest,
     "Wine D0/auto-hoisted 4x2 full-case output digest");
ensure(wineTinyD0Bench.callback_delta === 0 && wineTinyAutoBench.callback_delta === 0,
       "warm Wine 4x2 D0/auto-hoisted workload must have zero C callbacks");
console.log(`WINE_AUTO_E_V8_MICROBENCH_TINY label=v8_mock_tlb_microbench_only workload=full_wine_case rect=4x2 warmup=3 iterations=20 d0_us=${wineTinyD0Bench.us_per_call.toFixed(3)} auto_e_us=${wineTinyAutoBench.us_per_call.toFixed(3)} speedup=${(wineTinyD0Bench.us_per_call / wineTinyAutoBench.us_per_call).toFixed(3)} warm_0_c_calls=true all_sha256_parity=true`);

const [wineD0Bench, wineAutoBench, wineAutoSimdBench] = wineShortBenches(
  [wine.d64, wineAuto.d64, wineAutoSimd.d64], up64Layout,
  (host, instance) => prepareWineBlend(host, instance, 64, 64,
                                       "kwfex_wine_blend_8888"), 1024);
const wineC64Digest = wineBlendDigest(wine.c, up64Layout, 64, 64,
                                      "kwfex_wine_blend_8888");
const wine8888Report = reportWineAutoESimd("blend_8888", wineC64Digest,
  wineD0Bench, wineAutoBench, wineAutoSimdBench, wineAutoSimdVectorMemoryOps);
const wineC256Digest = wineBlendDigest(wine.c, up64Layout, 256, 256,
                                       "kwfex_wine_blend_8888");
const wineAuto256Span = wineBlendSpanProbe(
  wineAuto.d64, up64Layout, 256, 256, "kwfex_wine_blend_8888", wineC256Digest);
const wineAutoSimd256Span = wineBlendSpanProbe(
  wineAutoSimd.d64, up64Layout, 256, 256, "kwfex_wine_blend_8888", wineC256Digest);
ensure(wineAuto256Span.page_slice_hits === wineAutoSimd256Span.page_slice_hits,
  `Wine scalar/SIMD Group E did not hold identical row-span probes: scalar=${wineAuto256Span.page_slice_hits} simd=${wineAutoSimd256Span.page_slice_hits}`);
console.log(`WINE_MULTI_PAGE_SPAN_COALESCING=PASS target=blend_8888 rect=256x256 pages=${wineAuto256Span.page_count} bytes=${wineAuto256Span.byte_length} scalar_hits=${wineAuto256Span.page_slice_hits} simd_hits=${wineAutoSimd256Span.page_slice_hits} max_span_pages=16 misses=0 exact_sha256=1 warm_0_c_calls=true`);
const [wine32D0Bench, wine32AutoBench, wine32AutoSimdBench] = wineShortBenches(
  [wine.d64, wineAuto.d64, wineAutoSimd.d64], up64Layout,
  (host, instance) => prepareWineBlend(host, instance, 64, 64,
                                       "kwfex_wine_blend_32"), 1024);
const wine32CDigest = wineBlendDigest(wine.c, up64Layout, 64, 64,
                                      "kwfex_wine_blend_32");
const wine32Report = reportWineAutoESimd("blend_32", wine32CDigest,
  wine32D0Bench, wine32AutoBench, wine32AutoSimdBench, wineAutoSimdVectorMemoryOps);
const wineRuntimeAlphaD0Bench = wineRuntimeAlphaBench(
  wine.d64, up64Layout, true, 256, 256);
const wineRuntimeAlphaAutoBench = wineRuntimeAlphaBench(
  wineAuto.d64, up64Layout, true, 256, 256);
const wineRuntimeAlphaNarrowedSimdBench = wineRuntimeAlphaBench(
  wineAutoSimd.d64, up64Layout, true, 256, 256);
for (const [label, bench] of [
  ["D0", wineRuntimeAlphaD0Bench],
  ["AUTO_E", wineRuntimeAlphaAutoBench],
  ["AUTO_E_RANGE_NARROWED_SIMD", wineRuntimeAlphaNarrowedSimdBench],
]) {
  same(wineRuntimeAlphaD0Bench.first_digest, bench.first_digest,
    `runtime-alpha ${label} 256x256 first-output parity`);
  same(wineRuntimeAlphaD0Bench.digest, bench.digest,
    `runtime-alpha ${label} 256x256 repeated-output parity`);
  ensure(bench.callback_delta === 0,
    `runtime-alpha ${label} timed region made ${bench.callback_delta} host callbacks`);
}
ensure(wineRuntimeAlphaD0Bench.page_slice_hits === 0 &&
       wineRuntimeAlphaAutoBench.page_slice_hits > 0 &&
       wineRuntimeAlphaNarrowedSimdBench.page_slice_hits > 0,
  `runtime-alpha D0/Group E span counters mismatch: d0=${wineRuntimeAlphaD0Bench.page_slice_hits} scalar=${wineRuntimeAlphaAutoBench.page_slice_hits} narrowed_simd=${wineRuntimeAlphaNarrowedSimdBench.page_slice_hits}`);
console.log(`WINE_RUNTIME_ALPHA_ROW_COALESCE_VS_RANGE_NARROWED_SIMD label=v8_mock_tlb_only liveLinuxIntegration=false target=blend_8888 rect=256x256 source_alpha=137 alpha_format=1 warmup=${wineRuntimeAlphaD0Bench.warmup_runs} samples=${wineRuntimeAlphaD0Bench.sample_count} iterations_per_sample=${wineRuntimeAlphaD0Bench.iterations_per_sample} d0_us=${wineRuntimeAlphaD0Bench.median_us.toFixed(3)} group_e_scalar_us=${wineRuntimeAlphaAutoBench.median_us.toFixed(3)} group_e_range_narrowed_simd_us=${wineRuntimeAlphaNarrowedSimdBench.median_us.toFixed(3)} timed_span_hits=${wineRuntimeAlphaD0Bench.page_slice_hits}/${wineRuntimeAlphaAutoBench.page_slice_hits}/${wineRuntimeAlphaNarrowedSimdBench.page_slice_hits} timed_callbacks=${wineRuntimeAlphaD0Bench.callback_delta}/${wineRuntimeAlphaAutoBench.callback_delta}/${wineRuntimeAlphaNarrowedSimdBench.callback_delta} exact_first_and_repeated_sha256=1 group_e_fault_suite=code_flag,cow_ro,unmapped_dst,unmapped_src`);
same(wineC2.digest, wineC64Digest,
     "C2 non-shared Wine blend_8888 single-call/Mode C parity");
same(wineC2.digest, wineAutoBench.first_digest,
     "C2 non-shared Wine blend_8888 single-call/AUTO_E first-output parity");
same(wineC2.digest, wineD0Bench.first_digest,
     "C2 non-shared Wine blend_8888 single-call/D0 first-output parity");
same(wineC2.digest, wineAutoSimdBench.first_digest,
     "C2 non-shared Wine blend_8888 single-call/AUTO_E_SIMD first-output parity");
same(wineC2Simd.digest, wineC64Digest,
     "C2 SIMD-candidate non-shared Wine blend_8888 single-call/Mode C parity");
same(wineC2Simd.digest, wineAutoSimdBench.first_digest,
     "C2 SIMD-candidate Wine blend_8888 first-output parity");
same(wineC2.digest32, wine32CDigest,
     "C2 non-shared Wine blend_32 single-call/Mode C parity");
same(wineC2.digest32, wine32AutoBench.first_digest,
     "C2 non-shared Wine blend_32 single-call/AUTO_E first-output parity");
same(wineC2.digest32, wine32D0Bench.first_digest,
     "C2 non-shared Wine blend_32 single-call/D0 first-output parity");
same(wineC2.digest32, wine32AutoSimdBench.first_digest,
     "C2 non-shared Wine blend_32 single-call/AUTO_E_SIMD first-output parity");
same(wineC2Simd.digest32, wine32CDigest,
     "C2 SIMD-candidate non-shared Wine blend_32 single-call/Mode C parity");
same(wineC2Simd.digest32, wine32AutoSimdBench.first_digest,
     "C2 SIMD-candidate Wine blend_32 first-output parity");
same(wineC2.solidDigest, winePrimitiveDigest(wine.c, up64Layout, prepareWineSolid32),
     "C2 non-shared solid_32 single-call/Mode C parity");
same(wineC2.copyDigest, winePrimitiveDigest(wine.c, up64Layout, prepareWineCopy32),
     "C2 non-shared copy_rect_32 single-call/Mode C parity");
same(wineC2Simd.solidDigest,
     winePrimitiveDigest(wine.c, up64Layout, prepareWineSolid32),
     "C2 SIMD-candidate solid_32 single-call/Mode C parity");
same(wineC2Simd.copyDigest,
     winePrimitiveDigest(wine.c, up64Layout, prepareWineCopy32),
     "C2 SIMD-candidate copy_rect_32 single-call/Mode C parity");
const [wineSolidD0Bench, wineSolidAutoBench, wineSolidAutoSimdBench] = wineShortBenches(
  [wine.d64, wineAuto.d64, wineAutoSimd.d64], up64Layout,
  (host, instance) => prepareWineSolid32(host, instance, 64, 64), 8192);
const wineSolidCDigest = winePrimitiveDigest(wine.c, up64Layout, prepareWineSolid32);
same(wineC2.solidDigest, wineSolidAutoBench.first_digest,
     "C2 solid_32 single-call/AUTO_E first-output parity");
same(wineC2Simd.solidDigest, wineSolidAutoSimdBench.first_digest,
     "C2 solid_32 single-call/AUTO_E_SIMD first-output parity");
const wineSolidReport = reportWineAutoESimd("solid_32", wineSolidCDigest,
  wineSolidD0Bench, wineSolidAutoBench, wineSolidAutoSimdBench,
  wineAutoSimdVectorMemoryOps);
const [wineCopyD0Bench, wineCopyAutoBench, wineCopyAutoSimdBench] = wineShortBenches(
  [wine.d64, wineAuto.d64, wineAutoSimd.d64], up64Layout,
  (host, instance) => prepareWineCopy32(host, instance, 64, 64), 8192);
const wineCopyCDigest = winePrimitiveDigest(wine.c, up64Layout, prepareWineCopy32);
same(wineC2.copyDigest, wineCopyAutoBench.first_digest,
     "C2 copy_rect_32 single-call/AUTO_E first-output parity");
same(wineC2Simd.copyDigest, wineCopyAutoSimdBench.first_digest,
     "C2 copy_rect_32 single-call/AUTO_E_SIMD first-output parity");
const wineCopyReport = reportWineAutoESimd("copy_rect_32", wineCopyCDigest,
  wineCopyD0Bench, wineCopyAutoBench, wineCopyAutoSimdBench,
  wineAutoSimdVectorMemoryOps);
const scalarVsSimdReports = [wine8888Report, wine32Report, wineSolidReport, wineCopyReport];
const slowItems = [["blend_8888", wine8888Report], ["blend_32", wine32Report],
  ["solid_32", wineSolidReport], ["copy_rect_32", wineCopyReport]]
  .filter(([, item]) => item.auto_e_simd_us > item.auto_e_us)
  .map(([target, item]) => ({ target, scalar_us: item.auto_e_us, simd_us: item.auto_e_simd_us }));
console.log(`WINE_AUTO_E_SIMD_SLOW_ITEMS=${JSON.stringify(slowItems)}`);
ensure(wineSolidReport.auto_e_simd_us <= wineSolidReport.auto_e_us,
  `solid_32 Group E SIMD regressed against scalar: ` +
  `scalar=${wineSolidReport.auto_e_us.toFixed(3)}us ` +
  `simd=${wineSolidReport.auto_e_simd_us.toFixed(3)}us`);
ensure(scalarVsSimdReports.every((item) => item.sha256_parity && item.warm_0_c_calls),
       "Wine scalar/AUTO_E/AUTO_E_SIMD timing rows require exact parity and zero warm callbacks");
const scalarSimdSpeedup = (item) => item.auto_e_us / item.auto_e_simd_us;
const scalarSimdRow = (name, item) =>
  `${name}_scalar_us=${item.auto_e_us.toFixed(3)} ${name}_simd_us=${item.auto_e_simd_us.toFixed(3)} ${name}_simd_speedup=${scalarSimdSpeedup(item).toFixed(3)}`;
console.log(`WINE_AUTO_E_SCALAR_VS_SIMD_V8_MOCK_TLB label=v8_mock_tlb_only liveLinuxIntegration=false rect=64x64 ${scalarSimdRow("blend_8888", wine8888Report)} ${scalarSimdRow("blend_32", wine32Report)} ${scalarSimdRow("solid_32", wineSolidReport)} ${scalarSimdRow("copy_rect_32", wineCopyReport)} warm_0_c_calls=true all_sha256_parity=true`);
console.log(`WINE_AUTO_E_ROW_COALESCE_VS_RANGE_NARROWED_SIMD label=v8_mock_tlb_only liveLinuxIntegration=false target=blend_8888 rect=64x64 warmup=${wineD0Bench.warmup_runs} samples=${wineD0Bench.sample_count} iterations_per_sample=${wineD0Bench.iterations_per_sample} d0_us=${wineD0Bench.median_us.toFixed(3)} group_e_row_span_scalar_us=${wineAutoBench.median_us.toFixed(3)} group_e_range_narrowed_simd_us=${wineAutoSimdBench.median_us.toFixed(3)} timed_span_hits=${wineD0Bench.timed_page_slice_hits}/${wineAutoBench.timed_page_slice_hits}/${wineAutoSimdBench.timed_page_slice_hits} span_hits_256x256=${wineAuto256Span.page_slice_hits}/${wineAutoSimd256Span.page_slice_hits} timed_callbacks=${wineD0Bench.callback_delta}/${wineAutoBench.callback_delta}/${wineAutoSimdBench.callback_delta} same_group_e_guards=1 same_fault_suite=code_flag,cow_ro,same_physical_alias exact_sha256=1`);
const portableC = portableOverRun(portableOverD0.c, up64Layout, false);
const portableD0_64 = portableOverRun(portableOverD0.d64, up64Layout, true);
const portableD0_32 = portableOverRun(portableOverD0.d32, up32Layout, true);
const portableE64 = portableOverRun(portableOverAuto.d64, up64Layout, true);
const portableE32 = portableOverRun(portableOverAuto.d32, up32Layout, true);
const portableSimd64 = portableOverRun(portableOverAutoSimd.d64, up64Layout, true);
const portableSimd32 = portableOverRun(portableOverAutoSimd.d32, up32Layout, true);
for (const [label, result] of [
  ["portable D0 UP64", portableD0_64], ["portable D0 UP32", portableD0_32],
  ["portable AUTO_E UP64", portableE64], ["portable AUTO_E UP32", portableE32],
  ["portable AUTO_E_SIMD UP64", portableSimd64], ["portable AUTO_E_SIMD UP32", portableSimd32],
]) {
  same(portableC.digest, result.digest, `${label} Mode C output parity`);
  ensure(result.callbacks === 0, `${label} warmed output should have zero host callbacks`);
}
for (const [label, result] of [["AUTO_E UP64", portableE64], ["AUTO_E UP32", portableE32],
                               ["AUTO_E_SIMD UP64", portableSimd64],
                               ["AUTO_E_SIMD UP32", portableSimd32]]) {
  ensure(result.page_slice_hits > 0,
    `portable ${label} did not execute a successful hoisted page slice`);
}
const portableFallbackRows = [];
for (const [variant, moduleBytes] of [["auto", portableOverAuto],
                                      ["auto-simd", portableOverAutoSimd]]) {
  for (const [width, layout] of [["UP64", up64Layout], ["UP32", up32Layout]]) {
    for (const scenario of ["code-flag", "cow-ro", "same-physical-alias"]) {
      const result = portableOverRun(moduleBytes[`d${width === "UP64" ? 64 : 32}`],
                                     layout, true, scenario);
      portableFallbackRows.push({ variant, width, scenario, ...result });
    }
  }
}
console.log("PORTABLE_OVER_AUTO_E_FALLBACK=PASS variants=scalar,simd widths=UP32,UP64 cases=code_flag,cow_ro,same_physical_alias slice_alias_hits=0");
const portableBenchC = portableOverRun(portableOverD0.c, up64Layout, false,
                                       "normal", PORTABLE_OVER_BENCH_COUNT);
const portableD0Bench = portableOverBench(portableOverD0.d64, up64Layout,
                                          PORTABLE_OVER_BENCH_COUNT);
const portableAutoBench = portableOverBench(portableOverAuto.d64, up64Layout,
                                            PORTABLE_OVER_BENCH_COUNT);
const portableSimdBench = portableOverBench(portableOverAutoSimd.d64, up64Layout,
                                            PORTABLE_OVER_BENCH_COUNT);
for (const [label, bench] of [["D0", portableD0Bench], ["AUTO_E", portableAutoBench],
                              ["AUTO_E_SIMD", portableSimdBench]]) {
  same(portableBenchC.digest, bench.first_digest,
       `portable ${label} ${PORTABLE_OVER_BENCH_COUNT}-pixel benchmark first output parity`);
  ensure(bench.callback_delta === 0, `portable ${label} warm benchmark callbacks must remain zero`);
}
same(portableD0Bench.digest, portableAutoBench.digest,
     "portable D0/AUTO_E repeated-composition parity");
same(portableD0Bench.digest, portableSimdBench.digest,
     "portable D0/AUTO_E_SIMD repeated-composition parity");
console.log(`PORTABLE_OVER_V8_MOCK_TLB label=v8_mock_tlb_only liveLinuxIntegration=false pixels=${PORTABLE_OVER_BENCH_COUNT} warmup=${portableD0Bench.warmup_runs} samples=${portableD0Bench.sample_count} iterations_per_sample=${portableD0Bench.iterations_per_sample} d0_us=${portableD0Bench.median_us.toFixed(3)} auto_e_scalar_us=${portableAutoBench.median_us.toFixed(3)} auto_e_simd_us=${portableSimdBench.median_us.toFixed(3)} scalar_speedup=${(portableD0Bench.median_us / portableAutoBench.median_us).toFixed(3)} simd_speedup=${(portableD0Bench.median_us / portableSimdBench.median_us).toFixed(3)} warm_0_c_calls=true all_sha256_parity=true`);
const portableSimdVsScalar = portableAutoBench.median_us / portableSimdBench.median_us;
console.log(`PORTABLE_OVER_AUTO_SIMD_VS_SCALAR=OBSERVED speedup=${portableSimdVsScalar.toFixed(3)} lane_scalarization=audited_after_emit`);
console.log("PORTABLE_OVER_C_AUTO_HOIST_SIMD=PASS mode_c=1 mode_d_up64=1 mode_d_up32=1 remaining_raw_imports=0 fail_closed=1 v8_mock_tlb_only=1 liveLinuxIntegration=false");

const portableCopyC = portableCopyRun(portableOverD0.c, up64Layout, false);
const portableCopyD0_64 = portableCopyRun(portableOverD0.d64, up64Layout, true);
const portableCopyD0_32 = portableCopyRun(portableOverD0.d32, up32Layout, true);
const portableCopyE64 = portableCopyRun(portableOverAuto.d64, up64Layout, true);
const portableCopyE32 = portableCopyRun(portableOverAuto.d32, up32Layout, true);
const portableCopySimd64 = portableCopyRun(portableOverAutoSimd.d64, up64Layout, true);
const portableCopySimd32 = portableCopyRun(portableOverAutoSimd.d32, up32Layout, true);
for (const [label, result] of [
  ["D0 UP64", portableCopyD0_64], ["D0 UP32", portableCopyD0_32],
  ["AUTO_E UP64", portableCopyE64], ["AUTO_E UP32", portableCopyE32],
  ["AUTO_E_SIMD UP64", portableCopySimd64], ["AUTO_E_SIMD UP32", portableCopySimd32],
]) {
  same(portableCopyC.digest, result.digest, `portable identity-copy ${label} parity`);
  ensure(result.callbacks === 0,
    `portable identity-copy ${label} unexpectedly used host callbacks`);
}
for (const [label, result] of [
  ["AUTO_E UP64", portableCopyE64], ["AUTO_E UP32", portableCopyE32],
  ["AUTO_E_SIMD UP64", portableCopySimd64], ["AUTO_E_SIMD UP32", portableCopySimd32],
]) {
  ensure(result.page_slice_hits > 0,
    `portable identity-copy ${label} did not enter validated page-slice bulk path`);
}
const portableCopyFallbackRows = [];
for (const [variant, moduleBytes] of [["auto", portableOverAuto],
                                      ["auto-simd", portableOverAutoSimd]]) {
  for (const [width, layout] of [["UP64", up64Layout], ["UP32", up32Layout]]) {
    for (const scenario of ["code-flag", "cow-ro", "same-physical-alias"]) {
      portableCopyFallbackRows.push({ variant, width, scenario,
        ...portableCopyRun(moduleBytes[`d${width === "UP64" ? 64 : 32}`],
                           layout, true, scenario) });
    }
  }
}
console.log("PORTABLE_COPY_BULK=PASS mode_c=1 mode_d0_up64=1 mode_d0_up32=1 auto_e=1 auto_e_simd=1 backing_memory_copy=1 exact_output=1");
console.log("PORTABLE_COPY_AUTO_E_FALLBACK=PASS variants=scalar,simd widths=UP32,UP64 cases=code_flag,cow_ro,same_physical_alias slice_alias_hits=0");

const premulC = premulRun(portableOverD0.c, up64Layout, false);
const premulD0_64 = premulRun(portableOverD0.d64, up64Layout, true);
const premulD0_32 = premulRun(portableOverD0.d32, up32Layout, true);
const premulE64 = premulRun(portableOverAuto.d64, up64Layout, true);
const premulE32 = premulRun(portableOverAuto.d32, up32Layout, true);
const premulSimd64 = premulRun(portableOverAutoSimd.d64, up64Layout, true);
const premulSimd32 = premulRun(portableOverAutoSimd.d32, up32Layout, true);
for (const [label, result] of [
  ["premul Mode C", premulC], ["premul D0 UP64", premulD0_64],
  ["premul D0 UP32", premulD0_32], ["premul AUTO_E UP64", premulE64],
  ["premul AUTO_E UP32", premulE32], ["premul AUTO_E_SIMD UP64", premulSimd64],
  ["premul AUTO_E_SIMD UP32", premulSimd32],
]) {
  same(premulC.digest, result.digest, `${label} bit-exact parity`);
  ensure(result.callbacks === 0 || label === "premul Mode C",
    `${label} warmed path unexpectedly called host callbacks`);
}
for (const [label, result] of [["AUTO_E UP64", premulE64], ["AUTO_E UP32", premulE32],
                               ["AUTO_E_SIMD UP64", premulSimd64],
                               ["AUTO_E_SIMD UP32", premulSimd32]]) {
  ensure(result.page_slice_hits > 0,
    `premul ${label} did not execute a successful page slice`);
}
const premulFallbackRows = [];
for (const [variant, moduleBytes] of [["auto", portableOverAuto],
                                      ["auto-simd", portableOverAutoSimd]]) {
  for (const [width, layout] of [["UP64", up64Layout], ["UP32", up32Layout]]) {
    for (const scenario of ["code-flag", "cow-ro", "same-physical-alias"]) {
      premulFallbackRows.push({ variant, width, scenario,
        ...premulRun(moduleBytes[`d${width === "UP64" ? 64 : 32}`], layout, true, scenario) });
    }
  }
}
console.log("PORTABLE_PREMUL_ALPHA_AUTO_E_FALLBACK=PASS variants=scalar,simd widths=UP32,UP64 cases=code_flag,cow_ro,same_physical_alias slice_alias_hits=0");
const premulD0Bench = premulBench(portableOverD0.d64, up64Layout);
const premulAutoBench = premulBench(portableOverAuto.d64, up64Layout);
const premulSimdBench = premulBench(portableOverAutoSimd.d64, up64Layout);
for (const [label, bench] of [["D0", premulD0Bench], ["AUTO_E", premulAutoBench],
                              ["AUTO_E_SIMD", premulSimdBench]]) {
  same(premulC.digest, bench.first_digest, `premul ${label} first output parity`);
  ensure(bench.callback_delta === 0, `premul ${label} warm benchmark callbacks must be zero`);
}
same(premulD0Bench.digest, premulAutoBench.digest, "premul repeated D0/AUTO_E parity");
same(premulD0Bench.digest, premulSimdBench.digest, "premul repeated D0/AUTO_E_SIMD parity");
console.log(`PORTABLE_PREMUL_ALPHA_V8_MOCK_TLB label=v8_mock_tlb_only liveLinuxIntegration=false pixels=${PREMUL_COUNT} warmup=${premulD0Bench.warmup_runs} samples=${premulD0Bench.sample_count} iterations_per_sample=${premulD0Bench.iterations_per_sample} d0_us=${premulD0Bench.median_us.toFixed(3)} auto_e_scalar_us=${premulAutoBench.median_us.toFixed(3)} auto_e_simd_us=${premulSimdBench.median_us.toFixed(3)} scalar_speedup=${(premulD0Bench.median_us / premulAutoBench.median_us).toFixed(3)} simd_speedup=${(premulD0Bench.median_us / premulSimdBench.median_us).toFixed(3)} warm_0_c_calls=true all_sha256_parity=true`);
console.log("PORTABLE_PREMUL_ALPHA_C_AUTO_HOIST_SIMD=PASS mode_c=1 mode_d_up64=1 mode_d_up32=1 remaining_raw_imports=0 fail_closed=1 v8_mock_tlb_only=1 liveLinuxIntegration=false");
console.log("WINE_BLEND_32_MODE_C_D0_AUTO_E_PARITY=PASS rect=64x64 up32=1 up64=1 code_flag=1 cow_ro=1 same_physical_alias=1 pixel_math_changes=0");
console.log("WINE_SOLID_COPY_MODE_C_D0_AUTO_E_SIMD_PARITY=PASS rect=64x64 up32=1 up64=1 code_flag=1 cow_ro=1 copy_alias=1 pixel_math_changes=0");
console.log("WINE_AUTO_E_GROUP_E=PASS mode_c=1 mode_d_up64=1 mode_d_up32=1 label=generated_code_and_mock_tlb_parity_only liveLinuxIntegration=false");
const simdBulkParity = parityFor("simd-bulk", simdBulk);
const autoHoistParity = autoHoistParityFor(autoHoistD0, autoHoistE);
const c1GuestVaAtomics = verifyC1GuestVaAtomics(atomicRawPath);
const c1AtomicWinePreflight = verifyC1AtomicWinePreflight(wineAuto, wineAutoSimd);
const c1WineRuntimeAlpha = verifyC1WineRuntimeAlpha(wineAuto, wineAutoSimd);
const c1M1Vtable = verifyC1M1Vtable(wineAuto, wineAutoSimd);
const c1M1WriteProbe = generateC1M1WriteProbe(wineAutoSimdRawPath, wineAutoSimd);
const mitLibsParity = verifyMitCorpus(mitLibsD0, mitLibsAutoSimd);
const mitReductionsParity = verifyC1ReductionAndF64(mitReductionsD0,
                                                    mitReductionsAutoSimd);
const report = {
  schema: "kwfex.c1-z3-guestva-cross-check.v1",
  z3_reference: {
    pr: 115,
    commit: "cab9dcb72203d8d272fdd285e645e56ad4e88662",
    artifact_id: 18356069211,
    artifact_digest: "sha256:d818533cab969c15b1ca9856c0bd8c7178bb2e68ae42d6e68f131f07f89c33a1",
    workflow_run_id: 53032268612,
    max_span_pages: 16,
    up32_layout_sha256: sha256(readFileSync(up32LayoutPath)),
    up64_layout_sha256: sha256(readFileSync(up64LayoutPath)),
  },
  evidenceLabel: "generated_code_and_mock_tlb_parity_only",
  liveLinuxIntegration: false,
  ordinary_c: ordinaryParity,
  wine_primitives: wineParity,
  wine_runtime_alpha: c1WineRuntimeAlpha,
  generic_mit_libraries: mitLibsParity,
  reduction_and_f64: mitReductionsParity,
  wine_auto_hoist: {
    parity: wineAutoParity,
    fallback_parity: "code_flag,cow_ro,same_physical_alias",
    blend_8888_v8_mock_tlb_microbench_only: {
      rect: { width: 64, height: 64 },
      warmup_runs: wineD0Bench.warmup_runs,
      sample_count: wineD0Bench.sample_count,
      iterations_per_sample: wineD0Bench.iterations_per_sample,
      d0_us: wineD0Bench.median_us,
      auto_e_us: wineAutoBench.median_us,
      auto_e_simd_us: wineAutoSimdBench.median_us,
      speedup: wine8888Report.auto_e_speedup,
      auto_e_simd_speedup: wine8888Report.auto_e_simd_speedup,
      simd_vector_memory_ops: wineAutoSimdVectorMemoryOps,
      d0_min_us: wineD0Bench.min_us,
      auto_e_min_us: wineAutoBench.min_us,
      auto_e_simd_min_us: wineAutoSimdBench.min_us,
      d0_max_us: wineD0Bench.max_us,
      auto_e_max_us: wineAutoBench.max_us,
      auto_e_simd_max_us: wineAutoSimdBench.max_us,
      warm_0_c_calls: wineAutoBench.callback_delta === 0,
      warm_0_c_calls_simd: wineAutoSimdBench.callback_delta === 0,
      sha256_parity: wineD0Bench.digest === wineAutoBench.digest &&
                     wineD0Bench.digest === wineAutoSimdBench.digest,
    },
    blend_32_v8_mock_tlb_microbench_only: {
      rect: { width: 64, height: 64 },
      warmup_runs: wine32D0Bench.warmup_runs,
      sample_count: wine32D0Bench.sample_count,
      iterations_per_sample: wine32D0Bench.iterations_per_sample,
      d0_us: wine32D0Bench.median_us,
      auto_e_us: wine32AutoBench.median_us,
      auto_e_simd_us: wine32AutoSimdBench.median_us,
      speedup: wine32Report.auto_e_speedup,
      auto_e_simd_speedup: wine32Report.auto_e_simd_speedup,
      simd_vector_memory_ops: wineAutoSimdVectorMemoryOps,
      d0_min_us: wine32D0Bench.min_us,
      auto_e_min_us: wine32AutoBench.min_us,
      auto_e_simd_min_us: wine32AutoSimdBench.min_us,
      d0_max_us: wine32D0Bench.max_us,
      auto_e_max_us: wine32AutoBench.max_us,
      auto_e_simd_max_us: wine32AutoSimdBench.max_us,
      warm_0_c_calls: wine32AutoBench.callback_delta === 0,
      warm_0_c_calls_simd: wine32AutoSimdBench.callback_delta === 0,
      sha256_parity: wine32D0Bench.digest === wine32AutoBench.digest &&
                     wine32D0Bench.digest === wine32AutoSimdBench.digest,
    },
    solid_32_v8_mock_tlb_microbench_only: wineSolidReport,
    copy_rect_32_v8_mock_tlb_microbench_only: wineCopyReport,
    runtime_alpha_row_coalescing_vs_operator_width: {
      target: "kwfex_wine_blend_8888_runtime_alpha",
      rect: { width: 256, height: 256 },
      source_alpha: 137,
      alpha_format: 1,
      label: "v8_mock_tlb_only",
      liveLinuxIntegration: false,
      warmup_runs: wineRuntimeAlphaD0Bench.warmup_runs,
      sample_count: wineRuntimeAlphaD0Bench.sample_count,
      iterations_per_sample: wineRuntimeAlphaD0Bench.iterations_per_sample,
      d0_us: wineRuntimeAlphaD0Bench.median_us,
      group_e_scalar_us: wineRuntimeAlphaAutoBench.median_us,
      group_e_range_narrowed_simd_us: wineRuntimeAlphaNarrowedSimdBench.median_us,
      timed_page_slice_hits: {
        d0: wineRuntimeAlphaD0Bench.page_slice_hits,
        group_e_scalar: wineRuntimeAlphaAutoBench.page_slice_hits,
        group_e_range_narrowed_simd: wineRuntimeAlphaNarrowedSimdBench.page_slice_hits,
      },
      timed_callback_delta: {
        d0: wineRuntimeAlphaD0Bench.callback_delta,
        group_e_scalar: wineRuntimeAlphaAutoBench.callback_delta,
        group_e_range_narrowed_simd: wineRuntimeAlphaNarrowedSimdBench.callback_delta,
      },
      exact_first_and_repeated_sha256:
        wineRuntimeAlphaD0Bench.first_digest === wineRuntimeAlphaAutoBench.first_digest &&
        wineRuntimeAlphaD0Bench.first_digest === wineRuntimeAlphaNarrowedSimdBench.first_digest &&
        wineRuntimeAlphaD0Bench.digest === wineRuntimeAlphaAutoBench.digest &&
        wineRuntimeAlphaD0Bench.digest === wineRuntimeAlphaNarrowedSimdBench.digest,
      group_e_fault_suite: "code_flag,cow_ro,unmapped_dst,unmapped_src",
    },
    contiguous_span_256x256: {
      scalar: wineAuto256Span,
      simd: wineAutoSimd256Span,
      max_span_pages: 16,
      exact_sha256_parity: wineAuto256Span.sha256 === wineAutoSimd256Span.sha256,
      liveLinuxIntegration: false,
    },
    row_coalescing_vs_operator_width_ablation: {
      target: "blend_8888",
      rect: { width: 64, height: 64 },
      label: "v8_mock_tlb_only",
      liveLinuxIntegration: false,
      warmup_runs: wineD0Bench.warmup_runs,
      sample_count: wineD0Bench.sample_count,
      iterations_per_sample: wineD0Bench.iterations_per_sample,
      d0_us: wineD0Bench.median_us,
      d0_to_group_e_row_span_scalar: {
        group_e_scalar_us: wineAutoBench.median_us,
        speedup: wineD0Bench.median_us / wineAutoBench.median_us,
        note: "D0 baseline to Group E scalar; includes Group E hoisting and span coalescing",
      },
      group_e_row_span_scalar_to_operator_width_simd: {
        group_e_scalar_us: wineAutoBench.median_us,
        group_e_simd_us: wineAutoSimdBench.median_us,
        speedup: wineAutoBench.median_us / wineAutoSimdBench.median_us,
        note: "same Group E source/guards with compute-shape width policy; this C1 variant remains u32-vectorized and is not the H3 u16x8 kernel",
      },
      timed_page_slice_hits: {
        d0: wineD0Bench.timed_page_slice_hits,
        group_e_scalar: wineAutoBench.timed_page_slice_hits,
        group_e_simd: wineAutoSimdBench.timed_page_slice_hits,
      },
      span_hits_256x256: {
        scalar_e: wineAuto256Span.page_slice_hits,
        simd_e: wineAutoSimd256Span.page_slice_hits,
      },
      timed_callback_delta: {
        d0: wineD0Bench.callback_delta,
        scalar_e: wineAutoBench.callback_delta,
        simd_e: wineAutoSimdBench.callback_delta,
      },
      same_group_e_preflight_and_fault_suite: true,
      exact_sha256_parity: wineD0Bench.digest === wineAutoBench.digest &&
                           wineD0Bench.digest === wineAutoSimdBench.digest,
    },
    tiny_full_wine_case_4x2: {
      d0_us: wineTinyD0Bench.us_per_call,
      auto_e_us: wineTinyAutoBench.us_per_call,
      speedup: wineTinyD0Bench.us_per_call / wineTinyAutoBench.us_per_call,
      warm_0_c_calls: wineTinyAutoBench.callback_delta === 0,
      sha256_parity: wineTinyD0Bench.digest === wineTinyAutoBench.digest,
    },
  },
  wine_c2_nonshared_up64: wineC2.metadata,
  wine_c2_simd_candidate_nonshared_up64: wineC2Simd.metadata,
  wine_auto_hoist_simd: {
    parity: wineAutoSimdParity,
    vector_memory_ops: wineAutoSimdVectorMemoryOps,
    backing_raw_lowering: wineAutoSimdBackingCounts,
    vectorization_status: wineAutoSimdVectorMemoryOps > 0 ? "emitted" : "not_emitted",
    fallback_parity: "code_flag,cow_ro,same_physical_alias",
    bench_label: "v8_mock_tlb_microbench_only",
    liveLinuxIntegration: false,
  },
  wine_atomic_preflight: c1AtomicWinePreflight,
  wine_m1_vtable: c1M1Vtable,
  wine_m1_vtable_live_manifest: c1M1WriteProbe,
  portable_over_auto_hoist_simd: {
    source: "guestva_portable_over_case.c",
    source_sha256: sha256(readFileSync(new URL("./guestva_portable_over_case.c", import.meta.url))),
    pixel_count: PORTABLE_OVER_COUNT,
    benchmark_pixel_count: PORTABLE_OVER_BENCH_COUNT,
    mode_c_sha256: portableC.digest,
    benchmark_mode_c_sha256: portableBenchC.digest,
    mode_d0_up64_sha256: portableD0_64.digest,
    mode_d0_up32_sha256: portableD0_32.digest,
    auto_e_up64_sha256: portableE64.digest,
    auto_e_up32_sha256: portableE32.digest,
    auto_e_simd_up64_sha256: portableSimd64.digest,
    auto_e_simd_up32_sha256: portableSimd32.digest,
    fallback_cases: portableFallbackRows,
    v8_mock_tlb_microbench_only: {
      label: "v8_mock_tlb_only",
      liveLinuxIntegration: false,
      d0_us: portableD0Bench.median_us,
      auto_e_scalar_us: portableAutoBench.median_us,
      auto_e_simd_us: portableSimdBench.median_us,
      scalar_speedup: portableD0Bench.median_us / portableAutoBench.median_us,
      simd_speedup: portableD0Bench.median_us / portableSimdBench.median_us,
      simd_vs_scalar_speedup: portableSimdVsScalar,
      pixel_count: PORTABLE_OVER_BENCH_COUNT,
      warmup_runs: portableD0Bench.warmup_runs,
      sample_count: portableD0Bench.sample_count,
      iterations_per_sample: portableD0Bench.iterations_per_sample,
      warm_0_c_calls: true,
      sha256_parity: portableBenchC.digest === portableD0Bench.first_digest &&
                     portableBenchC.digest === portableAutoBench.first_digest &&
                     portableBenchC.digest === portableSimdBench.first_digest &&
                     portableD0Bench.digest === portableAutoBench.digest &&
                     portableD0Bench.digest === portableSimdBench.digest,
    },
  },
  portable_copy_identity_auto_hoist: {
    source: "guestva_portable_over_case.c",
    pixel_count: PORTABLE_COPY_COUNT,
    mode_c_sha256: portableCopyC.digest,
    mode_d0_up64_sha256: portableCopyD0_64.digest,
    mode_d0_up32_sha256: portableCopyD0_32.digest,
    auto_e_up64_sha256: portableCopyE64.digest,
    auto_e_up32_sha256: portableCopyE32.digest,
    auto_e_simd_up64_sha256: portableCopySimd64.digest,
    auto_e_simd_up32_sha256: portableCopySimd32.digest,
    fallback_cases: portableCopyFallbackRows,
    validated_bulk_memory_copy: true,
    evidenceLabel: "generated_code_and_mock_tlb_parity_only",
    liveLinuxIntegration: false,
  },
  portable_premul_alpha_auto_hoist_simd: {
    source: "guestva_portable_over_case.c",
    source_sha256: sha256(readFileSync(new URL("./guestva_portable_over_case.c", import.meta.url))),
    pixel_count: PREMUL_COUNT,
    mode_c_sha256: premulC.digest,
    mode_d0_up64_sha256: premulD0_64.digest,
    mode_d0_up32_sha256: premulD0_32.digest,
    auto_e_up64_sha256: premulE64.digest,
    auto_e_up32_sha256: premulE32.digest,
    auto_e_simd_up64_sha256: premulSimd64.digest,
    auto_e_simd_up32_sha256: premulSimd32.digest,
    fallback_cases: premulFallbackRows,
    v8_mock_tlb_microbench_only: {
      label: "v8_mock_tlb_only",
      liveLinuxIntegration: false,
      d0_us: premulD0Bench.median_us,
      auto_e_scalar_us: premulAutoBench.median_us,
      auto_e_simd_us: premulSimdBench.median_us,
      scalar_speedup: premulD0Bench.median_us / premulAutoBench.median_us,
      simd_speedup: premulD0Bench.median_us / premulSimdBench.median_us,
      warmup_runs: premulD0Bench.warmup_runs,
      sample_count: premulD0Bench.sample_count,
      iterations_per_sample: premulD0Bench.iterations_per_sample,
      warm_0_c_calls: true,
      sha256_parity: true,
    },
  },
  simd_bulk: simdBulkParity,
  auto_hoist_group_e: autoHoistParity,
  c1_guestva_atomics: c1GuestVaAtomics,
};
writeFileSync(`${outDir}/guestva-c1-z3-cross-check.json`, `${JSON.stringify(report, (_, value) => typeof value === "bigint" ? value.toString() : value, 2)}\n`);
console.log("GUESTVA_C1_Z3_END_TO_END=PASS label=generated_code_and_mock_tlb_parity_only liveLinuxIntegration=false");
console.log("GUESTVA_SIMD_BULK_Z3_END_TO_END=PASS mode_c=1 mode_d_up64=1 mode_d_up32=1 label=generated_code_and_mock_tlb_parity_only");
console.log("GUESTVA_AUTO_HOIST_Z3_END_TO_END=PASS mode_c=1 mode_d_up64=1 mode_d_up32=1 label=generated_code_and_mock_tlb_parity_only liveLinuxIntegration=false");
