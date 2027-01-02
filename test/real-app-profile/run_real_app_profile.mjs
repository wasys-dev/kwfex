#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Live ABI 10 Linux + Wine 11.0 runner for real-app & 2D game whole-system
 * profiling (Workload A: desktop_doc_app.exe, Workload B: game2d_loop_app.exe).
 * Supports baseline `stock_x86` and future thunked arms (`--overlay-win32u`,
 * `--provider-so`) while verifying clean VM halt tuples.
 */
import { spawnSync } from "node:child_process";
import { copyFileSync, existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";

const args = process.argv.slice(2);
const opt = (n, d = null) => {
  const i = args.indexOf(n);
  return i >= 0 ? args[i + 1] : d;
};

const arm = opt("--arm", "stock_x86");
const kernelPath = resolve(opt("--kernel"));
const bundleDir = resolve(opt("--bundle"));
const upstreamDir = resolve(opt("--upstream"));
const workDir = resolve(opt("--work"));
const outDir = resolve(opt("--out"));
const docPe = resolve(opt("--doc-pe"));
const gamePe = resolve(opt("--game-pe"));
const assetPe = opt("--asset-pe") ? resolve(opt("--asset-pe")) : null;
const kbt1CowProbe = opt("--kbt1-cow-probe") ? resolve(opt("--kbt1-cow-probe")) : null;
const kad1CowProbe = opt("--kad1-cow-probe") ? resolve(opt("--kad1-cow-probe")) : null;
const ddbProbe = opt("--ddb-probe") ? resolve(opt("--ddb-probe")) : null;
const glyphProbe = opt("--glyph-probe") ? resolve(opt("--glyph-probe")) : null;
const ktx1LiveProbe = opt("--ktx1-live-probe") ? resolve(opt("--ktx1-live-probe")) : null;
const ktx2LiveProbe = opt("--ktx2-live-probe") ? resolve(opt("--ktx2-live-probe")) : null;
const kdf2LiveProbe = opt("--kdf2-live-probe") ? resolve(opt("--kdf2-live-probe")) : null;
const probeFont = opt("--probe-font") ? resolve(opt("--probe-font")) : null;
const trials = Math.max(1, Number(opt("--trials", "1")) | 0);
const overlayWin32u = opt("--overlay-win32u") ? resolve(opt("--overlay-win32u")) : null;
const providerSo = opt("--provider-so") ? resolve(opt("--provider-so")) : null;
const autobatchModeOpt = opt("--autobatch-mode", null);
const autobatch = args.includes("--autobatch") || autobatchModeOpt !== null;
const enableKtx2Kdf2Env = args.includes("--enable-ktx2-kdf2-env");
const autobatchMode = autobatch ? (autobatchModeOpt ?? "ddb") : null;
if (autobatchMode !== null && autobatchMode !== "ddb" && autobatchMode !== "dibsection") {
  throw new Error(`invalid --autobatch-mode: ${autobatchMode} (expected ddb | dibsection)`);
}
const coarsePipelineWasm = opt("--coarse-pipeline-wasm") ? resolve(opt("--coarse-pipeline-wasm")) : null;
const coarsePipelineKind = opt("--coarse-pipeline-kind", null); // "ktx1" | "kad1" | "kbt1" | combos (PR #121 slot)
const coarseBatch = args.includes("--coarse-batch");
const coarseDecode = args.includes("--coarse-decode");
const coarseText = args.includes("--coarse-text");
const coarseZlib = args.includes("--coarse-zlib");
const fontPath = opt("--font-path", null);
let ktx1Wasm = opt("--ktx1-wasm") ? resolve(opt("--ktx1-wasm")) : null;
let ktx2Wasm = opt("--ktx2-wasm") ? resolve(opt("--ktx2-wasm")) : null;
let kdf2Wasm = opt("--kdf2-wasm") ? resolve(opt("--kdf2-wasm")) : null;
let kad1Wasm = opt("--kad1-wasm") ? resolve(opt("--kad1-wasm")) : null;
let kbt1Wasm = opt("--kbt1-wasm") ? resolve(opt("--kbt1-wasm")) : null;
const timeoutSecs = Number(opt("--timeout", "360"));

const validCoarseKinds = ["ktx1", "kad1", "kbt1", "ktx1+kad1", "ktx1+kad1+kbt1"];
if (coarsePipelineKind !== null && !validCoarseKinds.includes(coarsePipelineKind)) {
  throw new Error(`invalid --coarse-pipeline-kind: ${coarsePipelineKind}`);
}
if (coarsePipelineWasm) {
  const kind = coarsePipelineKind ?? "ktx1+kad1";
  if (kind === "ktx1" && !ktx1Wasm) ktx1Wasm = coarsePipelineWasm;
  if (kind === "kad1" && !kad1Wasm) kad1Wasm = coarsePipelineWasm;
  if (kind === "kbt1" && !kbt1Wasm) kbt1Wasm = coarsePipelineWasm;
  // Dedicated pluggable slot for @z3-wf's KTX1/KAD1/KBT1 coarse pipelines (PR #121).
  globalThis.__kwfexCoarsePipelineConfig = {
    kind,
    wasmPath: coarsePipelineWasm,
    wasmBytes: readFileSync(coarsePipelineWasm),
  };
}
if (coarseBatch && !kbt1Wasm) {
  throw new Error("--coarse-batch requires --kbt1-wasm (or --coarse-pipeline-wasm with --coarse-pipeline-kind kbt1)");
}
if (coarseDecode && !kad1Wasm) {
  throw new Error("--coarse-decode requires --kad1-wasm (or --coarse-pipeline-wasm with --coarse-pipeline-kind kad1)");
}
if (coarseText && !ktx1Wasm) {
  throw new Error("--coarse-text requires --ktx1-wasm (or --coarse-pipeline-wasm with --coarse-pipeline-kind ktx1)");
}
if (coarseZlib && !kad1Wasm) {
  throw new Error("--coarse-zlib requires --kad1-wasm (or --coarse-pipeline-wasm with --coarse-pipeline-kind kad1)");
}
const hasCoarseHost = Boolean(ktx1Wasm || ktx2Wasm || kdf2Wasm || kad1Wasm || kbt1Wasm);
if (hasCoarseHost) {
  const { createCoarseAbi10Host } = await import("./coarse_abi10_host.mjs");
  globalThis.__kwfexFastmemHost = createCoarseAbi10Host({
    ktx1Path: ktx1Wasm,
    ktx2Path: ktx2Wasm,
    kdf2Path: kdf2Wasm,
    kad1Path: kad1Wasm,
    kbt1Path: kbt1Wasm,
    fallbackHost: globalThis.__kwfexFastmemHost ?? null,
  });
}

mkdirSync(outDir, { recursive: true });
mkdirSync(workDir, { recursive: true });

const bundleMod = new WebAssembly.Module(readFileSync(join(bundleDir, "components/unkernel.wasm")));
const initrd = new Uint8Array(WebAssembly.Module.customSections(bundleMod, "unkernel.initrd")[0]);
const cmdlineSections = WebAssembly.Module.customSections(bundleMod, "unkernel.cmdline");
const cmdline = cmdlineSections.length
  ? new TextDecoder().decode(new Uint8Array(cmdlineSections[0])).trim()
  : "console=hvc0 rdinit=/init";

const baseData = join(bundleDir, "components/wine-data.img");
const modeData = join(workDir, `wine-data-real-app-${arm}.img`);
rmSync(modeData, { force: true });
if (spawnSync("cp", ["--reflink=auto", "--sparse=always", baseData, modeData], { stdio: "inherit" }).status !== 0) {
  throw new Error(`failed to sparse-copy ${baseData}`);
}

const mountDir = join(workDir, `guest-assets-real-app-${arm}`);
rmSync(mountDir, { recursive: true, force: true });
mkdirSync(mountDir, { recursive: true });
const cpAsset = (src, dst) => {
  if (spawnSync("cp", ["-f", src, join(mountDir, dst)], { stdio: "inherit" }).status !== 0) {
    throw new Error(`failed to stage ${src}`);
  }
};
cpAsset(docPe, "desktop_doc_app.exe");
cpAsset(gamePe, "game2d_loop_app.exe");
if (assetPe) cpAsset(assetPe, "asset_pack_app.exe");
if (kbt1CowProbe) cpAsset(kbt1CowProbe, "kbt1_mem1_cow_probe");
if (kad1CowProbe) cpAsset(kad1CowProbe, "kad1_mem1_cow_probe");
if (ddbProbe) cpAsset(ddbProbe, "ddb_dibsection_probe.exe");
if (glyphProbe) cpAsset(glyphProbe, "glyph_rect_probe.exe");
if (ktx1LiveProbe) cpAsset(ktx1LiveProbe, "ktx1_live_probe");
if (ktx2LiveProbe) cpAsset(ktx2LiveProbe, "ktx2_live_probe");
if (kdf2LiveProbe) cpAsset(kdf2LiveProbe, "kdf2_live_probe");
if (probeFont) cpAsset(probeFont, "probe_font.ttf");
if (overlayWin32u) cpAsset(overlayWin32u, "win32u_overlay.so");
if (providerSo) cpAsset(providerSo, "win32u_provider.so");

const { createKernel, nodeFs } = await import(pathToFileURL(join(upstreamDir, "js/node.ts")).href);
const vm = await createKernel({
  kernel: kernelPath,
  initrd,
  cmdline,
  distro: join(bundleDir, "components/debian.erofs"),
  disks: [
    { kind: "file", path: modeData },
    { kind: "file", path: join(bundleDir, "components/wine-opt.ext4"), readOnly: true },
  ],
  memoryMiB: 2048,
  cpus: 1,
  mounts: {
    "/mnt/app": { fs: nodeFs(mountDir), readOnly: true },
    "/mnt/out": { fs: nodeFs(outDir) },
  },
  log: (m) => console.error(`[vm:real-app:${arm}] ${m}`),
});

let consoleOut = "";
vm.onOutput((b) => { consoleOut += Buffer.from(b).toString("latin1"); });

async function runCmd(cmd, { user = "user", timeout = timeoutSecs } = {}) {
  const t0 = performance.now();
  const p = await vm.spawn("bash", ["-c", cmd], { user, pty: false });
  let out = "", err = "", timedOut = false;
  const drain = async (stream, cb) => {
    const dec = new TextDecoder();
    for await (const chunk of stream) cb(dec.decode(chunk, { stream: true }));
  };
  const timer = setTimeout(() => { timedOut = true; p.kill("SIGKILL"); p.close(); }, timeout * 1000);
  await Promise.all([drain(p.stdout, (s) => { out += s; }), drain(p.stderr, (s) => { err += s; })]).catch(() => {});
  const end = await p.ended.catch((e) => ({ type: String(e?.code ?? e) }));
  clearTimeout(timer);
  const code = timedOut ? "timeout" : end.type === "exit" ? end.code : end.type === "signal" ? `signal ${end.signal}` : end.type;
  return { code, out, err, ms: Math.round(performance.now() - t0) };
}

const rawTiming = {
  schema: "kwfex.real_app_profile.arm_raw.v2",
  arm,
  liveLinuxIntegration: true,
  autobatch,
  autobatch_mode: autobatchMode,
  coarse_pipeline: hasCoarseHost
    ? {
        status: "attached",
        kind: coarsePipelineKind ?? [ktx1Wasm && "ktx1", ktx2Wasm && "ktx2", kdf2Wasm && "kdf2", kad1Wasm && "kad1", kbt1Wasm && "kbt1"].filter(Boolean).join("+"),
        ktx1Wasm: ktx1Wasm ?? null,
        ktx2Wasm: ktx2Wasm ?? null,
        kdf2Wasm: kdf2Wasm ?? null,
        kad1Wasm: kad1Wasm ?? null,
        kbt1Wasm: kbt1Wasm ?? null,
        coarseBatch,
        coarseDecode,
        coarseText,
        coarseZlib,
        fontPath: fontPath ?? null,
      }
    : { status: "ready_awaiting_pr121", supportedKinds: validCoarseKinds },
  workloads: {},
};

try {
  const prep = await runCmd([
    "set -euo pipefail",
    "if [ ! -e /opt/wine/wow64/bin/wine ]; then",
    "  d=$(blkid -L kwwine 2>/dev/null || true)",
    "  [ -n \"$d\" ] && mount -o ro \"$d\" /opt/wine || true",
    "fi",
    "mkdir -p /tmp/real-app",
    "if [ -f /mnt/app/win32u_provider.so ]; then cp /mnt/app/win32u_provider.so /tmp/real-app/provider.so && chmod +x /tmp/real-app/provider.so; fi",
    "if [ -f /mnt/app/win32u_overlay.so ]; then",
    "  cp /mnt/app/win32u_overlay.so /tmp/real-app/win32u.so && chmod +x /tmp/real-app/win32u.so",
    "  mount --bind /tmp/real-app/win32u.so /opt/wine/wow64/lib/wine/x86_64-unix/win32u.so",
    "fi",
  ].join("\n"), { user: "root", timeout: 90 });
  if (prep.code !== 0) throw new Error(`prep failed for ${arm}: code=${prep.code}\n${prep.out}\n${prep.err}`);

  const envHeader = [
    "set -euo pipefail",
    "export PATH=/opt/wine/wow64/bin:$PATH",
    "export WINEARCH=win64",
    "export WINEPREFIX=/tmp/z2-wineprefix",
    "export WINEDEBUG=-all",
    "export WINEDLLOVERRIDES=mscoree,mshtml,winemenubuilder.exe=d",
  ];
  if (overlayWin32u && providerSo) {
    envHeader.push(
      "export KWFEX_WINE_DIB_VTABLE_THUNK=1",
      "export KWFEX_WINE_DIB_BLEND_PROVIDER=/tmp/real-app/provider.so",
    );
    if (autobatch) {
      envHeader.push(`export KWFEX_WINE_AUTOBATCH=${autobatchMode}`);
    }
  }
  if (enableKtx2Kdf2Env) {
    envHeader.push(
      "export KWFEX_KTX2_WIN32U=1",
      "export KWFEX_KDF2_WIN32U=1",
      "export KWFEX_KTX2_LOG_STATS=1",
      "export KWFEX_KDF2_LOG_STATS=1",
    );
  }
  if (hasCoarseHost) {
    const activeKind = coarsePipelineKind ?? [ktx1Wasm && "ktx1", kad1Wasm && "kad1", kbt1Wasm && "kbt1"].filter(Boolean).join("+");
    envHeader.push(
      `export KWFEX_COARSE_PIPELINE_KIND=${activeKind}`,
    );
  }

  const textExtraArgs = coarseText ? (fontPath ? ["--coarse-text", "--font-path", fontPath] : ["--coarse-text"]) : [];
  const docExtraArgs = [...textExtraArgs, ...(coarseZlib ? ["--coarse-zlib"] : [])];
  const jobs = [
    { key: "desktop_doc_app", exe: "desktop_doc_app.exe", extraArgs: docExtraArgs, initMarker: "REAL_APP_DOC_INIT_ONLY=PASS", resPrefix: "REAL_APP_DOC_RESULT " },
    { key: "game2d_loop_app", exe: "game2d_loop_app.exe", extraArgs: [...(coarseBatch ? ["--coarse-batch"] : []), ...textExtraArgs], initMarker: "REAL_APP_GAME2D_INIT_ONLY=PASS", resPrefix: "REAL_APP_GAME2D_RESULT " },
    { key: "game2d_sustained", exe: "game2d_loop_app.exe", extraArgs: ["--frames", "300", ...(coarseBatch ? ["--coarse-batch"] : []), ...textExtraArgs], initMarker: "REAL_APP_GAME2D_INIT_ONLY=PASS", resPrefix: "REAL_APP_GAME2D_RESULT " },
  ];
  if (assetPe) {
    jobs.push({ key: "asset_pack_app", exe: "asset_pack_app.exe", extraArgs: coarseDecode ? ["--coarse-decode"] : [], initMarker: "REAL_APP_ASSET_INIT_ONLY=PASS", resPrefix: "REAL_APP_ASSET_RESULT " });
  }

  // Ensure wineprefix exists and warm wineserver once
  const prefixPrep = await runCmd([
    ...envHeader,
    "if [ -d \"$HOME/.kw-wine/wow64\" ] && [ ! -e \"$WINEPREFIX\" ]; then cp -a \"$HOME/.kw-wine/wow64\" \"$WINEPREFIX\"; fi",
    "wineserver -p60 >/dev/null 2>&1 || true",
  ].join("\n"), { user: "user", timeout: 120 });
  if (prefixPrep.code !== 0) throw new Error(`prefix prep failed: ${prefixPrep.err}`);

  for (const job of jobs) {
    const ir = await runCmd([
      ...envHeader,
      `wine /mnt/app/${job.exe} --init-only`,
    ].join("\n"), { user: "user", timeout: timeoutSecs });
    writeFileSync(join(outDir, `${arm}-${job.key}-init-stdout.txt`), ir.out);
    writeFileSync(join(outDir, `${arm}-${job.key}-init-stderr.txt`), ir.err);
    if (ir.code !== 0 || !ir.out.includes(job.initMarker)) {
      throw new Error(`${job.exe} --init-only failed (${arm}): code=${ir.code}\n${ir.out}\n${ir.err}`);
    }
    globalThis.__kwfexFastmemHost?.snapshotAndReset?.(`${arm}_${job.key}_init`, join(outDir, `${arm}-${job.key}-init-stats.json`));
    console.log(`REAL_APP_INIT_PASS arm=${arm} workload=${job.key} ms=${ir.ms}`);

    const runArgStr = job.extraArgs.length ? ` ${job.extraArgs.join(" ")}` : "";
    const trialRecords = [];
    for (let t = 0; t < trials; t++) {
      const wr = await runCmd([
        ...envHeader,
        `wine /mnt/app/${job.exe}${runArgStr}`,
      ].join("\n"), { user: "user", timeout: timeoutSecs });
      writeFileSync(join(outDir, `${arm}-${job.key}-t${t}-stdout.txt`), wr.out);
      writeFileSync(join(outDir, `${arm}-${job.key}-t${t}-stderr.txt`), wr.err);
      const line = wr.out.split(/\r?\n/).find((l) => l.startsWith(job.resPrefix));
      if (wr.code !== 0 || !line) {
        throw new Error(`${job.exe} trial ${t} failed (${arm}): code=${wr.code}\n${wr.out}\n${wr.err}`);
      }
      const payload = JSON.parse(line.slice(job.resPrefix.length));
      const tStatsPath = join(outDir, `${arm}-${job.key}-t${t}-stats.json`);
      const tCoarsePath = join(outDir, `${arm}-${job.key}-t${t}-stats.coarse.json`);
      globalThis.__kwfexFastmemHost?.snapshotAndReset?.(`${arm}_${job.key}_t${t}`, tStatsPath);
      if (t > 0 && payload.final_fb_sha256 !== trialRecords[0].payload.final_fb_sha256) {
        throw new Error(`${job.exe} non-deterministic final_fb_sha256 across trials (${arm}): t0=${trialRecords[0].payload.final_fb_sha256} t${t}=${payload.final_fb_sha256}`);
      }
      const abMatch = wr.err.match(/Z2_AUTOBATCH_GUEST_COUNTERS ([^\r\n]+)/);
      let autobatchCounters = null;
      if (abMatch) {
        autobatchCounters = {};
        for (const tok of abMatch[1].trim().split(/\s+/)) {
          const eq = tok.indexOf("=");
          if (eq > 0) {
            const k = tok.slice(0, eq);
            const v = Number(tok.slice(eq + 1));
            autobatchCounters[k] = Number.isFinite(v) ? v : tok.slice(eq + 1);
          }
        }
      }
      trialRecords.push({ t, wall_ms: wr.ms, payload, stderr_tail: wr.err.slice(-1000), autobatchCounters, statsPath: tStatsPath, coarsePath: tCoarsePath });
      console.log(`REAL_APP_RUN_PASS arm=${arm} workload=${job.key} trial=${t + 1}/${trials} init_ms=${ir.ms} proc_wall_ms=${wr.ms} workload_qpc_ms=${payload.total_workload_ms}`);
    }
    const sorted = [...trialRecords].sort((a, b) => Number(a.payload.total_workload_ms) - Number(b.payload.total_workload_ms));
    const med = sorted[Math.floor(sorted.length / 2)];
    const statsPath = join(outDir, `${arm}-${job.key}-stats.json`);
    const coarsePath = join(outDir, `${arm}-${job.key}-stats.coarse.json`);
    if (existsSync(med.statsPath)) copyFileSync(med.statsPath, statsPath);
    if (existsSync(med.coarsePath)) copyFileSync(med.coarsePath, coarsePath);
    const msList = sorted.map((r) => Number(r.payload.total_workload_ms));
    const fpsList = sorted.filter((r) => r.payload.fps !== undefined).map((r) => Number(r.payload.fps)).sort((a, b) => a - b);
    const p50List = sorted.filter((r) => r.payload.p50_frame_ms !== undefined).map((r) => Number(r.payload.p50_frame_ms)).sort((a, b) => a - b);
    const p95List = sorted.filter((r) => r.payload.p95_frame_ms !== undefined).map((r) => Number(r.payload.p95_frame_ms)).sort((a, b) => a - b);
    const minMs = msList[0];
    const maxMs = msList[msList.length - 1];
    const medMs = msList[Math.floor(msList.length / 2)];
    rawTiming.workloads[job.key] = {
      startup_init_ms: ir.ms,
      process_wall_ms: med.wall_ms,
      guest_result: med.payload,
      has_thunk_stats: Boolean(globalThis.__kwfexFastmemHost),
      guest_stderr_tail: med.stderr_tail,
      ...(med.autobatchCounters ? { autobatch_counters: med.autobatchCounters } : {}),
      trial_summary: {
        count: trialRecords.length,
        median_ms: medMs,
        min_ms: minMs,
        max_ms: maxMs,
        spread_pct: medMs > 0 ? Number((((maxMs - minMs) * 100.0) / medMs).toFixed(2)) : 0,
        ...(fpsList.length ? {
          median_fps: fpsList[Math.floor(fpsList.length / 2)],
          min_fps: fpsList[0],
          max_fps: fpsList[fpsList.length - 1],
          median_p50_ms: p50List[Math.floor(p50List.length / 2)],
          median_p95_ms: p95List[Math.floor(p95List.length / 2)],
        } : {}),
      },
      trials: trialRecords.map((r) => ({
        trial: r.t,
        process_wall_ms: r.wall_ms,
        total_workload_ms: Number(r.payload.total_workload_ms),
        ...(r.payload.fps !== undefined ? { fps: Number(r.payload.fps), p50_frame_ms: Number(r.payload.p50_frame_ms), p95_frame_ms: Number(r.payload.p95_frame_ms) } : {}),
        final_fb_sha256: r.payload.final_fb_sha256,
      })),
    };
  }

  if (kbt1CowProbe) {
    const cr = await runCmd("cp -f /mnt/app/kbt1_mem1_cow_probe /tmp/kbt1_mem1_cow_probe && chmod +x /tmp/kbt1_mem1_cow_probe && /tmp/kbt1_mem1_cow_probe", { user: "user", timeout: 60 });
    writeFileSync(join(outDir, `${arm}-cow-probe-stdout.txt`), cr.out);
    writeFileSync(join(outDir, `${arm}-cow-probe-stderr.txt`), cr.err);
    const cline = cr.out.split(/\r?\n/).find((l) => l.startsWith("KBT1_MEM1_COW_PROBE_RESULT "));
    if (!cline) {
      throw new Error(`kbt1_mem1_cow_probe missing result marker (${arm}): code=${cr.code}\n${cr.out}\n${cr.err}`);
    }
    const cpayload = JSON.parse(cline.slice("KBT1_MEM1_COW_PROBE_RESULT ".length));
    writeFileSync(join(outDir, `${arm}-cow-probe.json`), `${JSON.stringify(cpayload, null, 2)}\n`);
    globalThis.__kwfexFastmemHost?.snapshotAndReset?.(`${arm}_cow_probe`, join(outDir, `${arm}-cow-probe-stats.json`));
    if (cr.code !== 0 || !cpayload.ok) {
      throw new Error(`kbt1_mem1_cow_probe failed (${arm}): code=${cr.code} ${JSON.stringify(cpayload)}`);
    }
    console.log(`KBT1_MEM1_COW_PROBE_PASS arm=${arm} minflt_delta=${cpayload.minflt_delta} ro_mode=${cpayload.ro_mode}`);
  }

  if (kad1CowProbe) {
    const dr = await runCmd("cp -f /mnt/app/kad1_mem1_cow_probe /tmp/kad1_mem1_cow_probe && chmod +x /tmp/kad1_mem1_cow_probe && /tmp/kad1_mem1_cow_probe", { user: "user", timeout: 60 });
    writeFileSync(join(outDir, `${arm}-kad1-cow-probe-stdout.txt`), dr.out);
    writeFileSync(join(outDir, `${arm}-kad1-cow-probe-stderr.txt`), dr.err);
    const dline = dr.out.split(/\r?\n/).find((l) => l.startsWith("KAD1_MEM1_COW_PROBE_RESULT "));
    if (!dline) {
      throw new Error(`kad1_mem1_cow_probe missing result marker (${arm}): code=${dr.code}\n${dr.out}\n${dr.err}`);
    }
    const dpayload = JSON.parse(dline.slice("KAD1_MEM1_COW_PROBE_RESULT ".length));
    writeFileSync(join(outDir, `${arm}-kad1-cow-probe.json`), `${JSON.stringify(dpayload, null, 2)}\n`);
    globalThis.__kwfexFastmemHost?.snapshotAndReset?.(`${arm}_kad1_cow_probe`, join(outDir, `${arm}-kad1-cow-probe-stats.json`));
    if (dr.code !== 0 || !dpayload.ok) {
      throw new Error(`kad1_mem1_cow_probe failed (${arm}): code=${dr.code} ${JSON.stringify(dpayload)}`);
    }
    console.log(`KAD1_MEM1_COW_PROBE_PASS arm=${arm} kad1_rc=${dpayload.kad1_rc} kaz1_rc=${dpayload.kaz1_rc} minflt_delta=${dpayload.minflt_delta} ro=${dpayload.kad1_ro_mode}/${dpayload.kaz1_ro_mode}`);
  }

  if (ddbProbe) {
    const parseAbCounters = (errStr) => {
      const m = errStr.match(/Z2_AUTOBATCH_GUEST_COUNTERS ([^\r\n]+)/);
      if (!m) return null;
      const obj = {};
      for (const tok of m[1].trim().split(/\s+/)) {
        const eq = tok.indexOf("=");
        if (eq > 0) {
          const v = Number(tok.slice(eq + 1));
          obj[tok.slice(0, eq)] = Number.isFinite(v) ? v : tok.slice(eq + 1);
        }
      }
      return obj;
    };
    const runMode = async (mode) => {
      const r = await runCmd([
        "set -euo pipefail",
        "export PATH=/opt/wine/wow64/bin:$PATH",
        "export WINEARCH=win64",
        "export WINEPREFIX=/tmp/z2-wineprefix",
        "export WINEDEBUG=-all",
        "export WINEDLLOVERRIDES=mscoree,mshtml,winemenubuilder.exe=d",
        "export KWFEX_WINE_DIB_VTABLE_THUNK=1",
        "export KWFEX_WINE_DIB_BLEND_PROVIDER=/tmp/real-app/provider.so",
        `export KWFEX_WINE_AUTOBATCH=${mode}`,
        "wine /mnt/app/ddb_dibsection_probe.exe",
      ].join("\n"), { user: "user", timeout: 90 });
      writeFileSync(join(outDir, `${arm}-ddb-probe-${mode}-stdout.txt`), r.out);
      writeFileSync(join(outDir, `${arm}-ddb-probe-${mode}-stderr.txt`), r.err);
      const line = r.out.split(/\r?\n/).find((l) => l.startsWith("DDB_DIBSECTION_PROBE_RESULT "));
      if (r.code !== 0 || !line) {
        throw new Error(`ddb_dibsection_probe (${mode}) failed: code=${r.code}\n${r.out}\n${r.err}`);
      }
      const res = JSON.parse(line.slice("DDB_DIBSECTION_PROBE_RESULT ".length));
      const counters = parseAbCounters(r.err);
      globalThis.__kwfexFastmemHost?.snapshotAndReset?.(`${arm}_ddb_probe_${mode}`, join(outDir, `${arm}-ddb-probe-${mode}-stats.json`));
      return { res, counters };
    };
    const ddbRun = await runMode("ddb");
    const dibRun = await runMode("dibsection");
    const ok = Boolean(
      ddbRun.res.ok &&
      dibRun.res.ok &&
      ddbRun.counters != null &&
      dibRun.counters != null &&
      ddbRun.counters.dibsection_skipped >= 1 &&
      ddbRun.counters.tb_queued === 0 &&
      ddbRun.counters.sb_queued === 0 &&
      ddbRun.counters.errors === 0 &&
      dibRun.counters.dibsection_skipped === 0 &&
      dibRun.counters.queued >= 2 &&
      dibRun.counters.tb_queued >= 1 &&
      dibRun.counters.sb_queued >= 2 &&
      dibRun.counters.errors === 0 &&
      typeof ddbRun.res.sb_fnv === "string" &&
      ddbRun.res.sb_fnv === dibRun.res.sb_fnv,
    );
    const report = { ok, ddb: ddbRun, dibsection: dibRun };
    writeFileSync(join(outDir, `${arm}-ddb-probe.json`), `${JSON.stringify(report, null, 2)}\n`);
    if (!ok) {
      throw new Error(`ddb_dibsection_probe gating failed (${arm}): ${JSON.stringify(report)}`);
    }
    console.log(`DDB_DIBSECTION_PROBE_PASS arm=${arm} ddb_skipped=${ddbRun.counters.dibsection_skipped} ddb_queued=${ddbRun.counters.queued} ddb_tb_queued=${ddbRun.counters.tb_queued} ddb_sb_queued=${ddbRun.counters.sb_queued} dib_skipped=${dibRun.counters.dibsection_skipped} dib_queued=${dibRun.counters.queued} dib_tb_queued=${dibRun.counters.tb_queued} dib_sb_queued=${dibRun.counters.sb_queued} sb_fnv=${dibRun.res.sb_fnv}`);
  }

  if (glyphProbe) {
    const parseAbCounters = (errStr) => {
      const m = errStr.match(/Z2_AUTOBATCH_GUEST_COUNTERS ([^\r\n]+)/);
      if (!m) return null;
      const obj = {};
      for (const tok of m[1].trim().split(/\s+/)) {
        const eq = tok.indexOf("=");
        if (eq > 0) {
          const v = Number(tok.slice(eq + 1));
          obj[tok.slice(0, eq)] = Number.isFinite(v) ? v : tok.slice(eq + 1);
        }
      }
      return obj;
    };
    const gr = await runCmd([
      "set -euo pipefail",
      "export PATH=/opt/wine/wow64/bin:$PATH",
      "export WINEARCH=win64",
      "export WINEPREFIX=/tmp/z2-wineprefix",
      "export WINEDEBUG=-all",
      "export WINEDLLOVERRIDES=mscoree,mshtml,winemenubuilder.exe=d",
      ...(overlayWin32u ? ["export KWFEX_WINE_DIB_VTABLE_THUNK=1", "export KWFEX_WINE_DIB_BLEND_PROVIDER=/tmp/real-app/provider.so"] : []),
      ...(autobatch ? ["export KWFEX_WINE_AUTOBATCH=ddb"] : []),
      ...(enableKtx2Kdf2Env ? ["export KWFEX_KTX2_WIN32U=1", "export KWFEX_KDF2_WIN32U=1", "export KWFEX_KTX2_LOG_STATS=1", "export KWFEX_KDF2_LOG_STATS=1"] : []),
      "wine /mnt/app/glyph_rect_probe.exe",
    ].join("\n"), { user: "user", timeout: 90 });
    writeFileSync(join(outDir, `${arm}-glyph-probe-stdout.txt`), gr.out);
    writeFileSync(join(outDir, `${arm}-glyph-probe-stderr.txt`), gr.err);
    const gline = gr.out.split(/\r?\n/).find((l) => l.startsWith("GLYPH_RECT_PROBE_RESULT "));
    if (gr.code !== 0 || !gline) {
      throw new Error(`glyph_rect_probe failed (${arm}): code=${gr.code}\n${gr.out}\n${gr.err}`);
    }
    const gres = JSON.parse(gline.slice("GLYPH_RECT_PROBE_RESULT ".length));
    const gcounters = parseAbCounters(gr.err);
    const greport = { ok: Boolean(gres.ok), res: gres, counters: gcounters };
    writeFileSync(join(outDir, `${arm}-glyph-probe.json`), `${JSON.stringify(greport, null, 2)}\n`);
    globalThis.__kwfexFastmemHost?.snapshotAndReset?.(`${arm}_glyph_probe`, join(outDir, `${arm}-glyph-probe-stats.json`));
    if (autobatch && (gcounters == null || gcounters.errors !== 0)) {
      throw new Error(`glyph_rect_probe autobatch counter failure (${arm}): ${JSON.stringify(greport)}`);
    }
    console.log(`GLYPH_RECT_PROBE_PASS arm=${arm} fb_fnv=${gres.fb_fnv} gl_queued=${gcounters?.gl_queued ?? "n/a"} gl_fallback=${gcounters?.gl_fallback ?? "n/a"} barrier=${gcounters?.barrier ?? "n/a"}`);
  }

  if (ktx1LiveProbe) {
    const karg = probeFont ? " /mnt/app/probe_font.ttf" : "";
    const kr = await runCmd(`cp -f /mnt/app/ktx1_live_probe /tmp/ktx1_live_probe && chmod +x /tmp/ktx1_live_probe && /tmp/ktx1_live_probe${karg}`, { user: "user", timeout: 60 });
    writeFileSync(join(outDir, `${arm}-ktx1-probe-stdout.txt`), kr.out);
    writeFileSync(join(outDir, `${arm}-ktx1-probe-stderr.txt`), kr.err);
    const kline = kr.out.split(/\r?\n/).find((l) => l.startsWith("KTX1_LIVE_PROBE_RESULT "));
    if (!kline) {
      throw new Error(`ktx1_live_probe missing result marker (${arm}): code=${kr.code}\n${kr.out}\n${kr.err}`);
    }
    const kpayload = JSON.parse(kline.slice("KTX1_LIVE_PROBE_RESULT ".length));
    writeFileSync(join(outDir, `${arm}-ktx1-probe.json`), `${JSON.stringify(kpayload, null, 2)}\n`);
    globalThis.__kwfexFastmemHost?.snapshotAndReset?.(`${arm}_ktx1_probe`, join(outDir, `${arm}-ktx1-probe-stats.json`));
    if (kr.code !== 0 || !kpayload.ok) {
      throw new Error(`ktx1_live_probe failed (${arm}): code=${kr.code} ${JSON.stringify(kpayload)}`);
    }
    console.log(`KTX1_LIVE_PROBE_PASS arm=${arm} gray=${kpayload.gray_glyphs} lcd=${kpayload.lcd_glyphs} ktb1_runs=${kpayload.ktb1_runs} minflt_delta=${kpayload.minflt_delta} ro_mode=${kpayload.ro_mode}`);
  }

  if (ktx2LiveProbe) {
    const k2arg = probeFont ? " /mnt/app/probe_font.ttf" : "";
    const k2r = await runCmd(`cp -f /mnt/app/ktx2_live_probe /tmp/ktx2_live_probe && chmod +x /tmp/ktx2_live_probe && /tmp/ktx2_live_probe${k2arg}`, { user: "user", timeout: 90 });
    writeFileSync(join(outDir, `${arm}-ktx2-probe-stdout.txt`), k2r.out);
    writeFileSync(join(outDir, `${arm}-ktx2-probe-stderr.txt`), k2r.err);
    const k2line = k2r.out.split(/\r?\n/).find((l) => l.startsWith("KTX2_LIVE_PROBE_RESULT "));
    if (!k2line) {
      throw new Error(`ktx2_live_probe missing result marker (${arm}): code=${k2r.code}\n${k2r.out}\n${k2r.err}`);
    }
    const k2payload = JSON.parse(k2line.slice("KTX2_LIVE_PROBE_RESULT ".length));
    writeFileSync(join(outDir, `${arm}-ktx2-probe.json`), `${JSON.stringify(k2payload, null, 2)}\n`);
    globalThis.__kwfexFastmemHost?.snapshotAndReset?.(`${arm}_ktx2_probe`, join(outDir, `${arm}-ktx2-probe-stats.json`));
    if (k2r.code !== 0 || !k2payload.ok || k2payload.ro_mutated_bytes !== 0 || !k2payload.parent_untouched || k2payload.ptr_leaks !== 0) {
      throw new Error(`ktx2_live_probe failed (${arm}): code=${k2r.code} ${JSON.stringify(k2payload)}`);
    }
    console.log(`KTX2_LIVE_PROBE_PASS arm=${arm} glyphs=${k2payload.glyph_count} drawn=${k2payload.glyphs_drawn} pixels=${k2payload.pixels_hit} ptr_leaks=${k2payload.ptr_leaks} dib_fnv1a=${k2payload.dib_fnv1a} minflt_delta=${k2payload.minflt_delta} ro_mode=${k2payload.ro_mode}`);
  }

  if (kdf2LiveProbe) {
    const kdr = await runCmd("cp -f /mnt/app/kdf2_live_probe /tmp/kdf2_live_probe && chmod +x /tmp/kdf2_live_probe && /tmp/kdf2_live_probe", { user: "user", timeout: 90 });
    writeFileSync(join(outDir, `${arm}-kdf2-probe-stdout.txt`), kdr.out);
    writeFileSync(join(outDir, `${arm}-kdf2-probe-stderr.txt`), kdr.err);
    const kdline = kdr.out.split(/\r?\n/).find((l) => l.startsWith("KDF2_LIVE_PROBE_RESULT "));
    if (!kdline) {
      throw new Error(`kdf2_live_probe missing result marker (${arm}): code=${kdr.code}\n${kdr.out}\n${kdr.err}`);
    }
    const kdpayload = JSON.parse(kdline.slice("KDF2_LIVE_PROBE_RESULT ".length));
    writeFileSync(join(outDir, `${arm}-kdf2-probe.json`), `${JSON.stringify(kdpayload, null, 2)}\n`);
    globalThis.__kwfexFastmemHost?.snapshotAndReset?.(`${arm}_kdf2_probe`, join(outDir, `${arm}-kdf2-probe-stats.json`));
    if (kdr.code !== 0 || !kdpayload.ok || kdpayload.ro_mutated_bytes !== 0 || !kdpayload.parent_untouched || kdpayload.trap_hits !== 0) {
      throw new Error(`kdf2_live_probe failed (${arm}): code=${kdr.code} ${JSON.stringify(kdpayload)}`);
    }
    console.log(`KDF2_LIVE_PROBE_PASS arm=${arm} cmds=${kdpayload.cmds_completed} kpf1=${kdpayload.in_module_kpf1_calls} mem0_ops=${kdpayload.mem0_pixel_ops} traps=${kdpayload.trap_hits} dst_fnv=${kdpayload.dst_fnv} minflt_delta=${kdpayload.minflt_delta} ro_mode=${kdpayload.ro_mode}`);
  }

  await runCmd([...envHeader, "wineserver -k || true"].join("\n"), { user: "user", timeout: 30 }).catch(() => {});
  writeFileSync(join(outDir, `${arm}-raw.json`), `${JSON.stringify(rawTiming, null, 2)}\n`);
} finally {
  if (overlayWin32u) {
    await runCmd("umount /opt/wine/wow64/lib/wine/x86_64-unix/win32u.so || true", { user: "root", timeout: 30 }).catch(() => {});
  }
  vm.write("\nsudo poweroff\n");
  const exitTuple = await Promise.race([
    vm.exited.then((res) => res),
    new Promise((res) => setTimeout(() => res({ code: "timeout", kind: "timeout", reason: "poweroff-timeout" }), 120_000)),
  ]);
  writeFileSync(join(outDir, `${arm}-exit.json`), `${JSON.stringify(exitTuple, null, 2)}\n`);
  writeFileSync(join(outDir, `${arm}-console.log`), consoleOut);
  rmSync(modeData, { force: true });
  if (exitTuple?.code !== 0 || exitTuple?.kind !== "halt" || exitTuple?.reason !== "halt") {
    await vm.stop?.().catch(() => {});
    throw new Error(`real-app VM did not halt cleanly (${arm}): ${JSON.stringify(exitTuple)}`);
  }
  console.log(`REAL_APP_VM_CLOSE=PASS arm=${arm} code=0 kind=halt reason=halt`);
}
