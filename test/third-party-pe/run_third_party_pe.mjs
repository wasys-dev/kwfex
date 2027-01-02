#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Live ABI 10 Linux + Wine 11.0 runner for genuine unmodified third-party
 * open-source Windows PEs (TP-1: SDL2 2.30.11, TP-2: Nuklear 4.12.8,
 * TP-3: miniz 3.1.2 + stb, TP-4: NanoSVG, TP-5: microui 2.02, TP-6: stb_truetype).
 *
 * Arms:
 *   - stock_x86: unmodified Wine 11.0 baseline
 *   - vtable_m1: fine-grained zero-copy mem1 Wasm (win32u vtable hook)
 *   - llvm_mem1_inline_dtlb: PR #126 inline-DTLB LLVM mem1 Wasm (kwfex_mem1_bind_dtlb)
 *   - transparent_autobatch_ddb: KWFEX_WINE_AUTOBATCH=ddb (DDB-safe default)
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
const tp1Pe = resolve(opt("--tp1-pe"));
const tp2Pe = resolve(opt("--tp2-pe"));
const tp3Pe = opt("--tp3-pe") ? resolve(opt("--tp3-pe")) : null;
const tp3Font = opt("--tp3-font") ? resolve(opt("--tp3-font")) : null;
const tp4Pe = opt("--tp4-pe") ? resolve(opt("--tp4-pe")) : null;
const tp5Pe = opt("--tp5-pe") ? resolve(opt("--tp5-pe")) : null;
const tp6Pe = opt("--tp6-pe") ? resolve(opt("--tp6-pe")) : null;
const trials = Math.max(1, Number(opt("--trials", "3")) | 0);
const overlayWin32u = opt("--overlay-win32u") ? resolve(opt("--overlay-win32u")) : null;
const providerSo = opt("--provider-so") ? resolve(opt("--provider-so")) : null;
const kbt1Wasm = opt("--kbt1-wasm") ? resolve(opt("--kbt1-wasm")) : null;
const autobatchDdb = args.includes("--autobatch-ddb");
const timeoutSecs = Number(opt("--timeout", "360"));

const ktx2Wasm = opt("--ktx2-wasm") ? resolve(opt("--ktx2-wasm")) : null;
const kdf2Wasm = opt("--kdf2-wasm") ? resolve(opt("--kdf2-wasm")) : null;
const coarseHostModule = opt("--coarse-host-module") ? resolve(opt("--coarse-host-module")) : null;
const enableKtx2Env = args.includes("--enable-ktx2-kdf2-env") || args.includes("--enable-ktx2-env");
const enableKdf2Env = args.includes("--enable-ktx2-kdf2-env") || args.includes("--enable-kdf2-env");
const enableKtx2Kdf2Env = enableKtx2Env || enableKdf2Env;
const fbTiles = args.includes("--fb-tiles");
const kdf2OpMask = opt("--kdf2-op-mask");
const onlyKeys = opt("--only") ? opt("--only").split(",") : null;

if (autobatchDdb && !kbt1Wasm) {
  throw new Error("--autobatch-ddb requires --kbt1-wasm");
}
if ((ktx2Wasm || kdf2Wasm) && !coarseHostModule) {
  throw new Error("--ktx2-wasm/--kdf2-wasm require --coarse-host-module (pinned #124 coarse_abi10_host.mjs)");
}
if (coarseHostModule && (ktx2Wasm || kdf2Wasm)) {
  // Opt-in combined KBT1 + KTX2 + KDF2 consumer smoke: reuse the pinned #124 ABI 10 coarse host
  // (fetched from git at a fixed commit in CI; nothing third-party is committed here).
  const { createCoarseAbi10Host } = await import(pathToFileURL(coarseHostModule).href);
  globalThis.__kwfexFastmemHost = createCoarseAbi10Host({
    ktx2Path: ktx2Wasm,
    kdf2Path: kdf2Wasm,
    kbt1Path: kbt1Wasm,
    fallbackHost: globalThis.__kwfexFastmemHost ?? null,
  });
} else if (kbt1Wasm) {
  const { createTpCoarseHost } = await import(pathToFileURL(resolve("test/third-party-pe/tp_coarse_host.mjs")).href);
  globalThis.__kwfexFastmemHost = createTpCoarseHost({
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
const modeData = join(workDir, `wine-data-tp-${arm}.img`);
rmSync(modeData, { force: true });
if (spawnSync("cp", ["--reflink=auto", "--sparse=always", baseData, modeData], { stdio: "inherit" }).status !== 0) {
  throw new Error(`failed to sparse-copy ${baseData}`);
}

const mountDir = join(workDir, `guest-assets-tp-${arm}`);
rmSync(mountDir, { recursive: true, force: true });
mkdirSync(mountDir, { recursive: true });
const cpAsset = (src, dst) => {
  if (spawnSync("cp", ["-f", src, join(mountDir, dst)], { stdio: "inherit" }).status !== 0) {
    throw new Error(`failed to stage ${src}`);
  }
};
cpAsset(tp1Pe, "tp1_sdl2_sprite.exe");
cpAsset(tp2Pe, "tp2_nuklear_gdi.exe");
if (tp3Pe) cpAsset(tp3Pe, "tp3_miniz_stb_gdi.exe");
if (tp3Font) cpAsset(tp3Font, "dejavu_sans.ttf");
if (tp4Pe) cpAsset(tp4Pe, "tp4_nanosvg_gdi.exe");
if (tp5Pe) cpAsset(tp5Pe, "tp5_microui_gdi.exe");
if (tp6Pe) cpAsset(tp6Pe, "tp6_stb_truetype_gdi.exe");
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
  log: (m) => console.error(`[vm:third-party-pe:${arm}] ${m}`),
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
  schema: "kwfex.third_party_pe.arm_raw.v1",
  workload_class: "third_party_upstream_pe",
  arm,
  liveLinuxIntegration: true,
  autobatch_mode: autobatchDdb ? "ddb" : null,
  workloads: {},
};

try {
  const prep = await runCmd([
    "set -euo pipefail",
    "if [ ! -e /opt/wine/wow64/bin/wine ]; then",
    "  d=$(blkid -L kwwine 2>/dev/null || true)",
    "  [ -n \"$d\" ] && mount -o ro \"$d\" /opt/wine || true",
    "fi",
    "mkdir -p /tmp/tp-pe",
    "if [ -f /mnt/app/win32u_provider.so ]; then cp /mnt/app/win32u_provider.so /tmp/tp-pe/provider.so && chmod +x /tmp/tp-pe/provider.so; fi",
    "if [ -f /mnt/app/win32u_overlay.so ]; then",
    "  cp /mnt/app/win32u_overlay.so /tmp/tp-pe/win32u.so && chmod +x /tmp/tp-pe/win32u.so",
    "  mount --bind /tmp/tp-pe/win32u.so /opt/wine/wow64/lib/wine/x86_64-unix/win32u.so",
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
      "export KWFEX_WINE_DIB_BLEND_PROVIDER=/tmp/tp-pe/provider.so",
    );
    if (autobatchDdb) {
      envHeader.push("export KWFEX_WINE_AUTOBATCH=ddb");
    }
  }
  if (kbt1Wasm) {
    envHeader.push(`export KWFEX_COARSE_PIPELINE_KIND=${[ktx2Wasm && "ktx2", kdf2Wasm && "kdf2", "kbt1"].filter(Boolean).join("+")}`);
  }
  if (fbTiles) envHeader.push("export TP_FB_TILES=2");
  if (kdf2OpMask) envHeader.push(`export KWFEX_KDF2_OP_MASK=${kdf2OpMask}`);
  if (enableKtx2Kdf2Env) {
    envHeader.push(
      ...(enableKtx2Env ? ["export KWFEX_KTX2_WIN32U=1", "export KWFEX_KTX2_LOG_STATS=1"] : []),
      ...(enableKdf2Env ? ["export KWFEX_KDF2_WIN32U=1", "export KWFEX_KDF2_LOG_STATS=1"] : []),
    );
  }

  const jobs = [
    { key: "tp1_sdl2_sprite", exe: "tp1_sdl2_sprite.exe", extraArgs: "", initMarker: "TP1_SDL2_INIT_ONLY=PASS" },
    { key: "tp2_nuklear_gdi", exe: "tp2_nuklear_gdi.exe", extraArgs: "", initMarker: "TP2_NUKLEAR_INIT_ONLY=PASS" },
  ];
  if (tp3Pe) {
    const fArg = tp3Font ? " --font Z:/mnt/app/dejavu_sans.ttf" : "";
    jobs.push({ key: "tp3_miniz_stb_gdi", exe: "tp3_miniz_stb_gdi.exe", extraArgs: fArg, initMarker: "TP3_MINIZ_STB_INIT_ONLY=PASS" });
  }
  if (tp4Pe) {
    jobs.push({ key: "tp4_nanosvg_gdi", exe: "tp4_nanosvg_gdi.exe", extraArgs: "", initMarker: "TP4_NANOSVG_INIT_ONLY=PASS" });
  }
  if (tp5Pe) {
    jobs.push({ key: "tp5_microui_gdi", exe: "tp5_microui_gdi.exe", extraArgs: "", initMarker: "TP5_MICROUI_INIT_ONLY=PASS" });
  }
  if (tp6Pe) {
    const fArg = tp3Font ? " --font Z:/mnt/app/dejavu_sans.ttf" : "";
    jobs.push({ key: "tp6_stb_truetype_gdi", exe: "tp6_stb_truetype_gdi.exe", extraArgs: fArg, initMarker: "TP6_STBTT_INIT_ONLY=PASS" });
  }

  const prefixPrep = await runCmd([
    ...envHeader,
    "if [ -d \"$HOME/.kw-wine/wow64\" ] && [ ! -e \"$WINEPREFIX\" ]; then cp -a \"$HOME/.kw-wine/wow64\" \"$WINEPREFIX\"; fi",
    "wineserver -p60 >/dev/null 2>&1 || true",
  ].join("\n"), { user: "user", timeout: 120 });
  if (prefixPrep.code !== 0) throw new Error(`prefix prep failed: ${prefixPrep.err}`);

  if (onlyKeys) {
    for (let ji = jobs.length - 1; ji >= 0; ji--) if (!onlyKeys.some((k) => jobs[ji].key.startsWith(k))) jobs.splice(ji, 1);
  }
  for (const job of jobs) {
    const ir = await runCmd([...envHeader, `wine /mnt/app/${job.exe} --init-only`].join("\n"), { user: "user", timeout: timeoutSecs });
    writeFileSync(join(outDir, `${arm}-${job.key}-init-stdout.txt`), ir.out);
    writeFileSync(join(outDir, `${arm}-${job.key}-init-stderr.txt`), ir.err);
    if (ir.code !== 0 || !ir.out.includes(job.initMarker)) {
      throw new Error(`${job.exe} --init-only failed (${arm}): code=${ir.code}\n${ir.out}\n${ir.err}`);
    }
    globalThis.__kwfexFastmemHost?.snapshotAndReset?.(`${arm}_${job.key}_init`, join(outDir, `${arm}-${job.key}-init-stats.json`));
    console.log(`TP_PE_INIT_PASS arm=${arm} workload=${job.key} ms=${ir.ms}`);

    const trialRecords = [];
    for (let t = 0; t < trials; t++) {
      const wr = await runCmd([...envHeader, `wine /mnt/app/${job.exe}${job.extraArgs}`].join("\n"), { user: "user", timeout: timeoutSecs });
      writeFileSync(join(outDir, `${arm}-${job.key}-t${t}-stdout.txt`), wr.out);
      writeFileSync(join(outDir, `${arm}-${job.key}-t${t}-stderr.txt`), wr.err);
      const line = wr.out.split(/\r?\n/).find((l) => l.startsWith("TP_PE_RESULT "));
      if (wr.code !== 0 || !line) {
        throw new Error(`${job.exe} trial ${t} failed (${arm}): code=${wr.code}\n${wr.out}\n${wr.err}`);
      }
      const payload = JSON.parse(line.slice("TP_PE_RESULT ".length));
      const tStatsPath = join(outDir, `${arm}-${job.key}-t${t}-stats.json`);
      const tCoarsePath = join(outDir, `${arm}-${job.key}-t${t}-stats.coarse.json`);
      globalThis.__kwfexFastmemHost?.snapshotAndReset?.(`${arm}_${job.key}_t${t}`, tStatsPath);
      if (t > 0 && payload.final_fb_sha256 !== trialRecords[0].payload.final_fb_sha256) {
        throw new Error(`${job.exe} non-deterministic final_fb_sha256 across trials (${arm}): t0=${trialRecords[0].payload.final_fb_sha256} t${t}=${payload.final_fb_sha256}`);
      }
      const parseKv = (re) => {
        const m = wr.err.match(re);
        if (!m) return null;
        const obj = {};
        for (const tok of m[1].trim().split(/\s+/)) {
          const eq = tok.indexOf("=");
          if (eq > 0) {
            const k = tok.slice(0, eq);
            const v = Number(tok.slice(eq + 1));
            obj[k] = Number.isFinite(v) ? v : tok.slice(eq + 1);
          }
        }
        return obj;
      };
      const autobatchCounters = parseKv(/Z2_AUTOBATCH_GUEST_COUNTERS ([^\r\n]+)/);
      const vtableCounters = parseKv(/Z2_VTABLE_M1_GUEST_COUNTERS ([^\r\n]+)/);
      const statsObj = existsSync(tStatsPath) ? JSON.parse(readFileSync(tStatsPath, "utf8")) : null;
      const coarseObj = existsSync(tCoarsePath) ? JSON.parse(readFileSync(tCoarsePath, "utf8")) : null;
      const vtStr = vtableCounters
        ? `vt(acc=${vtableCounters.accepted},fb=${vtableCounters.pre_accept_fb},x86=${vtableCounters.stock_x86},hv=${vtableCounters.hv_lines ?? "n/a"},dl=${vtableCounters.diag_lines ?? "n/a"},lfb=${vtableCounters.lfb_and ?? "n/a"}/${vtableCounters.lfb_oob ?? "n/a"}/${vtableCounters.lfb_runs ?? "n/a"}/${vtableCounters.lfb_enq ?? "n/a"},ob=${vtableCounters.ob ?? "n/a"},ab=${vtableCounters.autobatch})`
        : "vt=none";
      const abCoreKeys = new Set(["queued", "batches", "dibsection_skipped", "ineligible", "errors"]);
      const abExtra = autobatchCounters
        ? Object.entries(autobatchCounters).filter(([k]) => !abCoreKeys.has(k)).map(([k, v]) => `${k}=${v}`).join(",")
        : "";
      const abStr = autobatchCounters
        ? `ab(q=${autobatchCounters.queued},b=${autobatchCounters.batches},dibSkip=${autobatchCounters.dibsection_skipped},inel=${autobatchCounters.ineligible},err=${autobatchCounters.errors}${abExtra ? `,${abExtra}` : ""})`
        : "ab=none";
      const opStStr = coarseObj?.coarse?.opStats
        ? `${coarseObj.coarse.opStats.solid}/${coarseObj.coarse.opStats.copy}/${coarseObj.coarse.opStats.glyph_aa16}/${coarseObj.coarse.opStats.reuse_hits}/${coarseObj.coarse.opStats.other}/${coarseObj.coarse.opStats.batches}`
        : "n/a";
      const hostStr = coarseObj?.coarse
        ? `kbt1(calls=${coarseObj.coarse.calls},wasmMs=${coarseObj.coarse.wasmMs},bound=${coarseObj.coarse.inlineDtlbBoundCalls},v2=${coarseObj.coarse.inlineDtlbV2BoundCalls ?? "n/a"},asid=${coarseObj.coarse.asidSwitches ?? "n/a"},slices=${coarseObj.coarse.hostPageSliceCalls},pre=${coarseObj.coarse.dtlbPreRefillHits ?? "n/a"},post=${coarseObj.coarse.dtlbPostRefillHits ?? "n/a"},refill=${coarseObj.coarse.batchRefillCalls ?? "n/a"}/${coarseObj.coarse.batchRefillPages ?? "n/a"},pfR=${coarseObj.coarse.preflightReadCalls},pfW=${coarseObj.coarse.preflightWriteCalls},ops=${opStStr})`
        : statsObj?.inlineDtlbBoundCalls !== undefined
          ? `llvm_il(calls=${statsObj.calls},wasmMs=${statsObj.wasmMs},bound=${statsObj.inlineDtlbBoundCalls},v2=${statsObj.inlineDtlbV2BoundCalls ?? "n/a"},asid=${statsObj.asidSwitches ?? "n/a"},ilHits=${statsObj.inlineDtlbHits ?? "n/a"},slices=${statsObj.hostPageSliceCalls},pre=${statsObj.dtlbPreRefillHits},post=${statsObj.dtlbPostRefillHits},refill=${statsObj.batchRefillCalls}/${statsObj.batchRefillPages},pfR=${statsObj.preflightReadCalls},pfW=${statsObj.preflightWriteCalls})`
          : statsObj?.stats
            ? `m1(calls=${statsObj.stats.calls ?? 0},wasmMs=${statsObj.stats.wasmMs ?? 0},fast=${statsObj.stats.dtlbFastSliceHits ?? 0})`
            : "host=none";
      // Opt-in consumer smoke: raw guest-side KTX2/KDF2 consumer markers (n/a unless the env is enabled).
      const consumerLines = enableKtx2Kdf2Env
        ? wr.err.split(/\r?\n/).filter((l) => /^(KTX2|KDF2)_W32_(FIRST_HIT|STATS)\b/.test(l))
        : [];
      const ktx2Stats = consumerLines.filter((l) => l.startsWith("KTX2_W32_STATS"));
      const kdf2Stats = consumerLines.filter((l) => l.startsWith("KDF2_W32_STATS"));
      const sumKv = (lines, key) => lines.reduce((a, l) => {
        const m = l.match(new RegExp(`\\b${key}=(\\d+)`));
        return a + (m ? Number(m[1]) : 0);
      }, 0);
      const consumerStr = enableKtx2Kdf2Env
        ? ` consumer(ktx2_first_hit=${consumerLines.filter((l) => l.startsWith("KTX2_W32_FIRST_HIT")).length},ktx2_calls=${sumKv(ktx2Stats, "calls")},ktx2_ggo=${sumKv(ktx2Stats, "ggo")},ktx2_fallbacks=${sumKv(ktx2Stats, "fallbacks")},kdf2_first_hit=${consumerLines.filter((l) => l.startsWith("KDF2_W32_FIRST_HIT")).length},kdf2_calls=${sumKv(kdf2Stats, "calls")},kdf2_submitted=${sumKv(kdf2Stats, "submitted")},kdf2_fallbacks=${sumKv(kdf2Stats, "fallbacks")},kdf2_bypassed=${sumKv(kdf2Stats, "bypassed")})`
        : "";
      const tilesLine = fbTiles ? wr.err.split(/\r?\n/).find((l) => l.startsWith("TP_FB_TILES ")) : null;
      const fbTilesHex = tilesLine ? tilesLine.trim().split(" ").pop() : null;
      trialRecords.push({ t, wall_ms: wr.ms, payload, autobatchCounters, vtableCounters, statsPath: tStatsPath, coarsePath: tCoarsePath, stderrTail: wr.err.slice(-500), consumerLines, fbTilesHex });
      console.log(`TP_PE_RUN_PASS arm=${arm} workload=${job.key} trial=${t + 1}/${trials} wall_ms=${wr.ms} qpc_ms=${payload.total_workload_ms} fps=${payload.fps} sha=${payload.final_fb_sha256.slice(0, 12)} ${vtStr} ${abStr} ${hostStr}${consumerStr}`);
    }

    const sorted = [...trialRecords].sort((a, b) => Number(a.payload.total_workload_ms) - Number(b.payload.total_workload_ms));
    const med = sorted[Math.floor(sorted.length / 2)];
    const statsPath = join(outDir, `${arm}-${job.key}-stats.json`);
    const coarsePath = join(outDir, `${arm}-${job.key}-stats.coarse.json`);
    if (existsSync(med.statsPath)) copyFileSync(med.statsPath, statsPath);
    if (existsSync(med.coarsePath)) copyFileSync(med.coarsePath, coarsePath);
    const msList = sorted.map((r) => Number(r.payload.total_workload_ms));
    const fpsList = sorted.map((r) => Number(r.payload.fps)).sort((a, b) => a - b);
    rawTiming.workloads[job.key] = {
      startup_init_ms: ir.ms,
      process_wall_ms: med.wall_ms,
      guest_result: med.payload,
      has_thunk_stats: Boolean(globalThis.__kwfexFastmemHost),
      autobatch_counters: med.autobatchCounters,
      vtable_counters: med.vtableCounters,
      guest_stderr_tail: med.stderrTail,
      consumer_markers: enableKtx2Kdf2Env ? med.consumerLines : null,
      fb_tiles16: med.fbTilesHex ?? null,
      trial_summary: {
        count: trialRecords.length,
        median_ms: msList[Math.floor(msList.length / 2)],
        min_ms: msList[0],
        max_ms: msList[msList.length - 1],
        median_fps: fpsList[Math.floor(fpsList.length / 2)],
      },
      trials: trialRecords.map((r) => ({
        trial: r.t,
        process_wall_ms: r.wall_ms,
        total_workload_ms: Number(r.payload.total_workload_ms),
        fps: Number(r.payload.fps),
        p50_frame_ms: Number(r.payload.p50_frame_ms),
        p95_frame_ms: Number(r.payload.p95_frame_ms),
        final_fb_sha256: r.payload.final_fb_sha256,
      })),
    };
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
    throw new Error(`third-party-pe VM did not halt cleanly (${arm}): ${JSON.stringify(exitTuple)}`);
  }
  console.log(`TP_PE_VM_CLOSE=PASS arm=${arm} code=0 kind=halt reason=halt`);
}
