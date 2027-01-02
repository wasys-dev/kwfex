#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Live ABI 10 Linux + Wine 11.0 runner for real-app & 2D game whole-system
 * profiling (Workload A: desktop_doc_app.exe, Workload B: game2d_loop_app.exe).
 * Supports baseline `stock_x86` and future thunked arms (`--overlay-win32u`,
 * `--provider-so`) while verifying clean VM halt tuples.
 */
import { spawnSync } from "node:child_process";
import { mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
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
const overlayWin32u = opt("--overlay-win32u") ? resolve(opt("--overlay-win32u")) : null;
const providerSo = opt("--provider-so") ? resolve(opt("--provider-so")) : null;
const coarsePipelineWasm = opt("--coarse-pipeline-wasm") ? resolve(opt("--coarse-pipeline-wasm")) : null;
const coarsePipelineKind = opt("--coarse-pipeline-kind", null); // "ktx1" | "kad1" | "kbt1" | combos (PR #121 slot)
const coarseBatch = args.includes("--coarse-batch");
const coarseDecode = args.includes("--coarse-decode");
const coarseText = args.includes("--coarse-text");
const coarseZlib = args.includes("--coarse-zlib");
const fontPath = opt("--font-path", null);
let ktx1Wasm = opt("--ktx1-wasm") ? resolve(opt("--ktx1-wasm")) : null;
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
const hasCoarseHost = Boolean(ktx1Wasm || kad1Wasm || kbt1Wasm);
if (hasCoarseHost) {
  const { createCoarseAbi10Host } = await import("./coarse_abi10_host.mjs");
  globalThis.__kwfexFastmemHost = createCoarseAbi10Host({
    ktx1Path: ktx1Wasm,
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
  coarse_pipeline: hasCoarseHost
    ? {
        status: "attached",
        kind: coarsePipelineKind ?? [ktx1Wasm && "ktx1", kad1Wasm && "kad1", kbt1Wasm && "kbt1"].filter(Boolean).join("+"),
        ktx1Wasm: ktx1Wasm ?? null,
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
    const wr = await runCmd([
      ...envHeader,
      `wine /mnt/app/${job.exe}${runArgStr}`,
    ].join("\n"), { user: "user", timeout: timeoutSecs });
    writeFileSync(join(outDir, `${arm}-${job.key}-stdout.txt`), wr.out);
    writeFileSync(join(outDir, `${arm}-${job.key}-stderr.txt`), wr.err);
    const line = wr.out.split(/\r?\n/).find((l) => l.startsWith(job.resPrefix));
    if (wr.code !== 0 || !line) {
      throw new Error(`${job.exe} failed (${arm}): code=${wr.code}\n${wr.out}\n${wr.err}`);
    }
    const payload = JSON.parse(line.slice(job.resPrefix.length));
    const statsPath = join(outDir, `${arm}-${job.key}-stats.json`);
    globalThis.__kwfexFastmemHost?.snapshotAndReset?.(`${arm}_${job.key}_run`, statsPath);
    rawTiming.workloads[job.key] = {
      startup_init_ms: ir.ms,
      process_wall_ms: wr.ms,
      guest_result: payload,
      has_thunk_stats: Boolean(globalThis.__kwfexFastmemHost),
      guest_stderr_tail: wr.err.slice(-1000),
    };
    console.log(`REAL_APP_RUN_PASS arm=${arm} workload=${job.key} init_ms=${ir.ms} proc_wall_ms=${wr.ms} workload_qpc_ms=${payload.total_workload_ms}`);
  }

  if (kbt1CowProbe) {
    const cr = await runCmd("cp /mnt/app/kbt1_mem1_cow_probe /tmp/real-app/kbt1_mem1_cow_probe && chmod +x /tmp/real-app/kbt1_mem1_cow_probe && /tmp/real-app/kbt1_mem1_cow_probe", { user: "user", timeout: 60 });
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
