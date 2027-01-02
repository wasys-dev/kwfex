#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Live ABI 10 Linux + GE-Proton11-20 (`proton-x86_64`) multi-subsystem runner.
 * Strictly isolated from Wine 11.0 (`wow64`): mounts the pre-built
 * GE-Proton11-20 writable data overlay (`proton-x64-data.img`), bind-mounts
 * overlay `win32u.so` onto `/opt/wine/proton-x86_64/files/lib/wine/x86_64-unix/win32u.so`,
 * sources `/usr/local/bin/kw-wine-env proton-x86_64`, runs all 4 self-authored
 * synthetic Win32 PEs (x N trials each), runs the 3 live Linux fork() COW /
 * PROT_READ probes, and verifies clean VM halt (`code=0 kind=halt reason=halt`).
 */
import { spawnSync } from "node:child_process";
import { copyFileSync, existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";

const WINE_RUNTIME = "GE-Proton11-20";
const PROTON_FLAVOUR = "proton-x86_64";
const PROTON_WINE_BIN = "/opt/wine/proton-x86_64/files/bin/wine";
const PROTON_UNIX_DIR = "/opt/wine/proton-x86_64/files/lib/wine/x86_64-unix";
const PROTON_WIN32U_PATH = `${PROTON_UNIX_DIR}/win32u.so`;
const PROTON_NTDLL_PATH = `${PROTON_UNIX_DIR}/ntdll.so`;
const PROTON_DEFAULT_PREFIX_REL = ".kw-wine/proton-x86_64";

const args = process.argv.slice(2);
const opt = (n, d = null) => {
  const i = args.indexOf(n);
  return i >= 0 ? args[i + 1] : d;
};

const arm = opt("--arm", "proton_stock_x86");
const kernelPath = resolve(opt("--kernel"));
const bundleDir = resolve(opt("--bundle"));
const protonDataImg = resolve(opt("--proton-data-img"));
const upstreamDir = resolve(opt("--upstream"));
const workDir = resolve(opt("--work"));
const outDir = resolve(opt("--out"));
const docPe = resolve(opt("--doc-pe"));
const gamePe = resolve(opt("--game-pe"));
const assetPe = opt("--asset-pe") ? resolve(opt("--asset-pe")) : null;
const tp1Pe = opt("--tp1-pe") ? resolve(opt("--tp1-pe")) : null;
const tp2Pe = opt("--tp2-pe") ? resolve(opt("--tp2-pe")) : null;
const tp3Pe = opt("--tp3-pe") ? resolve(opt("--tp3-pe")) : null;
const tp4Pe = opt("--tp4-pe") ? resolve(opt("--tp4-pe")) : null;
const tp5Pe = opt("--tp5-pe") ? resolve(opt("--tp5-pe")) : null;
const tp6Pe = opt("--tp6-pe") ? resolve(opt("--tp6-pe")) : null;
const kbt1CowProbe = opt("--kbt1-cow-probe") ? resolve(opt("--kbt1-cow-probe")) : null;
const kad1CowProbe = opt("--kad1-cow-probe") ? resolve(opt("--kad1-cow-probe")) : null;
const ktx1LiveProbe = opt("--ktx1-live-probe") ? resolve(opt("--ktx1-live-probe")) : null;
const ktx2LiveProbe = opt("--ktx2-live-probe") ? resolve(opt("--ktx2-live-probe")) : null;
const kdf2LiveProbe = opt("--kdf2-live-probe") ? resolve(opt("--kdf2-live-probe")) : null;
const ddbProbe = opt("--ddb-probe") ? resolve(opt("--ddb-probe")) : null;
const probeFont = opt("--probe-font") ? resolve(opt("--probe-font")) : null;
const probeFontBold = opt("--probe-font-bold") ? resolve(opt("--probe-font-bold")) : null;
const trials = Math.max(1, Number(opt("--trials", "1")) | 0);
const overlayWin32u = opt("--overlay-win32u") ? resolve(opt("--overlay-win32u")) : null;
const providerSo = opt("--provider-so") ? resolve(opt("--provider-so")) : null;
const autobatchModeOpt = opt("--autobatch-mode", null);
const autobatch = args.includes("--autobatch") || autobatchModeOpt !== null;
const autobatchMode = autobatch ? (autobatchModeOpt ?? "ddb") : null;
if (autobatchMode !== null && autobatchMode !== "ddb" && autobatchMode !== "dibsection") {
  throw new Error(`invalid --autobatch-mode: ${autobatchMode} (expected ddb | dibsection)`);
}
const coarseBatch = args.includes("--coarse-batch");
const coarseDecode = args.includes("--coarse-decode");
const coarseText = args.includes("--coarse-text");
const coarseZlib = args.includes("--coarse-zlib");
const consumerHooksOn = args.includes("--consumer-hooks-on");
const fontPath = opt("--font-path", null);
const ktx1Wasm = opt("--ktx1-wasm") ? resolve(opt("--ktx1-wasm")) : null;
const ktx2Wasm = opt("--ktx2-wasm") ? resolve(opt("--ktx2-wasm")) : null;
const kdf2Wasm = opt("--kdf2-wasm") ? resolve(opt("--kdf2-wasm")) : null;
const kad1Wasm = opt("--kad1-wasm") ? resolve(opt("--kad1-wasm")) : null;
const kbt1Wasm = opt("--kbt1-wasm") ? resolve(opt("--kbt1-wasm")) : null;
const timeoutSecs = Number(opt("--timeout", "360"));

if (coarseBatch && !kbt1Wasm) {
  throw new Error("--coarse-batch requires --kbt1-wasm");
}
if (coarseDecode && !kad1Wasm) {
  throw new Error("--coarse-decode requires --kad1-wasm");
}
if (coarseText && !ktx1Wasm) {
  throw new Error("--coarse-text requires --ktx1-wasm");
}
if (coarseZlib && !kad1Wasm) {
  throw new Error("--coarse-zlib requires --kad1-wasm");
}

if (!existsSync(protonDataImg)) {
  throw new Error(`missing GE-Proton11-20 writable data image: ${protonDataImg}`);
}

const hasCoarseHost = Boolean(ktx1Wasm || kad1Wasm || kbt1Wasm || ktx2Wasm || kdf2Wasm);
if (hasCoarseHost) {
  if (kbt1Wasm || ktx2Wasm || kdf2Wasm) {
    const { createProtonCoarseHost } = await import("./proton_ktx2_kdf2_host.mjs");
    globalThis.__kwfexFastmemHost = createProtonCoarseHost({
      ktx1Path: ktx1Wasm,
      kad1Path: kad1Wasm,
      kbt1Path: kbt1Wasm,
      ktx2Path: ktx2Wasm,
      kdf2Path: kdf2Wasm,
      fallbackHost: globalThis.__kwfexFastmemHost ?? null,
    });
  } else {
    const { createCoarseAbi10Host } = await import("../real-app-profile/coarse_abi10_host.mjs");
    globalThis.__kwfexFastmemHost = createCoarseAbi10Host({
      ktx1Path: ktx1Wasm,
      kad1Path: kad1Wasm,
      kbt1Path: kbt1Wasm,
      fallbackHost: globalThis.__kwfexFastmemHost ?? null,
    });
  }
}

mkdirSync(outDir, { recursive: true });
mkdirSync(workDir, { recursive: true });

const bundleMod = new WebAssembly.Module(readFileSync(join(bundleDir, "components/unkernel.wasm")));
const initrd = new Uint8Array(WebAssembly.Module.customSections(bundleMod, "unkernel.initrd")[0]);
const cmdlineSections = WebAssembly.Module.customSections(bundleMod, "unkernel.cmdline");
const cmdline = cmdlineSections.length
  ? new TextDecoder().decode(new Uint8Array(cmdlineSections[0])).trim()
  : "console=hvc0 rdinit=/init";

const modeData = join(workDir, `proton-x64-data-${arm}.img`);
rmSync(modeData, { force: true });
if (spawnSync("cp", ["--reflink=auto", "--sparse=always", protonDataImg, modeData], { stdio: "inherit" }).status !== 0) {
  throw new Error(`failed to sparse-copy ${protonDataImg}`);
}

const mountDir = join(workDir, `guest-assets-proton11-${arm}`);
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
if (tp1Pe) cpAsset(tp1Pe, "tp1_sdl2_sprite.exe");
if (tp2Pe) cpAsset(tp2Pe, "tp2_nuklear_gdi.exe");
if (tp3Pe) cpAsset(tp3Pe, "tp3_miniz_stb_gdi.exe");
if (tp4Pe) cpAsset(tp4Pe, "tp4_nanosvg_gdi.exe");
if (tp5Pe) cpAsset(tp5Pe, "tp5_microui_gdi.exe");
if (tp6Pe) cpAsset(tp6Pe, "tp6_stb_truetype_gdi.exe");
if (kbt1CowProbe) cpAsset(kbt1CowProbe, "kbt1_mem1_cow_probe");
if (kad1CowProbe) cpAsset(kad1CowProbe, "kad1_mem1_cow_probe");
if (ktx1LiveProbe) cpAsset(ktx1LiveProbe, "ktx1_live_probe");
if (ktx2LiveProbe) cpAsset(ktx2LiveProbe, "ktx2_live_probe");
if (kdf2LiveProbe) cpAsset(kdf2LiveProbe, "kdf2_live_probe");
if (ddbProbe) cpAsset(ddbProbe, "ddb_dibsection_probe.exe");
if (probeFont) cpAsset(probeFont, "probe_font.ttf");
if (probeFontBold) cpAsset(probeFontBold, "probe_font_bold.ttf");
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
  log: (m) => console.error(`[vm:proton11:${arm}] ${m}`),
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

const activeKind = [ktx1Wasm && "ktx1", kad1Wasm && "kad1", kbt1Wasm && "kbt1"].filter(Boolean).join("+");

const rawTiming = {
  schema: "kwfex.proton11_multisub_profile.arm_raw.v1",
  wineRuntime: WINE_RUNTIME,
  protonFlavour: PROTON_FLAVOUR,
  peProvenance: "self_authored_synthetic_pe",
  workloadOrigin: "self-authored synthetic Win32 PEs",
  arm,
  liveLinuxIntegration: true,
  autobatch,
  autobatch_mode: autobatchMode,
  overlay_win32u: Boolean(overlayWin32u),
  provider_so: Boolean(providerSo),
  coarse_pipeline: hasCoarseHost
    ? {
        status: "attached",
        kind: activeKind,
        ktx1Wasm: ktx1Wasm ?? null,
        kad1Wasm: kad1Wasm ?? null,
        kbt1Wasm: kbt1Wasm ?? null,
        coarseBatch,
        coarseDecode,
        coarseText,
        coarseZlib,
        fontPath: fontPath ?? null,
      }
    : { status: "none" },
  elf_identity: null,
  workloads: {},
};

try {
  // Mount /opt/wine if needed, verify GE-Proton11-20 x86-64 ELF identity via `od`
  // (guest lacks `file`/`readelf`), and bind-mount overlay win32u.so strictly
  // onto proton-x86_64 (never wow64!).
  const prep = await runCmd([
    "set -euo pipefail",
    `if [ ! -e ${PROTON_WINE_BIN} ]; then`,
    "  d=$(blkid -L kwwine 2>/dev/null || true)",
    "  [ -n \"$d\" ] && mount -o ro \"$d\" /opt/wine || true",
    "fi",
    `test -x ${PROTON_WINE_BIN}`,
    "test -f /usr/local/bin/kw-wine-env",
    "elf_mach() { od -An -tu2 -j18 -N2 \"$1\" | tr -d ' \\n'; }",
    `NTDLL_MACH=$(elf_mach ${PROTON_NTDLL_PATH})`,
    `WIN32U_ORIG_MACH=$(elf_mach ${PROTON_WIN32U_PATH})`,
    "echo \"PROTON_NTDLL_E_MACHINE=$NTDLL_MACH\"",
    "echo \"PROTON_WIN32U_ORIG_E_MACHINE=$WIN32U_ORIG_MACH\"",
    "test \"$NTDLL_MACH\" = \"62\"",
    "test \"$WIN32U_ORIG_MACH\" = \"62\"",
    "mkdir -p /tmp/proton-profile",
    "if [ -f /mnt/app/win32u_provider.so ]; then",
    "  cp /mnt/app/win32u_provider.so /tmp/proton-profile/provider.so && chmod +x /tmp/proton-profile/provider.so",
    "  echo \"PROVIDER_E_MACHINE=$(elf_mach /tmp/proton-profile/provider.so)\"",
    "  test \"$(elf_mach /tmp/proton-profile/provider.so)\" = \"62\"",
    "fi",
    "if [ -f /mnt/app/win32u_overlay.so ]; then",
    "  cp /mnt/app/win32u_overlay.so /tmp/proton-profile/win32u.so && chmod +x /tmp/proton-profile/win32u.so",
    "  echo \"WIN32U_OVERLAY_E_MACHINE=$(elf_mach /tmp/proton-profile/win32u.so)\"",
    "  test \"$(elf_mach /tmp/proton-profile/win32u.so)\" = \"62\"",
    `  mount --bind /tmp/proton-profile/win32u.so ${PROTON_WIN32U_PATH}`,
    "  echo \"WIN32U_BIND_MOUNTED=1\"",
    "fi",
    "echo PROTON11_PREP_OK",
  ].join("\n"), { user: "root", timeout: 90 });
  if (prep.code !== 0 || !prep.out.includes("PROTON11_PREP_OK")) {
    throw new Error(`GE-Proton11-20 prep failed for ${arm}: code=${prep.code}\n${prep.out}\n${prep.err}`);
  }
  const elfKv = {};
  for (const line of prep.out.split(/\r?\n/)) {
    const m = /^([A-Z0-9_]+)=(.*)$/.exec(line);
    if (m) elfKv[m[1]] = m[2];
  }
  rawTiming.elf_identity = {
    ntdllEMachine: Number(elfKv.PROTON_NTDLL_E_MACHINE ?? 0),
    win32uOrigEMachine: Number(elfKv.PROTON_WIN32U_ORIG_E_MACHINE ?? 0),
    win32uOverlayEMachine: elfKv.WIN32U_OVERLAY_E_MACHINE ? Number(elfKv.WIN32U_OVERLAY_E_MACHINE) : null,
    providerEMachine: elfKv.PROVIDER_E_MACHINE ? Number(elfKv.PROVIDER_E_MACHINE) : null,
    win32uBindMounted: elfKv.WIN32U_BIND_MOUNTED === "1",
    targetWin32uPath: PROTON_WIN32U_PATH,
    targetWineBin: PROTON_WINE_BIN,
  };

  // Source GE-Proton11-20 environment (kw-wine-env expects nounset off).
  // Isolate mutable WINEPREFIX in /tmp so the pre-initialized overlay prefix stays pristine.
  const envHeader = [
    "set -euo pipefail",
    "set +u",
    `. /usr/local/bin/kw-wine-env ${PROTON_FLAVOUR}`,
    "set -u",
    "export WINEPREFIX=/tmp/proton11-wineprefix",
    "export WINEARCH=win64",
    "export WINEDEBUG=-all",
    "export WINEDLLOVERRIDES=mscoree,mshtml,winemenubuilder.exe=d",
  ];
  if (overlayWin32u && providerSo) {
    envHeader.push(
      "export KWFEX_WINE_DIB_VTABLE_THUNK=1",
      "export KWFEX_WINE_DIB_BLEND_PROVIDER=/tmp/proton-profile/provider.so",
    );
    if (autobatch) {
      envHeader.push(`export KWFEX_WINE_AUTOBATCH=${autobatchMode}`);
    }
  }
  if (hasCoarseHost) {
    envHeader.push(`export KWFEX_COARSE_PIPELINE_KIND=${activeKind}`);
  }
  if (consumerHooksOn) {
    envHeader.push(
      "export KWFEX_KTX2_WIN32U=1",
      "export KWFEX_KTX2_LOG_STATS=1",
      "export KWFEX_KDF2_WIN32U=1",
      "export KWFEX_KDF2_LOG_STATS=1",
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
    jobs.push({ key: "asset_pack_app", exe: "asset_pack_app.exe", extraArgs: coarseDecode ? ["--coarse-decode"] : [], initMarker: "REAL_APP_ASSET_INIT_ONLY=PASS", resPrefix: "REAL_APP_ASSET_RESULT ", peProvenance: "self_authored_synthetic_pe" });
  }
  if (tp1Pe) {
    jobs.push({ key: "tp1_sdl2_sprite", exe: "tp1_sdl2_sprite.exe", extraArgs: [], initMarker: "TP1_SDL2_INIT_ONLY=PASS", resPrefix: "TP_PE_RESULT ", peProvenance: "third_party_upstream_pe" });
  }
  if (tp2Pe) {
    jobs.push({ key: "tp2_nuklear_gdi", exe: "tp2_nuklear_gdi.exe", extraArgs: [], initMarker: "TP2_NUKLEAR_INIT_ONLY=PASS", resPrefix: "TP_PE_RESULT ", peProvenance: "third_party_upstream_pe" });
  }
  if (tp3Pe) {
    jobs.push({ key: "tp3_miniz_stb_gdi", exe: "tp3_miniz_stb_gdi.exe", extraArgs: probeFont ? ["--font", "Z:/mnt/app/probe_font.ttf"] : [], initMarker: "TP3_MINIZ_STB_INIT_ONLY=PASS", resPrefix: "TP_PE_RESULT ", peProvenance: "third_party_upstream_pe" });
  }
  if (tp4Pe) {
    jobs.push({ key: "tp4_nanosvg_gdi", exe: "tp4_nanosvg_gdi.exe", extraArgs: [], initMarker: "TP4_NANOSVG_INIT_ONLY=PASS", resPrefix: "TP_PE_RESULT ", peProvenance: "third_party_upstream_pe" });
  }
  if (tp5Pe) {
    jobs.push({ key: "tp5_microui_gdi", exe: "tp5_microui_gdi.exe", extraArgs: [], initMarker: "TP5_MICROUI_INIT_ONLY=PASS", resPrefix: "TP_PE_RESULT ", peProvenance: "third_party_upstream_pe" });
  }
  if (tp6Pe) {
    jobs.push({ key: "tp6_stb_truetype_gdi", exe: "tp6_stb_truetype_gdi.exe", extraArgs: probeFont ? ["--font", "Z:/mnt/app/probe_font.ttf"] : [], initMarker: "TP6_STBTT_INIT_ONLY=PASS", resPrefix: "TP_PE_RESULT ", peProvenance: "third_party_upstream_pe" });
  }

  const prefixPrep = await runCmd([
    ...envHeader,
    `test -d "$HOME/${PROTON_DEFAULT_PREFIX_REL}/drive_c"`,
    `if [ ! -e "$WINEPREFIX" ]; then cp -a "$HOME/${PROTON_DEFAULT_PREFIX_REL}" "$WINEPREFIX"; fi`,
    "echo \"PROTON_WINE_BIN=$(command -v wine)\"",
    "echo \"PROTON_WINEPREFIX=$WINEPREFIX\"",
    "wineserver -p60 >/dev/null 2>&1 || true",
    "echo PROTON11_PREFIX_READY",
  ].join("\n"), { user: "user", timeout: 180 });
  if (prefixPrep.code !== 0 || !prefixPrep.out.includes("PROTON11_PREFIX_READY")) {
    throw new Error(`GE-Proton11-20 prefix prep failed (${arm}): code=${prefixPrep.code}\n${prefixPrep.out}\n${prefixPrep.err}`);
  }
  const wineResolvedLine = prefixPrep.out.split(/\r?\n/).find((l) => l.startsWith("PROTON_WINE_BIN="));
  if (!wineResolvedLine || !wineResolvedLine.includes("proton-x86_64")) {
    throw new Error(`unexpected wine binary resolved (expected proton-x86_64): ${wineResolvedLine ?? "missing"}`);
  }
  rawTiming.resolved_wine_bin = wineResolvedLine.slice("PROTON_WINE_BIN=".length);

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
    console.log(`PROTON11_INIT_PASS arm=${arm} workload=${job.key} ms=${ir.ms}`);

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
      const tExtraPath = join(outDir, `${arm}-${job.key}-t${t}-stats.ktx2_kdf2.json`);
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
      trialRecords.push({ t, wall_ms: wr.ms, payload, stderr_tail: wr.err.slice(-1000), autobatchCounters, statsPath: tStatsPath, coarsePath: tCoarsePath, extraPath: tExtraPath });
      console.log(`PROTON11_RUN_PASS arm=${arm} workload=${job.key} trial=${t + 1}/${trials} init_ms=${ir.ms} proc_wall_ms=${wr.ms} workload_qpc_ms=${payload.total_workload_ms}`);
    }
    const sorted = [...trialRecords].sort((a, b) => Number(a.payload.total_workload_ms) - Number(b.payload.total_workload_ms));
    const med = sorted[Math.floor(sorted.length / 2)];
    const statsPath = join(outDir, `${arm}-${job.key}-stats.json`);
    const coarsePath = join(outDir, `${arm}-${job.key}-stats.coarse.json`);
    const extraPath = join(outDir, `${arm}-${job.key}-stats.ktx2_kdf2.json`);
    if (existsSync(med.statsPath)) copyFileSync(med.statsPath, statsPath);
    if (existsSync(med.coarsePath)) copyFileSync(med.coarsePath, coarsePath);
    if (existsSync(med.extraPath)) copyFileSync(med.extraPath, extraPath);
    const msList = sorted.map((r) => Number(r.payload.total_workload_ms));
    const fpsList = sorted.filter((r) => r.payload.fps !== undefined).map((r) => Number(r.payload.fps)).sort((a, b) => a - b);
    const p50List = sorted.filter((r) => r.payload.p50_frame_ms !== undefined).map((r) => Number(r.payload.p50_frame_ms)).sort((a, b) => a - b);
    const p95List = sorted.filter((r) => r.payload.p95_frame_ms !== undefined).map((r) => Number(r.payload.p95_frame_ms)).sort((a, b) => a - b);
    const minMs = msList[0];
    const maxMs = msList[msList.length - 1];
    const medMs = msList[Math.floor(msList.length / 2)];
    rawTiming.workloads[job.key] = {
      peProvenance: job.peProvenance ?? "self_authored_synthetic_pe",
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
    if (cr.code !== 0 || !cpayload.ok || cpayload.ro_mutated_bytes !== 0 || !cpayload.parent_untouched) {
      throw new Error(`kbt1_mem1_cow_probe failed (${arm}): code=${cr.code} ${JSON.stringify(cpayload)} stderr=${JSON.stringify(cr.err.trim())}`);
    }
    console.log(`KBT1_MEM1_COW_PROBE_PASS arm=${arm} minflt_delta=${cpayload.minflt_delta} ro_mode=${cpayload.ro_mode} ro_mutated_bytes=${cpayload.ro_mutated_bytes}`);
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
    if (dr.code !== 0 || !dpayload.ok || dpayload.ro_mutated_bytes !== 0 || !dpayload.parent_untouched) {
      throw new Error(`kad1_mem1_cow_probe failed (${arm}): code=${dr.code} ${JSON.stringify(dpayload)}`);
    }
    console.log(`KAD1_MEM1_COW_PROBE_PASS arm=${arm} kad1_rc=${dpayload.kad1_rc} kaz1_rc=${dpayload.kaz1_rc} minflt_delta=${dpayload.minflt_delta} ro=${dpayload.kad1_ro_mode}/${dpayload.kaz1_ro_mode} ro_mutated_bytes=${dpayload.ro_mutated_bytes}`);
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
    if (kr.code !== 0 || !kpayload.ok || kpayload.ro_mutated_bytes !== 0 || !kpayload.parent_untouched) {
      throw new Error(`ktx1_live_probe failed (${arm}): code=${kr.code} ${JSON.stringify(kpayload)}`);
    }
    console.log(`KTX1_LIVE_PROBE_PASS arm=${arm} gray=${kpayload.gray_glyphs} lcd=${kpayload.lcd_glyphs} ktb1_runs=${kpayload.ktb1_runs} minflt_delta=${kpayload.minflt_delta} ro_mode=${kpayload.ro_mode} ro_mutated_bytes=${kpayload.ro_mutated_bytes}`);
  }

  if (ktx2LiveProbe && ktx2Wasm) {
    const k2args = `${probeFont ? " /mnt/app/probe_font.ttf" : ""}${probeFontBold ? " /mnt/app/probe_font_bold.ttf" : ""}`;
    const k2r = await runCmd(`cp -f /mnt/app/ktx2_live_probe /tmp/ktx2_live_probe && chmod +x /tmp/ktx2_live_probe && /tmp/ktx2_live_probe${k2args}`, { user: "user", timeout: 120 });
    writeFileSync(join(outDir, `${arm}-ktx2-probe-stdout.txt`), k2r.out);
    writeFileSync(join(outDir, `${arm}-ktx2-probe-stderr.txt`), k2r.err);
    const k2line = k2r.out.split(/\r?\n/).find((l) => l.startsWith("KTX2_LIVE_PROBE_RESULT "));
    if (!k2line) {
      throw new Error(`ktx2_live_probe missing result marker (${arm}): code=${k2r.code}\n${k2r.out}\n${k2r.err}`);
    }
    const k2payload = JSON.parse(k2line.slice("KTX2_LIVE_PROBE_RESULT ".length));
    writeFileSync(join(outDir, `${arm}-ktx2-probe.json`), `${JSON.stringify(k2payload, null, 2)}\n`);
    globalThis.__kwfexFastmemHost?.snapshotAndReset?.(`${arm}_ktx2_probe`, join(outDir, `${arm}-ktx2-probe-stats.json`));
    if (
      k2r.code !== 0 || !k2payload.ok ||
      k2payload.ro_mutated_bytes !== 0 || !k2payload.parent_untouched ||
      (k2payload.batch_ro_mutated_bytes ?? 0) !== 0 ||
      (k2payload.measure_ro_mutated_bytes ?? 0) !== 0
    ) {
      throw new Error(`ktx2_live_probe failed (${arm}): code=${k2r.code} ${JSON.stringify(k2payload)}`);
    }
    console.log(`KTX2_LIVE_PROBE_PASS arm=${arm} glyphs=${k2payload.glyph_count} drawn=${k2payload.glyphs_drawn} dual=${k2payload.dual_face_loaded} m16=${k2payload.measure_op16_ok} m17=${k2payload.mbatch_op17_ok} m18=${k2payload.metrics_op18_ok} ro_mutated_bytes=${k2payload.ro_mutated_bytes}`);
  }

  if (kdf2LiveProbe && kdf2Wasm) {
    const f2r = await runCmd("cp -f /mnt/app/kdf2_live_probe /tmp/kdf2_live_probe && chmod +x /tmp/kdf2_live_probe && /tmp/kdf2_live_probe", { user: "user", timeout: 90 });
    writeFileSync(join(outDir, `${arm}-kdf2-probe-stdout.txt`), f2r.out);
    writeFileSync(join(outDir, `${arm}-kdf2-probe-stderr.txt`), f2r.err);
    const f2line = f2r.out.split(/\r?\n/).find((l) => l.startsWith("KDF2_LIVE_PROBE_RESULT "));
    if (!f2line) {
      throw new Error(`kdf2_live_probe missing result marker (${arm}): code=${f2r.code}\n${f2r.out}\n${f2r.err}`);
    }
    const f2payload = JSON.parse(f2line.slice("KDF2_LIVE_PROBE_RESULT ".length));
    writeFileSync(join(outDir, `${arm}-kdf2-probe.json`), `${JSON.stringify(f2payload, null, 2)}\n`);
    globalThis.__kwfexFastmemHost?.snapshotAndReset?.(`${arm}_kdf2_probe`, join(outDir, `${arm}-kdf2-probe-stats.json`));
    if (f2r.code !== 0 || !f2payload.ok || f2payload.ro_mutated_bytes !== 0 || !f2payload.parent_untouched || f2payload.trap_hits !== 0) {
      throw new Error(`kdf2_live_probe failed (${arm}): code=${f2r.code} ${JSON.stringify(f2payload)}`);
    }
    console.log(`KDF2_LIVE_PROBE_PASS arm=${arm} cmds=${f2payload.cmds_completed} kpf1=${f2payload.in_module_kpf1_calls} traps=${f2payload.trap_hits} ro_mode=${f2payload.ro_mode} ro_mutated_bytes=${f2payload.ro_mutated_bytes}`);
  }

  if (ddbProbe && overlayWin32u && providerSo) {
    const parseAbCounters = (stderr) => {
      const m = stderr.match(/Z2_AUTOBATCH_GUEST_COUNTERS ([^\r\n]+)/);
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
    const ddbResults = {};
    for (const mode of ["ddb", "dibsection"]) {
      const dr = await runCmd([
        ...envHeader,
        `export KWFEX_WINE_AUTOBATCH=${mode}`,
        "wine /mnt/app/ddb_dibsection_probe.exe",
      ].join("\n"), { user: "user", timeout: 120 });
      writeFileSync(join(outDir, `${arm}-ddb-probe-${mode}-stdout.txt`), dr.out);
      writeFileSync(join(outDir, `${arm}-ddb-probe-${mode}-stderr.txt`), dr.err);
      const line = dr.out.split(/\r?\n/).find((l) => l.startsWith("DDB_DIBSECTION_PROBE_RESULT "));
      if (dr.code !== 0 || !line) {
        throw new Error(`ddb_dibsection_probe.exe (${mode}) failed (${arm}): code=${dr.code}\n${dr.out}\n${dr.err}`);
      }
      const payload = JSON.parse(line.slice("DDB_DIBSECTION_PROBE_RESULT ".length));
      const counters = parseAbCounters(dr.err);
      globalThis.__kwfexFastmemHost?.snapshotAndReset?.(`${arm}_ddb_probe_${mode}`, join(outDir, `${arm}-ddb-probe-${mode}-stats.json`));
      if (!payload.ok || !counters) {
        throw new Error(`ddb_dibsection_probe (${mode}) invalid result: payload=${JSON.stringify(payload)} counters=${JSON.stringify(counters)}`);
      }
      if (Number(counters.errors ?? 0) !== 0) {
        throw new Error(`ddb_dibsection_probe (${mode}) non-zero errors: ${JSON.stringify(counters)}`);
      }
      if (mode === "ddb" && Number(counters.dibsection_skipped ?? 0) < 1) {
        throw new Error(`ddb_dibsection_probe (ddb) expected dibsection_skipped >= 1, got ${JSON.stringify(counters)}`);
      }
      if (mode === "dibsection" && (Number(counters.dibsection_skipped ?? 0) !== 0 || Number(counters.queued ?? 0) < 2)) {
        throw new Error(`ddb_dibsection_probe (dibsection) expected dibsection_skipped == 0 && queued >= 2, got ${JSON.stringify(counters)}`);
      }
      ddbResults[mode] = { payload, counters };
      console.log(`PROTON11_DDB_PROBE_PASS arm=${arm} mode=${mode} queued=${counters.queued ?? 0} dibsection_skipped=${counters.dibsection_skipped ?? 0} ddb_px=${payload.ddb_px} dib_px=${payload.dib_px}`);
    }
    writeFileSync(join(outDir, `${arm}-ddb-probe.json`), `${JSON.stringify({ ok: true, wineRuntime: WINE_RUNTIME, ...ddbResults }, null, 2)}\n`);
  }

  await runCmd([...envHeader, "wineserver -k || true"].join("\n"), { user: "user", timeout: 30 }).catch(() => {});
  writeFileSync(join(outDir, `${arm}-raw.json`), `${JSON.stringify(rawTiming, null, 2)}\n`);
} finally {
  if (overlayWin32u) {
    await runCmd(`umount ${PROTON_WIN32U_PATH} || true`, { user: "root", timeout: 30 }).catch(() => {});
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
    throw new Error(`GE-Proton11-20 VM did not halt cleanly (${arm}): ${JSON.stringify(exitTuple)}`);
  }
  console.log(`PROTON11_VM_CLOSE=PASS arm=${arm} code=0 kind=halt reason=halt`);
}
