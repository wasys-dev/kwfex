// SPDX-License-Identifier: MIT
// ABI 10 live browser verification harness for real open-source 3D game:
//   FTEQW (2025-09-27 c781d13, GPL-2.0) + LibreQuake v0.09-beta lite (BSD-3-Clause)
//   running on Wine + DXVK 1.10.3 (dxvk-1) -> kwvk -> WebGPU -> SwiftShader (2 consecutive runs).
// Reuses Z2 #94 @ e76bcdbe diagnostic overlay (unkernel untouched) and same-page VM halt pattern.
// STRICTLY NO silent OpenGL / software fallback. Fails closed with full diagnostics on any blocker.
import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { cpSync, existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";

const args = process.argv.slice(2);
const opt = (n) => { const i = args.indexOf(n); return i < 0 ? undefined : args[i + 1]; };
const bundle = resolve(opt("--bundle"));
const upstream = resolve(opt("--upstream"));
const overlay = resolve(opt("--overlay"));
const z2Contract = resolve(opt("--z2-contract"));
const gameFiles = resolve(opt("--files"));
const outRoot = resolve(opt("--out"));
const runsCount = Number(opt("--runs") || "2");
const rendererApi = opt("--api") || "d3d11";
if (!["d3d11", "d3d9"].includes(rendererApi)) {
  throw new Error(`unsupported --api '${rendererApi}' (expected d3d11|d3d9)`);
}
mkdirSync(outRoot, { recursive: true });

const oracle = await import(pathToFileURL(join(z2Contract, "abi10-dxvk-oracle.mjs")).href);
const xwdMod = await import(pathToFileURL(join(upstream, "test/wine/xwd.mjs")).href);
const manifest = JSON.parse(readFileSync(join(bundle, "abi10-bundle-manifest.json"), "utf8"));

function prepareIsolatedBrowserHarness(upstreamDir, overlayDir) {
  const dstWine = join(overlayDir, "test/wine");
  mkdirSync(join(overlayDir, "test"), { recursive: true });
  cpSync(join(upstreamDir, "test/wine"), dstWine, { recursive: true });
  cpSync(join(upstreamDir, "test/chromium.ts"), join(overlayDir, "test/chromium.ts"));
  const bpPath = join(dstWine, "browser-page.js");
  let bp = readFileSync(bpPath, "utf8");
  const target = `await post("/result", JSON.stringify({ vk: vm.vk?.stats, vkStatus: vm.vk?.status, gl: vm.gl?.status, dmesg: text((await sh("dmesg | tail -n 60", "root")).stdout) }));`;
  if (!bp.includes(target)) {
    throw new Error("expected /result anchor not found in isolated browser-page.js");
  }
  const replacement = `const vkStatsSnap = vm.vk?.stats ? structuredClone(vm.vk.stats) : undefined;
\tconst vkStatusSnap = vm.vk?.status ? structuredClone(vm.vk.status) : undefined;
\tconst glStatusSnap = vm.gl?.status ? structuredClone(vm.gl.status) : undefined;
\tconst dmesgSnap = text((await sh("dmesg | tail -n 60", "root")).stdout);
\tlet machineClose = null;
\t{
\t\tconst syncCmd = await sh("sync; printf '%s\\\\n' Z3_BROWSER_VM_POWERDOWN", "root");
\t\tlet poweroffErr = null;
\t\tconst pwrPromise = sh("poweroff", "root").catch((e) => { poweroffErr = String(e?.message || e); return null; });
\t\tlet closeTimedOut = false;
\t\tlet closeTimer;
\t\tconst exit = await Promise.race([
\t\t\tvm.exited,
\t\t\tnew Promise((res) => { closeTimer = setTimeout(() => { closeTimedOut = true; res(null); }, 120000); }),
\t\t]);
\t\tclearTimeout(closeTimer);
\t\tconst pwr = await Promise.race([pwrPromise, new Promise((res) => setTimeout(() => res(null), 500))]);
\t\tif (consoleBuf) { await post("/console", consoleBuf); consoleBuf = ""; }
\t\tmachineClose = {
\t\t\tsyncExitCode: syncCmd.exitCode,
\t\t\tpoweroffExitCode: pwr?.exitCode ?? null,
\t\t\tpoweroffTransportError: poweroffErr,
\t\t\tpoweroffMarker: text(syncCmd.stdout).includes("Z3_BROWSER_VM_POWERDOWN") || text(syncCmd.stderr).includes("Z3_BROWSER_VM_POWERDOWN"),
\t\t\ttimedOut: closeTimedOut,
\t\t\texit,
\t\t};
\t\tlog("Z3_SAME_PAGE_VM_CLOSE " + JSON.stringify(machineClose));
\t}
\tawait post("/result", JSON.stringify({ vk: vkStatsSnap, vkStatus: vkStatusSnap, gl: glStatusSnap, dmesg: dmesgSnap, machineClose }));`;
  bp = bp.replace(target, replacement);
  writeFileSync(bpPath, bp, "utf8");
  return join(dstWine, "browser-check.mjs");
}

const browserScript = prepareIsolatedBrowserHarness(upstream, overlay);

function sha256Buf(buf) {
  return createHash("sha256").update(buf).digest("hex");
}

function makeGameCmd(runNo, api) {
  const lbl = `Z3_FTEQW_${api.toUpperCase()}_R${runNo}`;
  // Stage read-write basedir in /tmp/fteqw, symlinking large LibreQuake pak files from read-only mount.
  // Explicitly select vid_renderer (d3d11 or d3d9) on DXVK 1.10.3 (dxvk-1) with NO GL fallback!
  const cfgLines = [
    `vid_renderer ${api}`,
    "vid_fullscreen 0",
    "vid_width 480",
    "vid_height 360",
    "vid_conautoscale 1",
    "volume 0.5",
    "alias ci_w5 \"wait; wait; wait; wait; wait\"",
    "alias ci_w10 \"ci_w5; ci_w5\"",
    "alias ci_w20 \"ci_w10; ci_w10\"",
    "alias ci_finish \"timerefresh; status; condump ci_final.log; quit\"",
    "alias ci_after \"screenshot level_frame_b; condump ci_phase_b.log; ci_w20; ci_w20; ci_finish\"",
    "alias ci_move \"impulse 2; +forward; +right; +attack; ci_w20; -attack; -right; -forward; ci_after\"",
    "alias ci_start \"ci_w20; ci_w20; screenshot level_frame_a; condump ci_phase_a.log; ci_w20; ci_w20; ci_move\"",
    "map lq_e0m1",
    "ci_start",
  ].join("\\n");

  return [
    "set +e",
    `printf '%s\\n' '${lbl}_BEGIN'`,
    "rm -rf /tmp/fteqw /tmp/dxvk-log /tmp/fta.xwd /tmp/ftb.xwd /tmp/fte_a.png /tmp/fte_b.png /tmp/fteqw-dxvk.log /tmp/fteqw-con.log /tmp/fteqw-wine.log",
    "mkdir -p /tmp/fteqw/id1 /tmp/dxvk-log",
    "cp /mnt/wine-test/files/fteqw64.exe /tmp/fteqw/fteqw64.exe",
    "pak0_src=$(find /mnt/wine-test/files -type f -name pak0.pak | head -n 1); pak1_src=$(find /mnt/wine-test/files -type f -name pak1.pak | head -n 1); echo \"PAK0_SRC=$pak0_src PAK1_SRC=$pak1_src\"",
    "[ -n \"$pak0_src\" ] && ln -sfn \"$pak0_src\" /tmp/fteqw/id1/pak0.pak",
    "[ -n \"$pak1_src\" ] && ln -sfn \"$pak1_src\" /tmp/fteqw/id1/pak1.pak",
    `printf '${cfgLines}\\n' > /tmp/fteqw/id1/ci_dxvk.cfg`,
    "kw-dxvk wow64 dxvk-1",
    "echo \"DXVK_SETUP_RC=$?\"",
    "export DXVK_LOG_LEVEL=info DXVK_LOG_PATH=/tmp/dxvk-log",
    "cd /tmp/fteqw",
    `wine /tmp/fteqw/fteqw64.exe -basedir 'Z:\\tmp\\fteqw' -window -width 480 -height 360 -nosplash +set vid_renderer ${api} +set con_logname ci_fteqw.log +exec ci_dxvk.cfg > /tmp/fteqw-wine.log 2>&1 & fpid=$!`,
    // Poll rapidly (0.2s) and capture X11 root immediately while ci_hold_a keeps FTEQW alive on lq_e0m1.
    "got_a=0; for i in $(seq 1 900); do if [ -s /tmp/fteqw/fte/ci_phase_a.log ] || [ -s /tmp/fteqw/id1/ci_phase_a.log ]; then got_a=1; break; fi; kill -0 $fpid 2>/dev/null || break; sleep 0.2; done",
    "echo \"GOT_PHASE_A=$got_a\"",
    "kill -0 $fpid 2>/dev/null && echo \"ALIVE_A=1\" || echo \"ALIVE_A=0\"",
    "DISPLAY=:9 xwd -root -silent -out /tmp/fta.xwd",
    // Poll rapidly (0.2s) and capture X11 root immediately after deterministic turn/move/attack while alive.
    "got_b=0; for i in $(seq 1 600); do if [ -s /tmp/fteqw/fte/ci_phase_b.log ] || [ -s /tmp/fteqw/id1/ci_phase_b.log ]; then got_b=1; break; fi; kill -0 $fpid 2>/dev/null || break; sleep 0.2; done",
    "echo \"GOT_PHASE_B=$got_b\"",
    "kill -0 $fpid 2>/dev/null && echo \"ALIVE_B=1\" || echo \"ALIVE_B=0\"",
    "DISPLAY=:9 xwd -root -silent -out /tmp/ftb.xwd",
    // Wait up to 90s for clean `quit` exit; record exact exit code without masking timeout.
    "exited_clean=0; for i in $(seq 1 90); do kill -0 $fpid 2>/dev/null || { exited_clean=1; break; }; sleep 1; done",
    "if [ \"$exited_clean\" -eq 1 ]; then wait $fpid; frc=$?; else echo \"FTEQW_EXIT_TIMEOUT=1\"; kill $fpid 2>/dev/null || true; sleep 2; kill -9 $fpid 2>/dev/null || true; frc=124; fi",
    "echo \"FTEQW_RC=$frc\"",
    "fa_png=$(find /tmp/fteqw -maxdepth 4 -type f -iname 'level_frame_a.png' | head -n 1); fb_png=$(find /tmp/fteqw -maxdepth 4 -type f -iname 'level_frame_b.png' | head -n 1)",
    "[ -n \"$fa_png\" ] && cp \"$fa_png\" /tmp/fte_a.png; [ -n \"$fb_png\" ] && cp \"$fb_png\" /tmp/fte_b.png",
    "echo \"ENGINE_PNG_A=${fa_png:-MISSING} ENGINE_PNG_B=${fb_png:-MISSING}\"",
    "ls -la /tmp/fta.xwd /tmp/ftb.xwd /tmp/fte_a.png /tmp/fte_b.png /tmp/dxvk-log/ /tmp/fteqw/fte/ /tmp/fteqw/id1/ 2>&1 || true",
    // Consolidate console and DXVK logs for deterministic artifact upload.
    "{ echo '=== wine stdout/stderr ==='; cat /tmp/fteqw-wine.log 2>/dev/null || true; for f in /tmp/fteqw/fte/ci_*.log /tmp/fteqw/id1/ci_*.log; do [ -f \"$f\" ] && { echo \"=== $f ===\"; cat \"$f\"; }; done; } > /tmp/fteqw-con.log",
    "{ for f in /tmp/dxvk-log/*.log; do [ -f \"$f\" ] && { echo \"=== $f ===\"; cat \"$f\"; }; done; } > /tmp/fteqw-dxvk.log",
    "rc=0; [ \"$frc\" -eq 0 ] && [ \"$got_a\" -eq 1 ] && [ \"$got_b\" -eq 1 ] || rc=1",
    `printf '%s rc=%s\\n' '${lbl}_END' "$rc"`,
    'exit "$rc"',
  ].join("; ");
}

function analyzeFramePair(dir, runNo, stageName) {
  const pathA = join(dir, `run-${runNo}-${stageName}.fta.xwd`);
  const pathB = join(dir, `run-${runNo}-${stageName}.ftb.xwd`);
  const out = { ok: false };
  if (!existsSync(pathA) || !existsSync(pathB)) {
    return { ...out, error: `missing_xwd:a=${existsSync(pathA)},b=${existsSync(pathB)}` };
  }
  const bufA = readFileSync(pathA);
  const bufB = readFileSync(pathB);
  if (bufA.length < 100 || bufB.length < 100) {
    return { ...out, error: `short_xwd:a=${bufA.length},b=${bufB.length}` };
  }
  const imgA = xwdMod.decodeXwd(bufA);
  const imgB = xwdMod.decodeXwd(bufB);
  const pngA = xwdMod.encodePng(imgA);
  const pngB = xwdMod.encodePng(imgB);
  writeFileSync(join(dir, `run-${runNo}-${stageName}-frameA.png`), pngA);
  writeFileSync(join(dir, `run-${runNo}-${stageName}-frameB.png`), pngB);

  const countStats = (img) => {
    const cols = new Set();
    let nonBlack = 0;
    for (let i = 0; i < img.data.length; i += 4) {
      const r = img.data[i], g = img.data[i + 1], b = img.data[i + 2];
      cols.add((r << 16) | (g << 8) | b);
      if (r + g + b > 24) nonBlack++;
    }
    return { colours: cols.size, nonBlack };
  };
  const sA = countStats(imgA);
  const sB = countStats(imgB);
  let changed = 0;
  if (imgA.width === imgB.width && imgA.height === imgB.height) {
    for (let i = 0; i < imgA.data.length; i += 4) {
      if (imgA.data[i] !== imgB.data[i] || imgA.data[i + 1] !== imgB.data[i + 1] || imgA.data[i + 2] !== imgB.data[i + 2]) {
        changed++;
      }
    }
  } else {
    changed = -1;
  }
  const shaA = sha256Buf(pngA);
  const shaB = sha256Buf(pngB);
  const ok =
    sA.colours >= 16 &&
    sB.colours >= 16 &&
    sA.nonBlack > 5000 &&
    sB.nonBlack > 5000 &&
    changed > 0 &&
    shaA !== shaB;
  return {
    ok,
    width: imgA.width,
    height: imgA.height,
    frameAColours: sA.colours,
    frameBColours: sB.colours,
    frameANonBlack: sA.nonBlack,
    frameBNonBlack: sB.nonBlack,
    changedPixels: changed,
    frameASha256: shaA,
    frameBSha256: shaB,
  };
}

function classifyRendererEvidence(conText, dxvkText, api) {
  const hasGlFallback = /OpenGL renderer initialized/i.test(conText);
  const hasDxvkBanner = /D3D11CoreCreateDevice|DXVK:|Effective configuration|Device name:|kwvk/i.test(dxvkText);
  const hasD3d11Init = /Direct3D ?11|D3D11 renderer initialized|Setting windowed mode.*D3D ?11/i.test(conText);
  const hasD3d9Init = /Direct3D ?9|D3D9 renderer initialized|Setting windowed mode.*D3D ?9/i.test(conText);
  const apiInit = api === "d3d11" ? hasD3d11Init : hasD3d9Init;
  const rendererErrors = conText.split(/\r?\n/).filter((l) => /failed|error|unsupported|cannot create|fallback|crash|exception/i.test(l)).slice(0, 40);
  return {
    api,
    hasGlFallback,
    hasDxvkBanner,
    apiInit,
    confirmedDxvk: (!hasGlFallback && hasDxvkBanner && apiInit),
    rendererErrorLines: rendererErrors,
  };
}

const results = [];
const stageName = `fteqw_${rendererApi}`;

for (let runNo = 1; runNo <= runsCount; ++runNo) {
  const dir = join(outRoot, `run-${runNo}`);
  mkdirSync(dir, { recursive: true });
  const steps = [{
    name: `run-${runNo}-${stageName}`,
    timeout: 450,
    shotAt: 15,
    get: ["/tmp/fta.xwd", "/tmp/ftb.xwd", "/tmp/fte_a.png", "/tmp/fte_b.png", "/tmp/fteqw-con.log", "/tmp/fteqw-dxvk.log"],
    cmd: makeGameCmd(runNo, rendererApi),
  }];
  const stepsFile = join(dir, "steps.json");
  writeFileSync(stepsFile, JSON.stringify({ steps }, null, 2) + "\n");

  const bcArgs = [
    "--experimental-strip-types",
    browserScript,
    "--tree", overlay,
    "--flavour", "wow64",
    "--files", gameFiles,
    "--capture-shaders",
    "--sound",
    "--out", dir,
    "--mem", "3072",
    "--cpus", "1",
    "--timeout", "450",
    "--kernel", join(bundle, manifest.assets.kernel.path),
    "--disk", join(bundle, manifest.assets.wineData.path),
    "--steps-file", stepsFile,
    "--env", "KWVK_STATS=1",
  ];

  const stdoutChunks = [];
  const stderrChunks = [];
  let timedOut = false;
  const child = spawn(process.execPath, bcArgs, { cwd: overlay, stdio: ["ignore", "pipe", "pipe"], env: process.env });
  child.stdout.on("data", (d) => stdoutChunks.push(Buffer.from(d)));
  child.stderr.on("data", (d) => stderrChunks.push(Buffer.from(d)));
  const th = setTimeout(() => { timedOut = true; child.kill("SIGTERM"); }, 18 * 60 * 1000);
  const status = await new Promise((res) => child.once("close", (code, signal) => res({ code, signal })));
  clearTimeout(th);

  const stdout = Buffer.concat(stdoutChunks).toString("utf8");
  const stderr = Buffer.concat(stderrChunks).toString("utf8");
  writeFileSync(join(dir, "browser-check.stdout.txt"), stdout);
  writeFileSync(join(dir, "browser-check.stderr.txt"), stderr);
  const pageLog = existsSync(join(dir, "page.log")) ? readFileSync(join(dir, "page.log"), "utf8") : "";
  const consoleLog = existsSync(join(dir, "console.log")) ? readFileSync(join(dir, "console.log"), "utf8") : "";
  const chromiumLog = existsSync(join(dir, "chromium.log")) ? readFileSync(join(dir, "chromium.log"), "utf8") : "";
  const stepLog = existsSync(join(dir, `run-${runNo}-${stageName}.log`)) ? readFileSync(join(dir, `run-${runNo}-${stageName}.log`), "utf8") : "";
  const fteCon = existsSync(join(dir, `run-${runNo}-${stageName}.fteqw-con.log`)) ? readFileSync(join(dir, `run-${runNo}-${stageName}.fteqw-con.log`), "utf8") : "";
  const fteDxvk = existsSync(join(dir, `run-${runNo}-${stageName}.fteqw-dxvk.log`)) ? readFileSync(join(dir, `run-${runNo}-${stageName}.fteqw-dxvk.log`), "utf8") : "";
  const combined = `${stdout}\n${stderr}\n${pageLog}\n${consoleLog}\n${stepLog}\n${fteCon}\n${fteDxvk}`;
  const vmReport = existsSync(join(dir, "result.json")) ? JSON.parse(readFileSync(join(dir, "result.json"), "utf8")) : {};

  const refusals = oracle.countCaptureShaderRefusals(dir);
  const unsupported = oracle.findUnsupportedPipelineLines(combined);
  const frames = analyzeFramePair(dir, runNo, stageName);
  const inspectEnginePng = (p) => {
    if (!existsSync(p)) return { exists: false };
    const b = readFileSync(p);
    const isPng = b.length >= 8 && b[0] === 0x89 && b[1] === 0x50 && b[2] === 0x4e && b[3] === 0x47;
    return { exists: true, bytes: b.length, isPng, sha256: sha256Buf(b) };
  };
  const engA = inspectEnginePng(join(dir, `run-${runNo}-${stageName}.fte_a.png`));
  const engB = inspectEnginePng(join(dir, `run-${runNo}-${stageName}.fte_b.png`));
  const engineFrames = {
    frameA: engA,
    frameB: engB,
    distinct: Boolean(engA.isPng && engB.isPng && engA.sha256 !== engB.sha256),
  };
  const renEv = classifyRendererEvidence(fteCon, fteDxvk, rendererApi);
  const fteRcMatch = /FTEQW_RC=(\d+)/.exec(stepLog);
  const fteRc = fteRcMatch ? Number(fteRcMatch[1]) : null;
  const gotA = /GOT_PHASE_A=1/.test(stepLog);
  const gotB = /GOT_PHASE_B=1/.test(stepLog);
  const rendererStats = vmReport.vk?.renderer ?? vmReport.vk?.stats?.renderer ?? null;
  const rendererAdapter = vmReport.vkStatus?.adapter ?? "";
  const machineClose = vmReport.machineClose ?? null;

  writeFileSync(join(dir, "output.txt"), [
    "=== stdout ===", stdout,
    "=== stderr ===", stderr,
    "=== page.log ===", pageLog,
    "=== step.log ===", stepLog,
    "=== fteqw-con.log ===", fteCon,
    "=== fteqw-dxvk.log ===", fteDxvk,
    "=== chromium.log ===", chromiumLog,
  ].join("\n"));

  const runRec = {
    run: runNo,
    api: rendererApi,
    exitStatus: status,
    timedOut,
    rendererClass: oracle.classifyRenderer(rendererAdapter || "swiftshader"),
    rendererAdapter,
    perfClaimAllowed: false,
    rendererStats,
    machineClose,
    fteqwRc: fteRc,
    gotPhaseA: gotA,
    gotPhaseB: gotB,
    rendererEvidence: renEv,
    shaderRefusals: refusals,
    unsupportedPipelineLines: unsupported,
    frames,
    engineFrames,
  };
  results.push(runRec);
  writeFileSync(join(dir, "run-summary.json"), JSON.stringify(runRec, null, 2) + "\n");
  console.log(
    `Z3_FTEQW_RUN run=${runNo} api=${rendererApi} exit=${status.code} fte_rc=${fteRc} ` +
    `gotA=${gotA} gotB=${gotB} confirmedDxvk=${renEv.confirmedDxvk} glFallback=${renEv.hasGlFallback} ` +
    `frames_ok=${frames.ok} changed=${frames.changedPixels ?? -1} refusals=${refusals.refusals} ` +
    `draws=${rendererStats?.draws ?? 0} presents=${rendererStats?.presents ?? 0} ` +
    `pipelines=${rendererStats?.pipelines ?? 0} translations=${rendererStats?.translations ?? 0} ` +
    `errors=${rendererStats?.errors ?? -1} lost=${rendererStats?.lost ?? -1} ` +
    `halt=${machineClose?.exit?.kind}/${machineClose?.exit?.code}`,
  );
}

const failures = [];
for (const r of results) {
  if (r.timedOut || r.exitStatus.code !== 0) failures.push(`run${r.run}:browser_exit=${JSON.stringify(r.exitStatus)},timedOut=${r.timedOut}`);
  if (!r.rendererEvidence.confirmedDxvk) failures.push(`run${r.run}:dxvk_not_confirmed(${JSON.stringify({ glFallback: r.rendererEvidence.hasGlFallback, dxvkBanner: r.rendererEvidence.hasDxvkBanner, apiInit: r.rendererEvidence.apiInit })})`);
  if (r.fteqwRc !== 0) failures.push(`run${r.run}:fteqw_rc=${r.fteqwRc}`);
  if (!r.gotPhaseA || !r.gotPhaseB) failures.push(`run${r.run}:missing_phase(a=${r.gotPhaseA},b=${r.gotPhaseB})`);
  if (!r.frames.ok) failures.push(`run${r.run}:frames_failed(${JSON.stringify(r.frames)})`);
  if (r.shaderRefusals.refusals !== 0) failures.push(`run${r.run}:shader_refusals=${r.shaderRefusals.refusals}`);
  if (r.unsupportedPipelineLines.length > 0) failures.push(`run${r.run}:unsupported_pipelines=${r.unsupportedPipelineLines.length}`);
  const st = r.rendererStats;
  if (!st || (st.draws ?? 0) <= 0 || (st.presents ?? 0) <= 0 || (st.pipelines ?? 0) <= 0 || (st.translations ?? 0) <= 0 || (st.errors ?? 0) !== 0 || (st.lost ?? 0) !== 0) {
    failures.push(`run${r.run}:bad_renderer_stats=${JSON.stringify(st)}`);
  }
  const mc = r.machineClose;
  if (!mc || mc.timedOut || mc.syncExitCode !== 0 || mc.poweroffMarker !== true || mc.exit?.code !== 0 || mc.exit?.kind !== "halt" || mc.exit?.reason !== "halt") {
    failures.push(`run${r.run}:bad_vm_close=${JSON.stringify(mc)}`);
  }
}

const summary = {
  schema: "kwfex-z3-abi10-fteqw-dxvk-summary/v1",
  unkernelPin: "242405bba3ba617b63044c03e6d7d8ce53bf82f1",
  unkernelUntouched: true,
  diagnosticOverlay: "kwfex#94@e76bcdbefa0d921ab34c9320242e0febcdeed6f7",
  sourceBundleArtifactId: 18263729044,
  sourceBundleRunId: 52806943942,
  game: "FTEQW 2025-09-27 (c781d13, GPL-2.0) + LibreQuake v0.09-beta lite (BSD-3-Clause)",
  map: "lq_e0m1",
  api: rendererApi,
  rendererClass: "swiftshader_functional_only",
  perfClaimAllowed: false,
  status: failures.length === 0 ? "PASS" : "BLOCKED",
  failures,
  runs: results,
};
writeFileSync(join(outRoot, "fteqw-dxvk-summary.json"), JSON.stringify(summary, null, 2) + "\n");
console.log(`Z3_FTEQW_DXVK_SUMMARY status=${summary.status} api=${rendererApi} runs=${results.length} failures=${failures.length}`);
if (failures.length > 0) {
  console.error("FAILURES:", JSON.stringify(failures, null, 2));
  process.exit(1);
}
console.log(`Z3_FTEQW_DXVK_DUAL_PASS api=${rendererApi} runs=${runsCount} same_page_vm_halt=PASS refusals=0`);
