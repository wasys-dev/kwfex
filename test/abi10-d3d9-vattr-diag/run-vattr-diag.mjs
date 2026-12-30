// SPDX-License-Identifier: MIT
// Runs #91 diagnostic bundle 18263729044 against an isolated vk-host.ts overlay
// AND isolated test/wine/{browser-check.mjs,browser-page.js} adding:
//   - Same-page browser VM shutdown (sync + poweroff + await vm.exited -> halt/code=0, #7026)
//   - Preserved kwd3d offscreen regression (d3d9@dxvk-1, d3d11@dxvk-1)
//   - Real moving-image in-window cube9.exe --ff + cube11.exe stages (#7027 Item #138)
//     with two ordered XWD->PNG captures (frameA, frameB) per app + --frames 60 check!
import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { cpSync, existsSync, mkdirSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";

const args = process.argv.slice(2);
const opt = (n) => { const i = args.indexOf(n); return i < 0 ? undefined : args[i + 1]; };
const bundle = resolve(opt("--bundle"));
const upstream = resolve(opt("--upstream"));
const overlay = resolve(opt("--overlay"));
const z2Contract = resolve(opt("--z2-contract"));
const outRoot = resolve(opt("--out"));
const mode = opt("--mode") || "telemetry";
const runsCount = Number(opt("--runs") || (mode === "remap" ? "2" : "1"));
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
\t\tconst syncCmd = await sh("sync; printf '%s\\\\n' Z2_BROWSER_VM_POWERDOWN", "root");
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
\t\t\tpoweroffMarker: text(syncCmd.stdout).includes("Z2_BROWSER_VM_POWERDOWN") || text(syncCmd.stderr).includes("Z2_BROWSER_VM_POWERDOWN"),
\t\t\ttimedOut: closeTimedOut,
\t\t\texit,
\t\t};
\t\tlog("Z2_SAME_PAGE_VM_CLOSE " + JSON.stringify(machineClose));
\t}
\tawait post("/result", JSON.stringify({ vk: vkStatsSnap, vkStatus: vkStatusSnap, gl: glStatusSnap, dmesg: dmesgSnap, machineClose }));`;
  bp = bp.replace(target, replacement);
  writeFileSync(bpPath, bp, "utf8");
  return join(dstWine, "browser-check.mjs");
}

const browserScript = prepareIsolatedBrowserHarness(upstream, overlay);

function makeCubeCmd(label, exe, extraArgs, prefix) {
  const exeArgs = extraArgs ? ` ${extraArgs}` : "";
  return [
    "set +e",
    `printf '%s\\n' '${label}_BEGIN'`,
    `rm -f /tmp/${prefix}a.xwd /tmp/${prefix}b.xwd`,
    "kw-dxvk wow64 dxvk-1",
    `wine /mnt/wine-test/pe/${exe}${exeArgs} --seconds 24 --size 480x360 & cpid=$!`,
    "sleep 10",
    `kill -0 $cpid 2>/dev/null && echo "${label}_ALIVE_A=1" || echo "${label}_ALIVE_A=0"`,
    `DISPLAY=:9 xwd -root -silent -out /tmp/${prefix}a.xwd`,
    "sleep 7",
    `kill -0 $cpid 2>/dev/null && echo "${label}_ALIVE_B=1" || echo "${label}_ALIVE_B=0"`,
    `DISPLAY=:9 xwd -root -silent -out /tmp/${prefix}b.xwd`,
    `ls -la /tmp/${prefix}a.xwd /tmp/${prefix}b.xwd`,
    "wait $cpid",
    "rc1=$?",
    `echo "${label}_INTERACTIVE_RC=$rc1"`,
    `wine /mnt/wine-test/pe/${exe}${exeArgs} --frames 60`,
    "rc2=$?",
    `echo "${label}_FRAMES60_RC=$rc2"`,
    "rc=0; [ $rc1 -eq 0 ] && [ $rc2 -eq 0 ] || rc=1",
    `printf '%s rc=%s\\n' '${label}_END' "$rc"`,
    'exit "$rc"',
  ].join("; ");
}

const stagesSpec = mode === "telemetry"
  ? [{ name: "d3d9dxvk", exe: "d3d9", timeout: 300, markers: ["d3d9: passed", "ok   triangle: 0 255 0"] }]
  : [
      { name: "vk", exe: "vk", timeout: 180, markers: ["vk: passed"] },
      { name: "d3d9dxvk", exe: "d3d9", timeout: 300, markers: ["d3d9: passed", "ok   clear: 51 102 204", "ok   triangle: 0 255 0", "frames/s"] },
      { name: "cube9ff", cube: true, exe: "cube9.exe", extra: "--ff", prefix: "c9", timeout: 300, markers: ["PASS", "check:"] },
      { name: "d3d11dxvk", exe: "d3d11", timeout: 300, markers: ["d3d11: passed", "ok   clear: 51 102 204", "ok   outside the triangle: 51 102 204", "ok   triangle: 0 255 0", "frames/s"] },
      { name: "cube11", cube: true, exe: "cube11.exe", extra: "", prefix: "c11", timeout: 300, markers: ["PASS", "check:"] },
    ];

function parseJsonLines(prefix, text) {
  const out = [];
  for (const line of text.split(/\r?\n/)) {
    const idx = line.indexOf(prefix + " ");
    if (idx < 0) continue;
    try { out.push(JSON.parse(line.slice(idx + prefix.length + 1).trim())); } catch {}
  }
  return out;
}

function sha256Buf(buf) {
  return createHash("sha256").update(buf).digest("hex");
}

function analyzeAnimatedPair(dir, runNo, stageName, prefix) {
  const pathA = join(dir, `run-${runNo}-${stageName}.${prefix}a.xwd`);
  const pathB = join(dir, `run-${runNo}-${stageName}.${prefix}b.xwd`);
  if (!existsSync(pathA) || !existsSync(pathB)) {
    return { ok: false, error: `missing_xwd:${!existsSync(pathA) ? pathA : pathB}` };
  }
  const bufA = readFileSync(pathA);
  const bufB = readFileSync(pathB);
  if (bufA.length < 100 || bufB.length < 100) {
    return { ok: false, error: `empty_or_short_xwd:a=${bufA.length},b=${bufB.length}` };
  }
  const imgA = xwdMod.decodeXwd(bufA);
  const imgB = xwdMod.decodeXwd(bufB);
  const pngA = xwdMod.encodePng(imgA);
  const pngB = xwdMod.encodePng(imgB);
  const pngPathA = join(dir, `run-${runNo}-${stageName}-frameA.png`);
  const pngPathB = join(dir, `run-${runNo}-${stageName}-frameB.png`);
  writeFileSync(pngPathA, pngA);
  writeFileSync(pngPathB, pngB);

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
    changed > 500 &&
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

const results = [];
for (let runNo = 1; runNo <= runsCount; ++runNo) {
  const dir = join(outRoot, `run-${runNo}`);
  mkdirSync(dir, { recursive: true });
  const steps = stagesSpec.map((st) => {
    const lbl = `Z2_VATTR_${mode.toUpperCase()}_R${runNo}_${st.name.toUpperCase()}`;
    if (st.cube) {
      return {
        name: `run-${runNo}-${st.name}`,
        timeout: st.timeout,
        shotAt: 15,
        get: [`/tmp/${st.prefix}a.xwd`, `/tmp/${st.prefix}b.xwd`],
        cmd: makeCubeCmd(lbl, st.exe, st.extra, st.prefix),
      };
    }
    const setup = st.name === "vk" ? "true" : "kw-dxvk wow64 dxvk-1";
    return {
      name: `run-${runNo}-${st.name}`,
      timeout: st.timeout,
      shotAt: 30,
      cmd: `set +e; printf '%s\\n' '${lbl}_BEGIN'; ${setup} && wine /mnt/wine-test/pe/kwd3d.exe ${st.exe}; rc=$?; printf '%s rc=%s\\n' '${lbl}_END' "$rc"; exit "$rc"`,
    };
  });
  const stepsFile = join(dir, "steps.json");
  writeFileSync(stepsFile, JSON.stringify({ steps }, null, 2) + "\n");

  const bcArgs = [
    "--experimental-strip-types",
    browserScript,
    "--tree", overlay,
    "--flavour", "wow64",
    "--probes", "vk,d3d9@dxvk-1,d3d11@dxvk-1",
    "--capture-shaders",
    "--out", dir,
    "--mem", "3072",
    "--cpus", "1",
    "--timeout", "300",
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
  const th = setTimeout(() => { timedOut = true; child.kill("SIGTERM"); }, 25 * 60 * 1000);
  const status = await new Promise((res) => child.once("close", (code, signal) => res({ code, signal })));
  clearTimeout(th);

  const stdout = Buffer.concat(stdoutChunks).toString("utf8");
  const stderr = Buffer.concat(stderrChunks).toString("utf8");
  writeFileSync(join(dir, "browser-check.stdout.txt"), stdout);
  writeFileSync(join(dir, "browser-check.stderr.txt"), stderr);
  const pageLog = existsSync(join(dir, "page.log")) ? readFileSync(join(dir, "page.log"), "utf8") : "";
  const consoleLog = existsSync(join(dir, "console.log")) ? readFileSync(join(dir, "console.log"), "utf8") : "";
  const chromiumLog = existsSync(join(dir, "chromium.log")) ? readFileSync(join(dir, "chromium.log"), "utf8") : "";
  const combined = `${stdout}\n${stderr}\n${pageLog}\n${consoleLog}`;
  const vmReport = existsSync(join(dir, "result.json")) ? JSON.parse(readFileSync(join(dir, "result.json"), "utf8")) : {};

  const telem = parseJsonLines("Z2_VATTR_TELEM", combined);
  const binds = parseJsonLines("Z2_VATTR_BIND", combined);
  const attrs = parseJsonLines("Z2_VATTR_ATTRS", combined);
  const remapped = parseJsonLines("Z2_VATTR_REMAP_APPLIED", combined);
  const remapLocs = parseJsonLines("Z2_VATTR_REMAP_LOCS", combined);
  const aborted = parseJsonLines("Z2_VATTR_REMAP_ABORT", combined);
  const limits = parseJsonLines("Z2_VATTR_LIMITS", combined);
  const refusals = oracle.countCaptureShaderRefusals(dir);
  const unsupported = oracle.findUnsupportedPipelineLines(combined);

  const animChecks = {};
  for (const st of stagesSpec.filter((x) => x.cube)) {
    const a = analyzeAnimatedPair(dir, runNo, st.name, st.prefix);
    animChecks[st.name] = a;
    console.log(
      `Z2_CUBE_ANIM run=${runNo} stage=${st.name} ok=${a.ok} ` +
      `a_cols=${a.frameAColours ?? -1} b_cols=${a.frameBColours ?? -1} ` +
      `changed=${a.changedPixels ?? -1} a_sha=${(a.frameASha256 || "").slice(0, 12)} b_sha=${(a.frameBSha256 || "").slice(0, 12)}`,
    );
  }

  const stageResults = [];
  for (const st of stagesSpec) {
    const lf = join(dir, `run-${runNo}-${st.name}.log`);
    const txt = existsSync(lf) ? readFileSync(lf, "utf8") : "";
    const missing = st.markers.filter((m) => !txt.includes(m));
    stageResults.push({
      name: st.name,
      hasBegin: txt.includes(`Z2_VATTR_${mode.toUpperCase()}_R${runNo}_${st.name.toUpperCase()}_BEGIN`),
      hasEndOk: txt.includes(`Z2_VATTR_${mode.toUpperCase()}_R${runNo}_${st.name.toUpperCase()}_END rc=0`),
      missingMarkers: missing,
    });
  }

  const rendererStats = vmReport.vk?.renderer ?? vmReport.vk?.stats?.renderer ?? null;
  const rendererAdapter = vmReport.vkStatus?.adapter ?? "";
  const machineClose = vmReport.machineClose ?? null;
  writeFileSync(join(dir, "output.txt"), [
    "=== stdout ===", stdout,
    "=== stderr ===", stderr,
    "=== page.log ===", pageLog,
    "=== console.log ===", consoleLog,
    "=== chromium.log ===", chromiumLog,
  ].join("\n"));
  writeFileSync(join(dir, "stderr.txt"), `${stderr}\n=== chromium ===\n${chromiumLog}`);

  const runRec = {
    run: runNo,
    mode,
    exitStatus: status,
    timedOut,
    rendererClass: oracle.classifyRenderer(rendererAdapter || "swiftshader"),
    rendererAdapter,
    perfClaimAllowed: false,
    rendererStats,
    machineClose,
    shaderRefusals: refusals,
    unsupportedPipelineLines: unsupported,
    limits,
    telem,
    binds,
    attrs,
    remapped,
    remapLocs,
    aborted,
    animChecks,
    stages: stageResults,
  };
  results.push(runRec);
  writeFileSync(join(dir, "run-summary.json"), JSON.stringify(runRec, null, 2) + "\n");
}

const maxLive = Math.max(0, ...results.flatMap((r) => r.telem.map((t) => t.liveCount || 0)));
const devMaxVattr = results.flatMap((r) => r.limits.map((l) => l.devMaxVattr)).find((x) => Number.isFinite(x)) ?? 16;
const telemCount = results.reduce((acc, r) => acc + r.telem.length, 0);
const canRemap = telemCount > 0 && maxLive > 0 && maxLive <= devMaxVattr;

const summary = {
  diagnosticOnly: true,
  sourceBundleArtifactId: 18263729044,
  sourceBundleRunId: 52806943942,
  mode,
  rendererClass: "swiftshader_functional_only",
  perfClaimAllowed: false,
  telemCount,
  maxLiveVertexAttributes: maxLive,
  deviceMaxVertexAttributes: devMaxVattr,
  canRemapCoherently: canRemap,
  runs: results,
};
writeFileSync(join(outRoot, `${mode}-summary.json`), JSON.stringify(summary, null, 2) + "\n");
console.log(`Z2_VATTR_SUMMARY mode=${mode} runs=${results.length} telem_count=${telemCount} max_live=${maxLive} dev_max_vattr=${devMaxVattr} can_remap=${canRemap}`);

if (mode === "telemetry" && telemCount === 0) {
  throw new Error("telemetry mode captured ZERO Z2_VATTR_TELEM lines — blocked/failed");
}

if (mode === "remap") {
  for (const r of results) {
    if (r.timedOut || r.exitStatus.code !== 0) throw new Error(`remap run ${r.run} exited abnormally: ${JSON.stringify(r.exitStatus)}`);
    if (r.aborted.length > 0) throw new Error(`remap run ${r.run} aborted: ${JSON.stringify(r.aborted)}`);
    if (r.remapped.length === 0) throw new Error(`remap run ${r.run} did NOT log Z2_VATTR_REMAP_APPLIED`);
    if (r.shaderRefusals.refusals !== 0) throw new Error(`remap run ${r.run} had shader refusals: ${JSON.stringify(r.shaderRefusals)}`);
    if (r.unsupportedPipelineLines.length > 0) throw new Error(`remap run ${r.run} had unsupported pipelines: ${JSON.stringify(r.unsupportedPipelineLines)}`);
    if (!r.rendererStats || (r.rendererStats.draws ?? 0) <= 0 || (r.rendererStats.errors ?? 0) !== 0 || (r.rendererStats.lost ?? 0) !== 0) {
      throw new Error(`remap run ${r.run} bad renderer stats: ${JSON.stringify(r.rendererStats)}`);
    }
    // Mandatory #7027: animated moving in-window cube9ff AND cube11 frames!
    for (const cname of ["cube9ff", "cube11"]) {
      const a = r.animChecks[cname];
      if (!a || !a.ok) throw new Error(`remap run ${r.run} animated frame check failed for ${cname}: ${JSON.stringify(a)}`);
    }
    // Mandatory #7026: same-page browser VM shutdown (await vm.exited -> halt, code===0)!
    const mc = r.machineClose;
    if (!mc || mc.timedOut || mc.syncExitCode !== 0 || mc.poweroffMarker !== true || mc.exit?.code !== 0 || mc.exit?.kind !== "halt" || mc.exit?.reason !== "halt") {
      throw new Error(`remap run ${r.run} failed same-page browser VM shutdown: ${JSON.stringify(mc)}`);
    }
    for (const s of r.stages) {
      if (!s.hasBegin || !s.hasEndOk || s.missingMarkers.length > 0) {
        throw new Error(`remap run ${r.run} stage ${s.name} failed: ${JSON.stringify(s)}`);
      }
    }
  }
  console.log("Z2_VATTR_REMAP_DUAL_PASS runs=2 kwd3d9=PASS kwd3d11=PASS cube9ff_anim=PASS cube11_anim=PASS refused_pipelines=0 same_page_vm_halt=PASS");
}
