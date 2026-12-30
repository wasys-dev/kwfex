// SPDX-License-Identifier: MIT
// Runs #91 diagnostic bundle 18263729044 against an isolated vk-host.ts overlay
// (--tree OVERLAY_DIR) to capture exact vertex-attribute telemetry and verify
// coherent dense VS-input remapping on live D3D9 + D3D11 DXVK 1.10.3.
import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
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
const manifest = JSON.parse(readFileSync(join(bundle, "abi10-bundle-manifest.json"), "utf8"));
const browserScript = join(upstream, "test/wine/browser-check.mjs");

const stagesSpec = mode === "telemetry"
  ? [{ name: "d3d9dxvk", exe: "d3d9", markers: ["d3d9: passed", "ok   triangle: 0 255 0"] }]
  : [
      { name: "vk", exe: "vk", markers: ["vk: passed"] },
      { name: "d3d9dxvk", exe: "d3d9", markers: ["d3d9: passed", "ok   clear: 51 102 204", "ok   triangle: 0 255 0", "frames/s"] },
      { name: "d3d11dxvk", exe: "d3d11", markers: ["d3d11: passed", "ok   clear: 51 102 204", "ok   outside the triangle: 51 102 204", "ok   triangle: 0 255 0", "frames/s"] },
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

function sha256File(p) {
  return createHash("sha256").update(readFileSync(p)).digest("hex");
}

const results = [];
for (let runNo = 1; runNo <= runsCount; ++runNo) {
  const dir = join(outRoot, `run-${runNo}`);
  mkdirSync(dir, { recursive: true });
  const steps = stagesSpec.map((st) => {
    const lbl = `Z2_VATTR_${mode.toUpperCase()}_R${runNo}_${st.name.toUpperCase()}`;
    const setup = st.name === "vk" ? "true" : "kw-dxvk wow64 dxvk-1";
    return {
      name: `run-${runNo}-${st.name}`,
      timeout: st.name === "vk" ? 180 : 300,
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
    "--probes", stagesSpec.map((s) => (s.name === "vk" ? "vk" : `${s.exe}@dxvk-1`)).join(","),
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
  const child = spawn(process.execPath, bcArgs, { cwd: upstream, stdio: ["ignore", "pipe", "pipe"], env: process.env });
  child.stdout.on("data", (d) => stdoutChunks.push(Buffer.from(d)));
  child.stderr.on("data", (d) => stderrChunks.push(Buffer.from(d)));
  const th = setTimeout(() => { timedOut = true; child.kill("SIGTERM"); }, 22 * 60 * 1000);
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
  const remapped = parseJsonLines("Z2_VATTR_REMAP_APPLIED", combined);
  const aborted = parseJsonLines("Z2_VATTR_REMAP_ABORT", combined);
  const adapterLimits = parseJsonLines("Z2_VATTR_ADAPTER_LIMITS", combined);
  const refusals = oracle.countCaptureShaderRefusals(dir);
  const unsupported = oracle.findUnsupportedPipelineLines(combined);

  const shots = {};
  for (const f of readdirSync(dir).filter((x) => x.endsWith(".png")).sort()) {
    shots[f] = sha256File(join(dir, f));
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

  const rendererStats = vmReport.vk?.stats?.renderer ?? null;
  const outputTxt = [
    "=== browser-check stdout ===", stdout,
    "=== browser-check stderr ===", stderr,
    "=== page.log ===", pageLog,
    "=== console.log ===", consoleLog,
    "=== chromium.log ===", chromiumLog,
  ].join("\n");
  writeFileSync(join(dir, "output.txt"), outputTxt);
  writeFileSync(join(dir, "stderr.txt"), `${stderr}\n=== chromium ===\n${chromiumLog}`);

  const runRec = {
    run: runNo,
    mode,
    exitStatus: status,
    timedOut,
    rendererClass: "swiftshader_functional_only",
    perfClaimAllowed: false,
    rendererStats,
    shaderRefusals: refusals,
    unsupportedPipelineLines: unsupported,
    adapterLimits,
    telem,
    remapped,
    aborted,
    shots,
    stages: stageResults,
  };
  results.push(runRec);
  writeFileSync(join(dir, "run-summary.json"), JSON.stringify(runRec, null, 2) + "\n");
}

const maxLive = Math.max(0, ...results.flatMap((r) => r.telem.map((t) => t.liveCount || 0)));
const devMaxVattr = results.flatMap((r) => r.telem.map((t) => t.deviceMaxVertexAttributes)).find((x) => Number.isFinite(x)) ?? 16;
const summary = {
  diagnosticOnly: true,
  sourceBundleArtifactId: 18263729044,
  sourceBundleRunId: 52806943942,
  mode,
  rendererClass: "swiftshader_functional_only",
  perfClaimAllowed: false,
  maxLiveVertexAttributes: maxLive,
  deviceMaxVertexAttributes: devMaxVattr,
  canRemapCoherently: maxLive > 0 && maxLive <= devMaxVattr,
  runs: results,
};
writeFileSync(join(outRoot, `${mode}-summary.json`), JSON.stringify(summary, null, 2) + "\n");
console.log(`Z2_VATTR_SUMMARY mode=${mode} runs=${results.length} max_live=${maxLive} device_max_vattr=${devMaxVattr} can_remap=${summary.canRemapCoherently}`);

if (mode === "remap") {
  for (const r of results) {
    if (r.timedOut || r.exitStatus.code !== 0) throw new Error(`remap run ${r.run} exited abnormally: ${JSON.stringify(r.exitStatus)}`);
    if (r.aborted.length > 0) throw new Error(`remap run ${r.run} aborted: ${JSON.stringify(r.aborted)}`);
    if (r.shaderRefusals.refusals !== 0) throw new Error(`remap run ${r.run} had shader refusals: ${JSON.stringify(r.shaderRefusals)}`);
    if (r.unsupportedPipelineLines.length > 0) throw new Error(`remap run ${r.run} had unsupported pipelines: ${JSON.stringify(r.unsupportedPipelineLines)}`);
    if (!r.rendererStats || (r.rendererStats.draws ?? 0) <= 0 || (r.rendererStats.errors ?? 0) !== 0 || (r.rendererStats.lost ?? 0) !== 0) {
      throw new Error(`remap run ${r.run} bad renderer stats: ${JSON.stringify(r.rendererStats)}`);
    }
    for (const s of r.stages) {
      if (!s.hasBegin || !s.hasEndOk || s.missingMarkers.length > 0) {
        throw new Error(`remap run ${r.run} stage ${s.name} failed: ${JSON.stringify(s)}`);
      }
    }
  }
  console.log("Z2_VATTR_REMAP_DUAL_PASS runs=2 d3d9=PASS d3d11=PASS refused_pipelines=0");
}
