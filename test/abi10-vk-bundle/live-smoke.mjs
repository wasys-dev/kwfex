// SPDX-License-Identifier: MIT
// Drive pinned upstream browser-check.mjs with Z2's ABI10 manifest contract.
// All guest execution is performed by the GitHub Actions job.
import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";

const [bundleArg, upstreamArg, z2Arg, outArg] = process.argv.slice(2);
if (!bundleArg || !upstreamArg || !z2Arg || !outArg) {
	throw new Error("usage: live-smoke.mjs BUNDLE_DIR UPSTREAM_DIR Z2_CONTRACT_DIR OUT_DIR");
}
const bundle = resolve(bundleArg);
const upstream = resolve(upstreamArg);
const z2Dir = resolve(z2Arg);
const outRoot = resolve(outArg);
mkdirSync(outRoot, { recursive: true });
const contract = await import(pathToFileURL(join(z2Dir, "abi10-dxvk-manifest.mjs")).href);
const oracle = await import(pathToFileURL(join(z2Dir, "abi10-dxvk-oracle.mjs")).href);
const manifestPath = join(bundle, "abi10-bundle-manifest.json");
const manifest = JSON.parse(readFileSync(manifestPath, "utf8"));
const manifestResult = contract.validateAbi10ManifestObject(manifest);
if (!manifestResult.ok || manifest.abi !== 10 || manifest.guestArch !== "x86_64" || manifest.dxvkVersion !== "1.10.3") {
	throw new Error("live smoke received a mismatched ABI/architecture/DXVK bundle");
}

const browserScript = join(upstream, "test/wine/browser-check.mjs");
const peSourcePath = join(upstream, "test/wine/pe/kwd3d.c");
const peSource = readFileSync(peSourcePath, "utf8");
const peSourceSha256 = createHash("sha256").update(peSource).digest("hex");
assertSourceFrameCount(peSource);
const expected = [
	{ name: "vk", exe: "vk", markers: ["vk: passed"] },
	{ name: "d3d9dxvk", exe: "d3d9", markers: ["d3d9: passed", "ok   clear: 51 102 204", "ok   triangle: 0 255 0", "frames/s"] },
	{ name: "d3d11dxvk", exe: "d3d11", markers: ["d3d11: passed", "ok   clear: 51 102 204", "ok   outside the triangle: 51 102 204", "ok   triangle: 0 255 0", "frames/s"] },
];
function assertSourceFrameCount(source) {
	if (!/^#define FRAMES 60$/m.test(source)) throw new Error("pinned kwd3d probe no longer presents exactly 60 frames per D3D stage");
	const d3d9 = source.match(/static int d3d9\(void\)([\s\S]*?)(?=static int d3d11\(void\))/)?.[1] ?? "";
	const d3d11 = source.match(/static int d3d11\(void\)([\s\S]*?)(?=static int d3d12\(void\))/)?.[1] ?? "";
	for (const [name, body, presentCall] of [
		["D3D9", d3d9, "IDirect3DDevice9_Present"],
		["D3D11", d3d11, "IDXGISwapChain_Present"],
	]) {
		if (!/for \(int i = 0; i < FRAMES; i\+\+\)/.test(body) || !body.includes(presentCall) || !/FRAMES \/ \(now\(\) - t\)/.test(body)) {
			throw new Error(`pinned ${name} probe no longer proves its 60-present loop`);
		}
	}
}
const argsManifest = {
	...manifest,
	assets: {
		...manifest.assets,
		kernel: { ...manifest.assets.kernel, path: resolve(bundle, manifest.assets.kernel.path) },
		wineData: { ...manifest.assets.wineData, path: resolve(bundle, manifest.assets.wineData.path) },
	},
};
const allRuns = [];
function assert(ok, message) {
	if (!ok) throw new Error(message);
}
function makeStepFile(runNo, path) {
	const steps = expected.map((stage) => {
		const label = `C3_ABI10_RUN${runNo}_${stage.name.toUpperCase()}`;
		const setup = stage.name === "vk" ? "true" : "kw-dxvk wow64 dxvk-1";
		return {
			name: `run-${runNo}-${stage.name}`,
			timeout: stage.name === "vk" ? 180 : 300,
			shotAt: 30,
			cmd: `set +e; printf '%s\\n' '${label}_BEGIN'; ${setup} && wine /mnt/wine-test/pe/kwd3d.exe ${stage.exe}; rc=$?; printf '%s rc=%s\\n' '${label}_END' "$rc"; exit "$rc"`,
		};
	});
	writeFileSync(path, `${JSON.stringify({ steps }, null, 2)}\n`);
}
async function runBrowser(runNo) {
	const dir = join(outRoot, `run-${runNo}`);
	mkdirSync(dir, { recursive: true });
	const stepsFile = join(dir, "steps.json");
	makeStepFile(runNo, stepsFile);
	const args = oracle.buildBrowserCheckArgs(argsManifest, {
		browserCheckScript: browserScript,
		outDir: dir,
		memMiB: 3072,
		cpus: 1,
		timeoutSecs: 300,
	});
	const probeAt = args.indexOf("--probes");
	if (probeAt >= 0) args[probeAt + 1] = "vk,d3d9@dxvk-1,d3d11@dxvk-1";
	args.push("--steps-file", stepsFile, "--env", "KWVK_STATS=1");
	const stdout = [];
	const stderr = [];
	let timedOut = false;
	const child = spawn(process.execPath, ["--experimental-strip-types", ...args], {
		cwd: upstream,
		stdio: ["ignore", "pipe", "pipe"],
		env: process.env,
	});
	child.stdout.on("data", (chunk) => stdout.push(Buffer.from(chunk)));
	child.stderr.on("data", (chunk) => stderr.push(Buffer.from(chunk)));
	const timer = setTimeout(() => {
		timedOut = true;
		child.kill("SIGTERM");
	}, 26 * 60 * 1000);
	const status = await new Promise((resolveStatus) => {
		child.once("close", (code, signal) => resolveStatus({ code, signal }));
	});
	clearTimeout(timer);
	const stdoutText = Buffer.concat(stdout).toString("utf8");
	const stderrText = Buffer.concat(stderr).toString("utf8");
	writeFileSync(join(dir, "browser-check.stdout.txt"), stdoutText);
	writeFileSync(join(dir, "browser-check.stderr.txt"), stderrText);
	const pagePath = join(dir, "page.log");
	const consolePath = join(dir, "console.log");
	const chromiumPath = join(dir, "chromium.log");
	const pageLog = readFileSync(pagePath, "utf8");
	const guestConsole = readFileSync(consolePath, "utf8");
	const chromiumLog = readFileSync(chromiumPath, "utf8");
	const resultPath = join(dir, "result.json");
	const vmReport = JSON.parse(readFileSync(resultPath, "utf8"));
	assert(!timedOut, `browser-check run ${runNo} exceeded its deadline`);
	assert(status.code === 0 && status.signal === null, `browser-check run ${runNo} did not exit naturally with code 0: ${JSON.stringify(status)}`);
	assert(!vmReport.error, `browser guest run ${runNo} reported an error: ${vmReport.error}`);

	const stages = [];
	for (const stage of expected) {
		const name = `run-${runNo}-${stage.name}`;
		const logPath = join(dir, `${name}.log`);
		const log = readFileSync(logPath, "utf8");
		const marker = `C3_ABI10_RUN${runNo}_${stage.name.toUpperCase()}`;
		assert(log.includes(`${marker}_BEGIN`), `${name} is missing its unique guest begin marker`);
		assert(log.includes(`${marker}_END rc=0`), `${name} is missing its successful guest end marker`);
		for (const needle of stage.markers) assert(log.includes(needle), `${name} is missing exact guest evidence: ${needle}`);
		const hostStage = pageLog.indexOf(`${name}: exit 0`);
		assert(hostStage >= 0, `${name} has no successful browser-page completion line`);
		stages.push({
			name: stage.name,
			log: `${name}.log`,
			guestMarkers: ["BEGIN", "END rc=0"],
			requiredOutput: stage.markers,
			presentCallsFromPinnedGuestLoop: stage.name === "vk" ? 0 : 60,
			probeSourceSha256: stage.name === "vk" ? null : peSourceSha256,
		});
	}
	assert(pageLog.indexOf(`run-${runNo}-d3d9dxvk: exit 0`) < pageLog.indexOf(`run-${runNo}-d3d11dxvk: exit 0`),
		`run ${runNo} D3D9 -> D3D11 stage order is not preserved`);
	const refusals = oracle.countCaptureShaderRefusals(dir);
	assert(refusals.refusals === 0, `run ${runNo} captured ${refusals.refusals} shader refusal(s)`);
	const unsupported = oracle.findUnsupportedPipelineLines(`${pageLog}\n${guestConsole}\n${stderrText}`);
	assert(unsupported.length === 0, `run ${runNo} found unsupported pipeline reports: ${unsupported.join(" | ")}`);
	const adapterLine = pageLog.split(/\r?\n/).find((line) => /WebGPU adapter:/i.test(line)) ?? "";
	const rendererInfo = `${adapterLine} ${JSON.stringify(vmReport.vkStatus ?? {})} ${JSON.stringify(vmReport.vk?.stats?.renderer ?? {})}`;
	const rendererClass = oracle.classifyRenderer(rendererInfo);
	assert(rendererClass === "swiftshader_functional_only", `run ${runNo} renderer is not explicitly classified as SwiftShader: ${rendererInfo}`);
	const rendererStats = vmReport.vk?.stats?.renderer ?? null;
	assert(rendererStats && Number.isFinite(rendererStats.draws) && rendererStats.draws > 0,
		`run ${runNo} has no positive Vulkan draw count in KWVK stats: ${JSON.stringify(rendererStats)}`);
	assert(Number.isFinite(rendererStats.presents) && rendererStats.presents >= 120,
		`run ${runNo} did not report at least 120 Vulkan presents for the ordered 60-frame D3D9 and D3D11 loops: ${JSON.stringify(rendererStats)}`);
	assert((rendererStats.lost ?? 0) === 0 && (rendererStats.errors ?? 0) === 0,
		`run ${runNo} reports Vulkan loss or renderer errors: ${JSON.stringify(rendererStats)}`);
	const outputText = [
		"=== browser-check stdout ===", stdoutText,
		"=== browser-check stderr ===", stderrText,
		"=== page.log ===", pageLog,
		"=== console.log ===", guestConsole,
		"=== Chromium stderr ===", chromiumLog,
		...expected.flatMap((stage) => [`=== ${stage.name} guest output ===`, readFileSync(join(dir, `run-${runNo}-${stage.name}.log`), "utf8")]),
	].join("\n");
	writeFileSync(join(dir, "output.txt"), outputText);
	writeFileSync(join(dir, "stderr.txt"), `${stderrText}\n=== Chromium stderr ===\n${chromiumLog}\n=== complete guest console ===\n${guestConsole}`);
	const report = {
		run: runNo,
		abi: manifest.abi,
		unkernelPin: manifest.unkernelPin,
		guestArch: manifest.guestArch,
		dxvkVersion: manifest.dxvkVersion,
		profile: "x86_64_kwemu_up_abi10",
		guestBootAndVkEnumeration: true,
		orderedStages: stages,
		browserDriver: { exitCode: status.code, signal: status.signal, timedOut, driverProcessExited: true, upstreamBrowserCheckKillsChromiumAfterReport: true },
		rendererClass,
		perfClaimAllowed: false,
		kwvkStatsRequested: true,
		kwvkStatsFromRuntime: rendererStats,
		minimumVerifiedOrderedPresents: 120,
		shaderRefusals: refusals,
		unsupportedPipelineLines: unsupported,
	};
	writeFileSync(join(dir, "run-report.json"), `${JSON.stringify(report, null, 2)}\n`);
	return report;
}

try {
	for (const runNo of [1, 2]) allRuns.push(await runBrowser(runNo));
	const summary = {
		abi: 10,
		unkernelPin: manifest.unkernelPin,
		guestArch: manifest.guestArch,
		dxvkVersion: manifest.dxvkVersion,
		rendererClass: "swiftshader_functional_only",
		perfClaimAllowed: false,
		kwvkStatsRequested: true,
		orderedDualRunPass: allRuns.length === 2 && allRuns.every((run) => run.orderedStages.length === 3),
		runs: allRuns,
		machineCloseEvidence: "machine-close/close-report.json (separate exact kernel halt oracle)",
	};
	writeFileSync(join(outRoot, "live-smoke-summary.json"), `${JSON.stringify(summary, null, 2)}\n`);
	for (const run of allRuns) console.log(`ABI10_BROWSER_RUN_PASS run=${run.run} abi=10 guest_arch=x86_64 dxvk=1.10.3 stages=vk,d3d9dxvk,d3d11dxvk renderer_class=${run.rendererClass} perf_claim_allowed=false kwvk_stats=1`);
	console.log("ABI10_BROWSER_DUAL_RUN_PASS runs=2 stage_order=vk_then_d3d9_then_d3d11 markers=unique per_run=true");
} catch (error) {
	writeFileSync(join(outRoot, "live-smoke-failure.txt"), String(error?.stack ?? error));
	throw error;
}
