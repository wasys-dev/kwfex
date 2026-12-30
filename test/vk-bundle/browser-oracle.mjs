import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { evaluateVkBrowserRun } from "../../vendor/z2-wasys/integration/upstream-vk-browser/vk-browser-oracle.mjs";

function parseArgs(argv) {
	const values = {};
	for (let i = 0; i < argv.length; i += 2) {
		const key = argv[i];
		if (!key?.startsWith("--") || !argv[i + 1]) throw new Error(`bad argument near ${key}`);
		values[key.slice(2)] = argv[i + 1];
	}
	for (const key of ["kernel", "disk", "naga", "probe", "vert", "frag", "out"]) {
		if (!values[key]) throw new Error(`missing --${key}`);
	}
	return values;
}

function readJson(path) {
	try {
		return JSON.parse(readFileSync(path, "utf8"));
	} catch {
		return undefined;
	}
}

function readText(path) {
	try {
		return readFileSync(path, "utf8");
	} catch {
		return "";
	}
}

function runBrowser({ upstreamRoot, options, outputDir, every, clickAt = 4 }) {
	mkdirSync(outputDir, { recursive: true });
	const args = [
		join(upstreamRoot, "test/vk/x86-game-check.mjs"),
		"--kernel", options.kernel,
		"--disk", options.disk,
		"--out", outputDir,
		"--wayland",
		"--every", String(every),
		"--click", `${clickAt}:128,128`,
		"--capture-shaders",
		"--",
		"/game/vk_wayland_probe",
		"--vert", "/game/probe.vert.spv",
		"--frag", "/game/probe.frag.spv",
	];
	const run = spawnSync(process.execPath, args, {
		cwd: upstreamRoot,
		env: { ...process.env, KW_BUILD: join(upstreamRoot, "vendor/build") },
		encoding: "utf8",
		maxBuffer: 64 * 1024 * 1024,
		timeout: 900_000,
	});
	writeFileSync(join(outputDir, "host.stdout.txt"), run.stdout || "");
	writeFileSync(join(outputDir, "host.stderr.txt"), run.stderr || "");
	const result = readJson(join(outputDir, "result.json"));
	const guestLog = readText(join(outputDir, "output.txt"));
	return {
		args,
		process: { status: run.status, signal: run.signal, error: run.error?.message || null },
		result,
		guestLog,
		pageLog: readText(join(outputDir, "page.log")),
		consoleLog: readText(join(outputDir, "console.log")),
		chromiumLog: readText(join(outputDir, "chromium.log")),
		outputDir,
	};
}

function sampleFrames(outputDir) {
	const run = spawnSync("python3", [
		resolve("test/vk-bundle/sample-frames.py"),
		outputDir,
	], { encoding: "utf8", maxBuffer: 8 * 1024 * 1024 });
	if (run.status !== 0) throw new Error(`PNG sample failed: ${run.stderr || run.stdout}`);
	return JSON.parse(run.stdout);
}

function markerRgb(log, phase) {
	const line = log.match(new RegExp(`^VK_PROBE_FRAME\\s+idx=\\d+\\s+phase=${phase}\\s+rgb=(\\d+),(\\d+),(\\d+)$`, "m"));
	return line ? line.slice(1).map(Number) : null;
}

function rgbDistance(a, b) {
	return Math.max(...a.map((channel, index) => Math.abs(channel - b[index])));
}

function nearestFrame(frames, expectedRgb) {
	const candidates = frames.filter((frame) => frame.black < 0.99);
	candidates.sort((a, b) => rgbDistance(a.rgb, expectedRgb) - rgbDistance(b.rgb, expectedRgb));
	return candidates[0];
}

const options = parseArgs(process.argv.slice(2));
for (const key of ["kernel", "disk", "naga", "probe", "vert", "frag"]) {
	options[key] = resolve(options[key]);
	if (!existsSync(options[key])) throw new Error(`missing ${key} input: ${options[key]}`);
}
const outRoot = resolve(options.out);
const upstreamRoot = resolve("vendor/unkernel");
const out = join(outRoot, "primary-every-2s");
const sampled = join(outRoot, "pixel-sample-every-0_5s");
mkdirSync(outRoot, { recursive: true });

const translationPath = join(outRoot, "successful-wgsl-translations.json");
const translation = spawnSync(process.execPath, [
	"--experimental-strip-types",
	resolve("test/vk-bundle/translate-shaders.mjs"),
	resolve(options.naga),
	resolve(options.vert),
	resolve(options.frag),
	translationPath,
], { encoding: "utf8", maxBuffer: 16 * 1024 * 1024 });
writeFileSync(join(outRoot, "translation.stdout.txt"), translation.stdout || "");
writeFileSync(join(outRoot, "translation.stderr.txt"), translation.stderr || "");
if (translation.status !== 0) throw new Error(`pinned Naga translation failed: ${translation.stderr || translation.stdout}`);
const translated = readJson(translationPath);

// First run is the exact Z2 cadence and click invocation. The second run uses
// an earlier click and denser observation only to capture the post-click pixel;
// it must pass the same guest, renderer, and shutdown checks and is not a fallback.
const primary = runBrowser({ upstreamRoot, options, outputDir: out, every: 2 });
const pixelRun = runBrowser({ upstreamRoot, options, outputDir: sampled, every: 0.1, clickAt: 2 });
const pixelSamples = sampleFrames(sampled);

const guestExit = primary.guestLog.match(/^program status (\d+) after (\d+) s$/m);
const guestExitCode = guestExit ? Number(guestExit[1]) : null;
const cleanGuestMarker = /^VK_PROBE_EXIT\s+status=0\s+.*clicked=1\s+clean=1$/m.test(primary.guestLog);
const init = primary.guestLog.match(/^VK_PROBE_INIT\s+api=([\d.]+)\s+device="([^"]+)"/m);
const rendererLine = primary.pageLog.match(/^.*WebGPU adapter:\s*(.*)$/m)?.[1] || "";
const rendererEvidence = `${rendererLine}\n${primary.pageLog}`;
const refusals = readdirSync(out).filter((name) => /^shader-fail-\d+\.json$/.test(name)).length;
const beforeMarker = markerRgb(primary.guestLog, "before");
const afterMarker = markerRgb(primary.guestLog, "after");
const beforeSample = beforeMarker ? nearestFrame(pixelSamples.frames, beforeMarker) : undefined;
const afterSample = afterMarker ? nearestFrame(pixelSamples.frames, afterMarker) : undefined;

const primaryWayland = primary.result?.wayland || {};
const renderer = primary.result?.stats?.renderer || {};
const rendererErrorLines = primary.pageLog.split(/\r?\n/).filter((line) =>
	/\[vk\].*(refused|error|lost)|WebGPU.*(?:error|lost)/i.test(line),
);
const report = {
	exit: {
		timedOut: primary.process.error !== null || guestExitCode === null || guestExitCode === 137,
		code: guestExitCode,
		clean: primary.process.status === 0 && primary.result?.exitCode === 0 && guestExitCode === 0 && cleanGuestMarker,
	},
	rendererInfo: rendererEvidence,
	guestLog: primary.guestLog,
	wayland: primaryWayland,
	beforeFrame: beforeSample ? { ...beforeSample } : undefined,
	afterFrame: afterSample ? { ...afterSample } : undefined,
	captureShaders: {
		refusals,
		shaders: (translated?.shaders || []).map(({ stage, wgsl }) => ({ stage, wgsl })),
	},
};
const evaluation = evaluateVkBrowserRun(report);

const sampleRunExit = pixelRun.guestLog.match(/^program status (\d+) after (\d+) s$/m);
const sampleRunClean = pixelRun.process.status === 0 && pixelRun.result?.exitCode === 0 &&
	Number(sampleRunExit?.[1]) === 0 && /^VK_PROBE_EXIT\s+status=0\s+.*clicked=1\s+clean=1$/m.test(pixelRun.guestLog);
const framePixelMatches = (sample, rgb) => !!sample && sample.black < 0.99 && sample.mean >= 5 &&
	rgbDistance(sample.rgb, rgb) <= 16;
const visualEvidence = {
	method: "center pixel selected by matching the guest-emitted before and after RGB markers in saved Wayland PNGs",
	primaryCadenceSeconds: 2,
	supplementalCadenceSeconds: 0.1,
	supplementalClickAtSeconds: 2,
	primaryCapturedFrames: primary.result?.wayland?.frames || [],
	supplementalCapturedFrames: pixelRun.result?.wayland?.frames || [],
	beforeFrame: beforeSample || null,
	afterFrame: afterSample || null,
	beforePixelMatchesGuestRgb: framePixelMatches(beforeSample, beforeMarker || []),
	afterPixelMatchesGuestRgb: framePixelMatches(afterSample, afterMarker || []),
	supplementalGuestExitCode: sampleRunExit ? Number(sampleRunExit[1]) : null,
	supplementalCleanExit: sampleRunClean,
};
const failures = [...evaluation.failures];
if (primary.process.status !== 0) failures.push(`x86_game_check_exit:${primary.process.status}`);
if (primary.result?.exitCode !== 0) failures.push(`vm_exec_exit:${primary.result?.exitCode}`);
if (!sampleRunClean) failures.push("supplemental_pixel_run_not_clean");
if (!visualEvidence.beforePixelMatchesGuestRgb) failures.push("before_png_pixel_does_not_match_guest_rgb");
if (!visualEvidence.afterPixelMatchesGuestRgb) failures.push("after_png_pixel_does_not_match_guest_rgb");
if (renderer.errors !== undefined && renderer.errors !== 0) failures.push(`renderer_errors:${renderer.errors}`);
if (rendererErrorLines.length) failures.push(`renderer_failure_signals:${rendererErrorLines.length}`);
if (!init) failures.push("missing_vk_init_for_report");

const finalReport = {
	protocol: "C3 vk bundle live browser proof",
	upstreamCommit: "3aa13b15fb25da369d3ce861cd1b6f6ae491624d",
	z2FixtureCommit: "185dc5e4d42ee5cc1f740b62511b3f771978b675",
	primaryInvocation: primary.args,
	primaryHostProcess: primary.process,
	primaryVmResult: primary.result,
	primaryGuestExitCode: guestExitCode,
	primaryGuestElapsedSeconds: guestExit ? Number(guestExit[2]) : null,
	cleanGuestMarker,
	rendererInfo: rendererEvidence,
	rendererErrorLines,
	rendererClass: evaluation.rendererClass,
	perfClaimAllowed: false,
	wayland: primaryWayland,
	shaderRefusals: refusals,
	translatedShaderCount: translated?.shaders?.length || 0,
	translationPath: translationPath,
	visualEvidence,
	oracle: evaluation,
	failures,
	ok: failures.length === 0,
};
writeFileSync(join(outRoot, "vk-browser-report.json"), `${JSON.stringify(finalReport, null, 2)}\n`);
console.log(`VK_BROWSER_ORACLE=${finalReport.ok ? "PASS" : "FAIL"}`);
console.log(`VK_BROWSER_RENDERER_CLASS=${evaluation.rendererClass}`);
console.log("VK_BROWSER_PERF_CLAIM_ALLOWED=false");
console.log(`VK_BROWSER_GUEST_PHASE_MARKERS=${JSON.stringify(primary.guestLog.split(/\r?\n/).filter((line) => /^VK_PROBE_(INIT|SWAPCHAIN|SHADERS|CLICK|FRAME|EXIT)\b/.test(line)))}`);
console.log(`VK_BROWSER_VISUAL_EVIDENCE=${JSON.stringify(visualEvidence)}`);
console.log(`VK_BROWSER_GUEST_EXIT=${guestExitCode}`);
console.log(`VK_BROWSER_WAYLAND_EXTERNAL_COMMITS=${primaryWayland.externalCommits ?? 0}`);
console.log(`VK_BROWSER_WAYLAND_RESOLVES=${primaryWayland.resolves ?? 0}`);
console.log(`VK_BROWSER_WAYLAND_NULLS=${primaryWayland.nulls ?? "missing"}`);
console.log(`VK_BROWSER_WGSL_TRANSLATIONS=${translated?.shaders?.length || 0}`);
console.log(`VK_BROWSER_SHADER_REFUSALS=${refusals}`);
console.log(`VK_BROWSER_FAILURES=${JSON.stringify(failures)}`);
if (failures.length) process.exitCode = 1;
