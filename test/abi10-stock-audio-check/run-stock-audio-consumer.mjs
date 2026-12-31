// SPDX-License-Identifier: MIT
// One normal audio scenario for C3's already-running ABI 10 official page.
import { createHash } from "node:crypto";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import { resolve } from "node:path";

export const CONSUMER_CONTRACT_VERSION = "official-page-consumer-v1";
export const CONSUMER_SCENARIO_ID = "c1-stock-dmix-audio-tail";

const PINNED_UPSTREAM = "242405bba3ba617b63044c03e6d7d8ce53bf82f1";
const PINNED_PE_SHA256 = "1a48fa7c8a6e7e2a17af904bac7329d67ee01b48e47869a3f52bdb9fa7950929";
const EXPECTED_RATE = 48_000;
const EXPECTED_FRAMES = 14_400;
const TAIL_TOLERANCE_MS = 2;
const DEFAULT_GUEST_PE = "/tmp/c1-pe-scene-probe.exe";

class ScenarioError extends Error {
	constructor(kind, message) {
		super(message);
		this.kind = kind;
	}
}

const shellQuote = (value) => `'${String(value).replaceAll("'", "'\\''")}'`;
const asObject = (value) => value && typeof value === "object" ? value : {};
const finiteNumber = (value) => Number.isFinite(Number(value)) ? Number(value) : null;
const toBytes = (value) => {
	if (value instanceof Uint8Array) return Buffer.from(value.buffer, value.byteOffset, value.byteLength);
	if (ArrayBuffer.isView(value)) return Buffer.from(value.buffer, value.byteOffset, value.byteLength);
	if (value instanceof ArrayBuffer) return Buffer.from(value);
	return null;
};

function getNamedBlock(text, name) {
	const start = text.indexOf(name);
	if (start < 0) return "";
	const open = text.indexOf("{", start + name.length);
	if (open < 0) return "";
	let depth = 0;
	for (let i = open; i < text.length; i++) {
		if (text[i] === "{") depth++;
		if (text[i] === "}" && --depth === 0) return text.slice(open + 1, i);
	}
	return "";
}

function inspectDmixRoute(output) {
	const text = String(output ?? "");
	const asoundStart = text.indexOf("C1_ASOUND_CONF_BEGIN");
	const asoundEnd = text.indexOf("C1_ASOUND_CONF_END", asoundStart + 1);
	const config = asoundStart >= 0 && asoundEnd > asoundStart
		? text.slice(asoundStart + "C1_ASOUND_CONF_BEGIN".length, asoundEnd)
		: text;
	const defaultBlock = getNamedBlock(config, "pcm.!default");
	const mixBlock = getNamedBlock(config, "pcm.kwmix");
	const soundSetting = text.match(/C1_KW_WINE_SOUND=([^\r\n]*)/i)?.[1]?.trim().toLowerCase() ?? "unknown";
	const devicePresent = /C1_SOUND_DEVICE=present\b/.test(text);
	const defaultSelectsMix = /slave\.pcm\s*["']?kwmix["']?/i.test(defaultBlock);
	const mixIsDmix = /\btype\s+dmix\b/i.test(mixBlock);
	const routesToNull = /slave\.pcm\s*["']?null["']?/i.test(defaultBlock) || /C1_SOUND_DEVICE=absent\b/.test(text);
	const disabled = soundSetting === "0" || soundSetting === "null" || soundSetting === "false";
	const settingKnown = soundSetting !== "unknown";
	return {
		active: devicePresent && defaultSelectsMix && mixIsDmix && !routesToNull && !disabled && settingKnown,
		devicePresent,
		soundSetting,
		settingKnown,
		defaultSelectsMix,
		mixIsDmix,
		routesToNull,
		configText: config.trim(),
	};
}

function unsafeScenarioOptions(options) {
	const env = asObject(options.env);
	const wineSound = String(env.KW_WINE_SOUND ?? options.KW_WINE_SOUND ?? "").toLowerCase();
	const args = Array.isArray(options.launchArgs) ? options.launchArgs.map(String) : [];
	const extraArgs = Array.isArray(options.args) ? options.args.map(String) : [];
	const command = [options.command, options.launchCommand, ...args, ...extraArgs].filter(Boolean).join(" ");
	return {
		noSound: /(?:^|\s)-nosound(?:\s|$)/i.test(command),
		mutedRoute: wineSound === "null" || wineSound === "0" || wineSound === "false",
	};
}

async function loadPinnedPe(options) {
	let bytes = toBytes(options.peBytes);
	let source = "scenarioOptions.peBytes";
	if (!bytes) {
		const hostPath = options.peHostPath ?? options.pePath ?? process.env.C1_PE_HOST_PATH;
		if (typeof hostPath !== "string" || !hostPath) {
			throw new ScenarioError("blocked", "pinned pe_scene_probe.exe was not supplied by the official-page runner");
		}
		try {
			bytes = await readFile(hostPath);
			source = resolve(hostPath);
		} catch (error) {
			throw new ScenarioError("blocked", `could not read pinned PE input: ${error.message}`);
		}
	}
	const sha256 = createHash("sha256").update(bytes).digest("hex");
	if (sha256 !== PINNED_PE_SHA256) {
		throw new ScenarioError("fail", `PE SHA-256 mismatch: expected ${PINNED_PE_SHA256}, got ${sha256}`);
	}
	return { bytes, source, sha256, size: bytes.byteLength };
}

function makeRouteProbe() {
	return [
		"set +e",
		"if [ -e /dev/snd/pcmC0D0p ]; then echo C1_SOUND_DEVICE=present; else echo C1_SOUND_DEVICE=absent; fi",
		"printf 'C1_KW_WINE_SOUND=%s\\n' \"${KW_WINE_SOUND-<unset>}\"",
		"echo C1_ASOUND_CONF_BEGIN",
		"cat /etc/asound.conf 2>/dev/null || true",
		"echo C1_ASOUND_CONF_END",
		"if command -v aplay >/dev/null 2>&1; then aplay -L 2>&1 | sed -n '1,100p'; fi",
	].join("; ");
}

function buildWineCommand(ctx, inner, flavour) {
	if (typeof ctx.relay?.buildWineEnvCommand !== "function") {
		throw new ScenarioError("blocked", "ctx.relay.buildWineEnvCommand is unavailable");
	}
	const command = ctx.relay.buildWineEnvCommand(inner, { flavour, preserveAudioRoute: true });
	if (typeof command !== "string" || !command.trim()) {
		throw new ScenarioError("blocked", "Wine environment builder returned no command");
	}
	return command;
}

function readCounter(snapshot, paths) {
	for (const path of paths) {
		let value = snapshot;
		for (const part of path.split(".")) value = value?.[part];
		const number = finiteNumber(value);
		if (number !== null) return number;
	}
	return null;
}

function findCapture(snapshot) {
	const candidates = [
		snapshot?.audioWorkletCapture,
		snapshot?.outputCapture,
		snapshot?.pcmCapture,
		snapshot?.capture,
		snapshot?.audioWorklet?.capture,
		snapshot?.worklet?.capture,
		snapshot?.soundSink?.capture,
	];
	for (const capture of candidates) {
		if (!capture || typeof capture !== "object") continue;
		let data = toBytes(capture.data) ?? toBytes(capture.pcm);
		if (!data) {
			const encoded = capture.pcmS16LEBase64 ?? capture.pcmS16leBase64 ?? capture.pcmBase64 ?? capture.dataBase64;
			if (typeof encoded === "string") data = Buffer.from(encoded, "base64");
		}
		if (data) return { capture, data };
	}
	return null;
}

function captureDeltaBetween(before, after) {
	const current = findCapture(after);
	if (!current) return null;
	if (current.capture.incremental === true) return current;
	const prior = findCapture(before);
	if (!prior || prior.data.byteLength === 0) return current;
	if (current.data.byteLength >= prior.data.byteLength && current.data.subarray(0, prior.data.byteLength).equals(prior.data)) {
		return { ...current, data: current.data.subarray(prior.data.byteLength) };
	}
	return null;
}

function captureBytes(before, afterPlayback, afterTail) {
	const playback = captureDeltaBetween(before, afterPlayback);
	const tail = captureDeltaBetween(afterPlayback, afterTail);
	if (!playback) return tail;
	if (!tail) return playback;
	const keys = ["stage", "format", "channels", "sampleRate"];
	if (keys.some((key) => playback.capture[key] !== tail.capture[key])) return null;
	return { capture: playback.capture, data: Buffer.concat([playback.data, tail.data]) };
}

function analysePcm(captureResult) {
	if (!captureResult) return { available: false, reason: "snapshotAudio has no interval PCM capture" };
	const { capture, data } = captureResult;
	const format = String(capture.format ?? "s16le").toLowerCase();
	const channels = Math.trunc(finiteNumber(capture.channels) ?? 0);
	const sampleRate = Math.trunc(finiteNumber(capture.sampleRate ?? capture.rate) ?? 0);
	if (channels < 1 || channels > 8 || sampleRate < 8_000 || sampleRate > 192_000) {
		return { available: false, reason: "PCM capture is missing valid channel or sample-rate metadata" };
	}
	let sampleWidth;
	if (["s16le", "pcm_s16le", "int16"].includes(format)) sampleWidth = 2;
	else if (["f32le", "float32le", "float32"].includes(format)) sampleWidth = 4;
	else return { available: false, reason: `unsupported PCM capture format: ${format}` };
	const frameBytes = sampleWidth * channels;
	if (data.byteLength % frameBytes !== 0) return { available: false, reason: "PCM capture ends with a partial frame" };
	const frames = data.byteLength / frameBytes;
	const threshold = finiteNumber(capture.silenceThreshold) ?? (sampleWidth === 2 ? 8 : 0.00025);
	let firstNonSilentFrame = null;
	let lastNonSilentFrame = null;
	for (let frame = 0; frame < frames; frame++) {
		let audible = false;
		for (let channel = 0; channel < channels; channel++) {
			const offset = frame * frameBytes + channel * sampleWidth;
			const value = sampleWidth === 2 ? data.readInt16LE(offset) : data.readFloatLE(offset);
			if (Number.isFinite(value) && Math.abs(value) > threshold) {
				audible = true;
				break;
			}
		}
		if (audible) {
			if (firstNonSilentFrame === null) firstNonSilentFrame = frame;
			lastNonSilentFrame = frame;
		}
	}
	const expectedFramesAtCaptureRate = Math.round(EXPECTED_FRAMES * sampleRate / EXPECTED_RATE);
	const audibleWindowFrames = firstNonSilentFrame === null ? 0 : lastNonSilentFrame - firstNonSilentFrame + 1;
	const tailLossFrames = Math.max(0, expectedFramesAtCaptureRate - audibleWindowFrames);
	const toleranceFrames = Math.ceil(sampleRate * TAIL_TOLERANCE_MS / 1_000);
	return {
		available: true,
		stage: String(capture.stage ?? "unspecified"),
		format,
		channels,
		sampleRate,
		frames,
		firstNonSilentFrame,
		lastNonSilentFrame,
		audibleWindowFrames,
		audibleWindowMs: Number((audibleWindowFrames * 1_000 / sampleRate).toFixed(3)),
		expectedFramesAtCaptureRate,
		expectedAudibleMs: Number((expectedFramesAtCaptureRate * 1_000 / sampleRate).toFixed(3)),
		tailLossFrames,
		tailLossMs: Number((tailLossFrames * 1_000 / sampleRate).toFixed(3)),
		toleranceFrames,
		trailingSilenceFrames: lastNonSilentFrame === null ? frames : frames - lastNonSilentFrame - 1,
		trailingSilenceMs: lastNonSilentFrame === null ? Number((frames * 1_000 / sampleRate).toFixed(3)) : Number(((frames - lastNonSilentFrame - 1) * 1_000 / sampleRate).toFixed(3)),
		data,
	};
}

function counterDelta(before, after, paths) {
	const a = readCounter(before, paths);
	const b = readCounter(after, paths);
	return a === null || b === null ? null : Math.max(0, b - a);
}

function normalizeClose(value, error) {
	if (!value || typeof value !== "object") {
		return {
			samePageVm: false,
			separateBootFallback: false,
			awaitedVmExited: false,
			forcedStop: false,
			timedOut: true,
			syncExitCode: null,
			poweroffMarker: false,
			exit: { code: null, kind: "unknown", reason: error ? String(error.message ?? error) : "shutdown result missing" },
			elapsedMs: null,
		};
	}
	return {
		samePageVm: value.samePageVm === true,
		separateBootFallback: value.separateBootFallback === true ? true : value.separateBootFallback === false ? false : null,
		awaitedVmExited: value.awaitedVmExited === true,
		forcedStop: value.forcedStop === true ? true : value.forcedStop === false ? false : null,
		timedOut: value.timedOut === true ? true : value.timedOut === false ? false : null,
		syncExitCode: value.syncExitCode ?? null,
		poweroffMarker: value.poweroffMarker === true,
		exit: {
			code: value.exit?.code ?? null,
			kind: String(value.exit?.kind ?? "unknown"),
			reason: String(value.exit?.reason ?? "unknown"),
		},
		elapsedMs: finiteNumber(value.elapsedMs),
	};
}

function cleanClose(close) {
	return close.samePageVm === true && close.separateBootFallback === false && close.awaitedVmExited === true &&
		close.forcedStop === false && close.timedOut === false && close.syncExitCode === 0 && close.poweroffMarker === true &&
		close.exit.code === 0 && close.exit.kind === "halt" && close.exit.reason === "halt";
}

function evidenceSafe(value, key = "", seen = new WeakSet()) {
	if (value instanceof Uint8Array || value instanceof ArrayBuffer) {
		return { binaryBytes: value.byteLength, omittedFromJson: true };
	}
	if (typeof value === "string" && /base64/i.test(key) && value.length > 256) {
		return { encodedCharacters: value.length, omittedFromJson: true };
	}
	if (Array.isArray(value)) {
		if (value.length > 256 && value.every((entry) => typeof entry === "number")) {
			return { numericSamples: value.length, omittedFromJson: true };
		}
		return value.map((entry) => evidenceSafe(entry, key, seen));
	}
	if (value && typeof value === "object") {
		if (seen.has(value)) return "[circular]";
		seen.add(value);
		const clean = {};
		for (const [childKey, child] of Object.entries(value)) clean[childKey] = evidenceSafe(child, childKey, seen);
		seen.delete(value);
		return clean;
	}
	return value;
}

async function writeEvidence(outDir, result, pcmData) {
	if (typeof outDir !== "string" || !outDir) return [];
	const root = resolve(outDir);
	await mkdir(root, { recursive: true });
	const pcmPath = "audio-worklet-capture.pcm";
	const jsonPath = "c1-stock-audio-result.json";
	const paths = [...(pcmData ? [pcmPath] : []), jsonPath];
	result.artifacts = paths;
	if (pcmData) {
		await writeFile(resolve(root, pcmPath), pcmData);
	}
	const jsonResult = JSON.parse(JSON.stringify(result, (key, value) => {
		if (value instanceof Uint8Array || value instanceof ArrayBuffer) {
			return { binaryBytes: value.byteLength, omittedFromJson: true };
		}
		if (typeof value === "string" && /base64/i.test(key) && value.length > 256) {
			return { encodedCharacters: value.length, omittedFromJson: true };
		}
		if (Array.isArray(value) && value.length > 256 && value.every((entry) => typeof entry === "number")) {
			return { numericSamples: value.length, omittedFromJson: true };
		}
		return value;
	}));
	await writeFile(resolve(root, jsonPath), `${JSON.stringify(jsonResult, null, 2)}\n`);
	return paths;
}

export async function runOfficialPageScenario(ctx) {
	const options = asObject(ctx?.scenarioOptions);
	const runtimeMeta = {
		wineFlavour: "unknown",
		unixElfArch: "unknown",
		icdPath: "unknown",
		icdArch: "unknown",
		displayBackend: "unknown",
		audioBackend: "unknown",
	};
	let rendererClass = "unknown";
	let status = "BLOCKED";
	let failureReason = null;
	let closeResult;
	let closeError;
	let beforeAudio;
	let afterAudio;
	let finalAudio;
	let renderer = {};
	let route = null;
	let pe = null;
	let routeExec = null;
	let stageExec = null;
	let launchExec = null;
	let launchCommand = null;
	let pcm = null;
	let metrics = { verdict: "not_run" };
	let shutdownCalled = false;
	const errorReasons = [];

	try {
		if (ctx?.contractVersion !== CONSUMER_CONTRACT_VERSION) throw new ScenarioError("blocked", "consumer contract version mismatch");
		if (ctx.runIndex !== 1 || ctx.totalRuns !== 1) throw new ScenarioError("blocked", "C1 requires exactly one normal audio scenario run");
		if (typeof ctx.outDir !== "string" || !ctx.outDir) throw new ScenarioError("blocked", "scenario evidence output directory is unavailable");
		if (ctx.contract?.abi !== 10 || ctx.contract?.unkernelPin !== PINNED_UPSTREAM) {
			throw new ScenarioError("blocked", "official page contract is not the pinned ABI 10 runtime");
		}
		if (!ctx.relay || typeof ctx.relay.exec !== "function" || typeof ctx.relay.writeFile !== "function") {
			throw new ScenarioError("blocked", "same-page relay exec/writeFile helpers are unavailable");
		}
		if (!ctx.telemetry || typeof ctx.telemetry.snapshotAudio !== "function" || typeof ctx.telemetry.snapshotRuntimeMeta !== "function") {
			throw new ScenarioError("blocked", "live audio/runtime telemetry is unavailable");
		}
		const unsafe = unsafeScenarioOptions(options);
		if (unsafe.noSound) throw new ScenarioError("blocked", "-nosound is not valid audio evidence");
		if (unsafe.mutedRoute) throw new ScenarioError("blocked", "KW_WINE_SOUND selects a null/disabled route");

		const meta = await ctx.telemetry.snapshotRuntimeMeta();
		for (const key of Object.keys(runtimeMeta)) runtimeMeta[key] = String(meta?.[key] ?? "unknown");
		if (["wineFlavour", "unixElfArch", "audioBackend"].some((key) => !runtimeMeta[key] || runtimeMeta[key] === "unknown")) {
			throw new ScenarioError("blocked", "live Wine flavour, Unix ELF architecture, and audio backend metadata are required");
		}
		renderer = typeof ctx.telemetry.snapshotRenderer === "function" ? await ctx.telemetry.snapshotRenderer() : {};
		rendererClass = String(renderer?.rendererClass ?? "unknown");
		const flavour = String(options.wineFlavour ?? runtimeMeta.wineFlavour ?? ctx.contract.officialStockPage?.flavour ?? "proton-arm64");

		if (ctx.page?.mouse && typeof ctx.page.mouse.click === "function") await ctx.page.mouse.click(2, 2);
		else throw new ScenarioError("blocked", "official page gesture surface is unavailable");
		beforeAudio = await ctx.telemetry.snapshotAudio();

		const routeCommand = buildWineCommand(ctx, makeRouteProbe(), flavour);
		if (/(?:^|\s)-nosound(?:\s|$)|KW_WINE_SOUND\s*=\s*(?:null|0|false)/i.test(routeCommand)) {
			throw new ScenarioError("blocked", "generated route probe disables guest audio");
		}
		routeExec = await ctx.relay.exec(routeCommand, { timeoutMs: 30_000 });
		route = inspectDmixRoute(routeExec.stdout);
		metrics = { verdict: "route_checked", dmix: route };
		if (routeExec.exitCode !== 0 || !route.active) {
			throw new ScenarioError("blocked", "official page does not expose the active stock dmix playback route");
		}

		pe = await loadPinnedPe(options);
		const guestPePath = String(options.guestPePath ?? DEFAULT_GUEST_PE);
		await ctx.relay.writeFile(guestPePath, new Uint8Array(pe.bytes));
		stageExec = await ctx.relay.exec(`set -eu; chmod 0755 ${shellQuote(guestPePath)}; sha256sum ${shellQuote(guestPePath)}`, { timeoutMs: 30_000 });
		if (stageExec.exitCode !== 0 || !stageExec.stdout.toLowerCase().includes(PINNED_PE_SHA256)) {
			throw new ScenarioError("fail", "guest-staged PE did not retain the pinned SHA-256");
		}

		const wineCommand = `exec /opt/wine/bin/kw-wine ${shellQuote(flavour)} ${shellQuote(guestPePath)}`;
		launchCommand = buildWineCommand(ctx, wineCommand, flavour);
		if (/(?:^|\s)-nosound(?:\s|$)|KW_WINE_SOUND\s*=\s*(?:null|0|false)/i.test(launchCommand)) {
			throw new ScenarioError("blocked", "generated PE launch command disables guest audio");
		}
		launchExec = await ctx.relay.exec(launchCommand, { timeoutMs: finiteNumber(options.launchTimeoutMs) ?? 180_000 });
		if (launchExec.exitCode !== 0) {
			throw new ScenarioError("fail", `Wine audio PE exited ${launchExec.exitCode}: ${launchExec.stderr || launchExec.stdout}`);
		}
		afterAudio = await ctx.telemetry.snapshotAudio();
		const observeMs = Math.max(0, Math.min(5_000, finiteNumber(options.tailObserveMs) ?? 600));
		if (observeMs) await new Promise((resolveTimer) => setTimeout(resolveTimer, observeMs));
		finalAudio = await ctx.telemetry.snapshotAudio();
		pcm = analysePcm(captureBytes(beforeAudio, afterAudio, finalAudio));

		const sinkFrames = counterDelta(beforeAudio, finalAudio, [
			"soundSink.frames", "sound.frames", "sink.frames", "soundSink.framesReceived", "framesSubmitted",
		]);
		const sinkChunks = counterDelta(beforeAudio, finalAudio, ["soundSink.chunks", "sound.chunks", "sink.chunks", "chunksSubmitted"]);
		const underruns = counterDelta(beforeAudio, finalAudio, ["audioWorklet.underruns", "worklet.underruns", "audioOut.underruns", "underruns"]);
		const droppedChunks = counterDelta(beforeAudio, finalAudio, ["audioWorklet.dropped", "audioWorklet.droppedChunks", "worklet.dropped", "audioOut.dropped", "droppedChunks"]);
		const renderedFrames = counterDelta(beforeAudio, finalAudio, ["audioWorklet.framesRendered", "audioWorklet.renderedFrames", "worklet.framesRendered", "audioOut.framesRendered", "framesRendered"]);
		metrics = {
			dmix: route,
			pinnedPe: pe ? { sha256: pe.sha256, sizeBytes: pe.size, source: pe.source, guestPath: options.guestPePath ?? DEFAULT_GUEST_PE } : null,
			launch: launchExec ? { exitCode: launchExec.exitCode, elapsedMs: launchExec.elapsedMs, stdout: launchExec.stdout, stderr: launchExec.stderr } : null,
			soundSink: { frames: sinkFrames, chunks: sinkChunks },
			audioWorklet: { framesRendered: renderedFrames, underruns, droppedChunks, mode: finalAudio?.audioWorklet?.mode ?? finalAudio?.worklet?.mode ?? finalAudio?.audioOut?.mode ?? null, state: finalAudio?.audioWorklet?.state ?? finalAudio?.worklet?.state ?? finalAudio?.audioOut?.state ?? null },
			pcm: pcm.available ? { ...pcm, data: undefined } : pcm,
			verdict: pcm.available ? "evaluating_audio_window" : "undetermined_no_post_mix_capture",
			expectedClipFrames: [4_800, 9_600],
			expectedSourceFrames: EXPECTED_FRAMES,
			expectedSourceDurationMs: EXPECTED_FRAMES * 1_000 / EXPECTED_RATE,
		};

		if (!pcm.available) throw new ScenarioError("blocked", `post-mixer PCM tail capture unavailable: ${pcm.reason}`);
		if (!/^(audio-worklet-output|browser-output|post-mix)$/i.test(pcm.stage)) {
			metrics.verdict = "undetermined_capture_is_not_post_mix";
			throw new ScenarioError("blocked", `capture stage '${pcm.stage}' is not post-mixer browser output`);
		}
		if (sinkFrames === null || renderedFrames === null || underruns === null || droppedChunks === null) {
			metrics.verdict = "undetermined_incomplete_sound_counters";
			throw new ScenarioError("blocked", "SoundSink frame and AudioWorklet rendered-frame/underrun/drop counters are required");
		}
		if (sinkFrames !== null && sinkFrames < EXPECTED_FRAMES) {
			metrics.verdict = "tail_loss_reproduced_before_or_at_sound_sink";
			throw new ScenarioError("fail", `SoundSink received ${sinkFrames} frames, expected ${EXPECTED_FRAMES}`);
		}
		if (pcm.audibleWindowFrames === 0 || pcm.tailLossFrames > pcm.toleranceFrames) {
			metrics.verdict = "tail_loss_reproduced_in_stock_dmix_output";
			throw new ScenarioError("fail", `post-mixer audible window is short by ${pcm.tailLossFrames} frames (${pcm.tailLossMs} ms)`);
		}
		if ((underruns ?? 0) > 0 || (droppedChunks ?? 0) > 0) {
			metrics.verdict = "output_gap_or_drop_observed";
			throw new ScenarioError("fail", `AudioWorklet reported ${underruns ?? 0} underruns and ${droppedChunks ?? 0} dropped chunks`);
		}
		metrics.verdict = "tail_loss_absent_on_stock_dmix";
		metrics.trailingSilenceClassification = pcm.trailingSilenceFrames > 0 ? "silence_after_non_silent_clip" : "no_captured_trailing_silence";
		status = "PASS";
	} catch (error) {
		status = error instanceof ScenarioError && error.kind === "fail" ? "FAIL" : "BLOCKED";
		failureReason = String(error?.message ?? error);
		errorReasons.push(failureReason);
		if (beforeAudio && !finalAudio && typeof ctx?.telemetry?.snapshotAudio === "function") {
			try { finalAudio = await ctx.telemetry.snapshotAudio(); } catch (snapshotError) { errorReasons.push(`final audio snapshot failed: ${snapshotError.message}`); }
		}
	} finally {
		if (typeof ctx?.shutdownSamePageVm === "function") {
			shutdownCalled = true;
			try { closeResult = await ctx.shutdownSamePageVm({ timeoutMs: finiteNumber(options.shutdownTimeoutMs) ?? 30_000 }); }
			catch (error) { closeError = error; }
		} else {
			closeError = new Error("ctx.shutdownSamePageVm is unavailable");
		}
	}

	const machineClose = normalizeClose(closeResult, closeError);
	if (!cleanClose(machineClose)) {
		status = "FAIL";
		const reason = `same-page VM did not halt cleanly (samePageVm=${machineClose.samePageVm}, separateBootFallback=${machineClose.separateBootFallback}, awaited=${machineClose.awaitedVmExited}, forcedStop=${machineClose.forcedStop}, timedOut=${machineClose.timedOut}, exit=${machineClose.exit.code}/${machineClose.exit.kind}/${machineClose.exit.reason})`;
		errorReasons.push(reason);
		failureReason = [failureReason, reason].filter(Boolean).join("; ");
	}
	if (!shutdownCalled) status = "FAIL";

	const result = {
		contractVersion: CONSUMER_CONTRACT_VERSION,
		scenarioId: CONSUMER_SCENARIO_ID,
		runIndex: Number.isInteger(ctx?.runIndex) ? ctx.runIndex : 1,
		status,
		rendererClass,
		perfClaimAllowed: false,
		runtimeMeta,
		metrics: {
			...metrics,
			routeProbe: routeExec ? { exitCode: routeExec.exitCode, elapsedMs: routeExec.elapsedMs, stdout: routeExec.stdout, stderr: routeExec.stderr } : null,
			stageVerification: stageExec ? { exitCode: stageExec.exitCode, stdout: stageExec.stdout, stderr: stageExec.stderr } : null,
			beforeAudio: evidenceSafe(beforeAudio ?? null),
			afterPlaybackAudio: evidenceSafe(afterAudio ?? null),
			finalAudio: evidenceSafe(finalAudio ?? null),
			renderer: evidenceSafe(renderer),
			launchCommand,
			shutdownCalled,
			diagnostics: errorReasons,
		},
		machineClose,
		artifacts: [],
		failureReason,
	};
	try {
		const artifacts = await writeEvidence(ctx?.outDir, result, pcm?.available ? pcm.data : null);
		result.artifacts = artifacts;
	} catch (error) {
		result.status = "FAIL";
		result.failureReason = [result.failureReason, `evidence write failed: ${error.message}`].filter(Boolean).join("; ");
	}
	return result;
}
