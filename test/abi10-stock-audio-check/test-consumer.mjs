// SPDX-License-Identifier: MIT
import assert from "node:assert/strict";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import {
	CONSUMER_CONTRACT_VERSION,
	CONSUMER_SCENARIO_ID,
	runOfficialPageScenario,
} from "./run-stock-audio-consumer.mjs";

const PE_PATH = process.env.C1_PE_HOST_PATH;
assert.ok(PE_PATH, "CI must supply the pinned unchanged pe_scene_probe.exe artifact");
const PE_BYTES = await readFile(PE_PATH);
const PE_SHA256 = "1a48fa7c8a6e7e2a17af904bac7329d67ee01b48e47869a3f52bdb9fa7950929";

function audioPcm(frames, trailingSilenceFrames = 0) {
	const result = Buffer.alloc((frames + trailingSilenceFrames) * 2 * 2);
	for (let frame = 0; frame < frames; frame++) {
		const sample = ((frame % 100) - 50) * 160;
		result.writeInt16LE(sample, frame * 4);
		result.writeInt16LE(sample, frame * 4 + 2);
	}
	return result;
}

const DMIX_TEXT = [
	"C1_SOUND_DEVICE=present",
	"C1_KW_WINE_SOUND=<unset>",
	"C1_ASOUND_CONF_BEGIN",
	"pcm.kwmix { type dmix ipc_key 32145 slave { pcm \"hw:0,0\" rate 48000 channels 2 } }",
	"pcm.!default { type plug slave.pcm \"kwmix\" }",
	"C1_ASOUND_CONF_END",
	"default",
	"kwmix",
].join("\n");

function cleanClose(overrides = {}) {
	return {
		samePageVm: true,
		separateBootFallback: false,
		awaitedVmExited: true,
		forcedStop: false,
		timedOut: false,
		syncExitCode: 0,
		poweroffMarker: true,
		exit: { code: 0, kind: "halt", reason: "halt" },
		elapsedMs: 9,
		...overrides,
	};
}

function makeContext({
	pcm = audioPcm(14_400, 2_400),
	peBytes = PE_BYTES,
	includeCapture = true,
	pcmStage = "audio-worklet-output",
	tailFrames = 2_400,
	routeText = DMIX_TEXT,
	launchArgs = [],
	env = {},
	close = cleanClose(),
	framesSubmitted = 14_400,
	framesRendered = (pcm?.length ?? 0) / 4 + tailFrames,
	underruns = 0,
	dropped = 0,
	observeMs = 0,
} = {}) {
	let audioSnapshots = 0;
	let shutdownCalls = 0;
	let stagedBytes;
	const rootPromise = mkdtemp(join(tmpdir(), "c1-stock-audio-consumer-"));
	const output = {
		contractVersion: CONSUMER_CONTRACT_VERSION,
		contract: { abi: 10, unkernelPin: "242405bba3ba617b63044c03e6d7d8ce53bf82f1", officialStockPage: { flavour: "proton-arm64" } },
		outDir: null,
		runIndex: 1,
		totalRuns: 1,
		scenarioOptions: { peBytes, launchArgs, env, tailObserveMs: observeMs },
		page: { mouse: { click: async () => {} } },
		relay: {
			buildWineEnvCommand: (inner, opts) => `kw-wine-env ${opts.flavour} sh -lc '${inner.replaceAll("'", "'\\''")}'`,
			exec: async (command) => {
				if (command.includes("C1_ASOUND_CONF_BEGIN")) return { exitCode: 0, stdout: routeText, stderr: "", elapsedMs: 1 };
				if (command.includes("sha256sum")) return { exitCode: 0, stdout: `${PE_SHA256} /tmp/c1-pe-scene-probe.exe\n`, stderr: "", elapsedMs: 1 };
				return { exitCode: 0, stdout: "PE_AUDIO_EXIT=0\n", stderr: "", elapsedMs: 21 };
			},
			writeFile: async (_path, bytes) => { stagedBytes = Buffer.from(bytes); },
		},
		telemetry: {
			snapshotRenderer: async () => ({ rendererClass: "swiftshader_functional_only" }),
			snapshotRuntimeMeta: async () => ({ wineFlavour: "proton-arm64", unixElfArch: "aarch64", icdPath: "/usr/lib/kw/libvulkan_kw.so", icdArch: "arm64", displayBackend: "wland+xwayland", audioBackend: "kwmix/dmix" }),
				snapshotAudio: async () => {
					audioSnapshots++;
					const active = audioSnapshots > 1;
				return {
					soundSink: { frames: active ? framesSubmitted : 0, chunks: active ? 36 : 0 },
					audioWorklet: { mode: "worklet", state: "running", sampleRate: 48_000, framesRendered: active ? framesRendered : 0, underruns: active ? underruns : 0, dropped: active ? dropped : 0 },
					...(includeCapture ? { capture: { stage: pcmStage, format: "s16le", sampleRate: 48_000, channels: 2, incremental: true, data: audioSnapshots === 1 ? Buffer.alloc(0) : audioSnapshots === 2 ? pcm : Buffer.alloc(tailFrames * 4) } } : {}),
				};
			},
		},
		shutdownSamePageVm: async () => { shutdownCalls++; return close; },
	};
	return {
		ctx: output,
		rootPromise,
		shutdownCalls: () => shutdownCalls,
		staged: () => stagedBytes,
	};
}

async function withContext(options, callback) {
	const fixture = makeContext(options);
	const root = await fixture.rootPromise;
	fixture.ctx.outDir = root;
	try {
		const result = await runOfficialPageScenario(fixture.ctx);
		await callback(result, fixture, root);
	} finally {
		await rm(root, { recursive: true, force: true });
	}
}

test("exports the frozen callback and accepts a complete stock dmix output with trailing silence", async () => {
	assert.equal(CONSUMER_CONTRACT_VERSION, "official-page-consumer-v1");
	assert.equal(CONSUMER_SCENARIO_ID, "c1-stock-dmix-audio-tail");
	await withContext({}, async (result, fixture, root) => {
		assert.equal(result.status, "PASS", result.failureReason);
		assert.equal(result.metrics.verdict, "tail_loss_absent_on_stock_dmix");
		assert.equal(result.metrics.pcm.audibleWindowFrames, 14_400);
		assert.equal(result.metrics.pcm.trailingSilenceFrames, 4_800);
		assert.equal(result.metrics.dmix.active, true);
		assert.equal(result.metrics.soundSink.frames, 14_400);
		assert.equal(result.metrics.audioWorklet.framesRendered, 19_200);
		assert.equal(result.metrics.audioWorklet.underruns, 0);
		assert.equal(result.metrics.audioWorklet.droppedChunks, 0);
		assert.equal(result.machineClose.samePageVm, true);
		assert.equal(result.machineClose.exit.code, 0);
		assert.equal(fixture.shutdownCalls(), 1);
		assert.equal(fixture.staged().byteLength, PE_BYTES.byteLength);
		assert.deepEqual(result.artifacts.sort(), ["audio-worklet-capture.pcm", "c1-stock-audio-result.json"]);
		const raw = await readFile(join(root, "audio-worklet-capture.pcm"));
		assert.equal(raw.byteLength, (14_400 + 2_400 + 2_400) * 4);
	});
});

test("reports a reproduced audible tail loss instead of hiding the shortfall", async () => {
	await withContext({ pcm: audioPcm(13_950), framesRendered: 16_350, underruns: 1 }, async (result, fixture) => {
		assert.equal(result.status, "FAIL");
		assert.equal(result.metrics.verdict, "tail_loss_reproduced_in_stock_dmix_output");
		assert.equal(result.metrics.pcm.tailLossFrames, 450);
		assert.match(result.failureReason, /short by 450 frames/);
		assert.equal(fixture.shutdownCalls(), 1);
	});
});

test("rejects a modified PE before guest staging", async () => {
	const modified = Buffer.from(PE_BYTES);
	modified[modified.length - 1] ^= 1;
	await withContext({ peBytes: modified }, async (result, fixture) => {
		assert.equal(result.status, "FAIL");
		assert.match(result.failureReason, /PE SHA-256 mismatch/);
		assert.equal(fixture.staged(), undefined);
		assert.equal(fixture.shutdownCalls(), 1);
	});
});

test("blocks -nosound and KW_WINE_SOUND=null scenarios while still closing the same VM", async (t) => {
	for (const [name, options] of [
		["nosound", { launchArgs: ["-nosound"] }],
		["null route", { env: { KW_WINE_SOUND: "null" } }],
	]) {
		await t.test(name, async () => withContext(options, async (result, fixture) => {
			assert.equal(result.status, "BLOCKED");
			assert.match(result.failureReason, /audio evidence|route/i);
			assert.equal(fixture.shutdownCalls(), 1);
		}));
	}
});

test("blocks a page whose actual ALSA default is missing dmix", async () => {
	await withContext({ routeText: "C1_SOUND_DEVICE=present\nC1_KW_WINE_SOUND=<unset>\nC1_ASOUND_CONF_BEGIN\npcm.!default { type null }\nC1_ASOUND_CONF_END" }, async (result, fixture) => {
		assert.equal(result.status, "BLOCKED");
		assert.equal(result.metrics.dmix.active, false);
		assert.match(result.failureReason, /active stock dmix/);
		assert.equal(fixture.shutdownCalls(), 1);
	});
});

test("rejects separate-boot fallback and forced-stop shutdown evidence", async (t) => {
	for (const [name, close] of [
		["separate boot", cleanClose({ separateBootFallback: true })],
		["forced stop", cleanClose({ forcedStop: true })],
	]) {
		await t.test(name, async () => withContext({ close }, async (result, fixture) => {
			assert.equal(result.status, "FAIL");
			assert.match(result.failureReason, /same-page VM did not halt cleanly/);
			assert.equal(fixture.shutdownCalls(), 1);
		}));
	}
});

test("blocks a PCM capture that is only pre-mixer SoundSink input", async () => {
	await withContext({ pcmStage: "sound-sink-input" }, async (result, fixture) => {
		assert.equal(result.status, "BLOCKED");
		assert.match(result.failureReason, /not post-mixer browser output/);
		assert.equal(fixture.shutdownCalls(), 1);
	});
});

test("blocks counter-only telemetry without post-mixer PCM", async () => {
	await withContext({ includeCapture: false }, async (result, fixture) => {
		assert.equal(result.status, "BLOCKED");
		assert.match(result.failureReason, /post-mixer PCM tail capture unavailable/);
		assert.equal(fixture.shutdownCalls(), 1);
	});
});

console.log("C1_STOCK_AUDIO_CONSUMER_MOCK=PASS checks=10 negative_cases=9 pinned_pe=verified");
