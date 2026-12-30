#!/usr/bin/env node
// SPDX-License-Identifier: MIT
import { createHash } from "node:crypto";
import { writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { createKernel } from "../../vendor/unkernel/js/node.ts";

const width = process.argv[2];
const soundMode = process.argv[3];
if ((width !== "32" && width !== "64") ||
	(soundMode !== "headless" && soundMode !== "sink")) {
	throw new Error(`usage: boot_asound_guest.mjs 32|64 headless|sink (got ${width} ${soundMode})`);
}

function createSoundTapSink() {
	const hash = createHash("sha256");
	const stats = { chunks: 0, frames: 0, bytes: 0 };
	const sessions = [];
	let current = null;
	return {
		rate: 48000,
		onState(_state, event) {
			if (event === "open") {
				current = { index: sessions.length, started: false, terminal: null,
					closed: false, chunks: [] };
				sessions.push(current);
			} else if (current !== null) {
				if (event === "start") current.started = true;
				if (event === "drain" || event === "stop") current.terminal = event;
				if (event === "close") {
					current.closed = true;
					current = null;
				}
			}
		},
		onChunk(chunk) {
			stats.chunks++;
			stats.frames += chunk.frames;
			stats.bytes += chunk.data.byteLength;
			hash.update(chunk.data);
			if (current !== null && current.started)
				current.chunks.push({ frames: chunk.frames, data: Uint8Array.from(chunk.data) });
			return 0;
		},
		stats,
		sessions,
		digest() { return hash.digest("hex"); },
	};
}

const serial = [];
const logs = [];
const sink = soundMode === "sink" ? createSoundTapSink() : undefined;
const vm = await createKernel({
	kernel: resolve(`inputs/kernel${width}.wasm`),
	initrd: resolve("guest/asound-guest.cpio"),
	cpus: 1,
	memoryMiB: 512,
	cmdline: `console=hvc0 rdinit=/init${soundMode === "sink" ? " kwfex.asound_tail=1" : ""}`,
	net: false,
	vsock: false,
	worker: false,
	...(sink === undefined ? {} : { sound: sink }),
	log: (line) => logs.push(String(line)),
	onOutput: (chunk) => {
		serial.push(Buffer.from(chunk));
		process.stdout.write(chunk);
	},
});

const exit = await vm.exited;
const stdout = Buffer.concat(serial).toString().replaceAll("\r", "");
if (exit.kind !== "halt" || exit.reason !== "halt" || exit.code !== 0)
	throw new Error(`unclean ${width}/${soundMode} guest halt: ${JSON.stringify(exit)}`);
if (!/^ASOUND_GUEST_POWERDOWN=1$/m.test(stdout))
	throw new Error("missing clean guest powerdown marker");
const cases = [...stdout.matchAll(/^ASOUND_GUEST_CASE .*$/gm)].map((m) => m[0]);
const hashes = [...stdout.matchAll(/^ASOUND_GUEST_SHA .*$/gm)].map((m) => m[0]);
const kwsnd = [...stdout.matchAll(/^KWSND_GUEST_PROBE .*$/gm)].map((m) => m[0]);
const tailLines = [...stdout.matchAll(/^ASOUND_TAIL_CASE .*$/gm)].map((m) => m[0]);
const tailCasesMarker = /^ASOUND_TAIL_GUEST_CASES=PASS cases=54 /m.test(stdout);
if (cases.length !== 48 || hashes.length !== 48 || kwsnd.length !== 3 ||
	tailLines.length !== (soundMode === "sink" ? 54 : 0) ||
	(soundMode === "sink" && !tailCasesMarker))
	throw new Error(`guest evidence count mismatch: cases=${cases.length} hashes=${hashes.length} kwsnd=${kwsnd.length} tail=${tailLines.length}`);
if (hashes.some((line) => !/parity=1$/.test(line) || !/expected=([0-9a-f]{64}) capture=\1/.test(line)))
	throw new Error("guest PCM SHA parity failed");
if (soundMode === "sink" && kwsnd.some((line) => !/available=1 configured=1/.test(line)))
	throw new Error("kwsnd card was not registered with the supplied SoundSink");

const sinkReport = sink === undefined ? null : {
	chunks: sink.stats.chunks,
	frames: sink.stats.frames,
	bytes: sink.stats.bytes,
	sha256: sink.digest(),
};
if (sink !== undefined && sinkReport.chunks === 0)
	throw new Error("SoundSink received no guest PCM chunks");
const tailCapture = [];
if (sink !== undefined && tailLines.length !== 0) {
	const tailSessions = sink.sessions.slice(3);
	if (tailSessions.length !== 54)
		throw new Error(`SoundSink session count mismatch: expected 54 tail sessions, got ${tailSessions.length}`);
	for (let i = 0; i < tailLines.length; i++) {
		const line = tailLines[i];
		const match = line.match(/^ASOUND_TAIL_CASE id=(\d+) route=(\S+) operation=(\S+) available=1 tag=(-?\d+).* requested=(\d+) accepted=(\d+) underruns=(\d+)/);
		if (!match) throw new Error(`malformed tail case: ${line}`);
		const [, id, route, operation, rawTag, rawRequested, rawAccepted, rawUnderruns] = match;
		const expectedRoute = ["stock", "disabled", "enabled_unavailable"][Math.floor(i / 18)];
		if (Number(id) !== i + 1 || route !== expectedRoute || operation !== (i % 2 === 0 ? "drop" : "drain"))
			throw new Error(`tail matrix order mismatch at case=${id} route=${route} op=${operation}`);
		const session = tailSessions[i];
		const expectedTerminal = operation === "drain" ? "drain" : "stop";
		if (!session.started || session.terminal !== expectedTerminal || !session.closed)
			throw new Error(`terminal event mismatch case=${id} op=${operation} got=${session.terminal}`);
		let sinkFrames = 0, tagFrames = 0, silentFrames = 0, otherFrames = 0;
		const pcmHash = createHash("sha256");
		for (const chunk of session.chunks) {
			pcmHash.update(chunk.data);
			sinkFrames += chunk.frames;
			if (chunk.data.byteLength !== chunk.frames * 4)
				throw new Error(`bad captured PCM byte count case=${id}`);
			const view = new DataView(chunk.data.buffer, chunk.data.byteOffset, chunk.data.byteLength);
			for (let frame = 0; frame < chunk.frames; frame++) {
				const left = view.getInt16(frame * 4, true);
				const right = view.getInt16(frame * 4 + 2, true);
				if (left === Number(rawTag) && right === Number(rawTag)) tagFrames++;
				else if (left === 0 && right === 0) silentFrames++;
				else otherFrames++;
			}
		}
		const requested = Number(rawRequested), accepted = Number(rawAccepted);
		if (accepted !== requested || Number(rawUnderruns) !== 0 || otherFrames !== 0 ||
			sinkFrames !== tagFrames + silentFrames + otherFrames || tagFrames > accepted)
			throw new Error(`captured PCM mismatch case=${id} requested=${requested} accepted=${accepted} sink=${sinkFrames} tag=${tagFrames} silence=${silentFrames} other=${otherFrames} xrun=${rawUnderruns}`);
		if (operation === "drain" && tagFrames > accepted)
			throw new Error(`drain captured more frames than accepted case=${id}`);
		tailCapture.push({
			id: Number(id), route, operation, requested, accepted, underruns: Number(rawUnderruns),
			terminal_event: session.terminal, sink_frames: sinkFrames, tagged_frames: tagFrames,
			silent_frames: silentFrames, other_frames: otherFrames,
			drain_complete: operation === "drain" ? tagFrames === accepted : null,
			pcm_sha256: pcmHash.digest("hex"), alsa_marker: line,
		});
	}
	const drains = tailCapture.filter((item) => item.operation === "drain");
	const completeDrains = drains.filter((item) => item.drain_complete).length;
	const dropFrames = tailCapture.filter((item) => item.operation === "drop")
		.reduce((total, item) => total + item.tagged_frames, 0);
	const totalTaggedFrames = tailCapture.reduce((total, item) => total + item.tagged_frames, 0);
	if (totalTaggedFrames === 0)
		throw new Error("tail/drain matrix did not capture any guest PCM; refusing SKIP-like success");
	console.log(`ASOUND_TAIL_DRAIN_STOP_CAPTURE=PASS width=${width} cases=${tailCapture.length} non_skip=1 pcm_source=pre_worklet_SoundSink captured_tagged_frames=${totalTaggedFrames} drain_complete=${completeDrains}/${drains.length} drop_tagged_frames=${dropFrames}`);
}
const report = {
	scope: "live_guest_buffered_alsa_baseline",
	unkernel_rev: "3aa13b15fb25da369d3ce861cd1b6f6ae491624d",
	sound_comparison_ref: "242405bba3ba617b63044c03e6d7d8ce53bf82f1",
	sound_comparison_delta: "sound driver, js/core/sound.ts, and js/web/audio.ts unchanged; sanity test only",
	kernel_run_id: "52721160423",
	kernel_artifact_id: "18229420799",
	kernel_sha256: width === "32"
		? "fc46eee8279813e4cf787534b37ba16bdee1ef7e4ebac19691129d2d78f83b24"
		: "bb1a247ea585e811466875edc196c85caa50f32b0524929111aec37f90686505",
	width: Number(width),
	sound_mode: soundMode,
	exit,
	kwsnd_probes: kwsnd,
	case_markers: cases,
	pcm_sha_markers: hashes,
	tail_capture_cases: tailCapture,
	sound_sink: sinkReport,
	perfClaimAllowed: false,
};
const output = `results/live-${width}-${soundMode}.json`;
writeFileSync(output, JSON.stringify(report, null, 2));
console.log(`PASS [ASOUND_LIVE_GUEST] width=${width} sound=${soundMode} cases=${cases.length} sha_parity=48 kwsnd_probes=${kwsnd.length} tail_cases=${tailCapture.length} sink_chunks=${sinkReport?.chunks ?? 0} exit=halt`);
