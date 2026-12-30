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
	return {
		rate: 48000,
		onChunk(chunk) {
			stats.chunks++;
			stats.frames += chunk.frames;
			stats.bytes += chunk.data.byteLength;
			hash.update(chunk.data);
			return 0;
		},
		stats,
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
	cmdline: "console=hvc0 rdinit=/init",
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
if (cases.length !== 48 || hashes.length !== 48 || kwsnd.length !== 3)
	throw new Error(`guest evidence count mismatch: cases=${cases.length} hashes=${hashes.length} kwsnd=${kwsnd.length}`);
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
const report = {
	scope: "live_guest_buffered_alsa_baseline",
	unkernel_rev: "3aa13b15fb25da369d3ce861cd1b6f6ae491624d",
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
	sound_sink: sinkReport,
	perfClaimAllowed: false,
};
const output = `results/live-${width}-${soundMode}.json`;
writeFileSync(output, JSON.stringify(report, null, 2));
console.log(`PASS [ASOUND_LIVE_GUEST] width=${width} sound=${soundMode} cases=${cases.length} sha_parity=48 kwsnd_probes=${kwsnd.length} sink_chunks=${sinkReport?.chunks ?? 0} exit=halt`);
