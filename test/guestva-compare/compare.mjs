// SPDX-License-Identifier: MIT
// Compare live GuestVA evidence without treating staging/probes as inline D.
import { existsSync, mkdirSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import { basename, dirname, join, resolve } from "node:path";

const args = new Map();
for (let i = 2; i < process.argv.length; i += 2) args.set(process.argv[i], process.argv[i + 1]);
const fexDir = resolve(args.get("--fex-dir") ?? "");
const up64Dir = resolve(args.get("--up64-dir") ?? "");
const candidateDir = resolve(args.get("--candidate-dir") ?? "");
const candidateManifestPath = args.get("--candidate-manifest") ? resolve(args.get("--candidate-manifest")) : null;
const outPath = resolve(args.get("--out") ?? "");
const c2TracePath = args.has("--c2-trace") ? resolve(args.get("--c2-trace")) : null;
const c2ArtifactDir = args.has("--c2-artifact-dir") ? resolve(args.get("--c2-artifact-dir")) : null;
const candidateContractSelfTest = args.has("--candidate-contract-self-test");
if (!candidateContractSelfTest && !["--fex-dir", "--up64-dir", "--candidate-dir", "--out"].every((key) => args.has(key))) {
	throw new Error("usage: compare.mjs --fex-dir DIR --up64-dir DIR --candidate-dir DIR --out FILE [--candidate-manifest FILE] [--c2-trace FILE --c2-artifact-dir DIR]");
}

const LIVE_BASELINES = [
	{
		name: "fex-mm-live-abc",
		repository: "wasys-dev/kwfex",
		pullRequest: 96,
		commit: "68c381dad47320701a1bb7d0bb6f439f4e0dc3b0",
		runId: "52845864349",
		jobId: "163590893259",
		artifactId: "18280791247",
		artifactName: "fastmem-fex-mm-c37115ba5e157d4e27be8b53678d4a52a2740a6d",
		artifactSha256: "3ff98b0d5944671b45de7732cd199d580ee69fc0550f55688f67c1a9e17fd924",
	},
	{
		name: "wine11-live-diagnostic",
		repository: "wasys-dev/kwfex",
		pullRequest: 112,
		commit: "4eef34f922d7fb99e064cb055da6c283bef3079a",
		runId: "52882072724",
		jobId: "163713492126",
		artifactId: "18296491824",
		artifactName: "wine-win32u-abi10-up64-b28a81f74a2928da9c2d589c2feeea62e80489ac",
		artifactSha256: "39d1951f6584da1d4a335e2c88eb805316e57dff65526ab8eaa9d7c045de86c8",
	},
];

const LATEST_Z2_LIVE = {
	name: "z2-post-fault-restart-live",
	repository: "wasys-dev/kwfex",
	pullRequest: 112,
	commit: "0bb32f53c0c9ca4dae86ac1ae181df8b6aedbc29",
	runId: "52895116776",
	jobId: "163756988811",
	artifactId: "18301139242",
	artifactName: "wine-win32u-abi10-up64-2cc4182091a08919691439b5ba65281d94d8fa7a",
	artifactSha256: "2f853abe800c23ce84f32cdfe01f1db243e672c0298d8f07615f365c27fe29d8",
};

const C2_PINNED_TRACE = {
	owner: "C2",
	commit: "89c82ff24aba989c79cc000a5c0b7e01ffe2d163",
	runId: "52933427651",
	artifactId: "18316168022",
	artifactName: "kwemu-inline-c-d-89c82ff24aba989c79cc000a5c0b7e01ffe2d163",
	zipBytes: 15884317,
	zipSha256: "5c272275bcb4a0ac219362ea174418156c03ca4cce543a52e885e55d4327f052",
};

const STRUCTURAL_ONLY = [
	{ owner: "C1", pullRequest: 116, commit: "b596d620892515538e179551776f87c0a03420f3", artifactId: "18298883939", liveLinuxIntegration: false, class: "ordinary-C LLVM-marked Wasm and provenance report" },
	{ owner: "Z3", pullRequest: 115, commit: "be42b506", artifactId: "18299622906", liveLinuxIntegration: false, class: "generic inline-paged FastMem D emitter and two-slot MRU" },
	{ owner: "H3", pullRequest: 111, commit: "8242ab88", runId: "52893285380", artifactId: "18299083664", liveLinuxIntegration: false, class: "Wine 11 primitives C/D/MRU/shared variants" },
];
const NINE_ARM_MATRIX = ["A", "B", "C", "D0", "D1", "D2", "D4", "E", "F"];
const INLINE_PAGED_ARMS = new Set(["D0", "D1", "D2", "D4", "D"]);
const MRU_SLOTS_BY_ARM = { D0: 0, D1: 1, D2: 2, D4: 4 };
const ARM_MODE_BY_ARM = {
	D0: "inline-paged", D1: "inline-paged", D2: "inline-paged", D4: "inline-paged",
	E: "hoisted-page-chunked", F: "private-wasm-ceiling",
};

const SUCCESSFUL_WIRE_CASES = [
	"copy-normal",
	"copy-wide-total-bytes",
	"copy-cross-output",
	"copy-cross-high-alias-cold",
	"copy-cross-high-alias-warm",
	"descriptor-nested",
	"descriptor-cross-high-alias",
	"unsupported-pnext-stock-fallback",
	"unsupported-copy-count-stock-fallback",
	"unsupported-image-type-stock-fallback",
	"current-after-mremap",
	"remap-reused-old-va",
	"fork-cow-retry",
];

const filesBelow = (root) => {
	try {
		return readdirSync(root, { withFileTypes: true }).flatMap((entry) => {
			const path = join(root, entry.name);
			return entry.isDirectory() ? filesBelow(path) : [path];
		});
	} catch { return []; }
};
const textFilesBelow = (root) => filesBelow(root).filter((path) => /\.(json|txt|log|sha256|sha|tsv)$/i.test(path));
const readText = (path) => readFileSync(path, "utf8");
const parseJson = (path) => JSON.parse(readText(path));
const shaPattern = /^[0-9a-f]{64}$/;
const isCleanHalt = (exit) => exit && exit.code === 0 && exit.kind === "halt" && exit.reason === "halt";

function parseFexLine(line) {
	const hit = /^KWFEX_FT_WIRE_MATCH arm=(\w+) case=([^ ]+) bytes=(\d+) sha256=([0-9a-f]{64})$/.exec(line);
	if (hit) return { kind: "wire", arm: hit[1], caseId: hit[2], bytes: Number(hit[3]), sha256: hit[4] };
	const counters = /^KWFEX_FT_COUNTERS arm=(\w+) calls=(\d+) fallback=(\d+) hits=(\d+) guestva_reads=(\d+) guestva_faults=(\d+) guestva_writes=(\d+) guestva_read_bytes=(\d+) guestva_write_bytes=(\d+) case_output_bytes=(\d+) high_va=([^ ]+) demand_retries=(\d+)$/.exec(line);
	if (counters) return {
		kind: "counters", arm: counters[1], calls: Number(counters[2]), fallbacks: Number(counters[3]), reportedHits: Number(counters[4]),
		guestVaReads: Number(counters[5]), guestVaFaults: Number(counters[6]), guestVaWrites: Number(counters[7]),
		guestVaReadBytes: Number(counters[8]), guestVaWriteBytes: Number(counters[9]), outputBytes: Number(counters[10]), highVa: counters[11], demandRetries: Number(counters[12]),
	};
	const close = /^KWFEX_FT_CLOSED width=(32|64) arm=(\w+) code=(\d+) kind=([^ ]+) reason=([^ ]+)$/.exec(line);
	if (close) return { kind: "close", width: Number(close[1]), arm: close[2], code: Number(close[3]), exitKind: close[4], reason: close[5] };
	const pass = /^KWFEX_FT_PARITY_PASS cases=(\d+) total_reference_bytes=(\d+) stock=(\d+) mixed=(\d+) rewritten=(\d+)/.exec(line);
	if (pass) return { kind: "parity", cases: Number(pass[1]), totalReferenceBytes: Number(pass[2]), stock: Number(pass[3]), mixed: Number(pass[4]), rewritten: Number(pass[5]) };
	return null;
}

function parseFexBaseline(root) {
	const compareFiles = [32, 64].map((width) => ({ width, path: join(root, `compare-${width}.txt`) }));
	const closeTranscript = readText(join(root, "pinned-clean-halts.txt"));
	const recordedCloses = closeTranscript.split(/\r?\n/).map(parseFexLine).filter((item) => item?.kind === "close");
	const expectedClosePairs = [32, 64].flatMap((width) => ["stock", "mixed", "rewritten"].map((arm) => `${width}/${arm}`));
	const actualClosePairs = recordedCloses.map((item) => `${item.width}/${item.arm}`);
	const allCloseMarkersClean = recordedCloses.length === expectedClosePairs.length &&
		expectedClosePairs.every((pair) => actualClosePairs.filter((actual) => actual === pair).length === 1) &&
		recordedCloses.every((item) => item.code === 0 && item.exitKind === "halt" && item.reason === "halt");
	const widths = [];
	for (const { width, path } of compareFiles) {
		const source = readText(path);
		const lines = source.split(/\r?\n/).map(parseFexLine).filter(Boolean);
		const wire = lines.filter((item) => item.kind === "wire");
		const counters = lines.filter((item) => item.kind === "counters");
		const closes = lines.filter((item) => item.kind === "close");
		const parity = lines.find((item) => item.kind === "parity") ?? null;
		const expectedArms = ["stock", "mixed", "rewritten"];
		const cases = [...new Set(wire.map((item) => item.caseId))];
		const caseParity = cases.map((caseId) => {
			const rows = wire.filter((item) => item.caseId === caseId);
			const byArm = Object.fromEntries(rows.map((row) => [row.arm, { bytes: row.bytes, sha256: row.sha256 }]));
			const equal = rows.length === expectedArms.length && new Set(rows.map((row) => row.arm)).size === expectedArms.length &&
				expectedArms.every((arm) => byArm[arm]?.bytes === byArm.stock?.bytes && byArm[arm]?.sha256 === byArm.stock?.sha256);
			return { caseId, arms: byArm, exactParity: equal };
		});
		const countsByArm = Object.fromEntries(expectedArms.map((arm) => [arm, counters.filter((row) => row.arm === arm)]));
		const bootLogs = [];
		for (const pathName of [`boot-${width}-stock.out`, `boot-${width}-mixed.out`, `boot-${width}-rewritten.out`]) {
			const pathValue = join(root, pathName);
			const text = readText(pathValue);
			const arm = pathName.match(/boot-\d+-(stock|mixed|rewritten)\.out$/)?.[1] ?? "unknown";
			bootLogs.push({
				arm,
				livePass: new RegExp(`KWFEX_FT_LIVE_PASS arm=${arm} cases=\\d+ fallback=\\d+`).test(text),
				cleanKernelExit: /kernel exited: halt \(code 0\)/.test(text),
			});
		}
		const wireCaseNames = caseParity.map((row) => row.caseId).sort();
		if (wire.length !== SUCCESSFUL_WIRE_CASES.length * expectedArms.length ||
			caseParity.length !== SUCCESSFUL_WIRE_CASES.length ||
			JSON.stringify(wireCaseNames) !== JSON.stringify([...SUCCESSFUL_WIRE_CASES].sort()) ||
			caseParity.some((row) => !row.exactParity) ||
			!parity || parity.cases !== 18 || closes.length !== 0 ||
			expectedArms.some((arm) => countsByArm[arm].length !== 1) ||
			bootLogs.some((boot) => !boot.livePass || !boot.cleanKernelExit) || !allCloseMarkersClean) {
			throw new Error(`frozen #96 UP${width} raw trace failed parity or clean-halt verification: ${JSON.stringify({
				wireRows: wire.length,
				caseCount: caseParity.length,
				wireCaseNames,
				badParityCases: caseParity.filter((row) => !row.exactParity).map((row) => row.caseId),
				parityMarker: parity,
				compareCloses: closes,
				allCloseMarkersClean,
				recordedCloses,
				counterRowsByArm: Object.fromEntries(expectedArms.map((arm) => [arm, countsByArm[arm].length])),
				bootLogs,
			})}`);
		}
		widths.push({
			profile: width === 64 ? "UP64" : "UP32",
			memoryWidth: width,
			workloadId: "kwfex-guestva-abi10-18-case",
			accessMix: cases,
			caseCount: parity.cases,
			caseOutputCount: caseParity.length,
			caseParity,
			arms: expectedArms.map((arm) => {
				const counts = countsByArm[arm][0];
				if (!counts) throw new Error(`missing #96 ${width}-bit ${arm} counters`);
				return {
					arm,
					callbackCalls: counts.calls,
					reportedHitsAreNotD: counts.reportedHits,
					guestVaReads: counts.guestVaReads,
					guestVaWrites: counts.guestVaWrites,
					guestVaFaults: counts.guestVaFaults,
					guestVaTransportBytes: counts.guestVaReadBytes + counts.guestVaWriteBytes,
					guestVaReadBytes: counts.guestVaReadBytes,
					guestVaWriteBytes: counts.guestVaWriteBytes,
					unsupportedOrRestartFallbacks: counts.fallbacks,
					x86FallbackEvidence: "not separately instrumented in this artifact",
					genuineInlinePagedHits: { value: null, reason: "#96 has no direct inline-page counter" },
					checkedCrossings: { value: null, reason: "#96 logs GuestVA calls/faults but no checked-crossing count" },
				};
			}),
			parityPass: parity,
			cleanHalts: recordedCloses.filter((item) => item.width === width),
		});
	}
	const digestText = readText(join(root, "final-input-digests.sha256"));
	const digests = Object.fromEntries(digestText.split(/\r?\n/).filter(Boolean).map((line) => {
		const match = /^([0-9a-f]{64})\s+(.+)$/.exec(line);
		return match ? [match[2], match[1]] : [line, null];
	}));
	return { widths, inputDigests: digests };
}

function parseWine11(root, { latestZ2 = false } = {}) {
	const statsByArm = Object.fromEntries(["stock", "mixed", "fastmem_probe"].map((arm) => {
		const path = join(root, `${arm}-stats.json`);
		return [arm, existsSync(path) ? parseJson(path) : null];
	}));
	if (!statsByArm.mixed || !statsByArm.fastmem_probe) throw new Error("#112 artifact is missing required mixed or fastmem_probe stats JSON");
	const exits = Object.fromEntries(["stock", "mixed", "fastmem_probe"].map((arm) => [arm, parseJson(join(root, `${arm}-exit.json`))]));
	const outputs = {};
	for (const arm of Object.keys(exits)) {
		const path = join(root, `${arm}-stdout.txt`);
		const rows = [];
		for (const line of readText(path).split(/\r?\n/)) {
			const marker = /^Z2_ALPHABLEND_CASE\s+(\{.*\})$/.exec(line);
			if (marker) {
				const item = JSON.parse(marker[1]);
				rows.push({ caseId: item.case, bytesDigest: item.dst_sha256, ok: item.ok, expected: item.expect_ok });
			}
		}
		outputs[arm] = rows;
	}
	const reference = outputs.stock;
	const outputParity = Object.fromEntries(["mixed", "fastmem_probe"].map((arm) => {
		const paired = outputs[arm];
		const parity = reference.length > 0 && reference.length === paired.length && reference.every((row, index) => row.caseId === paired[index]?.caseId && row.bytesDigest === paired[index]?.bytesDigest);
		return [arm, { exactCaseOutputParity: parity, cases: paired.length }];
	}));
	const cleanHalts = Object.fromEntries(Object.entries(exits).map(([arm, exit]) => [arm, isCleanHalt(exit)]));
	const outputValid = Object.values(outputs).every((rows) => rows.length === 6 && rows.every((row) => row.ok === row.expected && shaPattern.test(row.bytesDigest ?? "")));
	const probe = statsByArm.fastmem_probe;
	const dispatchCalls = Number(probe.calls ?? probe.dispatchAttempts ?? 0);
	const stagedCalls = Number(probe.mixedStagedFallbacks ?? probe.mixedStagingCalls ?? 0);
	if (Object.values(cleanHalts).some((halted) => !halted) || !outputValid || Object.values(outputParity).some((row) => !row.exactCaseOutputParity) ||
		dispatchCalls !== 5 || probe.fastmemProbeCalls !== 5 || probe.fastmemDirectViewAvailable !== false || probe.fastmemSpanHits !== 0 || stagedCalls !== 5 ||
		(latestZ2 && probe.x86FallbackCalls !== 0)) {
		throw new Error("#112 Wine 11 artifact failed six-marker expected-result parity or clean-halt verification");
	}
	return {
		profile: "UP64",
		sourceRevision: latestZ2 ? LATEST_Z2_LIVE.commit : LIVE_BASELINES[1].commit,
		policy: probe.policy ?? null,
		guestFlavor: probe.flavor ?? null,
		memoryWidth: probe.kernelMemoryKind === "memory64" ? 64 : probe.kernelMemoryKind === "memory32" ? 32 : null,
		workloadId: "wine11-win32u-alphablend-probe",
		runtimeScope: probe.runtimeScope,
		inputDigests: readText(join(root, "inputs.sha256")).split(/\r?\n/).filter(Boolean),
		outputs,
		outputParity,
		arms: Object.keys(exits).map((arm) => {
			const availableStats = statsByArm[arm];
			const stats = availableStats ?? {};
			const exit = exits[arm];
			return {
				arm,
				statsAvailable: availableStats !== null,
				cleanHalt: isCleanHalt(exit),
				exit,
				dispatchCalls: stats.calls ?? stats.dispatchAttempts ?? null,
				reportedHitsAreNotD: stats.hits ?? null,
				fastmemDirectViewAvailable: stats.fastmemDirectViewAvailable,
				fastmemDirectViewReason: stats.fastmemDirectViewReason ?? null,
				fastmemProbeCalls: stats.fastmemProbeCalls,
				fastmemSpanHits: stats.fastmemSpanHits,
				stagedFallbackCalls: stats.mixedStagedFallbacks ?? stats.mixedStagingCalls ?? null,
				stagedGuestVaBytes: Number(stats.gvaReadBytes ?? 0) + Number(stats.gvaWriteBytes ?? 0),
				checkedCrossings: { value: null, reason: "stageChunkCrossings is not a checked-crossing counter" },
				genuineInlinePagedHits: stats.fastmemDirectViewAvailable === true ? Number(stats.fastmemSpanHits ?? 0) : 0,
				inlineHitClassification: stats.fastmemDirectViewAvailable === true && Number(stats.fastmemSpanHits ?? 0) > 0 ? "direct-view counter present" : "no genuine inline paged hits evidenced",
				stageChunkCrossingsReportedSeparately: stats.stageChunkCrossings ?? null,
				x86FallbackCalls: stats.x86FallbackCalls ?? null,
				wasmBlendCommits: stats.wasmBlendCommits ?? null,
				gvaReadCalls: stats.gvaReadCalls ?? null,
				gvaWriteCalls: stats.gvaWriteCalls ?? null,
				gvaFaultCalls: stats.gvaFaultCalls ?? null,
			};
		}),
	};
}

function validateCandidate(record, source) {
	const errors = [];
	const allowedArms = new Set([...NINE_ARM_MATRIX, "stock", "D"]);
	const canonicalArm = record?.arm === "stock" ? "A" : record?.arm;
	if (!record || record.schema !== "wasys-guestva-live-trace/v1") errors.push("schema must be wasys-guestva-live-trace/v1");
	if (!record || !["UP32", "UP64"].includes(record.profile)) errors.push("profile must be UP32 or UP64");
	if (!record || !allowedArms.has(record.arm)) errors.push(`arm must be one of ${NINE_ARM_MATRIX.join(", ")} (legacy stock and D labels are also accepted)`);
	if (ARM_MODE_BY_ARM[canonicalArm] && record?.armDetails?.mode !== ARM_MODE_BY_ARM[canonicalArm]) {
		errors.push(`${canonicalArm} armDetails.mode must be ${ARM_MODE_BY_ARM[canonicalArm]}`);
	}
	if (MRU_SLOTS_BY_ARM[canonicalArm] !== undefined && record?.armDetails?.mruReadSlots !== MRU_SLOTS_BY_ARM[canonicalArm]) {
		errors.push(`${canonicalArm} armDetails.mruReadSlots must be ${MRU_SLOTS_BY_ARM[canonicalArm]}`);
	}
	if (typeof record?.comparisonId !== "string" || record.comparisonId.length === 0) errors.push("comparisonId is required to pair arms");
	if (!record || record.liveLinuxIntegration !== true) errors.push("liveLinuxIntegration must be true for live evidence");
	if (!record?.source?.commit || !record?.source?.workloadId || !record?.source?.binarySha256 || !record?.source?.accessMixSha256) errors.push("source commit/workload/binary/access-mix identity is incomplete");
	if (!/^(?:[0-9a-f]{40}|[0-9a-f]{64})$/.test(record?.source?.commit ?? "")) errors.push("source commit must be a full Git object ID");
	if (!shaPattern.test(record?.source?.binarySha256 ?? "") || !shaPattern.test(record?.source?.accessMixSha256 ?? "")) errors.push("binary/access-mix digest is not SHA-256");
	if (!Number.isInteger(record?.output?.bytes) || record.output.bytes < 0 || !shaPattern.test(record?.output?.sha256 ?? "")) errors.push("byte-exact output length and SHA-256 are required");
	if (!isCleanHalt(record?.exit)) errors.push("guest must report {code:0,kind:halt,reason:halt}");
	if (record?.x86Fallback?.reported !== true || record?.x86Fallback?.count !== 0) errors.push("explicit zero x86 fallback evidence is required");
	if (record?.timing !== undefined && !validCandidateTiming(record.timing)) errors.push("timing evidence must include matched-dispatch counters, separate binding/translation imports, and per-phase Wasm dispatch counts");
	const mem = record?.memory ?? {};
	if (!Number.isInteger(mem.staged?.calls) || mem.staged.calls < 0 || !Number.isInteger(mem.staged?.bytes) || mem.staged.bytes < 0) errors.push("B staged calls and bytes must be explicit non-negative integers");
	if (!mem.inlinePaged || !Number.isInteger(mem.inlinePaged.reportedHits) || mem.inlinePaged.reportedHits < 0 ||
		typeof mem.inlinePaged.directViewAvailable !== "boolean" || typeof mem.inlinePaged.probeOnly !== "boolean" || typeof mem.inlinePaged.wholeSurfaceGrant !== "boolean" ||
		!(typeof mem.inlinePaged.proof === "string" || mem.inlinePaged.proof === null)) errors.push("inlinePaged availability, proof, and hit fields must be explicit");
	if (!mem.checkedCrossings || !(Number.isInteger(mem.checkedCrossings.count) || mem.checkedCrossings.count === null)) errors.push("checkedCrossings must be explicit or null with a proof");
	if (mem.inlinePaged?.reportedHits > 0 && (mem.inlinePaged?.directViewAvailable !== true || mem.inlinePaged?.probeOnly === true || mem.inlinePaged?.wholeSurfaceGrant === true || mem.inlinePaged?.proof !== "direct-inline-paged")) {
		errors.push("reported inline hits lack direct inline-paged proof or are only a probe/whole-surface grant");
	}
	if (INLINE_PAGED_ARMS.has(canonicalArm) && (!Number.isInteger(mem.inlinePaged?.reportedHits) || mem.inlinePaged.reportedHits < 0)) errors.push(`${canonicalArm} arm must report an integer inlinePaged.reportedHits counter`);
	if (record?.arm === "C" && (!Number.isInteger(mem.checkedCrossings?.count) || mem.checkedCrossings.count < 0 || mem.checkedCrossings.proof !== "checked-boundary-count")) errors.push("C arm must provide a checked-boundary-count proof");
	if (mem.checkedCrossings?.count !== undefined && mem.checkedCrossings.count !== null && (!Number.isInteger(mem.checkedCrossings.count) || mem.checkedCrossings.count < 0 || mem.checkedCrossings.proof !== "checked-boundary-count")) errors.push("C crossings require an explicit checked-boundary-count proof");
	if (mem.checkedCrossings?.count === null && mem.checkedCrossings.proof !== "not-instrumented") errors.push("unknown checked crossings must say not-instrumented");
	if (canonicalArm === "E" && (!Number.isInteger(mem.pageChunked?.chunks) || mem.pageChunked.chunks < 0 || !Number.isInteger(mem.pageChunked?.bytes) || mem.pageChunked.bytes < 0)) {
		errors.push("E arm must report non-negative pageChunked chunks and bytes");
	}
	if (canonicalArm === "F" && (mem.staged?.calls !== 0 || mem.staged?.bytes !== 0 || mem.inlinePaged?.reportedHits !== 0 || mem.inlinePaged?.directViewAvailable !== false)) {
		errors.push("F private-Wasm ceiling must report zero staged traffic and zero inline-paged hits");
	}
	return { source, record, canonicalArm, valid: errors.length === 0, errors };
}

function loadCandidateRecords(root) {
	const results = [];
	for (const path of textFilesBelow(root).filter((path) => basename(path) === "guestva-live-trace.json")) {
		let parsed;
		try { parsed = parseJson(path); } catch (error) { results.push({ source: path, valid: false, errors: ["invalid JSON: " + error.message] }); continue; }
		const records = Array.isArray(parsed) ? parsed : Array.isArray(parsed.records) ? parsed.records : [parsed];
		for (const record of records) results.push(validateCandidate(record, path));
	}
	return results;
}

const nonNegativeInteger = (value) => Number.isSafeInteger(value) && value >= 0;

function validCandidateTiming(timing) {
	return timing && Number.isSafeInteger(timing.dispatchAttempts) && timing.dispatchAttempts > 0 &&
		Number.isSafeInteger(timing.dispatchCompleted) && timing.dispatchCompleted > 0 && timing.dispatchCompleted <= timing.dispatchAttempts &&
		Number.isSafeInteger(timing.timedWasmDispatchesPerOp) && timing.timedWasmDispatchesPerOp > 0 &&
		nonNegativeInteger(timing.bindingImports) &&
		nonNegativeInteger(timing.translationImports) &&
		Array.isArray(timing.phases) && timing.phases.length > 0 &&
		timing.phases.every((phase) => typeof phase.op === "string" && phase.op.length > 0 &&
			Number.isSafeInteger(phase.wasmDispatches) && phase.wasmDispatches > 0 &&
			(phase.elapsedNs === undefined || nonNegativeInteger(phase.elapsedNs)));
}

function compareTimingArms(arms, functionalParity) {
	const evidence = arms.map(({ arm, timing }) => ({
		arm,
		available: validCandidateTiming(timing),
		dispatchAttempts: timing?.dispatchAttempts ?? null,
		dispatchCompleted: timing?.dispatchCompleted ?? null,
		timedWasmDispatchesPerOp: timing?.timedWasmDispatchesPerOp ?? null,
		bindingImports: timing?.bindingImports ?? null,
		translationImports: timing?.translationImports ?? null,
		phases: timing?.phases ?? null,
	}));
	const result = (timingComparable, reason) => ({
		timingComparable,
		reason,
		speedupAllowed: timingComparable && functionalParity,
		speedupBlockedReason: !timingComparable ? reason : functionalParity ? null : "functional_output_parity_failed",
		arms: evidence,
	});
	if (evidence.length < 2 || evidence.some((row) => !row.available)) return result(false, "missing_wasm_dispatch_evidence");
	const baseline = arms[0].timing;
	const baselinePhases = JSON.stringify(baseline.phases.map(({ op, wasmDispatches }) => [op, wasmDispatches]));
	const dispatchMismatch = arms.slice(1).some(({ timing }) =>
		timing.dispatchAttempts !== baseline.dispatchAttempts ||
		timing.dispatchCompleted !== baseline.dispatchCompleted ||
		timing.timedWasmDispatchesPerOp !== baseline.timedWasmDispatchesPerOp ||
		JSON.stringify(timing.phases.map(({ op, wasmDispatches }) => [op, wasmDispatches])) !== baselinePhases);
	return dispatchMismatch ? result(false, "incomparable_wasm_dispatch_count") : result(true, null);
}

function traceInteger(value, label) {
	if (!nonNegativeInteger(value)) throw new Error(`C2 trace ${label} must be a non-negative safe integer`);
	return value;
}

function traceDecimal(value, label) {
	if (typeof value === "number" && nonNegativeInteger(value)) return String(value);
	if (typeof value === "string" && /^\d+$/.test(value)) return value;
	throw new Error(`C2 trace ${label} must be a non-negative decimal counter`);
}

function findUniqueArtifactFile(root, name) {
	const matches = [];
	const visit = (directory) => {
		for (const entry of readdirSync(directory, { withFileTypes: true })) {
			const path = join(directory, entry.name);
			if (entry.isDirectory()) visit(path);
			else if (entry.isFile() && entry.name === name) matches.push(path);
		}
	};
	visit(root);
	if (matches.length !== 1) throw new Error(`C2 artifact must contain exactly one ${name}; found ${matches.length}`);
	return matches[0];
}

function validateC2ArtifactHalts(root) {
	if (!root) throw new Error("C2 live trace import requires the verified artifact directory");
	const modes = [
		["UP64", "checked", "boot-64-checked.out"],
		["UP64", "inline", "boot-64-inline.out"],
		["UP32", "checked", "boot-32-checked.out"],
		["UP32", "inline", "boot-32-inline.out"],
	];
	return modes.map(([profile, mode, file]) => {
		const path = findUniqueArtifactFile(root, file);
		const text = readFileSync(path, "utf8");
		if (!text.includes("kernel exited: halt (code 0)")) {
			throw new Error(`C2 ${profile}/${mode} artifact log lacks clean halt 0`);
		}
		const arm = mode === "checked" ? "checked" : "inline";
		const pass = text.match(new RegExp(`KWFEX_FT_LIVE_PASS arm=${arm} cases=(\\d+) fallback=(\\d+)`));
		if (!pass) throw new Error(`C2 ${profile}/${mode} artifact log lacks its live pass marker`);
		if (Number(pass[1]) !== 146 || Number(pass[2]) !== 3 ||
			!text.includes(`KWFEX_INLINE_HOST_SUMMARY mode=${mode === "checked" ? "c" : "d"} profile=${profile.toLowerCase()} `)) {
			throw new Error(`C2 ${profile}/${mode} artifact log does not match pinned 146-case host summary`);
		}
		return { profile, mode, cases: Number(pass[1]), fallback: Number(pass[2]), halt: { code: 0, kind: "halt", reason: "halt" } };
	});
}

function timedEventProof(events, timings, mode, profile) {
	const operationIds = new Map([["vkCmdCopyBuffer", 1], ["vkUpdateDescriptorSets", 2]]);
	return timings.map((timing) => {
		const operation = operationIds.get(timing.op);
		if (operation === undefined) throw new Error(`C2 ${profile}/${mode} has unknown timed operation ${timing.op}`);
		const baseline = events.find((event) => event.operation === operation && event.occurrence === 1);
		const timed = baseline ? events.filter((event) => event.operation === operation &&
			event.key_sha256 === baseline.key_sha256 && event.occurrence >= 2 && event.occurrence <= 65) : [];
		const occurrences = timed.map((event) => event.occurrence).sort((a, b) => a - b);
		const expected = Array.from({ length: 64 }, (_, index) => index + 2);
		const rowsValid = Boolean(baseline && baseline.status === 0 &&
			timing.iterations === 64 && timing.bytes === baseline.output_bytes &&
			timed.length === 64 && JSON.stringify(occurrences) === JSON.stringify(expected) &&
			timed.every((event) => event.status === 0 && event.required_page_fault === false &&
				event.output_bytes === baseline.output_bytes && event.output_sha256 === baseline.output_sha256));
		return {
			op: timing.op,
			operation,
			iterations: timing.iterations,
			dispatches: timed.length,
			valid: rowsValid,
			elapsedNs: timing.elapsedNs,
			bytes: timing.bytes,
			outputSha256: baseline?.output_sha256 ?? null,
			operationGuestAccessImports: timed.reduce((sum, event) => sum + Number(event.operation_guest_access_imports ?? 0), 0),
			tlbBindingImports: timed.reduce((sum, event) => sum + Number(event.tlb_binding_imports ?? 0), 0),
		};
	});
}

function importC2Trace(trace, { artifactHalts = [], provenance = null } = {}) {
	if (trace?.schema !== "kwfex-c-vs-d-live-trace/v1" || trace?.pins?.unkernel !== "242405bba3ba617b63044c03e6d7d8ce53bf82f1") {
		throw new Error("C2 trace schema or ABI 10 unkernel pin mismatch");
	}
	if (provenance && (provenance.commit !== "89c82ff24aba989c79cc000a5c0b7e01ffe2d163" ||
		provenance.runId !== "52933427651" || provenance.artifactId !== "18316168022" ||
		provenance.zipSha256 !== "5c272275bcb4a0ac219362ea174418156c03ca4cce543a52e885e55d4327f052")) {
		throw new Error("C2 pinned artifact provenance mismatch");
	}
	if (!Array.isArray(trace.profiles) || trace.profiles.length !== 2 ||
		new Set(trace.profiles.map((profile) => profile.profile)).size !== 2 ||
		!(["up32", "up64"].every((profile) => trace.profiles.some((row) => row.profile === profile)))) {
		throw new Error("C2 trace must contain exactly one UP32 and one UP64 profile");
	}
	const profiles = trace.profiles.map((profile) => {
		if (!isCleanHalt(profile.halt)) throw new Error(`C2 ${profile.profile} trace lacks clean halt 0`);
		if (!shaPattern.test(profile.moduleSha256?.c ?? "") || !shaPattern.test(profile.moduleSha256?.d ?? "") ||
			!profile.smcCodeFlagWrite?.checked?.witness || !profile.smcCodeFlagWrite?.inline?.witness) {
			throw new Error(`C2 ${profile.profile} trace is missing module or SMC witness data`);
		}
		if (!profile.counters?.c || !profile.counters?.d || !profile.timings?.checked || !profile.timings?.inline ||
			!profile.cases || typeof profile.cases !== "object" || Array.isArray(profile.cases) ||
			!profile.layout || !profile.noncontiguousPages || !profile.restartProof || !profile.exactFaultCases ||
			!profile.warmNoncontiguousHits || !profile.guestSummary ||
			!Array.isArray(profile.events?.checked) || !Array.isArray(profile.events?.inline)) {
			throw new Error(`C2 ${profile.profile} trace is missing C/D counters, timings, or case evidence`);
		}
		const caseNames = Object.keys(profile.cases);
		if (caseNames.length === 0 || caseNames.some((name) => {
			const row = profile.cases[name];
			return !row || !nonNegativeInteger(row.status) || !nonNegativeInteger(row.bytes) ||
				!(row.sha256 === null || (typeof row.sha256 === "string" && shaPattern.test(row.sha256))) || !nonNegativeInteger(row.fallback);
		})) throw new Error(`C2 ${profile.profile} trace has malformed case evidence`);
		const arms = ["c", "d"];
		const counters = Object.fromEntries(arms.map((arm) => {
			const raw = profile.counters[arm];
			const row = {
				dispatchAttempts: traceInteger(raw.dispatchAttempts, `${profile.profile}/${arm}.dispatchAttempts`),
				dispatchCompleted: traceInteger(raw.dispatchCompleted, `${profile.profile}/${arm}.dispatchCompleted`),
				translationImports: traceInteger(raw.guestAccessImports, `${profile.profile}/${arm}.guestAccessImports`),
				operationGuestAccessImports: traceInteger(raw.operationGuestAccessImports, `${profile.profile}/${arm}.operationGuestAccessImports`),
				bindingImports: traceInteger(raw.tlbBindingImports, `${profile.profile}/${arm}.tlbBindingImports`),
				outputBytes: traceInteger(raw.outputBytes, `${profile.profile}/${arm}.outputBytes`),
				readHits: traceDecimal(raw.readHits, `${profile.profile}/${arm}.readHits`),
				writeHits: traceDecimal(raw.writeHits, `${profile.profile}/${arm}.writeHits`),
				codeFlagDirectWriteViolations: traceInteger(raw.codeFlagDirectWriteViolations, `${profile.profile}/${arm}.codeFlagDirectWriteViolations`),
			};
			return [arm === "c" ? "checked" : "inline", row];
		}));
		if (counters.checked.codeFlagDirectWriteViolations !== 0 || counters.inline.codeFlagDirectWriteViolations !== 0) {
			throw new Error(`C2 ${profile.profile} trace reports a code-flag direct-write violation`);
		}
		const checkedTiming = profile.timings.checked.map((row) => ({
			op: row.op,
			iterations: traceInteger(row.iterations, `${profile.profile}/checked.iterations`),
			elapsedNs: traceInteger(row.elapsedNs, `${profile.profile}/checked.elapsedNs`),
			bytes: traceInteger(row.bytes, `${profile.profile}/checked.bytes`),
			readBytes: traceInteger(row.readBytes, `${profile.profile}/checked.readBytes`),
			writeBytes: traceInteger(row.writeBytes, `${profile.profile}/checked.writeBytes`),
		}));
		const inlineTiming = profile.timings.inline.map((row) => ({
			op: row.op,
			iterations: traceInteger(row.iterations, `${profile.profile}/inline.iterations`),
			elapsedNs: traceInteger(row.elapsedNs, `${profile.profile}/inline.elapsedNs`),
			bytes: traceInteger(row.bytes, `${profile.profile}/inline.bytes`),
			readBytes: traceInteger(row.readBytes, `${profile.profile}/inline.readBytes`),
			writeBytes: traceInteger(row.writeBytes, `${profile.profile}/inline.writeBytes`),
		}));
		const eventProof = {
			checked: timedEventProof(profile.events.checked, checkedTiming, "c", profile.profile),
			inline: timedEventProof(profile.events.inline, inlineTiming, "d", profile.profile),
		};
		for (const [arm, events] of [["checked", profile.events.checked], ["inline", profile.events.inline]]) {
			const armCounters = counters[arm];
			const expectedMode = arm === "checked" ? "c" : "d";
			if (events.some((event, index) => event.mode !== expectedMode || event.profile !== profile.profile ||
				event.ordinal !== index + 1 || !nonNegativeInteger(event.operation) || !nonNegativeInteger(event.occurrence) ||
				!nonNegativeInteger(event.operation_guest_access_imports) || !nonNegativeInteger(event.tlb_binding_imports) ||
				!shaPattern.test(event.key_sha256 ?? "") || !nonNegativeInteger(event.status) || !nonNegativeInteger(event.output_bytes) ||
				!(event.output_sha256 === null || shaPattern.test(event.output_sha256 ?? "")) || typeof event.required_page_fault !== "boolean")) {
				throw new Error(`C2 ${profile.profile}/${arm}: malformed dispatch event evidence`);
			}
			if (events.length !== armCounters.dispatchAttempts ||
				events.filter((event) => event.status === 0).length !== armCounters.dispatchCompleted) {
				throw new Error(`C2 ${profile.profile}/${arm}: dispatch event rows disagree with counters`);
			}
			const operationImports = events.reduce((sum, event) => sum + Number(event.operation_guest_access_imports ?? 0), 0);
			const bindingImports = events.reduce((sum, event) => sum + Number(event.tlb_binding_imports ?? 0), 0);
			const outputBytes = events.reduce((sum, event) => sum + Number(event.output_bytes ?? 0), 0);
			if (operationImports !== armCounters.operationGuestAccessImports || bindingImports !== armCounters.bindingImports || outputBytes !== armCounters.outputBytes) {
				throw new Error(`C2 ${profile.profile}/${arm}: import or output totals disagree with dispatch events`);
			}
		}
		const outputTotalsMatched = counters.checked.outputBytes === counters.inline.outputBytes;
		const timingShapeValid = checkedTiming.length === 2 && inlineTiming.length === 2 &&
			[...checkedTiming, ...inlineTiming].every((row) => row.iterations === 64) &&
			JSON.stringify(checkedTiming.map(({ op, iterations, bytes }) => [op, iterations, bytes])) ===
			JSON.stringify(inlineTiming.map(({ op, iterations, bytes }) => [op, iterations, bytes]));
		const dispatchMismatch = counters.checked.dispatchAttempts !== counters.inline.dispatchAttempts ||
			counters.checked.dispatchCompleted !== counters.inline.dispatchCompleted ||
			counters.checked.dispatchCompleted > counters.checked.dispatchAttempts ||
			counters.inline.dispatchCompleted > counters.inline.dispatchAttempts;
		const dispatchEvidencePresent = counters.checked.dispatchAttempts > 0 && counters.inline.dispatchAttempts > 0 &&
			counters.checked.dispatchCompleted > 0 && counters.inline.dispatchCompleted > 0;
		const timedDispatchMismatch = eventProof.checked.some((row, index) =>
			row.dispatches !== eventProof.inline[index]?.dispatches || row.dispatches !== 64 || eventProof.inline[index]?.dispatches !== 64);
		const timedOutputParity = eventProof.checked.every((row) => {
			const inline = eventProof.inline.find((candidate) => candidate.op === row.op);
			return row.valid && inline?.valid && row.bytes === inline.bytes && row.outputSha256 === inline.outputSha256;
		});
		const timingComparable = timingShapeValid && outputTotalsMatched && timedOutputParity &&
			!dispatchMismatch && !timedDispatchMismatch && dispatchEvidencePresent;
		const timingReason = timingComparable ? null : dispatchMismatch ? "incomparable_wasm_dispatch_count" :
			timedDispatchMismatch ? "incomparable_wasm_dispatch_count" : !dispatchEvidencePresent ? "missing_wasm_dispatch_evidence" :
			!timedOutputParity ? "timed_output_parity_failed" : "incomparable_timed_phase_shape";
		const opPairs = checkedTiming.map((checked) => {
			const inline = inlineTiming.find((row) => row.op === checked.op);
			return {
				op: checked.op,
				iterations: checked.iterations,
				checkedElapsedNs: checked.elapsedNs,
				inlineElapsedNs: inline?.elapsedNs ?? null,
				checkedNsPerCall: checked.iterations > 0 ? checked.elapsedNs / checked.iterations : null,
				inlineNsPerCall: inline?.iterations > 0 ? inline.elapsedNs / inline.iterations : null,
				checkedOutputBytes: checked.bytes,
				inlineOutputBytes: inline?.bytes ?? null,
				checkedReadBytes: checked.readBytes,
				inlineReadBytes: inline?.readBytes ?? null,
				checkedWriteBytes: checked.writeBytes,
				inlineWriteBytes: inline?.writeBytes ?? null,
				checkedOutputSha256: eventProof.checked.find((row) => row.op === checked.op)?.outputSha256 ?? null,
				inlineOutputSha256: eventProof.inline.find((row) => row.op === checked.op)?.outputSha256 ?? null,
				checkedTimedDispatches: eventProof.checked.find((row) => row.op === checked.op)?.dispatches ?? 0,
				inlineTimedDispatches: eventProof.inline.find((row) => row.op === checked.op)?.dispatches ?? 0,
				outputParity: eventProof.checked.find((row) => row.op === checked.op)?.outputSha256 === eventProof.inline.find((row) => row.op === checked.op)?.outputSha256,
				checkedOverInlineRatio: inline?.elapsedNs > 0 ? checked.elapsedNs / inline.elapsedNs : null,
			};
		});
		const timingComparison = {
			timingComparable,
			reason: timingReason,
			speedupAllowed: timingComparable,
			outputTotalsMatched,
			timedOutputParity,
			timedIterationsPerOp: timingShapeValid ? 64 : null,
			actualTimedWasmDispatchesPerOp: {
				checked: Object.fromEntries(eventProof.checked.map((row) => [row.op, row.dispatches])),
				inline: Object.fromEntries(eventProof.inline.map((row) => [row.op, row.dispatches])),
			},
			eventProof: { checked: eventProof.checked, inline: eventProof.inline },
			opPairs,
			dispatchDelta: {
				attempts: counters.inline.dispatchAttempts - counters.checked.dispatchAttempts,
				completed: counters.inline.dispatchCompleted - counters.checked.dispatchCompleted,
			},
			imports: { checked: { bindingImports: counters.checked.bindingImports, translationImports: counters.checked.translationImports }, inline: { bindingImports: counters.inline.bindingImports, translationImports: counters.inline.translationImports } },
		};
		if (provenance) {
			const pinnedExpected = {
				"checked.dispatchAttempts": 151, "inline.dispatchAttempts": 151,
				"checked.dispatchCompleted": 139, "inline.dispatchCompleted": 139,
				"checked.operationGuestAccessImports": 4218, "inline.operationGuestAccessImports": 28,
				"checked.bindingImports": 139, "inline.bindingImports": 1304,
				"inline.readHits": "2650", "inline.writeHits": "559",
				"checked.outputBytes": 24144, "inline.outputBytes": 24144,
				"checked.codeFlagDirectWriteViolations": 0, "inline.codeFlagDirectWriteViolations": 0,
			};
			const pinnedActual = Object.fromEntries(Object.keys(pinnedExpected).map((key) => {
				const [arm, field] = key.split(".");
				return [key, counters[arm][field]];
			}));
			const pinnedMismatches = Object.fromEntries(Object.entries(pinnedExpected)
				.filter(([key, expected]) => pinnedActual[key] !== expected)
				.map(([key, expected]) => [key, { actual: pinnedActual[key], expected }]));
			const timedDispatches = {
				checked: eventProof.checked.map(({ op, dispatches }) => ({ op, actual: dispatches, expected: 64 })),
				inline: eventProof.inline.map(({ op, dispatches }) => ({ op, actual: dispatches, expected: 64 })),
			};
			const timingProofValid = timingComparison.timingComparable &&
				eventProof.checked.every((row) => row.dispatches === 64) &&
				eventProof.inline.every((row) => row.dispatches === 64);
			if (Object.keys(pinnedMismatches).length > 0 || !timingProofValid) {
				throw new Error(`Pinned C2 ${profile.profile} evidence mismatch ${JSON.stringify({
					pinnedMismatches,
					timingComparable: { actual: timingComparison.timingComparable, expected: true, reason: timingComparison.reason },
					timingShape: {
						checked: checkedTiming.map(({ op, iterations, bytes, readBytes, writeBytes }) => ({ op, iterations, bytes, readBytes, writeBytes })),
						inline: inlineTiming.map(({ op, iterations, bytes, readBytes, writeBytes }) => ({ op, iterations, bytes, readBytes, writeBytes })),
						comparedFields: ["op", "iterations", "bytes"],
						readWriteByteCountersArePerArm: true,
					},
					timedDispatches,
				})}`);
			}
		}
		return {
			profile: profile.profile === "up64" ? "UP64" : "UP32",
			halt: profile.halt,
			moduleSha256: profile.moduleSha256,
			counters,
			modes: { c: profile.counters.c, d: profile.counters.d },
			smcCodeFlagWrite: profile.smcCodeFlagWrite,
			timings: { checked: checkedTiming, inline: inlineTiming },
			sourceTimingModes: { c: checkedTiming, d: inlineTiming },
			timingComparison,
			caseEvidence: {
				count: caseNames.length,
				outputBytes: Object.values(profile.cases).reduce((sum, row) => sum + Number(row.bytes), 0),
				cases: profile.cases,
				independentOfTimingGate: true,
				parityValidatedBy: "C2 trace producer checks C/D case outputs before writing this trace",
			},
			layout: profile.layout,
			noncontiguousPages: profile.noncontiguousPages,
			restartProof: profile.restartProof,
			exactFaultCases: profile.exactFaultCases,
			warmNoncontiguousHits: profile.warmNoncontiguousHits,
			guestSummary: profile.guestSummary,
			events: profile.events,
		};
	});
	if (artifactHalts.length && artifactHalts.length !== 4) throw new Error("C2 artifact must prove all four UP32/UP64 C/D clean halts");
	return {
		schema: "c3-c2-trace-import/v1",
		sourceSchema: trace.schema,
		pins: trace.pins,
		provenance: provenance ?? C2_PINNED_TRACE,
		cleanHaltEvidence: artifactHalts.length ? { count: artifactHalts.length, modes: artifactHalts } : null,
		liveC2KernelInlineD: true,
		liveWineModeD: false,
		priorIncomparableRunsQuarantined: ["52918799441", "52921351640"],
		liveWineEvidence: false,
		greenC2AcceptanceClaimed: Boolean(provenance),
		profiles,
	};
}

function classifyCandidate(validated) {
	if (!validated.valid) return { status: "rejected", reasons: validated.errors };
	const memory = validated.record.memory ?? {};
	const inline = memory.inlinePaged ?? {};
	const staged = memory.staged ?? {};
	return {
		status: "accepted-live-trace",
		record: validated.record, canonicalArm: validated.canonicalArm,
		profile: validated.record.profile,
		arm: validated.canonicalArm,
		timing: validated.record.timing ?? null,
		reportedArm: validated.record.arm,
		armDetails: validated.record.armDetails ?? null,
		comparisonId: validated.record.comparisonId,
		workloadId: validated.record.source.workloadId,
		binarySha256: validated.record.source.binarySha256,
		sourceRevision: validated.record.source.commit,
		accessMixSha256: validated.record.source.accessMixSha256,
		output: validated.record.output,
		categories: {
			B_stagedBytes: { calls: staged.calls, bytes: staged.bytes },
			C_checkedCrossings: memory.checkedCrossings?.proof === "checked-boundary-count" ? memory.checkedCrossings.count : null,
			D_genuineInlinePagedHits: INLINE_PAGED_ARMS.has(validated.canonicalArm) && inline.directViewAvailable === true && inline.proof === "direct-inline-paged" && inline.probeOnly !== true && inline.wholeSurfaceGrant !== true ? Number(inline.reportedHits ?? 0) : 0,
			D_classification: INLINE_PAGED_ARMS.has(validated.canonicalArm) && inline.directViewAvailable === true && inline.proof === "direct-inline-paged" && inline.probeOnly !== true && inline.wholeSurfaceGrant !== true ? "verified inline paged path" : "not counted as D",
			D_variant: INLINE_PAGED_ARMS.has(validated.canonicalArm) ? validated.canonicalArm : null,
			E_hoistedPageChunked: validated.canonicalArm === "E" ? memory.pageChunked : null,
			F_privateWasmCeiling: validated.canonicalArm === "F" ? { mode: validated.record.armDetails?.mode, stagedCalls: staged.calls, stagedBytes: staged.bytes } : null,
		},
		x86Fallback: validated.record.x86Fallback,
		cleanHalt: validated.record.exit,
	};
}

function compareCandidateGroups(rows) {
	const accepted = rows.filter((row) => row.status === "accepted-live-trace");
	const groups = new Map();
	for (const item of accepted) {
		const record = item.record;
		const key = [record.comparisonId, record.profile, record.source.commit, record.source.workloadId,
			record.source.binarySha256, record.source.accessMixSha256].join("|");
		const group = groups.get(key) ?? { key, comparisonId: record.comparisonId, profile: record.profile, source: record.source, arms: [] };
		group.arms.push({ arm: item.canonicalArm, reportedArm: record.arm, armDetails: record.armDetails ?? null, bytes: record.output.bytes, sha256: record.output.sha256, categories: item.categories, timing: item.timing });
		groups.set(key, group);
	}
	return [...groups.values()].map((group) => {
		const byArm = Object.fromEntries(group.arms.map((arm) => [arm.arm, arm]));
		const baseline = byArm.A;
		const compared = group.arms.filter((row) => row.arm !== "A").map(({ arm }) => ({
			arm,
			present: true,
			exactOutputParityWithA: Boolean(baseline && baseline.bytes === byArm[arm].bytes && baseline.sha256 === byArm[arm].sha256),
			categories: byArm[arm].categories,
		}));
		const functionalParity = Boolean(baseline) && compared.length > 0 && compared.every((row) => row.exactOutputParityWithA);
		const timingComparison = compareTimingArms(group.arms, functionalParity);
		const missingMatrixArms = NINE_ARM_MATRIX.filter((arm) => !byArm[arm]);
		return {
			comparisonId: group.comparisonId,
			profile: group.profile,
			source: group.source,
			arms: group.arms,
			comparisons: compared,
			comparable: functionalParity,
			functionalParity,
			timingComparable: timingComparison.timingComparable,
			timingReason: timingComparison.reason,
			speedupAllowed: timingComparison.speedupAllowed,
			speedupBlockedReason: timingComparison.speedupBlockedReason,
			timingArms: timingComparison.arms,
			baselineReferenceArm: baseline ? "A" : null,
			missingBaselineReference: !baseline,
			missingMatrixArms,
			completeNineArmMatrix: missingMatrixArms.length === 0,
			duplicateArms: group.arms.length !== new Set(group.arms.map((arm) => arm.arm)).size,
		};
	});
}

if (candidateContractSelfTest) {
	const digest = "a".repeat(64);
	const fixtureFor = (arm) => {
		const memory = {
			staged: { calls: arm === "B" ? 1 : 0, bytes: arm === "B" ? 64 : 0 },
			checkedCrossings: arm === "C" ? { count: 2, proof: "checked-boundary-count" } : { count: null, proof: "not-instrumented" },
			inlinePaged: {
				reportedHits: INLINE_PAGED_ARMS.has(arm) ? 9 : 0,
				directViewAvailable: INLINE_PAGED_ARMS.has(arm),
				proof: INLINE_PAGED_ARMS.has(arm) ? "direct-inline-paged" : null,
				probeOnly: false,
				wholeSurfaceGrant: false,
			},
		};
		const record = {
			schema: "wasys-guestva-live-trace/v1", liveLinuxIntegration: true,
			comparisonId: "contract-self-test", profile: "UP64", arm,
			source: { commit: "1".repeat(40), workloadId: "fixture", binarySha256: digest, accessMixSha256: digest },
			output: { bytes: 128, sha256: digest },
			exit: { code: 0, kind: "halt", reason: "halt" },
			x86Fallback: { reported: true, count: 0 }, memory,
		};
		if (MRU_SLOTS_BY_ARM[arm] !== undefined) record.armDetails = { mode: "inline-paged", mruReadSlots: MRU_SLOTS_BY_ARM[arm] };
		if (arm === "E") {
			record.armDetails = { mode: "hoisted-page-chunked" };
			memory.pageChunked = { chunks: 4, bytes: 128 };
		}
		if (arm === "F") record.armDetails = { mode: "private-wasm-ceiling" };
		return record;
	};
	const fixtureRows = NINE_ARM_MATRIX.map((arm) => validateCandidate(fixtureFor(arm), `fixture-${arm}`));
	if (fixtureRows.some((row) => !row.valid)) throw new Error(`nine-arm valid fixture rejected: ${JSON.stringify(fixtureRows.filter((row) => !row.valid))}`);
	const groups = compareCandidateGroups(fixtureRows.map(classifyCandidate));
	if (groups.length !== 1 || !groups[0].completeNineArmMatrix || !groups[0].comparable || groups[0].comparisons.length !== 8) {
		throw new Error(`nine-arm fixture did not produce one complete parity group: ${JSON.stringify(groups)}`);
	}
	if (groups[0].timingComparable || groups[0].speedupAllowed || groups[0].timingReason !== "missing_wasm_dispatch_evidence") {
		throw new Error("candidate group without actual timing dispatch evidence was not quarantined");
	}
	const timedCandidate = (arm, dispatchAttempts, dispatchCompleted) => {
		const record = fixtureFor(arm);
		record.timing = {
			dispatchAttempts, dispatchCompleted, timedWasmDispatchesPerOp: 64, bindingImports: 4, translationImports: 12,
			phases: [{ op: "copy", wasmDispatches: 64 }, { op: "descriptor", wasmDispatches: 64 }],
		};
		return classifyCandidate(validateCandidate(record, `timed-${arm}`));
	};
	const timedGroup = compareCandidateGroups([
		timedCandidate("A", 23, 11), timedCandidate("C", 23, 11), timedCandidate("D0", 151, 139),
	])[0];
	if (timedGroup.timingComparable || timedGroup.timingReason !== "incomparable_wasm_dispatch_count" || timedGroup.speedupAllowed ||
		!timedGroup.functionalParity || !timedGroup.comparable) {
		throw new Error(`generic candidate group failed to quarantine mismatched dispatch counts: ${JSON.stringify(timedGroup)}`);
	}
	const rejected = (record) => !validateCandidate(record, "negative-fixture").valid;
	const mockRecord = fixtureFor("D0");
	mockRecord.liveLinuxIntegration = false;
	const wrongMru = fixtureFor("D2");
	wrongMru.armDetails.mruReadSlots = 4;
	const missingPageChunks = fixtureFor("E");
	delete missingPageChunks.memory.pageChunked;
	const impureCeiling = fixtureFor("F");
	impureCeiling.memory.staged.calls = 1;
	const probeImposter = fixtureFor("D1");
	probeImposter.memory.inlinePaged.probeOnly = true;
	if (![mockRecord, wrongMru, missingPageChunks, impureCeiling, probeImposter].every(rejected)) {
		throw new Error("candidate contract accepted a mock-TLB, wrong-MRU, incomplete-E, non-private-F, or probe-only D fixture");
	}
	const c2TraceFixture = (cAttempts, cCompleted, dAttempts, dCompleted) => {
		const eventsFor = (mode, profile, attempts, completed) => {
			const seen = new Map();
			return Array.from({ length: attempts }, (_, index) => {
				const operation = index % 2 === 0 ? 1 : 2;
				const occurrence = (seen.get(operation) ?? 0) + 1;
				seen.set(operation, occurrence);
				const operationImports = mode === "c" && operation === 1 ? 1 : 0;
				return {
					mode, profile, ordinal: index + 1, operation, occurrence,
					operation_guest_access_imports: operationImports,
					tlb_binding_imports: index < (mode === "c" ? 3 : 5) ? 1 : 0,
					key_sha256: operation === 1 ? digest : "b".repeat(64),
					status: index < completed ? 0 : 1, output_bytes: index < completed ? 64 : 0,
					output_sha256: index < completed ? digest : null,
					required_page_fault: false,
				};
			});
		};
		const makeProfile = (profile) => {
			const checkedEvents = eventsFor("c", profile, cAttempts, cCompleted);
			const inlineEvents = eventsFor("d", profile, dAttempts, dCompleted);
			const operationImports = (events) => events.reduce((sum, event) => sum + event.operation_guest_access_imports, 0);
			const timings = (elapsedNs) => ["vkCmdCopyBuffer", "vkUpdateDescriptorSets"].map((op) => ({
				op, iterations: 64, elapsedNs, bytes: 64, readBytes: 32, writeBytes: 32,
			}));
			return {
				profile,
				halt: { code: 0, kind: "halt", reason: "halt" },
				layout: {},
				noncontiguousPages: {},
				moduleSha256: { c: digest, d: digest },
				counters: {
					c: { dispatchAttempts: cAttempts, dispatchCompleted: cCompleted, guestAccessImports: 20, operationGuestAccessImports: operationImports(checkedEvents), tlbBindingImports: Math.min(cAttempts, 3), outputBytes: checkedEvents.reduce((sum, event) => sum + event.output_bytes, 0), readHits: "0", writeHits: "0", codeFlagDirectWriteViolations: 0 },
					d: { dispatchAttempts: dAttempts, dispatchCompleted: dCompleted, guestAccessImports: 10, operationGuestAccessImports: operationImports(inlineEvents), tlbBindingImports: Math.min(dAttempts, 5), outputBytes: inlineEvents.reduce((sum, event) => sum + event.output_bytes, 0), readHits: "24", writeHits: "12", codeFlagDirectWriteViolations: 0 },
				},
				restartProof: {},
				exactFaultCases: {},
				smcCodeFlagWrite: { checked: { codeVa: "4096", pageVa: "4096", witness: { code_marked: true } }, inline: { codeVa: "8192", pageVa: "8192", witness: { code_marked: true } } },
				warmNoncontiguousHits: {},
				guestSummary: {},
				timings: { checked: timings(1000), inline: timings(800) },
				cases: { "copy-normal": { status: 0, bytes: 16, sha256: digest, fallback: 0 } },
				events: { checked: checkedEvents, inline: inlineEvents },
			};
		};
		return {
			schema: "kwfex-c-vs-d-live-trace/v1",
			pins: { unkernel: "242405bba3ba617b63044c03e6d7d8ce53bf82f1" },
			profiles: [makeProfile("up64"), makeProfile("up32")],
		};
	};
	const quarantinedC2 = importC2Trace(c2TraceFixture(23, 11, 151, 139));
	const badTiming = quarantinedC2.profiles[0].timingComparison;
	if (badTiming.timingComparable || badTiming.reason !== "incomparable_wasm_dispatch_count" || badTiming.speedupAllowed ||
		badTiming.dispatchDelta.attempts !== 128 || badTiming.dispatchDelta.completed !== 128 ||
		!quarantinedC2.profiles[0].caseEvidence.independentOfTimingGate || quarantinedC2.profiles[0].caseEvidence.count !== 1) {
		throw new Error(`C2 23-vs-151 timing mismatch was not quarantined: ${JSON.stringify(badTiming)}`);
	}
	const balancedC2 = importC2Trace(c2TraceFixture(151, 139, 151, 139));
	const goodTiming = balancedC2.profiles[0].timingComparison;
	if (!goodTiming.timingComparable || !goodTiming.speedupAllowed || goodTiming.timedIterationsPerOp !== 64 ||
		goodTiming.actualTimedWasmDispatchesPerOp.checked.vkCmdCopyBuffer !== 64 ||
		goodTiming.actualTimedWasmDispatchesPerOp.inline.vkUpdateDescriptorSets !== 64 ||
		goodTiming.imports.checked.bindingImports !== 3 || goodTiming.imports.checked.translationImports !== 20 ||
		balancedC2.liveWineEvidence || balancedC2.greenC2AcceptanceClaimed || !balancedC2.liveC2KernelInlineD || balancedC2.liveWineModeD) {
		throw new Error(`balanced C2 timing trace was not accepted truthfully: ${JSON.stringify(goodTiming)}`);
	}
	const differentAccessTraffic = c2TraceFixture(151, 139, 151, 139);
	for (const profile of differentAccessTraffic.profiles) {
		profile.timings.inline.forEach((row, index) => {
			row.readBytes += 100 + index;
			row.writeBytes += 200 + index;
		});
	}
	const differentAccessTrafficC2 = importC2Trace(differentAccessTraffic);
	if (!differentAccessTrafficC2.profiles[0].timingComparison.timingComparable ||
		differentAccessTrafficC2.profiles[0].timingComparison.opPairs[0].checkedReadBytes ===
		differentAccessTrafficC2.profiles[0].timingComparison.opPairs[0].inlineReadBytes ||
		differentAccessTrafficC2.profiles[0].timingComparison.opPairs[0].checkedWriteBytes ===
		differentAccessTrafficC2.profiles[0].timingComparison.opPairs[0].inlineWriteBytes) {
		throw new Error("per-arm resolver byte counters incorrectly blocked otherwise matched C2 timing evidence");
	}
	console.log("GUESTVA_CANDIDATE_CONTRACT_PASS arms=9 parity=8 mockTlbRejected=1 variantChecks=4");
	console.log("GUESTVA_C2_TIMING_GATE_PASS mismatch=23-vs-151 delta=128 quarantined=1 balanced=151-139-vs-151-139 per_op=64/64 accepted=1");
	console.log("GUESTVA_C2_ACCESS_TRAFFIC_PASS resolverBytes=retained-per-arm timingShape=op-iterations-output-bytes");
	process.exit(0);
}

const fex = parseFexBaseline(fexDir);
const wine11 = parseWine11(up64Dir);
const z2CurrentDir = args.get("--z2-current-dir") ? resolve(args.get("--z2-current-dir")) : null;
const z2Current = z2CurrentDir ? parseWine11(z2CurrentDir, { latestZ2: true }) : null;
const candidates = loadCandidateRecords(candidateDir);
const c2TraceImport = c2TracePath ? importC2Trace(parseJson(c2TracePath), {
	artifactHalts: validateC2ArtifactHalts(c2ArtifactDir),
	provenance: C2_PINNED_TRACE,
}) : null;

const candidateArtifactManifest = candidateManifestPath && existsSync(candidateManifestPath)
	? parseJson(candidateManifestPath) : [];
if (!Array.isArray(candidateArtifactManifest)) throw new Error("candidate artifact manifest must be a JSON array");
const acceptedCandidates = candidates.map(classifyCandidate);
const liveDRecords = acceptedCandidates.filter((row) => row.status === "accepted-live-trace" && row.categories.D_genuineInlinePagedHits > 0);
const candidateGroups = compareCandidateGroups(acceptedCandidates);
const report = {
	schema: "wasys-guestva-artifact-comparison/v1",
	generatedAt: new Date().toISOString(),
	classificationRule: "Nine-arm matrix labels are A/B/C/D0/D1/D2/D4/E/F. A is the byte-exact baseline; D0/D1/D2/D4 are inline-paged variants with 0/1/2/4 MRU read slots. B is staged traffic, C is checked crossings, E is hoisted page-chunked, and F is the pure private-Wasm ceiling. Only direct inline-paged D-family counters with explicit proof count as D; probes, staging, and whole-surface grants never do.",
	nineArmMatrix: { arms: NINE_ARM_MATRIX, mruReadSlots: MRU_SLOTS_BY_ARM, requiresExactOutputParityAgainst: "A" },
	nineArmMatrixComplete: candidateGroups.length > 0 && candidateGroups.every((group) => group.completeNineArmMatrix && group.comparable),
	performanceClaims: false,
	liveLinuxBaselines: LIVE_BASELINES,
	frozenFexMm: { liveLinuxIntegration: true, ...fex },
	frozenWine11Diagnostic: { liveLinuxIntegration: true, ...wine11 },
	latestZ2Post155Live: z2Current ? { liveLinuxIntegration: true, artifact: LATEST_Z2_LIVE, ...z2Current } : null,
	c2TraceImport,
	structuralOnly: STRUCTURAL_ONLY,
	candidateArtifactManifest,
	additionalCandidateArtifacts: acceptedCandidates,
	candidateGroups,
	validationPassed: acceptedCandidates.every((row) => row.status === "accepted-live-trace") && candidateGroups.every((group) => !group.duplicateArms && (!group.comparisons.length || (!group.missingBaselineReference && group.comparisons.every((row) => row.exactOutputParityWithA)))),
	missingLiveDEvidence: liveDRecords.length === 0,
	matching: {
		policy: "Arms pair only inside one comparisonId and only when profile, source revision, workload ID, binary SHA-256, and access-mix SHA-256 all match; exact byte length and output digest must also match baseline A. No speedup is computed.",
		pairs: candidateGroups,
	},
};
mkdirSync(dirname(outPath), { recursive: true });
writeFileSync(outPath, `${JSON.stringify(report, null, 2)}\n`);
console.log(`GUESTVA_COMPARE_REPORT_WRITTEN candidates=${candidates.length} accepted=${acceptedCandidates.filter((row) => row.status === "accepted-live-trace").length} liveD=${liveDRecords.length} missingLiveD=${liveDRecords.length === 0} c2Profiles=${c2TraceImport?.profiles.length ?? 0}`);
if (c2TraceImport) {
	console.log(`GUESTVA_C2_SCOPE liveC2KernelInlineD=${c2TraceImport.liveC2KernelInlineD} liveWineModeD=${c2TraceImport.liveWineModeD} priorIncomparableRunsQuarantined=${JSON.stringify(c2TraceImport.priorIncomparableRunsQuarantined)} cleanHalts=${c2TraceImport.cleanHaltEvidence.count}/4 artifact=${c2TraceImport.provenance.artifactId} sha256=${c2TraceImport.provenance.zipSha256}`);
	for (const profile of c2TraceImport.profiles) {
		const c = profile.counters.checked;
		const d = profile.counters.inline;
		for (const timing of profile.timingComparison.opPairs) {
			console.log(`GUESTVA_C2_TIMING profile=${profile.profile} op=${timing.op} C=${timing.checkedTimedDispatches}/64 D=${timing.inlineTimedDispatches}/64 C_total_ns=${timing.checkedElapsedNs} D_total_ns=${timing.inlineElapsedNs} C_ns_per_call=${timing.checkedNsPerCall} D_ns_per_call=${timing.inlineNsPerCall} C_over_D=${timing.checkedOverInlineRatio}x outputBytes=${timing.checkedOutputBytes}/${timing.inlineOutputBytes} outputParity=${timing.outputParity}`);
		}
		console.log(`GUESTVA_C2_COUNTERS profile=${profile.profile} dispatchAttempts=${c.dispatchAttempts}/${d.dispatchAttempts} dispatchCompleted=${c.dispatchCompleted}/${d.dispatchCompleted} operationGuestAccessImports=${c.operationGuestAccessImports}->${d.operationGuestAccessImports} tlbBindingImports=${c.bindingImports}->${d.bindingImports} readHits=${d.readHits} writeHits=${d.writeHits} codeFlagDirectWriteViolations=${c.codeFlagDirectWriteViolations}/${d.codeFlagDirectWriteViolations} cleanHalts=2/2 outputBytes=${c.outputBytes}/${d.outputBytes}`);
	}
}
