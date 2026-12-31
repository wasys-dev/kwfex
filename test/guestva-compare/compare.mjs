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
if (!["--fex-dir", "--up64-dir", "--candidate-dir", "--out"].every((key) => args.has(key))) {
	throw new Error("usage: compare.mjs --fex-dir DIR --up64-dir DIR --candidate-dir DIR --out FILE [--candidate-manifest FILE]");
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

const STRUCTURAL_ONLY = [
	{ owner: "C1", pullRequest: 116, commit: "b596d620892515538e179551776f87c0a03420f3", artifactId: "18298883939", liveLinuxIntegration: false, class: "ordinary-C LLVM-marked Wasm and provenance report" },
	{ owner: "Z3", pullRequest: 115, commit: "be42b506", artifactId: "18299622906", liveLinuxIntegration: false, class: "generic inline-paged FastMem D emitter and two-slot MRU" },
	{ owner: "H3", pullRequest: 111, commit: "8242ab88", runId: "52893285380", artifactId: "18299083664", liveLinuxIntegration: false, class: "Wine 11 primitives C/D/MRU/shared variants" },
];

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
	const statsByArm = Object.fromEntries(["stock", "mixed", "fastmem_probe"].map((arm) => [arm, parseJson(join(root, `${arm}-stats.json`))]));
	const exits = Object.fromEntries(["stock", "mixed", "fastmem_probe"].map((arm) => [arm, parseJson(join(root, `${arm}-exit.json`))]));
	const outputs = {};
	for (const arm of Object.keys(statsByArm)) {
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
		arms: Object.keys(statsByArm).map((arm) => {
			const stats = statsByArm[arm];
			const exit = exits[arm];
			return {
				arm,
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
	if (!record || record.schema !== "wasys-guestva-live-trace/v1") errors.push("schema must be wasys-guestva-live-trace/v1");
	if (!record || !["UP32", "UP64"].includes(record.profile)) errors.push("profile must be UP32 or UP64");
	if (!record || !["stock", "B", "C", "D"].includes(record.arm)) errors.push("arm must be stock, B, C, or D");
	if (typeof record?.comparisonId !== "string" || record.comparisonId.length === 0) errors.push("comparisonId is required to pair arms");
	if (!record || record.liveLinuxIntegration !== true) errors.push("liveLinuxIntegration must be true for live evidence");
	if (!record?.source?.commit || !record?.source?.workloadId || !record?.source?.binarySha256 || !record?.source?.accessMixSha256) errors.push("source commit/workload/binary/access-mix identity is incomplete");
	if (!/^(?:[0-9a-f]{40}|[0-9a-f]{64})$/.test(record?.source?.commit ?? "")) errors.push("source commit must be a full Git object ID");
	if (!shaPattern.test(record?.source?.binarySha256 ?? "") || !shaPattern.test(record?.source?.accessMixSha256 ?? "")) errors.push("binary/access-mix digest is not SHA-256");
	if (!Number.isInteger(record?.output?.bytes) || record.output.bytes < 0 || !shaPattern.test(record?.output?.sha256 ?? "")) errors.push("byte-exact output length and SHA-256 are required");
	if (!isCleanHalt(record?.exit)) errors.push("guest must report {code:0,kind:halt,reason:halt}");
	if (record?.x86Fallback?.reported !== true || record?.x86Fallback?.count !== 0) errors.push("explicit zero x86 fallback evidence is required");
	const mem = record?.memory ?? {};
	if (!Number.isInteger(mem.staged?.calls) || mem.staged.calls < 0 || !Number.isInteger(mem.staged?.bytes) || mem.staged.bytes < 0) errors.push("B staged calls and bytes must be explicit non-negative integers");
	if (!mem.inlinePaged || !Number.isInteger(mem.inlinePaged.reportedHits) || mem.inlinePaged.reportedHits < 0 ||
		typeof mem.inlinePaged.directViewAvailable !== "boolean" || typeof mem.inlinePaged.probeOnly !== "boolean" || typeof mem.inlinePaged.wholeSurfaceGrant !== "boolean" ||
		!(typeof mem.inlinePaged.proof === "string" || mem.inlinePaged.proof === null)) errors.push("inlinePaged availability, proof, and hit fields must be explicit");
	if (!mem.checkedCrossings || !(Number.isInteger(mem.checkedCrossings.count) || mem.checkedCrossings.count === null)) errors.push("checkedCrossings must be explicit or null with a proof");
	if (mem.inlinePaged?.reportedHits > 0 && (mem.inlinePaged?.directViewAvailable !== true || mem.inlinePaged?.probeOnly === true || mem.inlinePaged?.wholeSurfaceGrant === true || mem.inlinePaged?.proof !== "direct-inline-paged")) {
		errors.push("reported inline hits lack direct inline-paged proof or are only a probe/whole-surface grant");
	}
	if (record?.arm === "D" && (!Number.isInteger(mem.inlinePaged?.reportedHits) || mem.inlinePaged.reportedHits < 0)) errors.push("D arm must report an integer inlinePaged.reportedHits counter");
	if (record?.arm === "C" && (!Number.isInteger(mem.checkedCrossings?.count) || mem.checkedCrossings.count < 0 || mem.checkedCrossings.proof !== "checked-boundary-count")) errors.push("C arm must provide a checked-boundary-count proof");
	if (mem.checkedCrossings?.count !== undefined && mem.checkedCrossings.count !== null && (!Number.isInteger(mem.checkedCrossings.count) || mem.checkedCrossings.count < 0 || mem.checkedCrossings.proof !== "checked-boundary-count")) errors.push("C crossings require an explicit checked-boundary-count proof");
	if (mem.checkedCrossings?.count === null && mem.checkedCrossings.proof !== "not-instrumented") errors.push("unknown checked crossings must say not-instrumented");
	return { source, record, valid: errors.length === 0, errors };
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

function classifyCandidate(validated) {
	if (!validated.valid) return { status: "rejected", reasons: validated.errors };
	const memory = validated.record.memory ?? {};
	const inline = memory.inlinePaged ?? {};
	const staged = memory.staged ?? {};
	return {
		status: "accepted-live-trace",
		profile: validated.record.profile,
		arm: validated.record.arm,
		comparisonId: validated.record.comparisonId,
		workloadId: validated.record.source.workloadId,
		binarySha256: validated.record.source.binarySha256,
		sourceRevision: validated.record.source.commit,
		accessMixSha256: validated.record.source.accessMixSha256,
		output: validated.record.output,
		categories: {
			B_stagedBytes: { calls: staged.calls, bytes: staged.bytes },
			C_checkedCrossings: memory.checkedCrossings?.proof === "checked-boundary-count" ? memory.checkedCrossings.count : null,
			D_genuineInlinePagedHits: validated.record.arm === "D" && inline.directViewAvailable === true && inline.proof === "direct-inline-paged" && inline.probeOnly !== true && inline.wholeSurfaceGrant !== true ? Number(inline.reportedHits ?? 0) : 0,
			D_classification: validated.record.arm === "D" && inline.directViewAvailable === true && inline.proof === "direct-inline-paged" && inline.probeOnly !== true && inline.wholeSurfaceGrant !== true ? "verified inline paged path" : "not counted as D",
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
		group.arms.push({ arm: record.arm, bytes: record.output.bytes, sha256: record.output.sha256, categories: item.categories });
		groups.set(key, group);
	}
	return [...groups.values()].map((group) => {
		const byArm = Object.fromEntries(group.arms.map((arm) => [arm.arm, arm]));
		const stock = byArm.stock;
		const compared = ["B", "C", "D"].filter((arm) => byArm[arm]).map((arm) => ({
			arm,
			present: true,
			exactOutputParityWithStock: Boolean(stock && stock.bytes === byArm[arm].bytes && stock.sha256 === byArm[arm].sha256),
			categories: byArm[arm].categories,
		}));
		return {
			comparisonId: group.comparisonId,
			profile: group.profile,
			source: group.source,
			arms: group.arms,
			comparisons: compared,
			comparable: Boolean(stock) && compared.every((row) => row.exactOutputParityWithStock),
			missingStockReference: !stock,
			duplicateArms: group.arms.length !== new Set(group.arms.map((arm) => arm.arm)).size,
		};
	});
}

const fex = parseFexBaseline(fexDir);
const wine11 = parseWine11(up64Dir);
const z2CurrentDir = args.get("--z2-current-dir") ? resolve(args.get("--z2-current-dir")) : null;
const z2Current = z2CurrentDir ? parseWine11(z2CurrentDir, { latestZ2: true }) : null;
const candidates = loadCandidateRecords(candidateDir);

const candidateArtifactManifest = candidateManifestPath && existsSync(candidateManifestPath)
	? parseJson(candidateManifestPath) : [];
if (!Array.isArray(candidateArtifactManifest)) throw new Error("candidate artifact manifest must be a JSON array");
const acceptedCandidates = candidates.map(classifyCandidate);
const liveDRecords = acceptedCandidates.filter((row) => row.status === "accepted-live-trace" && row.categories.D_genuineInlinePagedHits > 0);
const candidateGroups = compareCandidateGroups(acceptedCandidates);
const report = {
	schema: "wasys-guestva-artifact-comparison/v1",
	generatedAt: new Date().toISOString(),
	classificationRule: "B is staged/transport bytes, C is explicitly instrumented checked crossings, D requires a live direct-view inline-paged counter. Probes, staged calls, and whole-surface grants never count as D.",
	performanceClaims: false,
	liveLinuxBaselines: LIVE_BASELINES,
	frozenFexMm: { liveLinuxIntegration: true, ...fex },
	frozenWine11Diagnostic: { liveLinuxIntegration: true, ...wine11 },
	latestZ2Post155Live: z2Current ? { liveLinuxIntegration: true, artifact: LATEST_Z2_LIVE, ...z2Current } : null,
	structuralOnly: STRUCTURAL_ONLY,
	candidateArtifactManifest,
	additionalCandidateArtifacts: acceptedCandidates,
	candidateGroups,
	validationPassed: acceptedCandidates.every((row) => row.status === "accepted-live-trace") && candidateGroups.every((group) => !group.duplicateArms && (!group.comparisons.length || (!group.missingStockReference && group.comparisons.every((row) => row.exactOutputParityWithStock)))),
	missingLiveDEvidence: liveDRecords.length === 0,
	matching: {
		policy: "Arms pair only inside one comparisonId and only when profile, source revision, workload ID, binary SHA-256, and access-mix SHA-256 all match; exact byte length and output digest must also match stock. No speedup is computed.",
		pairs: candidateGroups,
	},
};
mkdirSync(dirname(outPath), { recursive: true });
writeFileSync(outPath, `${JSON.stringify(report, null, 2)}\n`);
console.log(`GUESTVA_COMPARE_REPORT_WRITTEN candidates=${candidates.length} accepted=${acceptedCandidates.filter((row) => row.status === "accepted-live-trace").length} liveD=${liveDRecords.length} missingLiveD=${liveDRecords.length === 0}`);
