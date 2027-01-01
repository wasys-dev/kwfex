// SPDX-License-Identifier: MIT
// Compare live GuestVA evidence without treating staging/probes as inline D.
import { createHash } from "node:crypto";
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
const c2C11AtomicsJsonPath = args.has("--c2-c11-atomics-json") ? resolve(args.get("--c2-c11-atomics-json")) : null;
const c2RealLibLtoJsonPath = args.has("--c2-real-lib-lto-json") ? resolve(args.get("--c2-real-lib-lto-json")) : null;
const c2FreetypeLiveDir = args.has("--c2-freetype-live-dir") ? resolve(args.get("--c2-freetype-live-dir")) : null;
const z3FreetypeBundleDir = args.has("--z3-freetype-bundle-dir") ? resolve(args.get("--z3-freetype-bundle-dir")) : null;
const c2GroupEArtifactDir = args.has("--c2-group-e-dir") ? resolve(args.get("--c2-group-e-dir")) : null;
const c1FrontendDir = args.has("--c1-frontend-dir") ? resolve(args.get("--c1-frontend-dir")) : null;
const c1AtomicPreflightLogPath = args.has("--c1-atomic-preflight-log") ? resolve(args.get("--c1-atomic-preflight-log")) : null;
const h3CenturyUiLogPath = args.has("--h3-century-ui-log") ? resolve(args.get("--h3-century-ui-log")) : null;
const h3DibdrvStageLogPath = args.has("--h3-dibdrv-stage-log") ? resolve(args.get("--h3-dibdrv-stage-log")) : null;
const z2LiveWineDir = args.has("--z2-live-wine-dir") ? resolve(args.get("--z2-live-wine-dir")) : null;
const z2VtableM1Dir = args.has("--z2-vtable-m1-dir") ? resolve(args.get("--z2-vtable-m1-dir")) : null;
const z2VtableC1Dir = args.has("--z2-vtable-c1-dir") ? resolve(args.get("--z2-vtable-c1-dir")) : null;
const z2GeVtableM1Dir = args.has("--z2-ge-vtable-m1-dir") ? resolve(args.get("--z2-ge-vtable-m1-dir")) : null;
const z2GeC1Dir = args.has("--z2-ge-vtable-c1-dir") ? resolve(args.get("--z2-ge-vtable-c1-dir")) : null;
const z2CheckedBackingDir = args.has("--z2-checked-backing-dir") ? resolve(args.get("--z2-checked-backing-dir"))
	: args.has("--z2-directional-dir") ? resolve(args.get("--z2-directional-dir")) : null;
const z2UpProbeDir = args.has("--z2-up-probe-dir") ? resolve(args.get("--z2-up-probe-dir")) : null;
const z2RepeatDir = args.has("--z2-repeat-dir") ? resolve(args.get("--z2-repeat-dir")) : null;
const z2MultiOpDir = args.has("--z2-multiop-dir") ? resolve(args.get("--z2-multiop-dir")) : null;
const z2MultiOpIntermediateDir = args.has("--z2-multiop-intermediate-dir") ? resolve(args.get("--z2-multiop-intermediate-dir")) : null;
const z2MultiOpPhaseJsonPath = args.has("--z2-multiop-phase-json")
	? resolve(args.get("--z2-multiop-phase-json"))
	: args.has("--z2-multiop-v4-json") ? resolve(args.get("--z2-multiop-v4-json")) : null;
const z2ProtonDir = args.has("--z2-proton-dir") ? resolve(args.get("--z2-proton-dir")) : null;
const z2TraceOnDir = args.has("--z2-trace-on-dir") ? resolve(args.get("--z2-trace-on-dir")) : null;
const h3MultisizeDir = args.has("--h3-multisize-dir") ? resolve(args.get("--h3-multisize-dir")) : null;
const z2MultiOpReferenceDir = args.has("--z2-multiop-reference-dir") ? resolve(args.get("--z2-multiop-reference-dir")) : null;
const z3RealLibsSummaryLogPath = args.has("--z3-real-libs-summary-log") ? resolve(args.get("--z3-real-libs-summary-log")) : null;
const z3CrosspageWriteAtomicityLogPath = args.has("--z3-crosspage-write-atomicity-log") ? resolve(args.get("--z3-crosspage-write-atomicity-log")) : null;
const z3AdditionalSuiteMarkersLogPath = args.has("--z3-additional-suite-markers-log") ? resolve(args.get("--z3-additional-suite-markers-log")) : null;
const candidateContractSelfTest = args.has("--candidate-contract-self-test");
if (!candidateContractSelfTest && (!z2GeVtableM1Dir || !z2VtableC1Dir || !z2CheckedBackingDir || !z2UpProbeDir)) {
	throw new Error("usage: compare.mjs requires --z2-ge-vtable-m1-dir DIR, --z2-vtable-c1-dir DIR, --z2-checked-backing-dir DIR and --z2-up-probe-dir DIR for pinned M1 evidence");
}
if (!candidateContractSelfTest && !["--fex-dir", "--up64-dir", "--candidate-dir", "--out", "--c1-frontend-dir", "--c1-atomic-preflight-log", "--z2-live-wine-dir", "--z2-vtable-m1-dir", "--z2-multiop-dir", "--z2-multiop-intermediate-dir", "--z2-proton-dir", "--z2-trace-on-dir", "--h3-multisize-dir", "--h3-century-ui-log", "--h3-dibdrv-stage-log", "--c2-trace", "--c2-artifact-dir", "--c2-real-lib-lto-json", "--c2-freetype-live-dir", "--z3-freetype-bundle-dir", "--z3-real-libs-summary-log", "--z3-crosspage-write-atomicity-log", "--z3-additional-suite-markers-log"].every((key) => args.has(key))) {
	throw new Error("usage: compare.mjs --fex-dir DIR --up64-dir DIR --candidate-dir DIR --c1-frontend-dir DIR --c1-atomic-preflight-log FILE --z2-live-wine-dir DIR --z2-vtable-m1-dir DIR --z2-multiop-dir DIR --z2-multiop-intermediate-dir DIR --z2-proton-dir DIR --z2-trace-on-dir DIR --h3-multisize-dir DIR --h3-century-ui-log FILE --h3-dibdrv-stage-log FILE --c2-trace FILE --c2-artifact-dir DIR --c2-real-lib-lto-json FILE --c2-freetype-live-dir DIR --z3-freetype-bundle-dir DIR --z3-real-libs-summary-log FILE --z3-crosspage-write-atomicity-log FILE --out FILE [--candidate-manifest FILE]");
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
	commit: "649efd44d8b16d01bc47c98b3bc077574671b28a",
	runId: "53039056673",
	jobId: "164233734492",
	artifactId: "18360538357",
	artifactName: "kwemu-inline-c-d-649efd44d8b16d01bc47c98b3bc077574671b28a",
	zipBytes: 16332650,
	zipSha256: "f62c20571a618d6f575d385b2b60b496c244e31e6bf4dde23645419dc1c677fb",
};

const C2_M2_FREETYPE_LIVE = {
	owner: "C2",
	commit: "c2b1c2037911f6de9256f3e1585d22dd2ab95590",
	runId: "53093588313",
	jobId: "164410476661",
	artifactId: "18383766368",
	artifactName: "kwemu-inline-c-d-c2b1c2037911f6de9256f3e1585d22dd2ab95590",
	zipBytes: 16534436,
	zipSha256: "9d310d6f2ea594e53c2914eae0baa2e02f0e66ebe29be239a42a0e49c2368974",
	moduleSha256: "5dc78ff3238084a65dcf12b90752c124ac5bb9ab322e689192ff2e6ad7b1f91a",
	z3Head: "907d8cddd7c3fc594e63922b7457feecca211f2c",
	z3Run: "53086766764",
	z3ArtifactId: "18380098894",
	z3ArtifactSha256: "bfc9a6da591819cde3b6a89cc13aa27b72b5f7905d528ff33cd45b01ad427cf8",
};

const Z3_M2_FREETYPE_BUNDLE = {
	owner: "Z3",
	commit: "92c701795e53493a25d651415268e039df71109a",
	runId: "53097612222",
	artifactId: "18385121467",
	artifactName: "kwfex-z3-m2-freetype-live-bundle-9528deb7910c4a5e61da1e1c012e10c85e2122c3",
	zipBytes: 533142,
	zipSha256: "42b39455623fe7b484695d3310f1f69c9aa1658ff3e07f08b52e85d9e22aa98a",
	moduleSha256: "16a6f53e66002590cab4c700ca086cf3a94d4543058966ec4102aae41396b53b",
};

const C1_MARKED_FRONTEND = {
	owner: "C1",
	branch: "codex/c1-fastmem-frontend",
	commit: "f6ac91e3573f0a993d366b8085c012bc1a03a3b5",
	runId: "53037290213",
	jobId: "164227966682",
	artifactId: "18358149315",
	artifactName: "guestva-marked-frontend-616258ab70e414c0a48c55a4c000926a2d64cdec",
	zipBytes: 757056,
	zipSha256: "990ac93e45f69bcc25bafbc326daf23deec96d41ee5d3c68dc86b009b736146b",
	provenanceReportSha256: "33a56709e727b0f937098fe4715fd29359b3ab493d430f900dc7ae30b28ece84",
	crossCheckSha256: "3beef276fa51c9fb1ede20b4fc1693bb437c390a3ee0d2b3c4cc8a3ba78d9ece",
};

const C1_MULTI_PAGE_SPAN_EVIDENCE = {
	owner: "C1",
	runId: "53037290213",
	jobId: "164227966682",
	artifactId: "18358149315",
	commit: "f6ac91e3573f0a993d366b8085c012bc1a03a3b5",
	source: "pinned_actions_run_log",
	liveLinuxIntegration: false,
	classification: "v8_mock_tlb_only",
	maxSpanPages: 16,
	hitsLe8: 1,
	marker: "GUESTVA_MULTI_PAGE_SPAN=PASS wine_blend_8888_256x256 max_span_pages=16 hits_le_8=1 exact_sha256=1",
	coalescingMarker: "WINE_MULTI_PAGE_SPAN_COALESCING=PASS target=blend_8888 rect=256x256 pages=64 bytes=262144 scalar_hits=8 simd_hits=8 max_span_pages=16 misses=0 exact_sha256=1 warm_0_c_calls=true",
};

const C1_C11_ATOMICS_EVIDENCE = {
	owner: "C1",
	runId: "53037290213",
	jobId: "164227966682",
	artifactId: "18358149315",
	commit: "f6ac91e3573f0a993d366b8085c012bc1a03a3b5",
	source: "pinned_actions_run_log_and_artifact_provenance",
	liveLinuxIntegration: false,
	classification: "v8_mock_tlb_only",
	provenanceFile: "guestva-atomics-provenance.json",
	provenanceSha256: "59203587b824208cdbc271e7d7042ca00e1980a323add342f96a8fb1d48caf4f",
	loweringMarker: "GUESTVA_C11_ATOMICS_LLVM_LOWERING=PASS ops=18 widths=i32,i64 fail_closed=1",
	e2eMarker: "KWFEX_GUESTVA_C11_ATOMICS_E2E=PASS ops=18 variants=up64,up64_shared,up32,up32_shared imports=12 fault_traps=misaligned,cow_ro,code_flag,unmapped bytes_mutated=0 liveLinuxIntegration=false",
	wasmMarker: "GUESTVA_C11_ATOMICS_WAT=PASS shared_0xfe=1 unshared_0xfe=0",
};

const C1_ATOMIC_WINE_PREFLIGHT_EVIDENCE = {
	owner: "C1",
	runId: "53037290213",
	jobId: "164227966682",
	artifactId: "18358149315",
	commit: "f6ac91e3573f0a993d366b8085c012bc1a03a3b5",
	source: "pinned_actions_run_log",
	liveLinuxIntegration: false,
	classification: "v8_mock_tlb_only",
};

const C1_GENERIC_MIT_LIBS_EVIDENCE = {
	owner: "C1",
	runId: "53037290213",
	jobId: "164227966682",
	artifactId: "18358149315",
	commit: "f6ac91e3573f0a993d366b8085c012bc1a03a3b5",
	liveLinuxIntegration: false,
	classification: "v8_mock_tlb_only",
	marker: "KWFEX_C1_GENERIC_MIT_LIBS_AUTO_HOIST=PASS kernels=3 types=u8,u16,f32 auto_simd_v128=1 widths=UP32,UP64 extract_lane=0 replace_lane=0 imports=12 cow_code_alias_exact=1 liveLinuxIntegration=false",
};

const Z2_LIVE_WINE = {
	owner: "Z2",
	pullRequest: 112,
	branch: "codex/z2-wine-win32u-thunk",
	commit: "b41838760dc177f8d82886507d71a418acb6dc17",
	runId: "53073871131",
	jobId: "164348003838",
	artifactId: "18376820580",
	artifactName: "wine-win32u-live-inline-d-62265e4a526fc5b44692320db09998615acf2510",
	zipBytes: 76049,
	zipSha256: "9dedff39c0a9f5afe66181c634b909f87d5a0881b4c6816db770c567b122dd58",
	c2KernelArtifact: "18316168022",
	h3Artifact: "18370094464",
	z3Artifact: "18338241790",
	z3PageSliceStatsArtifact: "18325563472",
	c1Artifact: "18358149315",
};

const Z2_LIVE_VTABLE_M1 = {
	owner: "Z2",
	commit: "bb13e63aa644d73c950c1959a9b7c5993fd4d7a6",
	runId: "53091359586",
	jobId: "164403580035",
	artifactId: "18382108195",
	artifactName: "wine-win32u-live-vtable-m1-4b8e3372c0299c262f6a7e5691922e6f3347d2c6",
	artifactSha256: "6fc31faf42ba2c6c8b523923df5d688be60a2cebadad79c3968c2af6e7795ab4",
	artifactSizeBytes: 26387,
};

const Z2_LIVE_VTABLE_M1_C1 = {
	owner: "Z2",
	commit: "8f01e1cba09ab54532f8afc2fa95c2f8103ff708",
	runId: "53109525389",
	jobId: "164460324192",
	artifactId: "18389014362",
	artifactName: "wine-win32u-live-vtable-m1-6cfeeceffa0662d5e69bf01dc28d9539efc94e8b",
	artifactSha256: "48461bd19725dfe1ed973a9a09605c4b2c66b35674b163868916e3d823277393",
};

const Z2_CHECKED_BACKING = {
	owner: "Z2", commit: "7b2fff68ae87cd46a4c6966e816ecc2e916ce566", runId: "53117310069", jobId: "164484630220",
	artifactId: "18392733399", artifactName: "wine-win32u-live-vtable-m1-13a45391d898a29b68fa3577ad0b3b767d6f1bcf",
	artifactSha256: "d47f8ded30755baffb1f732308257ed7260eb9d7d112ad8dc7c0395b4558336a",
	checkedBackingSource: {
		runId: "53116980682", artifact: "guestva-marked-frontend-e0a6a726f990ae4203c9e5f12a80070474860e8e",
		mergeRef: "e0a6a726f990ae4203c9e5f12a80070474860e8e",
		sha256: "988d92dbed44493482fb6ed8cc8e35087931127e62fdf8da49a7c3a95a640fcc",
	},
};

const Z2_UP_PROBE = {
	owner: "Z2", commit: "31173cf7ab88610cb9273021af8331629428e78e", runId: "53124112539", jobId: "164506072517",
	artifactId: "18395734440", artifactName: "wine-win32u-live-vtable-m1-0858f29a202842b848b03666b7e99e7a371fdc48",
	artifactSha256: "2b38f81c6c7695f7639e20645024be40210b97363c02bbae2770d9e1bb804068",
	checkedBackingSource: Z2_CHECKED_BACKING.checkedBackingSource,
	upSource: {
		runId: "53123786257", mergeRef: "a5491a86b4066c7083cbf98b54ba2f49d529a4ef",
		artifact: "guestva-marked-frontend-a5491a86b4066c7083cbf98b54ba2f49d529a4ef",
		sha256: "b19148135c908400085a16a8b8329113faca8c99c9c4afa6f45235ce1d12a505",
	},
};

const Z2_GE_LIVE_VTABLE_M1 = {
	owner: "Z2",
	commit: "6ff0ab3cea515e2427a18eb374b691020203e66e",
	runId: "53106812753",
	jobId: "164451883593",
	jobName: "proton-ge11-20-vtable-m1",
	artifactId: "18387769250",
	artifactName: "wine-win32u-ge-proton11-20-vtable-m1-7139a20f64da888edd3e994f3623976315938ad4",
	artifactSha256: "2a09c512a55ca4da280e84adfaa85e94173dfea474b70d0b80a6723f36cc1d8d",
};

const Z2_PROTON_MODE_D = {
	owner: "Z2",
	commit: "fbf6b0cf15082f7d71309bac9346d7afd923b02f",
	runId: "53039058003",
	jobId: "164234021702",
	artifactId: "18360682914",
	artifactName: "wine-win32u-ge-proton11-20-mode-d-7d09eb6c917c75784a2b88899985f4d621c36572",
	zipBytes: 15565,
	zipSha256: "3f7e886ec8452dad5ddafb5fec607240261611e65f3f1139a178c616fa54545d",
};

const Z2_WINE_MULTIOP = {
	owner: "Z2",
	commit: "b41838760dc177f8d82886507d71a418acb6dc17",
	runId: "53073871131",
	jobId: "164347732212",
	artifactId: "18374956989",
	artifactName: "wine-win32u-live-multiop-62265e4a526fc5b44692320db09998615acf2510",
	zipBytes: 26832,
	zipSha256: "6bf7278f237dcb68c5bb685db76ecfe13a804f621eb18c60b91715c8ee397f3c",
	expectedH3Artifact: 18370094464,
	expectedOps: 25,
	expectedCases: 50,
	classification: "live_linux_wine_multiop_gdi_three_phase_attribution_with_4x16_steady_state_and_host_cache_evidence",
};

const Z2_WINE_MULTIOP_INTERMEDIATE = {
	owner: "Z2",
	commit: "46738e9a8b2aeced5d974d241b91beeb61d5f141",
	runId: "53067084917",
	jobId: "164325974780",
	artifactId: "18372567123",
	artifactName: "wine-win32u-live-multiop-5e1a212a474bd4a4e1d27cb41d520b2346a8dd35",
	zipBytes: 20191,
	zipSha256: "d65d80585dfa3cdcde61eb95057c3d39c88a4f25320251ae98c0ed78c39b46df",
	expectedH3Artifact: 18370094464,
	expectedOps: 25,
	expectedCases: 50,
	classification: "live_linux_wine_multiop_gdi_intermediate_small_rect_snapshot",
};

const Z2_WINE_MULTIOP_SMALL_RECT_REFERENCE = {
	owner: "Z2",
	commit: "ca4f329e321656d90f75a47bb0f2b58c4fcde1cb",
	runId: "53063609572",
	jobId: "164314435247",
	artifactId: "18370169450",
	artifactName: "wine-win32u-live-multiop-96d7bbb04d14a67c666fbfef616cf9502482e332",
	zipBytes: 18628,
	zipSha256: "9aee3f4d5284b595f0f7f421b8c2df2cc99184bf9bb310a1b7bd6764398d447e",
	expectedH3Artifact: 18369476050,
	expectedOps: 21,
	expectedCases: 42,
	classification: "live_linux_wine_multiop_gdi_historical_small_rect_snapshot",
};

const H3_DIBDRV_STAGE_ATTRIBUTION = {
	owner: "H3",
	commit: "1e23e0b741784cb78629d9bc25dde2c17fde62a8",
	runId: "53080446960",
	jobId: "164368692635",
	artifactId: "18378096483",
	artifactName: "wine-win32u-dibdrv-lib-46ebd2d711a485908117d1e9c5fc7b241d789567",
	zipBytes: 373249,
	zipSha256: "15c2aa07c2a20816f437a96e1bce4858316a45a1e89adda25ed5c97c6428d219",
	liveLinuxIntegration: false,
	classification: "v8_mock_tlb_only",
};

const Z2_TRACE_ON_QUARANTINE = {
	owner: "Z2",
	commit: "5ea4a89b25cddbc7883ca3e2d15605b8ad2c2f3e",
	runId: "52948545854",
	jobId: "163932757991",
	artifactId: "18325125439",
	artifactName: "wine-win32u-live-inline-d-d3e23f923ba54dcb1baa31cce1421b3a3a1537e3",
	zipBytes: 45142,
	zipSha256: "a9005c63832fda828467ee6afd7d189f8fa87fcf8dc3debeee5b7be540766637",
};

const H3_MULTISIZE_CEILING = {
	owner: "H3",
	pullRequest: 111,
	commit: "6af3ed2b42ce0e84bdfe12c877623365078505a1",
	runId: "53068113515",
	jobId: "164328961398",
	artifactId: "18371778332",
	artifactName: "wine-win32u-inline-cd-6a02296caf78ca24bd8a0bde230938892d1dc514",
	zipBytes: 1131833,
	zipSha256: "25543717d2f83c9427300ffd0725d7740112dce281195aadf1268cebb226e46b",
	exportCount: 101,
	dispatchManifestSha256: "1e6d4c7e4e3dfc4a0bfe96b10bfb2709977388a6cc9666153037f9da16b86b20",
	simdAuditSha256: "1ce34a70851a4cba22bd363c6d206996644c9c1316ecdf0bb46e64c556942433",
	classification: "v8_mock_tlb_and_private_wasm_ceiling_only",
};

const Z3_GROUP_E_CONSUMER = {
	owner: "Z3",
	pullRequest: 115,
	commit: "18d2d8c619c83917ea29fe7dc2f5b2808f36c119",
	runId: "53067337247",
	jobId: "164326442091",
	artifactId: "18371957063",
	artifactName: "thunk-fastmem-inline-789dac370ea2e5dee19d7d620560fee47c1f6efb",
	zipBytes: 459190,
	zipSha256: "3634f813b6cb37c12aaa7a32248f249d0770fc42a68e50c3d3f26761b0b26332",
	liveLinuxIntegration: false,
	classification: "v8_mock_tlb_only_group_e_consumer_lto_guestva_atomics_and_real_libraries",
};

const Z3_PREFLIGHT_LOG_EVIDENCE = {
	owner: "Z3",
	runId: "53067337247",
	jobId: "164326442091",
	artifactId: "18371957063",
	artifactName: "thunk-fastmem-inline-789dac370ea2e5dee19d7d620560fee47c1f6efb",
	zipBytes: 459190,
	zipSha256: "3634f813b6cb37c12aaa7a32248f249d0770fc42a68e50c3d3f26761b0b26332",
	commit: "18d2d8c619c83917ea29fe7dc2f5b2808f36c119",
	source: "pinned_actions_run_log",
	liveLinuxIntegration: false,
	classification: "wasm_internal_preflight_structural_only",
	rect2d: "PASS [Z3_PREFLIGHT_CLIP_RECTS_2D] checks=40 up64=6.045us->1.841us (3.28x) up32=4.519us->1.827us (2.47x) dummy_writes=0 variants=up64,up64_shared,up32,up32_shared",
	atomicRect2d: "PASS [Z3_ATOMIC_2D_PREFLIGHT_PROOF] checks=32 mip256_up64=8.189us->9.494us (+1.305us) mip256_up32=8.188us->9.114us (+0.926us) ycbcr256_up64=133.308us zero_partial_mutation=true variants=up64,up64_shared,up32,up32_shared",
};

const Z3_LATEST_STRUCTURAL_EVIDENCE = {
	owner: "Z3",
	runId: "53067337247",
	jobId: "164326442091",
	artifactId: "18371957063",
	artifactName: "thunk-fastmem-inline-789dac370ea2e5dee19d7d620560fee47c1f6efb",
	zipBytes: 459190,
	zipSha256: "3634f813b6cb37c12aaa7a32248f249d0770fc42a68e50c3d3f26761b0b26332",
	commit: "18d2d8c619c83917ea29fe7dc2f5b2808f36c119",
	source: "pinned_ci_acceptance_summary_and_job_log",
	liveLinuxIntegration: false,
	classification: "v8_mock_tlb_only_zero_copy_lto_guestva_atomic_and_real_library_structural_evidence",
	maxSpanPages: 16,
	guestVaAtomicOps: 18,
	guestVaAtomicChecks: 60,
	guestVaAtomicConsumerChecks: 20,
	guestVaAtomicStatus: "PASS",
	multiLibLtoStatus: "PASS",
	clipRects2dPreflightStatus: "PASS",
	c1PreflightSpanContractStatus: "PASS",
	imports: 12,
	codeFlagDirectWriteViolations: 0,
	guestVaAtomicEvidence: {
		liveLinuxIntegration: false,
		classification: "v8_mock_tlb_only",
		operations: 18,
		checks: 60,
		consumerChecks: 20,
		variants: ["up64", "up64_shared", "up32", "up32_shared"],
		markers: ["Z3_GUESTVA_ATOMICS_CHECK", "Z3_C1_ATOMICS_CONTRACT"],
	},
	additionalSuiteMarkers: [
		"Z3_DEFLATE_RAY_BLAKE2_CHECK",
		"Z3_PNG_LTO_BTREE_MERKLE_CHECK",
		"Z3_SAFEPOINT_CANCEL_RESUME_CHECK",
		"Z3_POLY1305_XXH64_SKIN_CHECK",
		"Z3_LZ4_AABB_SHA512_CHECK",
		"Z3_RADIX_RLE_HMAC_CHECK",
		"Z3_VIDEO_LTO_AES_HIST_CHECK",
		"Z3_AUDIO_LTO_BASE64_CHECK",
		"Z3_BULK_BACKING_SHA3_BILINEAR_LTO_CHECK",
		"Z3_NARROW_STORE_BLAKE3_HMAC_PIXFMT_LTO_CHECK",
		"Z3_XCHACHA20_BC4_BWT_LTO_CHECK",
		"Z3_BC5_VP8L_RANGECODER_LTO_CHECK",
		"Z3_SIPHASH_FLAC_SOBEL_LTO_CHECK",
		"Z3_SHA384_MP3SUBBAND_LZMA_LTO_CHECK",
		"Z3_H264DEBLOCK_SHA1_DEFLATE_LTO_CHECK",
		"Z3_BC7_ARGON2_HKDF_AES256_LTO_CHECK",
		"Z3_DWT53_AES256GCM_HASHBATCH_LTO_CHECK",
		"Z3_VP9SUBPEL_SCRYPT_COLDEC_LTO_CHECK",
		"Z3_JSONSCAN_X25519_HEVC4X4_LTO_CHECK",
	],
};

const Z3_CROSSPAGE_WRITE_ATOMICITY_PIN = {
	owner: "Z3",
	runId: "53067337247",
	jobId: "164326442091",
	artifactId: "18371957063",
	artifactName: "thunk-fastmem-inline-789dac370ea2e5dee19d7d620560fee47c1f6efb",
	zipBytes: 459190,
	zipSha256: "3634f813b6cb37c12aaa7a32248f249d0770fc42a68e50c3d3f26761b0b26332",
	commit: "18d2d8c619c83917ea29fe7dc2f5b2808f36c119",
	source: "pinned_actions_job_log",
	liveLinuxIntegration: false,
	classification: "v8_mock_tlb_only",
};

const Z3_REAL_LIBS_SUITE_PIN = {
	owner: "Z3",
	pullRequest: 115,
	commit: "18d2d8c619c83917ea29fe7dc2f5b2808f36c119",
	runId: "53067337247",
	jobId: "164326442091",
	artifactId: "18371957063",
	artifactName: "thunk-fastmem-inline-789dac370ea2e5dee19d7d620560fee47c1f6efb",
	zipBytes: 459190,
	zipSha256: "3634f813b6cb37c12aaa7a32248f249d0770fc42a68e50c3d3f26761b0b26332",
	producerSummaryFile: "out/z3-real-libs-summary.json",
	producerSchema: "kwfex-z3-real-libs-summary/v3",
	producerSummaryPackaged: false,
	evidenceLabel: "v8_mock_tlb_only",
	liveLinuxIntegration: false,
};

const C1_SIMD_WAT_LOG_EVIDENCE = {
	owner: "C1",
	runId: "53037290213",
	jobId: "164227966682",
	artifactId: "18358149315",
	commit: "f6ac91e3573f0a993d366b8085c012bc1a03a3b5",
	source: "pinned_actions_run_log",
	liveLinuxIntegration: false,
	classification: "v8_mock_tlb_only_generated_wasm_wat_audit_structural_only",
	functions: [
		"WINE_AUTO_E_SIMD_FUNCTION_WAT fn=kwfex_wine_blend_8888 impl=$f13 reachable=9 v128_loads=8 v128_stores=8 simd_ops=277 memory_copies=0 memory_fills=0 extract_lane=0 replace_lane=0 lane_sources=none",
		"WINE_AUTO_E_SIMD_FUNCTION_WAT fn=kwfex_wine_blend_32 impl=$f15 reachable=9 v128_loads=4 v128_stores=4 simd_ops=134 memory_copies=0 memory_fills=0 extract_lane=0 replace_lane=0 lane_sources=none",
		"WINE_AUTO_E_SIMD_FUNCTION_WAT fn=kwfex_wine_blend_555 impl=$f21 reachable=12 v128_loads=4 v128_stores=6 simd_ops=162 memory_copies=0 memory_fills=0 extract_lane=0 replace_lane=0 lane_sources=none",
		"WINE_AUTO_E_SIMD_FUNCTION_WAT fn=kwfex_wine_blend_565 impl=$f23 reachable=12 v128_loads=4 v128_stores=6 simd_ops=189 memory_copies=0 memory_fills=0 extract_lane=0 replace_lane=0 lane_sources=none",
		"WINE_AUTO_E_SIMD_FUNCTION_WAT fn=kwfex_wine_blend_555_src_alpha_255 impl=$f25 reachable=12 v128_loads=4 v128_stores=6 simd_ops=162 memory_copies=0 memory_fills=0 extract_lane=0 replace_lane=0 lane_sources=none",
		"WINE_AUTO_E_SIMD_FUNCTION_WAT fn=kwfex_wine_blend_555_src_alpha_200 impl=$f26 reachable=12 v128_loads=4 v128_stores=6 simd_ops=162 memory_copies=0 memory_fills=0 extract_lane=0 replace_lane=0 lane_sources=none",
		"WINE_AUTO_E_SIMD_FUNCTION_WAT fn=kwfex_wine_blend_565_src_alpha_255 impl=$f27 reachable=12 v128_loads=4 v128_stores=6 simd_ops=189 memory_copies=0 memory_fills=0 extract_lane=0 replace_lane=0 lane_sources=none",
		"WINE_AUTO_E_SIMD_FUNCTION_WAT fn=kwfex_wine_blend_565_src_alpha_200 impl=$f28 reachable=12 v128_loads=4 v128_stores=6 simd_ops=189 memory_copies=0 memory_fills=0 extract_lane=0 replace_lane=0 lane_sources=none",
		"WINE_AUTO_E_SIMD_FUNCTION_WAT fn=kwfex_wine_blend_8888_src_alpha_255 impl=$f17 reachable=9 v128_loads=8 v128_stores=8 simd_ops=277 memory_copies=0 memory_fills=0 extract_lane=0 replace_lane=0 lane_sources=none",
		"WINE_AUTO_E_SIMD_FUNCTION_WAT fn=kwfex_wine_blend_8888_src_alpha_200 impl=$f18 reachable=9 v128_loads=8 v128_stores=8 simd_ops=277 memory_copies=0 memory_fills=0 extract_lane=0 replace_lane=0 lane_sources=none",
		"WINE_AUTO_E_SIMD_FUNCTION_WAT fn=kwfex_wine_blend_32_src_alpha_255 impl=$f19 reachable=9 v128_loads=4 v128_stores=4 simd_ops=134 memory_copies=0 memory_fills=0 extract_lane=0 replace_lane=0 lane_sources=none",
		"WINE_AUTO_E_SIMD_FUNCTION_WAT fn=kwfex_wine_blend_32_src_alpha_200 impl=$f20 reachable=9 v128_loads=4 v128_stores=4 simd_ops=134 memory_copies=0 memory_fills=0 extract_lane=0 replace_lane=0 lane_sources=none",
		"WINE_AUTO_E_SIMD_FUNCTION_WAT fn=kwfex_wine_solid_32 impl=$f29 reachable=5 v128_loads=0 v128_stores=1 simd_ops=2 memory_copies=0 memory_fills=0 extract_lane=0 replace_lane=0 lane_sources=none",
		"WINE_AUTO_E_SIMD_FUNCTION_WAT fn=kwfex_wine_copy_rect_32 impl=$f30 reachable=8 v128_loads=2 v128_stores=2 simd_ops=6 memory_copies=0 memory_fills=0 extract_lane=0 replace_lane=0 lane_sources=none",
	],
	auditMarkers: [
		"GUESTVA_SIMD_FUNCTION_WAT_AUDIT=PASS functions=3",
		"WINE_AUTO_E_SIMD_FUNCTION_WAT_AUDIT=PASS width=up64 functions=14 extract_lane=0 replace_lane=0",
		"WINE_AUTO_E_SIMD_FUNCTION_WAT_AUDIT=PASS width=up32 functions=14 extract_lane=0 replace_lane=0",
		"WINE_AUTO_E_SIMD_WAT_AUDIT v128_loads=22 v128_stores=27 v64_load64_zero=4 v64_store64_lane=4 extract_lane=0 replace_lane=0",
	],
};

function parseC2C11AtomicsLive(report, pinnedArtifact = null) {
	const expectedProfiles = [{ profile: "up64", width: 64 }, { profile: "up32", width: 32 }];
	if (report?.schema !== "kwfex.live-abi10-c11-atomics.v1" || report.operationsPerProfile !== 18 ||
		!Array.isArray(report.profiles) || report.profiles.length !== expectedProfiles.length) {
		throw new Error(`C2 live C11 atomics report schema/profile inventory mismatch: ${JSON.stringify({ schema: report?.schema, operationsPerProfile: report?.operationsPerProfile, profiles: report?.profiles?.length })}`);
	}
	const byProfile = new Map();
	for (const profile of report.profiles) {
		if (!profile || !["up64", "up32"].includes(profile.profile) || byProfile.has(profile.profile)) {
			throw new Error(`C2 live C11 atomics profile is missing, unknown, or duplicated: ${JSON.stringify(profile)}`);
		}
		byProfile.set(profile.profile, profile);
	}
	const profiles = expectedProfiles.map(({ profile: name, width }) => {
		const profile = byProfile.get(name);
		const zeroFields = [
			[profile?.warm?.guestVaImports, "warm.guestVaImports"],
			[profile?.warm?.tlbCallbacks, "warm.tlbCallbacks"],
			[profile?.warm?.tlbBaseQueries, "warm.tlbBaseQueries"],
			[profile?.failures?.readOnlyMutated, "failures.readOnlyMutated"],
			[profile?.failures?.codeFlagMutated, "failures.codeFlagMutated"],
			[profile?.failures?.codeFlagViolations, "failures.codeFlagViolations"],
		];
		if (!profile || profile.width !== width || profile.liveLinuxIntegration !== true || profile.operations !== 18 ||
			!profile.warm || !profile.failures || zeroFields.some(([value]) => !nonNegativeInteger(value) || value !== 0) ||
			profile.failures.unmappedTrap !== true || profile.failures.misalignedTrap !== true || profile.cleanHalt !== true) {
			throw new Error(`C2 live C11 atomics ${name} counters/fault/halt contract mismatch: ${JSON.stringify(profile)}`);
		}
		const marker = parsePinnedMarker(profile.guestMarker,
			"KWFEX_LIVE_C11_ATOMICS_PASS ", `C2 live C11 atomics ${name}`);
		const markerExpected = {
			profile: name, ops: "18", warm_guestva_imports: "0", warm_tlb_callbacks: "0",
			warm_tlb_base_queries: "0", ro_mutated: "0", code_flag_mutated: "0",
			unmapped_trap: "1", misaligned_trap: "1", halt: "0", liveLinuxIntegration: "true",
		};
		const markerMismatches = Object.fromEntries(Object.entries(markerExpected)
			.filter(([field, expected]) => marker[field] !== expected)
			.map(([field, expected]) => [field, { actual: marker[field] ?? null, expected }]));
		if (Object.keys(markerMismatches).length) {
			throw new Error(`C2 live C11 atomics ${name} guest marker mismatch: ${JSON.stringify(markerMismatches)}`);
		}
		return {
			profile: name.toUpperCase(), width, operations: profile.operations,
			warm: { guestVaImports: profile.warm.guestVaImports, tlbCallbacks: profile.warm.tlbCallbacks, tlbBaseQueries: profile.warm.tlbBaseQueries },
			failures: { readOnlyMutated: profile.failures.readOnlyMutated, codeFlagMutated: profile.failures.codeFlagMutated,
				codeFlagViolations: profile.failures.codeFlagViolations, unmappedTrap: true, misalignedTrap: true },
			cleanHalt: true, guestMarker: profile.guestMarker,
		};
	});
	return {
		schema: "c3.c2-c11-atomics-live-import.v1",
		producerSchema: report.schema,
		status: pinnedArtifact ? "pinned_live_abi10_linux" : "validated_optional_unpinned",
		liveLinuxIntegration: true,
		classification: pinnedArtifact ? "live_abi10_linux_c11_atomics" : "candidate_live_abi10_c11_atomics_unpinned",
		operationsPerProfile: report.operationsPerProfile,
		pinnedArtifact: pinnedArtifact ? {
			owner: pinnedArtifact.owner, commit: pinnedArtifact.commit, runId: pinnedArtifact.runId,
			jobId: pinnedArtifact.jobId, artifactId: pinnedArtifact.artifactId, zipSha256: pinnedArtifact.zipSha256,
		} : null,
		c1Artifact: report.c1Artifact,
		profiles,
	};
}

function validateC2RealLibLto(report, pinnedArtifact = null) {
	const expectedProfiles = ["up64", "up32"];
	if (report?.schema !== "kwfex-live-real-lib-lto-compare-v1" ||
		report.liveLinuxIntegration !== true || report.traceMode !== 0 || report.zeroCopy !== true ||
		report.sourceLicense !== "MIT" ||
		report.algorithm !== "shared C CRC32 plus Adler-32 over 64 KiB, 64 measured rounds" ||
		!Array.isArray(report.pairs) || report.pairs.length !== expectedProfiles.length) {
		throw new Error(`C2 live real-library LTO schema/provenance mismatch: ${JSON.stringify({ schema: report?.schema, liveLinuxIntegration: report?.liveLinuxIntegration, traceMode: report?.traceMode, zeroCopy: report?.zeroCopy, sourceLicense: report?.sourceLicense, pairCount: report?.pairs?.length })}`);
	}
	const byProfile = new Map();
	for (const pair of report.pairs) {
		if (!pair || !expectedProfiles.includes(pair.profile) || byProfile.has(pair.profile)) {
			throw new Error(`C2 live real-library LTO profile is missing, unknown, or duplicated: ${JSON.stringify(pair)}`);
		}
		byProfile.set(pair.profile, pair);
	}
	const profiles = expectedProfiles.map((profileName) => {
		const pair = byProfile.get(profileName);
		if (!pair || pair.algorithm !== "shared-C-CRC32-Adler32" || pair.inputBytes !== 65536 ||
			pair.rounds !== 64 || pair.outputBytes !== 65536 || !shaPattern.test(pair.outputSha256 ?? "")) {
			throw new Error(`C2 live real-library LTO ${profileName} workload or output parity contract mismatch: ${JSON.stringify(pair)}`);
		}
		const stockElapsedNs = traceInteger(pair.stockElapsedNs, `C2 real-library LTO ${profileName}.stockElapsedNs`);
		const inlineElapsedNs = traceInteger(pair.inlineElapsedNs, `C2 real-library LTO ${profileName}.inlineElapsedNs`);
		const inlineWasmExecNs = traceInteger(pair.inlineWasmExecNs, `C2 real-library LTO ${profileName}.inlineWasmExecNs`);
		const expectedRatio = stockElapsedNs / inlineElapsedNs;
		const reportedRatio = pair.stockOverInline;
		const pageSliceHits = traceInteger(pair.pageSliceHits, `C2 real-library LTO ${profileName}.pageSliceHits`);
		const pageSliceMisses = traceInteger(pair.pageSliceMisses, `C2 real-library LTO ${profileName}.pageSliceMisses`);
		const operationGuestVaImports = traceInteger(pair.operationGuestVaImports, `C2 real-library LTO ${profileName}.operationGuestVaImports`);
		const totalGuestVaImports = traceInteger(pair.totalGuestVaImports, `C2 real-library LTO ${profileName}.totalGuestVaImports`);
		const operationTlbBindingCallbacks = traceInteger(pair.operationTlbBindingCallbacks, `C2 real-library LTO ${profileName}.operationTlbBindingCallbacks`);
		const operationTlbBaseQueries = traceInteger(pair.operationTlbBaseQueries, `C2 real-library LTO ${profileName}.operationTlbBaseQueries`);
		const residentInstanceCreates = traceInteger(pair.residentInstanceCreates, `C2 real-library LTO ${profileName}.residentInstanceCreates`);
		const residentInstanceReuses = traceInteger(pair.residentInstanceReuses, `C2 real-library LTO ${profileName}.residentInstanceReuses`);
		const readOnlyMutated = traceInteger(pair.readOnlyMutated, `C2 real-library LTO ${profileName}.readOnlyMutated`);
		const codeFlagMutated = traceInteger(pair.codeFlagMutated, `C2 real-library LTO ${profileName}.codeFlagMutated`);
		if (stockElapsedNs <= 0 || inlineElapsedNs <= 0 || inlineWasmExecNs <= 0 || inlineWasmExecNs > inlineElapsedNs ||
			typeof reportedRatio !== "number" || !Number.isFinite(reportedRatio) || reportedRatio <= 0 || Math.abs(reportedRatio - expectedRatio) > 1e-12 ||
			pageSliceHits <= 0 || pageSliceMisses !== 0 || operationGuestVaImports !== 0 ||
			operationTlbBindingCallbacks !== 0 || operationTlbBaseQueries !== 0 ||
			residentInstanceCreates !== 1 || residentInstanceReuses !== 3 ||
			readOnlyMutated !== 0 || codeFlagMutated !== 0 || pair.cleanHalts !== 2) {
			throw new Error(`C2 live real-library LTO ${profileName} counters, ratio, mutation, or halt contract mismatch: ${JSON.stringify({
				stockElapsedNs, inlineElapsedNs, inlineWasmExecNs, reportedRatio, expectedRatio,
				pageSliceHits, pageSliceMisses, operationGuestVaImports, totalGuestVaImports,
				operationTlbBindingCallbacks, operationTlbBaseQueries, residentInstanceCreates,
				residentInstanceReuses, readOnlyMutated, codeFlagMutated, cleanHalts: pair.cleanHalts,
			})}`);
		}
		return {
			profile: profileName.toUpperCase(), algorithm: pair.algorithm,
			inputBytes: pair.inputBytes, rounds: pair.rounds, outputBytes: pair.outputBytes,
			outputSha256: pair.outputSha256, stockElapsedNs, inlineElapsedNs,
			stockOverInline: reportedRatio, inlineWasmExecNs, pageSliceHits, pageSliceMisses,
			operationGuestVaImports, totalGuestVaImports, operationTlbBindingCallbacks,
			operationTlbBaseQueries, residentInstanceCreates, residentInstanceReuses,
			readOnlyMutated, codeFlagMutated, cleanHalts: pair.cleanHalts,
		};
	});
	if (new Set(profiles.map((profile) => profile.outputSha256)).size !== 1) {
		throw new Error(`C2 live real-library LTO UP64/UP32 output digest mismatch: ${JSON.stringify(profiles.map(({ profile, outputSha256 }) => ({ profile, outputSha256 })))}`);
	}
	return {
		schema: "c3.c2-real-lib-lto-live-import.v1",
		producerSchema: report.schema,
		status: pinnedArtifact ? "pinned_live_abi10_linux" : "validated_optional_unpinned",
		liveLinuxIntegration: true,
		classification: "live_abi10_linux_real_mit_c_library_lto",
		comparisonScope: "C2 real MIT C library LTO vs stock_kwemu",
		scopeCaveat: "shared C CRC32 plus Adler-32 over 64 KiB, 64 measured rounds; not Wine or whole-application performance",
		pinnedArtifact: pinnedArtifact ? {
			owner: pinnedArtifact.owner, commit: pinnedArtifact.commit, runId: pinnedArtifact.runId,
			jobId: pinnedArtifact.jobId, artifactId: pinnedArtifact.artifactId,
			artifactName: pinnedArtifact.artifactName, zipBytes: pinnedArtifact.zipBytes,
			zipSha256: pinnedArtifact.zipSha256,
		} : null,
		profiles,
		cleanHalts: profiles.reduce((total, pair) => total + pair.cleanHalts, 0),
	};
}

const Z2_MULTIOP_V4_PROBE_COMMITS = {
	blend_8888: 136,
	blend_32: 136,
	solid_rects_32: 136,
	rop_xor_32: 136,
	copy_rect_32: 136,
	copy_rect_32_memmove: 272,
	stretch_blit_32: 136,
};

function validateZ2MultiOpV4PhaseAttribution(summary, pinnedArtifact = null) {
	const plainRecord = (value) => value !== null && typeof value === "object" && !Array.isArray(value);
	if (summary?.schema !== "z2.abi10.live_wine_multiop.summary.v4" ||
		summary.policy !== "GDI-ATTRIBUTION-0101-0030+PROTON-COUNTERS-1231-2037+WINE-METRICS-1231-1918" ||
		!plainRecord(summary.startupPerOp) || !plainRecord(summary.probePerOp) ||
		JSON.stringify(Object.keys(summary.probePerOp).sort()) !== JSON.stringify(Object.keys(Z2_MULTIOP_V4_PROBE_COMMITS).sort())) {
		throw new Error(`Z2 multi-op v4 phase attribution schema or phase objects are missing: ${JSON.stringify({ schema: summary?.schema, policy: summary?.policy, startupPerOp: plainRecord(summary?.startupPerOp), probePerOp: plainRecord(summary?.probePerOp) })}`);
	}
	const startupEntries = Object.entries(summary.startupPerOp);
	if (startupEntries.some(([op, row]) => !op || !plainRecord(row) || !nonNegativeInteger(row.commits))) {
		throw new Error(`Z2 multi-op v4 startupPerOp records are malformed: ${JSON.stringify(summary.startupPerOp)}`);
	}
	const probePerOp = {};
	for (const [op, expectedCommits] of Object.entries(Z2_MULTIOP_V4_PROBE_COMMITS)) {
		const row = summary.probePerOp[op];
		if (!plainRecord(row) || !nonNegativeInteger(row.commits) || row.commits !== expectedCommits) {
			throw new Error(`Z2 multi-op v4 probePerOp ${op}.commits mismatch: actual=${JSON.stringify(row?.commits ?? null)} expected=${expectedCommits}`);
		}
	}
	for (const [op, row] of Object.entries(summary.probePerOp)) probePerOp[op] = { ...row };
	return {
		schema: "c3.z2-multiop-v4-phase-import.v1",
		producerSchema: summary.schema,
		status: pinnedArtifact ? "pinned_live_abi10_linux" : "validated_optional_unpinned",
		liveLinuxIntegration: true,
		classification: "live_wine_multiop_phase_attribution_not_full_game_fps",
		pinnedArtifact: pinnedArtifact ? { runId: pinnedArtifact.runId, jobId: pinnedArtifact.jobId,
			artifactId: pinnedArtifact.artifactId, commit: pinnedArtifact.commit, zipSha256: pinnedArtifact.zipSha256 } : null,
		startupPerOp: Object.fromEntries(startupEntries.map(([op, row]) => [op, { ...row }])),
		probePerOp,
		expectedProbeCommits: { ...Z2_MULTIOP_V4_PROBE_COMMITS },
	};
}

const Z2_MULTIOP_V5_BASE_PROBE_COMMITS = {
	blend_8888: 136,
	blend_32: 136,
	solid_rects_32: 136,
	rop_xor_32: 136,
	copy_rect_32: 272,
	copy_rect_32_memmove: 272,
	stretch_blit_32: 136,
	gradient_rect_32: 272,
	blend_565: 136,
	blend_555: 136,
};

const Z2_MULTIOP_V5_21_EXTRA_PROBE_COMMITS = {
	blend_stretch_8888: 136,
	transparent_blit_32: 136,
	gradient_triangle_32: 136,
	patblt_invert_32: 136,
	transparent_stretch_32: 136,
	blend_24: 136,
	blend_stretch_32: 136,
	patblt_patinvert_32: 136,
	rop_and_32: 136,
	rop_or_32: 136,
};

const Z2_MULTIOP_V5_25_EXTRA_PROBE_COMMITS = {
	patblt_blackness_32: 136,
	patblt_whiteness_32: 136,
	solid_16: 136,
	copy_rect_24: 136,
};

const Z2_MULTIOP_V5_CONTRACTS = {
	11: {
		cases: 22,
		expectedH3Artifact: 18359717727,
		operations: ["blend_8888", "blend_32", "solid_32", "copy_rect_32_disjoint", "copy_rect_32_overlap", "rop_xor_32", "stretch_up_32", "gradient_fill_h_32", "gradient_fill_v_32", "blend_565", "blend_555"],
		probeCommits: Z2_MULTIOP_V5_BASE_PROBE_COMMITS,
	},
	21: {
		cases: 42,
		expectedH3Artifact: 18369476050,
		operations: ["blend_8888", "blend_32", "solid_32", "copy_rect_32_disjoint", "copy_rect_32_overlap", "rop_xor_32", "stretch_up_32", "gradient_fill_h_32", "gradient_fill_v_32", "blend_565", "blend_555", "blend_stretch_8888", "transparent_blt_32", "gradient_triangle_32", "patblt_invert_32", "transparent_stretch_32", "blend_24", "blend_stretch_32", "patblt_patinvert_32", "rop_and_32", "rop_or_32"],
		probeCommits: { ...Z2_MULTIOP_V5_BASE_PROBE_COMMITS, ...Z2_MULTIOP_V5_21_EXTRA_PROBE_COMMITS },
	},
	25: {
		cases: 50,
		expectedH3Artifact: 18370094464,
		operations: ["blend_8888", "blend_32", "solid_32", "copy_rect_32_disjoint", "copy_rect_32_overlap", "rop_xor_32", "stretch_up_32", "gradient_fill_h_32", "gradient_fill_v_32", "blend_565", "blend_555", "blend_stretch_8888", "transparent_blt_32", "gradient_triangle_32", "patblt_invert_32", "transparent_stretch_32", "blend_24", "blend_stretch_32", "patblt_patinvert_32", "rop_and_32", "rop_or_32", "patblt_blackness_32", "patblt_whiteness_32", "solid_16_565", "copy_rect_24_disjoint"],
		probeCommits: { ...Z2_MULTIOP_V5_BASE_PROBE_COMMITS, ...Z2_MULTIOP_V5_21_EXTRA_PROBE_COMMITS, ...Z2_MULTIOP_V5_25_EXTRA_PROBE_COMMITS },
	},
};

function validateZ2MultiOpV5PhaseAttribution(summary, pinnedArtifact = null) {
	const plainRecord = (value) => value !== null && typeof value === "object" && !Array.isArray(value);
	const isV6 = summary?.schema === "z2.abi10.live_wine_multiop.summary.v6";
	const has32x32Key = (value) => plainRecord(value) && Object.entries(value).some(([key, nested]) =>
		key.toLowerCase().includes("32x32") || has32x32Key(nested));
	const policy = "GDI-ATTRIBUTION-0101-0030+PROTON-COUNTERS-1231-2037+WINE-METRICS-1231-1918";
	const contract = Z2_MULTIOP_V5_CONTRACTS[summary?.ops];
	if (!(summary?.schema === "z2.abi10.live_wine_multiop.summary.v5" || isV6) || summary.policy !== policy ||
		!contract || summary.cases !== contract.cases ||
		!plainRecord(summary.startupPerOp) || !plainRecord(summary.processInitPerOp) ||
		!plainRecord(summary.probePerOp) || !plainRecord(summary.peStats)) {
		throw new Error(`Z2 multi-op v5 phase attribution schema or phase objects are missing: ${JSON.stringify({
			schema: summary?.schema, policy: summary?.policy,
			startupPerOp: plainRecord(summary?.startupPerOp), processInitPerOp: plainRecord(summary?.processInitPerOp),
			probePerOp: plainRecord(summary?.probePerOp), peStats: plainRecord(summary?.peStats),
		})}`);
	}
	const validatePhaseMap = (phaseName, phase) => {
		const entries = Object.entries(phase);
		if (entries.some(([op, row]) => !op || !plainRecord(row) || !nonNegativeInteger(row.commits))) {
			throw new Error(`Z2 multi-op v5 ${phaseName} records are malformed: ${JSON.stringify(phase)}`);
		}
		return Object.fromEntries(entries.map(([op, row]) => [op, { ...row }]));
	};
	const probeCommits = contract.probeCommits;
	const probeNames = Object.keys(probeCommits).sort();
	if (has32x32Key(summary.probePerOp) || JSON.stringify(Object.keys(summary.probePerOp).sort()) !== JSON.stringify(probeNames)) {
		throw new Error(`Z2 multi-op v5 probePerOp inventory mismatch: ${JSON.stringify(Object.keys(summary.probePerOp).sort())}`);
	}
	const probePerOp = {};
	for (const [op, expectedCommits] of Object.entries(probeCommits)) {
		const row = summary.probePerOp[op];
		if (!plainRecord(row) || !nonNegativeInteger(row.commits) || row.commits !== expectedCommits) {
			throw new Error(`Z2 multi-op v5 probePerOp ${op}.commits mismatch: actual=${JSON.stringify(row?.commits ?? null)} expected=${expectedCommits}`);
		}
		probePerOp[op] = { ...row };
	}
	const sizes = summary.peStats.copyRect32Sizes;
	if (!plainRecord(sizes) || JSON.stringify(Object.keys(sizes).sort()) !== JSON.stringify(["256x256", "64x64"]) ||
		sizes["64x64"] !== 136 || sizes["256x256"] !== 136) {
		throw new Error(`Z2 multi-op v5 copyRect32Sizes must be exactly 136 calls at 64x64 and 256x256: ${JSON.stringify(sizes)}`);
	}
	let hostOverhead = null;
	if (isV6) {
		const host = summary.hostOverhead;
		const stages = [host?.startup, host?.processInit, host?.probe];
		if (summary.sampling !== "4x16_steady_state_after_warmup4" || !plainRecord(host) ||
			stages.some((stage) => !plainRecord(stage)) ||
			exactNumber(host.totalLayoutChecks, 1, "Z2 multi-op v6 hostOverhead.totalLayoutChecks") !== 1 ||
			exactNumber(host.totalLayoutCached, 3773, "Z2 multi-op v6 hostOverhead.totalLayoutCached") !== 3773 ||
			exactNumber(host.startup.layoutChecksPerformed, 1, "Z2 multi-op v6 startup layout checks") !== 1 ||
			exactNumber(host.startup.layoutChecksCached, 32, "Z2 multi-op v6 startup cached layouts") !== 32 ||
			exactNumber(host.processInit.layoutChecksPerformed, 0, "Z2 multi-op v6 process-init layout checks") !== 0 ||
			exactNumber(host.processInit.layoutChecksCached, 6, "Z2 multi-op v6 process-init cached layouts") !== 6 ||
			exactNumber(host.probe.layoutChecksPerformed, 0, "Z2 multi-op v6 probe layout checks") !== 0 ||
			exactNumber(host.probe.layoutChecksCached, 3735, "Z2 multi-op v6 probe cached layouts") !== 3735 ||
			exactNumber(host.startup.stagePtrLookups, 1, "Z2 multi-op v6 startup stage-pointer lookups") !== 1 ||
			exactNumber(host.probe.stagePtrLookups, 0, "Z2 multi-op v6 probe stage-pointer lookups") !== 0 ||
			exactNumber(host.startup.stagePtrCached, 65, "Z2 multi-op v6 startup cached stage pointers") !== 65 ||
			exactNumber(host.probe.stagePtrCached, 7466, "Z2 multi-op v6 probe cached stage pointers") !== 7466) {
			throw new Error(`Z2 multi-op v6 sampling/host-overhead contract mismatch: ${JSON.stringify({ sampling: summary.sampling, host })}`);
		}
		if (host.startup.layoutChecksPerformed + host.processInit.layoutChecksPerformed + host.probe.layoutChecksPerformed !== host.totalLayoutChecks ||
			host.startup.layoutChecksCached + host.processInit.layoutChecksCached + host.probe.layoutChecksCached !== host.totalLayoutCached ||
			host.startup.stagePtrLookups + host.probe.stagePtrLookups !== 1 ||
			host.startup.stagePtrCached + host.probe.stagePtrCached !== 7531) {
			throw new Error(`Z2 multi-op v6 host-overhead phase totals do not reconcile: ${JSON.stringify(host)}`);
		}
		hostOverhead = { ...host };
	}
	return {
		schema: "c3.z2-multiop-phase-import.v2",
		producerSchema: summary.schema,
		status: pinnedArtifact ? "pinned_live_abi10_linux" : "validated_optional_unpinned",
		liveLinuxIntegration: true,
		classification: "live_wine_multiop_phase_attribution_not_full_game_fps",
		operationCount: summary.ops,
		parityCases: summary.cases,
		pinnedArtifact: pinnedArtifact ? { runId: pinnedArtifact.runId, jobId: pinnedArtifact.jobId,
			artifactId: pinnedArtifact.artifactId, commit: pinnedArtifact.commit, zipSha256: pinnedArtifact.zipSha256 } : null,
		startupPerOp: validatePhaseMap("startupPerOp", summary.startupPerOp),
		processInitPerOp: validatePhaseMap("processInitPerOp", summary.processInitPerOp),
		probePerOp,
		copyRect32Sizes: { ...sizes },
		expectedProbeCommits: { ...probeCommits },
		sampling: isV6 ? summary.sampling : null,
		hostOverhead,
	};
}

function validateZ2MultiOpPhaseAttribution(summary, pinnedArtifact = null) {
	if (summary?.schema === "z2.abi10.live_wine_multiop.summary.v5" || summary?.schema === "z2.abi10.live_wine_multiop.summary.v6") {
		return validateZ2MultiOpV5PhaseAttribution(summary, pinnedArtifact);
	}
	return validateZ2MultiOpV4PhaseAttribution(summary, pinnedArtifact);
}

function buildFrontendBackendCapabilityMatrix(c1, z3, c2C11AtomicsLive = null) {
	if (!c1?.c11Atomics || z3.guestVaAtomicEvidence?.operations !== 18 ||
		z3.guestVaAtomicEvidence?.liveLinuxIntegration !== false) {
		throw new Error("C1/Z3 capability matrix requires the pinned structural 18-operation atomic contracts");
	}
	return {
		schema: "c3.frontend-backend-capability-matrix.v1",
		classification: "evidence_inventory_not_performance_claim",
		columns: [
			{ id: "c1Frontend", label: "C1 LLVM frontend", evidenceClass: "v8_mock_tlb_only", liveLinuxIntegration: false },
			{ id: "z3Backend", label: "Z3 Wasm backend", evidenceClass: "v8_mock_tlb_only", liveLinuxIntegration: false },
			{ id: "liveAbi10Linux", label: "Live ABI 10 Linux", evidenceClass: "live_abi10_linux", liveLinuxIntegration: true },
		],
		structuralPins: {
			c1ArtifactId: c1.artifactId,
			z3ArtifactId: z3.artifactId,
			z3AtomicMarkers: z3.guestVaAtomicEvidence.markers,
		},
		livePins: {
			c2ArtifactId: C2_PINNED_TRACE.artifactId,
			z2WineArtifactId: Z2_LIVE_WINE.artifactId,
			c2C11AtomicsArtifactId: c2C11AtomicsLive?.pinnedArtifact?.artifactId ?? null,
		},
		rows: [
			{
				capability: "Integer loads/stores",
				c1Frontend: `PASS marked frontend provenance (guest loads=${c1.report.markedWasm.memory1_guest_loads}, guest stores=${c1.report.markedWasm.memory1_guest_stores}); C11 atomic lowering includes i32/i64`,
				z3Backend: `PASS structural GuestVA atomics ${z3.guestVaAtomicEvidence.operations} ops / ${z3.guestVaAtomicEvidence.checks} checks across four variants`,
				liveAbi10Linux: "C2 UP32/UP64 live memory-operation C/D traces have byte parity and read/write counters; no dedicated scalar integer load/store suite or C11 atomics claimed",
			},
			{
				capability: "Float loads/stores",
				c1Frontend: "Not demonstrated by the pinned atomic, span, or audited WAT evidence",
				z3Backend: "Not demonstrated by the pinned Group E / atomic / real-library evidence",
				liveAbi10Linux: "Not demonstrated by the pinned C2 or Z2 live workloads",
			},
			{
				capability: "SIMD v128 loads/stores",
				c1Frontend: "PASS structural WAT audit; auto-SIMD Wine functions have 8 loads and 5 stores, lane extract/replace are zero",
				z3Backend: "No separate Z3 SIMD load/store contract in the pinned artifact",
				liveAbi10Linux: "Z2 Wine live probe includes distinct manual z3e_v128 and LLVM-auto e_auto_simd arms; probe-scoped parity only",
			},
			{
				capability: "Bulk memory.copy/fill",
				c1Frontend: "PASS audited portable copy emits memory.copy once; audited memory.fill count is zero",
				z3Backend: "No separate bulk copy/fill contract in the pinned Z3 evidence",
				liveAbi10Linux: "Not isolated by the pinned C2/Z2 live workloads",
			},
			{
				capability: "Loop-hoisting and 16-page spans",
				c1Frontend: "PASS structural multi-page span; maxSpanPages=16, hitsLe8=1, exact SHA-256",
				z3Backend: "PASS structural Group E span consumer and maxSpanPages=16",
				liveAbi10Linux: "Group E live trace not pinned; optional importer is ready, current C2 pin remains separate",
			},
			{
				capability: "2D atomic preflight",
				c1Frontend: `PASS structural C1 Wine atomic preflight; ${c1.atomicWinePreflight.kernels} kernels, scalar/SIMD, zero partial mutation, span16 probes`,
				z3Backend: "PASS structural Wasm-internal 2D atomic preflight, zero partial mutation",
				liveAbi10Linux: "Not demonstrated by current live C2/Z2 artifacts",
			},
			{
				capability: "18 C11 atomics",
				c1Frontend: `PASS structural E2E; ${c1.c11Atomics.operations} ops, imports=${c1.c11Atomics.imports}, bytesMutated=${c1.c11Atomics.bytesMutated}, shared 0xfe=${c1.c11Atomics.sharedFeOpcodeCount}, unshared 0xfe=${c1.c11Atomics.unsharedFeOpcodeCount}`,
				z3Backend: `PASS structural consumer contract; ${z3.guestVaAtomicEvidence.operations} ops, ${z3.guestVaAtomicEvidence.checks} checks, ${z3.guestVaAtomicEvidence.consumerChecks} consumer checks`,
				liveAbi10Linux: c2C11AtomicsLive?.status === "pinned_live_abi10_linux"
					? `PASS LIVE ABI 10 LINUX C2 C11 atomics; UP64/UP32 each ${c2C11AtomicsLive.operationsPerProfile} ops, warm GuestVA imports/TLB callbacks/base queries=0, read-only/code-flag mutation=0, unmapped/misaligned traps, clean halt 0; artifact=${c2C11AtomicsLive.pinnedArtifact.artifactId}`
					: "Pending live C2 C11 atomics; no validated C2 C11 report was imported",
			},
		],
	};
}

const STRUCTURAL_ONLY = [
		{ owner: "C1", pullRequest: 116, commit: "f6ac91e3573f0a993d366b8085c012bc1a03a3b5", runId: "53037290213", artifactId: "18358149315", liveLinuxIntegration: false, class: "v8_mock_tlb_only unmodified Wine loops, 16-page span carry, C11 atomics, six-kernel Wine atomic preflight, and generic MIT library auto-hoist" },
		{ owner: "Z3", pullRequest: 115, commit: "18d2d8c619c83917ea29fe7dc2f5b2808f36c119", runId: "53067337247", artifactId: "18371957063", liveLinuxIntegration: false, class: "v8_mock_tlb_only Group E consumer, LTO, GuestVA atomics, real-library and selected additional structural suite markers" },
	{ owner: "H3", pullRequest: 111, commit: "8242ab88", runId: "52893285380", artifactId: "18299083664", liveLinuxIntegration: false, class: "Wine 11 primitives C/D/MRU/shared variants" },
		{ owner: "H3", pullRequest: 111, commit: "6af3ed2b42ce0e84bdfe12c877623365078505a1", runId: "53068113515", artifactId: "18371778332", liveLinuxIntegration: false, class: "v8_mock_tlb_only 101-export Group F ceiling, 2605/2605 upstream and 625 Proton DIBDRV checks, HUD frame, and COW-resume stress" },
	{ ...Z3_GROUP_E_CONSUMER, liveLinuxIntegration: false, class: "pure-MIT Group E consumer artifact; structural parity only" },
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
	const exact = traceBigInteger(value, label);
	if (exact > BigInt(Number.MAX_SAFE_INTEGER)) {
		throw new Error(`C2 trace ${label} exceeds the safe integer range for report output`);
	}
	return Number(exact);
}

function traceBigInteger(value, label) {
	if (typeof value === "number" && nonNegativeInteger(value)) return BigInt(value);
	if (typeof value === "string" && /^(0|[1-9]\d*)$/.test(value)) return BigInt(value);
	throw new Error(`C2 trace ${label} must be a non-negative safe integer or canonical decimal integer string`);
}

function traceDecimal(value, label) {
	if (typeof value === "number" && nonNegativeInteger(value)) return String(value);
	if (typeof value === "string" && /^\d+$/.test(value)) return value;
	throw new Error(`C2 trace ${label} must be a non-negative decimal counter`);
}

const C2_HOST_PHASE_FIELDS = ["dispatchWallNs", "wasmExecNs", "instanceSetupNs", "diagnosticOverheadNs", "otherHostNs"];
const C2_HOST_PHASE_EVENT_FIELDS = [
	["dispatchWallNs", "dispatch_wall_ns"], ["wasmExecNs", "wasm_exec_ns"],
	["instanceSetupNs", "instance_setup_ns"], ["diagnosticOverheadNs", "diagnostic_overhead_ns"],
	["otherHostNs", "other_host_ns"],
];

function normalizeC2HostPhase(row, label) {
	const exact = Object.fromEntries(C2_HOST_PHASE_FIELDS.map((field) => [field, traceBigInteger(row?.[field], `${label}.${field}`)]));
	const accounted = exact.wasmExecNs + exact.instanceSetupNs + exact.diagnosticOverheadNs + exact.otherHostNs;
	if (exact.dispatchWallNs !== accounted) {
		throw new Error(`C2 ${label}: dispatch wall phase accounting mismatch ${JSON.stringify({
			dispatchWallNs: exact.dispatchWallNs.toString(),
			accountedNs: accounted.toString(),
			phases: Object.fromEntries(C2_HOST_PHASE_FIELDS.map((field) => [field, exact[field].toString()])),
		})}`);
	}
	if (C2_HOST_PHASE_FIELDS.some((field) => exact[field] > BigInt(Number.MAX_SAFE_INTEGER))) {
		throw new Error(`C2 ${label}: phase value exceeds safe report output range`);
	}
	return Object.fromEntries(C2_HOST_PHASE_FIELDS.map((field) => [field, Number(exact[field])]));
}

function validateC2HostPhaseEvents(summary, events, label) {
	const phase = normalizeC2HostPhase(summary, `${label}.summary`);
	if (!Array.isArray(events) || events.length === 0) throw new Error(`C2 ${label}: phase event array is missing`);
	const totals = Object.fromEntries(C2_HOST_PHASE_FIELDS.map((field) => [field, 0n]));
	for (const [index, event] of events.entries()) {
		const eventPhase = Object.fromEntries(C2_HOST_PHASE_EVENT_FIELDS.map(([summaryField, eventField]) =>
			[summaryField, traceBigInteger(event?.[eventField], `${label}.events[${index}].${eventField}`)]));
		const accounted = eventPhase.wasmExecNs + eventPhase.instanceSetupNs +
			eventPhase.diagnosticOverheadNs + eventPhase.otherHostNs;
		if (eventPhase.dispatchWallNs !== accounted) {
			throw new Error(`C2 ${label}.events[${index}]: dispatch wall phase accounting mismatch ${JSON.stringify({
				dispatchWallNs: eventPhase.dispatchWallNs.toString(), accountedNs: accounted.toString(),
				phases: Object.fromEntries(C2_HOST_PHASE_FIELDS.map((field) => [field, eventPhase[field].toString()])),
			})}`);
		}
		for (const field of C2_HOST_PHASE_FIELDS) totals[field] += eventPhase[field];
	}
	const exactSummary = Object.fromEntries(C2_HOST_PHASE_FIELDS.map((field) => [field, traceBigInteger(summary?.[field], `${label}.summary.${field}`)]));
	const mismatches = Object.fromEntries(C2_HOST_PHASE_FIELDS
		.filter((field) => totals[field] !== exactSummary[field])
		.map((field) => [field, { eventTotal: totals[field].toString(), summary: exactSummary[field].toString() }]));
	if (Object.keys(mismatches).length > 0) {
		throw new Error(`C2 ${label}: phase event totals differ from arm summary ${JSON.stringify(mismatches)}`);
	}
	return phase;
}

function validateC2HostPhaseAttribution(reportedRows, sourceRows, label) {
	if (!Array.isArray(reportedRows) || reportedRows.length !== sourceRows.length ||
		new Set(reportedRows.map((row) => row?.profile)).size !== reportedRows.length) {
		throw new Error(`C2 ${label}: host phase attribution profile inventory differs from source rows`);
	}
	const sourceByProfile = new Map(sourceRows.map((row) => [row.profile, row]));
	return reportedRows.map((reported) => {
		const source = sourceByProfile.get(reported.profile);
		if (!source || !reported.c || !reported.d) throw new Error(`C2 ${label}: missing ${reported.profile} C/D phase attribution`);
		const c = normalizeC2HostPhase(reported.c, `${label}.${reported.profile}.c`);
		const d = normalizeC2HostPhase(reported.d, `${label}.${reported.profile}.d`);
		for (const [arm, actual] of [["c", c], ["d", d]]) {
			const sourcePhase = normalizeC2HostPhase(source.counters?.[arm], `${label}.${reported.profile}.source.${arm}`);
			if (C2_HOST_PHASE_FIELDS.some((field) => actual[field] !== sourcePhase[field])) {
				throw new Error(`C2 ${label}.${reported.profile}.${arm}: hostPhaseAttribution differs from arm counters ${JSON.stringify({ reported: actual, source: sourcePhase })}`);
			}
		}
		return { profile: reported.profile === "up64" ? "UP64" : "UP32", c, d };
	});
}

const C2_SPLIT_BINDING_COUNTERS = [
	["tlbBindingCallbacks", "tlb_binding_callbacks"],
	["operationTlbBindingCallbacks", "operation_tlb_binding_callbacks"],
	["postOperationTlbBindingCallbacks", "post_operation_tlb_binding_callbacks"],
	["tlbBaseQueries", "tlb_base_queries"],
	["operationTlbBaseQueries", "operation_tlb_base_queries"],
	["postOperationTlbBaseQueries", "post_operation_tlb_base_queries"],
	["tlbPrebinds", "tlb_prebinds"],
];

function normalizeC2BindingCounters(raw, label) {
	if (raw.tlbBindingImports !== undefined) {
		return {
			bindingModel: "legacy_binding_imports",
			bindingImports: traceInteger(raw.tlbBindingImports, `${label}.tlbBindingImports`),
			tlbBindingCallbacks: null,
			operationTlbBindingCallbacks: null,
			postOperationTlbBindingCallbacks: null,
			tlbBaseQueries: null,
			operationTlbBaseQueries: null,
			postOperationTlbBaseQueries: null,
			tlbPrebinds: null,
		};
	}
	const normalized = Object.fromEntries(C2_SPLIT_BINDING_COUNTERS.map(([summaryField]) => [
		summaryField, traceInteger(raw[summaryField], `${label}.${summaryField}`),
	]));
	return { bindingModel: "split_callbacks_and_base_queries", bindingImports: null, ...normalized };
}

function normalizeC2EventBindingCounters(event, label) {
	if (event.tlb_binding_imports !== undefined) {
		return { bindingModel: "legacy_binding_imports", bindingImports: traceInteger(event.tlb_binding_imports, `${label}.tlb_binding_imports`) };
	}
	const normalized = Object.fromEntries(C2_SPLIT_BINDING_COUNTERS.map(([, eventField]) => [
		eventField, traceInteger(event[eventField], `${label}.${eventField}`),
	]));
	return { bindingModel: "split_callbacks_and_base_queries", ...normalized };
}

function findUniqueArtifactFile(root, name, owner = "artifact") {
	if (!root || !existsSync(root)) throw new Error(`${owner} artifact directory is missing`);
	const matches = [];
	const visit = (directory) => {
		for (const entry of readdirSync(directory, { withFileTypes: true })) {
			const path = join(directory, entry.name);
			if (entry.isDirectory()) visit(path);
			else if (entry.isFile() && entry.name === name) matches.push(path);
		}
	};
	visit(root);
	if (matches.length !== 1) throw new Error(`${owner} artifact must contain exactly one ${name}; found ${matches.length}`);
	return matches[0];
}

function parsePinnedMarker(marker, prefix, label) {
	if (typeof marker !== "string" || !marker.startsWith(prefix)) {
		throw new Error(`${label} marker prefix mismatch`);
	}
	const fields = {};
	for (const match of marker.slice(prefix.length).trim().matchAll(/(?:^|\s)([A-Za-z0-9_]+)=([^\s]+)/g)) {
		if (Object.hasOwn(fields, match[1])) throw new Error(`${label} marker repeats ${match[1]}`);
		fields[match[1]] = match[2];
	}
	return fields;
}

function parseC1AtomicWinePreflight(logPath) {
	if (!logPath || !existsSync(logPath)) throw new Error("C1 atomic Wine preflight marker log is missing");
	const lines = readFileSync(logPath, "utf8").split(/\r?\n/).filter((line) => line.length > 0);
	if (lines.length !== 4) throw new Error(`C1 atomic/Wine/generic-MIT preflight requires exactly four markers: ${JSON.stringify(lines)}`);
	const atomic = parsePinnedMarker(lines.find((line) => line.startsWith("KWFEX_C1_ATOMIC_WINE_PREFLIGHT=PASS")), "KWFEX_C1_ATOMIC_WINE_PREFLIGHT=PASS", "C1 atomic Wine preflight");
	const srcAlpha = parsePinnedMarker(lines.find((line) => line.startsWith("KWFEX_C1_WINE_AC_SRC_ALPHA=PASS")), "KWFEX_C1_WINE_AC_SRC_ALPHA=PASS", "C1 Wine source-alpha preflight");
	const spans = parsePinnedMarker(lines.find((line) => line.startsWith("KWFEX_C1_ATOMIC_WINE_PREFLIGHT_SPANS=PASS")), "KWFEX_C1_ATOMIC_WINE_PREFLIGHT_SPANS=PASS", "C1 atomic Wine preflight spans");
	const genericMitLibs = parsePinnedMarker(lines.find((line) => line.startsWith("KWFEX_C1_GENERIC_MIT_LIBS_AUTO_HOIST=PASS")),
		"KWFEX_C1_GENERIC_MIT_LIBS_AUTO_HOIST=PASS", "C1 generic MIT library auto-hoist");
	if (Number(atomic.kernels) !== 6 || Number(atomic.kernel_entries) !== 14 ||
		atomic.variants !== "scalar,simd" || atomic.widths !== "UP32,UP64" ||
		atomic.faults !== "cow_ro,code_flag,unmapped_dst,unmapped_src" || Number(atomic.bytes_mutated) !== 0 ||
		Number(atomic.imports) !== 12 || Number(atomic.extract_lane) !== 0 || Number(atomic.replace_lane) !== 0 ||
		srcAlpha.modes !== "const_alpha,src_alpha_255,src_alpha_const" || srcAlpha.widths !== "UP32,UP64" ||
		Number(srcAlpha.atomic_preflight) !== 1 || Number(srcAlpha.bytes_mutated) !== 0 ||
		Number(srcAlpha.extract_lane) !== 0 || Number(srcAlpha.replace_lane) !== 0 ||
		Number(srcAlpha.imports) !== 12 || Number(srcAlpha.pixel_math_changes) !== 0 ||
		srcAlpha.liveLinuxIntegration !== "false" ||
		Number(genericMitLibs.kernels) !== 3 || genericMitLibs.types !== "u8,u16,f32" ||
		Number(genericMitLibs.auto_simd_v128) !== 1 || genericMitLibs.widths !== "UP32,UP64" ||
		Number(genericMitLibs.extract_lane) !== 0 || Number(genericMitLibs.replace_lane) !== 0 ||
		Number(genericMitLibs.imports) !== 12 || Number(genericMitLibs.cow_code_alias_exact) !== 1 ||
		genericMitLibs.liveLinuxIntegration !== "false" ||
		atomic.liveLinuxIntegration !== "false" || spans.rect !== "256x256" || Number(spans.pages) !== 64 ||
		Number(spans.rw_probes_le_8) !== 1 || Number(spans.write_probes_le_4) !== 1 || Number(spans.max_span_pages) !== 16) {
		throw new Error(`C1 atomic Wine preflight structural contract mismatch: ${JSON.stringify({ atomic, spans })}`);
	}
	return {
		...C1_ATOMIC_WINE_PREFLIGHT_EVIDENCE,
		kernels: Number(atomic.kernels),
		kernelEntries: Number(atomic.kernel_entries),
		variants: atomic.variants.split(","),
		widths: atomic.widths.split(","),
		faults: atomic.faults.split(","),
		bytesMutated: Number(atomic.bytes_mutated),
		imports: Number(atomic.imports),
		extractLane: Number(atomic.extract_lane),
		replaceLane: Number(atomic.replace_lane),
		sourceAlpha: {
			modes: srcAlpha.modes.split(","),
			widths: srcAlpha.widths.split(","),
			atomicPreflight: Number(srcAlpha.atomic_preflight),
			bytesMutated: Number(srcAlpha.bytes_mutated),
			imports: Number(srcAlpha.imports),
			pixelMathChanges: Number(srcAlpha.pixel_math_changes),
		},
		spans: {
			rect: spans.rect,
			pages: Number(spans.pages),
			rwProbesLe8: Number(spans.rw_probes_le_8),
			writeProbesLe4: Number(spans.write_probes_le_4),
			maxSpanPages: Number(spans.max_span_pages),
		},
		genericMitLibs: {
			...C1_GENERIC_MIT_LIBS_EVIDENCE,
			kernels: Number(genericMitLibs.kernels),
			types: genericMitLibs.types.split(","),
			autoSimdV128: Number(genericMitLibs.auto_simd_v128),
			widths: genericMitLibs.widths.split(","),
			extractLane: Number(genericMitLibs.extract_lane),
			replaceLane: Number(genericMitLibs.replace_lane),
			imports: Number(genericMitLibs.imports),
			cowCodeAliasExact: Number(genericMitLibs.cow_code_alias_exact),
		},
		markers: lines,
	};
}

function parseC1C11AtomicEvidence(root) {
	const provenancePath = findUniqueArtifactFile(root, C1_C11_ATOMICS_EVIDENCE.provenanceFile, "C1 C11 atomics");
	const provenanceSha256 = createHash("sha256").update(readFileSync(provenancePath)).digest("hex");
	if (provenanceSha256 !== C1_C11_ATOMICS_EVIDENCE.provenanceSha256) {
		throw new Error(`C1 C11 atomics provenance SHA-256 mismatch: actual=${provenanceSha256} expected=${C1_C11_ATOMICS_EVIDENCE.provenanceSha256}`);
	}
	const lowering = parsePinnedMarker(C1_C11_ATOMICS_EVIDENCE.loweringMarker,
		"GUESTVA_C11_ATOMICS_LLVM_LOWERING=PASS", "C1 C11 atomic lowering");
	const e2e = parsePinnedMarker(C1_C11_ATOMICS_EVIDENCE.e2eMarker,
		"KWFEX_GUESTVA_C11_ATOMICS_E2E=PASS", "C1 C11 atomic E2E");
	const wasm = parsePinnedMarker(C1_C11_ATOMICS_EVIDENCE.wasmMarker,
		"GUESTVA_C11_ATOMICS_WAT=PASS", "C1 C11 atomic Wasm audit");
	const variants = e2e.variants?.split(",") ?? [];
	const faultTraps = e2e.fault_traps?.split(",") ?? [];
	if (Number(lowering.ops) !== 18 || lowering.widths !== "i32,i64" || lowering.fail_closed !== "1" ||
		Number(e2e.ops) !== 18 || JSON.stringify(variants) !== JSON.stringify(["up64", "up64_shared", "up32", "up32_shared"]) ||
		Number(e2e.imports) !== 12 || JSON.stringify(faultTraps) !== JSON.stringify(["misaligned", "cow_ro", "code_flag", "unmapped"]) ||
		Number(e2e.bytes_mutated) !== 0 || e2e.liveLinuxIntegration !== "false" ||
		Number(wasm.shared_0xfe) !== 1 || Number(wasm.unshared_0xfe) !== 0) {
		throw new Error(`C1 C11 atomic evidence contract mismatch: ${JSON.stringify({ lowering, e2e, wasm })}`);
	}
	return {
		...C1_C11_ATOMICS_EVIDENCE,
		provenanceSha256,
		operations: Number(e2e.ops),
		widths: lowering.widths.split(","),
		variants,
		imports: Number(e2e.imports),
		faultTraps,
		bytesMutated: Number(e2e.bytes_mutated),
		sharedFeOpcodeCount: Number(wasm.shared_0xfe),
		unsharedFeOpcodeCount: Number(wasm.unshared_0xfe),
	};
}

function parseC1MarkedFrontend(root, atomicWinePreflight) {
	const path = findUniqueArtifactFile(root, "provenance-report.json", "C1");
	const provenanceSha256 = createHash("sha256").update(readFileSync(path)).digest("hex");
	if (provenanceSha256 !== C1_MARKED_FRONTEND.provenanceReportSha256) {
		throw new Error(`C1 provenance-report.json SHA-256 mismatch: actual=${provenanceSha256} expected=${C1_MARKED_FRONTEND.provenanceReportSha256}`);
	}
	const report = parseJson(path);
	if (report.schema !== "kwfex.guestva-marked-wasm.v1" ||
		report.reference?.pr !== 92 || report.reference?.commit !== "0edab6353ebd22477ebb108de4b6d5d0e436b138" ||
		report.reference?.private_memory_index !== 0 || report.reference?.guestva_memory_index !== 1 ||
		report.reference?.guestva_address_bits !== 64 || report.marked_wasm?.imported_guestva_memory_count !== 1 ||
		![report.marked_wasm?.memory0_private_ops, report.marked_wasm?.memory1_guest_loads,
			report.marked_wasm?.memory1_guest_stores].every(nonNegativeInteger)) {
		throw new Error(`C1 marked frontend provenance contract mismatch: ${JSON.stringify({
			schema: report.schema, reference: report.reference, marked_wasm: report.marked_wasm,
		})}`);
	}
	const crossCheckPath = findUniqueArtifactFile(root, "guestva-c1-z3-cross-check.json", "C1 auto-hoist/SIMD cross-check");
	const crossCheckSha256 = createHash("sha256").update(readFileSync(crossCheckPath)).digest("hex");
	if (crossCheckSha256 !== C1_MARKED_FRONTEND.crossCheckSha256) {
		throw new Error(`C1 auto-hoist/SIMD cross-check SHA-256 mismatch: actual=${crossCheckSha256} expected=${C1_MARKED_FRONTEND.crossCheckSha256}`);
	}
	const crossCheck = parseJson(crossCheckPath);
	const simd = crossCheck.wine_auto_hoist_simd;
	if (crossCheck.schema !== "kwfex.c1-z3-guestva-cross-check.v1" ||
		crossCheck.evidenceLabel !== "generated_code_and_mock_tlb_parity_only" ||
		crossCheck.liveLinuxIntegration !== false ||
		!simd || simd.liveLinuxIntegration !== false || simd.bench_label !== "v8_mock_tlb_microbench_only" ||
		simd.vectorization_status !== "emitted" || !nonNegativeInteger(simd.vector_memory_ops) || simd.vector_memory_ops === 0 ||
		!simd.backing_raw_lowering || typeof simd.backing_raw_lowering !== "object") {
		throw new Error(`C1 auto-hoist/SIMD structural cross-check contract mismatch: ${JSON.stringify({
			schema: crossCheck.schema, evidenceLabel: crossCheck.evidenceLabel,
			liveLinuxIntegration: crossCheck.liveLinuxIntegration, simd,
		})}`);
	}
	const simdRows = {
		blend_8888: crossCheck.wine_auto_hoist?.blend_8888_v8_mock_tlb_microbench_only,
		blend_32: crossCheck.wine_auto_hoist?.blend_32_v8_mock_tlb_microbench_only,
		solid_32: crossCheck.wine_auto_hoist?.solid_32_v8_mock_tlb_microbench_only,
		copy_rect_32: crossCheck.wine_auto_hoist?.copy_rect_32_v8_mock_tlb_microbench_only,
	};
	for (const [op, row] of Object.entries(simdRows)) {
		if (!row || row.sha256_parity !== true || row.warm_0_c_calls !== true ||
			!Number.isFinite(Number(row.auto_e_us)) || !Number.isFinite(Number(row.auto_e_simd_us)) ||
			Number(row.auto_e_us) <= 0 || Number(row.auto_e_simd_us) <= 0) {
			throw new Error(`C1 ${op} scalar/auto-SIMD row lacks parity, warm callback proof, or positive medians`);
		}
	}
	const scalarVsSimd = Object.fromEntries(Object.entries(simdRows).map(([op, row]) => [
		op, Number((Number(row.auto_e_us) / Number(row.auto_e_simd_us)).toFixed(3)),
	]));
	if (!Object.values(scalarVsSimd).every((value) => Number.isFinite(value) && value > 0)) {
		throw new Error(`C1 auto-hoist scalar/SIMD ratios must be positive finite values: ${JSON.stringify(scalarVsSimd)}`);
	}
	const copyRectD0OverAutoSimd = Number(crossCheck.wine_auto_hoist.copy_rect_32_v8_mock_tlb_microbench_only.auto_e_simd_speedup);
	if (!Number.isFinite(copyRectD0OverAutoSimd) || copyRectD0OverAutoSimd <= 0) {
		throw new Error(`C1 copy_rect_32 D0/auto-SIMD ratio must be positive and finite: ${copyRectD0OverAutoSimd}`);
	}
	return {
		...C1_MARKED_FRONTEND,
		liveLinuxIntegration: false,
		classification: "structuralOnly",
		c11Atomics: parseC1C11AtomicEvidence(root),
		atomicWinePreflight,
		report: {
			schema: report.schema,
			reference: report.reference,
			markedWasm: report.marked_wasm,
			provenanceReportSha256: provenanceSha256,
		},
		crossCheck: {
			schema: crossCheck.schema,
			liveLinuxIntegration: false,
			classification: "structuralOnly_v8_mock_tlb",
			autoSimdVectorMemoryOps: simd.vector_memory_ops,
			autoSimdRatios: scalarVsSimd,
			copyRectD0OverAutoSimd,
			fullReport: crossCheck,
		},
		multiPageSpan: C1_MULTI_PAGE_SPAN_EVIDENCE,
	};
}

function validateC2GroupETrace(trace, logsByModeProfile) {
	if (trace?.schema !== "kwfex-group-e-live-c-d-v1" ||
		trace.source !== "real ABI 10 Linux guest and current-CPU TLB" ||
		!Array.isArray(trace.pairs) || trace.pairs.length !== 2) {
		throw new Error(`C2 Group E trace schema/source/profile inventory mismatch: ${JSON.stringify({ schema: trace?.schema, source: trace?.source, pairCount: trace?.pairs?.length })}`);
	}
	const expectedProfiles = ["up64", "up32"];
	const seenProfiles = new Set();
	const normalized = trace.pairs.map((pair) => {
		if (!expectedProfiles.includes(pair?.profile) || seenProfiles.has(pair.profile)) {
			throw new Error(`C2 Group E has an unexpected or duplicate profile: ${pair?.profile}`);
		}
		seenProfiles.add(pair.profile);
		const profile = pair.profile;
		const sourceSha = pair.sha256;
		if (typeof sourceSha !== "string" || !/^[0-9a-f]{64}$/.test(sourceSha) ||
			traceInteger(pair.rounds, `C2 Group E ${profile}.rounds`) !== 64 ||
			traceInteger(pair.bytesPerRound, `C2 Group E ${profile}.bytesPerRound`) !== 65536 ||
			traceInteger(pair.bytesTotal, `C2 Group E ${profile}.bytesTotal`) !== 4194304 ||
			traceInteger(pair.contiguousPages, `C2 Group E ${profile}.contiguousPages`) !== 16 ||
			!pair.checked || !pair.inline) {
			throw new Error(`C2 Group E ${profile} lacks the pinned 64 KiB x 64 SHA-256 shape`);
		}
		const armEvidence = {};
		for (const [mode, armName] of [["c", "checked"], ["d", "inline"]]) {
			const logKey = `${mode}/${profile}`;
			const text = logsByModeProfile?.[logKey];
			if (typeof text !== "string" || !text.includes("kernel exited: halt (code 0)")) {
				throw new Error(`C2 Group E ${logKey} lacks a clean halt 0 log`);
			}
			if (/KWFEX_GROUP_E_FAIL|Kernel panic|wasm trap/.test(text)) {
				throw new Error(`C2 Group E ${logKey} contains a guest failure marker`);
			}
			const markerLines = text.split(/\r?\n/).filter((line) => line.includes("KWFEX_GROUP_E_LIVE_PASS "));
			if (markerLines.length !== 1) throw new Error(`C2 Group E ${logKey} requires exactly one guest PASS marker`);
			const marker = parsePinnedMarker(markerLines[0].slice(markerLines[0].indexOf("KWFEX_GROUP_E_LIVE_PASS ")),
				"KWFEX_GROUP_E_LIVE_PASS", `C2 Group E ${logKey} guest`);
			const summaries = text.split(/\r?\n/).filter((line) => line.includes(`KWFEX_GROUP_E_HOST_SUMMARY mode=${mode} profile=${profile} `));
			if (summaries.length !== 1) throw new Error(`C2 Group E ${logKey} requires exactly one matching host summary`);
			const jsonStart = summaries[0].indexOf("{");
			if (jsonStart < 0) throw new Error(`C2 Group E ${logKey} host summary has no JSON payload`);
			let summary;
			try { summary = JSON.parse(summaries[0].slice(jsonStart)); }
			catch (error) { throw new Error(`C2 Group E ${logKey} host summary JSON is invalid: ${error.message}`); }
			if (summary.mode !== mode || summary.profile !== profile || summary.status !== 0 || summary.completed !== true ||
				traceInteger(summary.bytesPerRound, `C2 Group E ${logKey}.bytesPerRound`) !== 65536 ||
				traceInteger(summary.rounds, `C2 Group E ${logKey}.rounds`) !== 64 ||
				traceInteger(summary.maxSpanPages, `C2 Group E ${logKey}.maxSpanPages`) !== 16 ||
				marker.sha256 !== sourceSha || marker.rounds !== "64" || marker.bytes_per_round !== "65536" ||
				marker.bytes_total !== "4194304" || marker.contiguous_pages !== "16") {
				throw new Error(`C2 Group E ${logKey} guest/host summary or halt contract mismatch`);
			}
			const imports = traceInteger(summary.operationGuestVaImports, `C2 Group E ${logKey}.operationGuestVaImports`);
			const bindingCallbacks = traceInteger(summary.operationTlbBindingCallbacks, `C2 Group E ${logKey}.operationTlbBindingCallbacks`);
			const baseQueries = traceInteger(summary.operationTlbBaseQueries, `C2 Group E ${logKey}.operationTlbBaseQueries`);
			const pairArm = pair[armName];
			const pairBaseQueries = pairArm.tlbBaseQueries === undefined
				? baseQueries
				: traceInteger(pairArm.tlbBaseQueries, `C2 Group E ${profile}.${armName}.tlbBaseQueries`);
			const pageSliceHits = traceInteger(summary.pageSliceHits, `C2 Group E ${logKey}.pageSliceHits`);
			const pageSliceMisses = traceInteger(summary.pageSliceMisses, `C2 Group E ${logKey}.pageSliceMisses`);
			const pageSliceHitsPerRound = traceInteger(summary.pageSliceHitsPerRound, `C2 Group E ${logKey}.pageSliceHitsPerRound`);
			if (traceInteger(pairArm.guestVaImports, `C2 Group E ${profile}.${armName}.guestVaImports`) !== imports) {
				throw new Error(`C2 Group E ${logKey} imported GuestVA count differs from trace row`);
			}
			if (mode === "c" && imports === 0) throw new Error(`C2 Group E ${logKey} checked arm lacks GuestVA imports`);
			if (mode === "d" && (imports !== 0 || bindingCallbacks !== 0 || baseQueries !== 0 ||
				pageSliceHits === 0 || pageSliceMisses !== 0 || pageSliceHitsPerRound === 0 || pageSliceHitsPerRound > 4 ||
				traceInteger(pairArm.tlbBindingCallbacks, `C2 Group E ${profile}.inline.tlbBindingCallbacks`) !== 0 || pairBaseQueries !== 0)) {
				throw new Error(`C2 Group E ${logKey} inline arm must have zero GuestVA imports, TLB callbacks, and base queries`);
			}
			if (traceInteger(marker.elapsed_ns, `C2 Group E ${logKey}.elapsed_ns`) <= 0 ||
				traceInteger(summary.dispatchWallNs, `C2 Group E ${logKey}.dispatchWallNs`) <= 0 ||
				traceInteger(summary.operationWasmExecNs, `C2 Group E ${logKey}.operationWasmExecNs`) <= 0) {
				throw new Error(`C2 Group E ${logKey} has non-positive elapsed/dispatch counters`);
			}
			armEvidence[mode] = {
				guestHalt: { code: 0, kind: "halt", reason: "halt" },
				sha256: marker.sha256,
				elapsedNs: marker.elapsed_ns,
				dispatchWallNs: summary.dispatchWallNs,
				operationWasmExecNs: summary.operationWasmExecNs,
				operationGuestVaImports: imports,
				operationTlbBindingCallbacks: bindingCallbacks,
				operationTlbBaseQueries: baseQueries,
				pageSliceHits,
				pageSliceMisses,
				pageSliceHitsPerRound,
			};
		}
		if (pair.checked.guestVaImports !== armEvidence.c.operationGuestVaImports ||
			pair.inline.guestVaImports !== armEvidence.d.operationGuestVaImports ||
			traceInteger(pair.inline.tlbBindingCallbacks, `C2 Group E ${profile}.inline.tlbBindingCallbacks`) !== armEvidence.d.operationTlbBindingCallbacks ||
			(pair.inline.tlbBaseQueries !== undefined && traceInteger(pair.inline.tlbBaseQueries, `C2 Group E ${profile}.inline.tlbBaseQueries`) !== armEvidence.d.operationTlbBaseQueries) ||
			traceInteger(pair.inline.pageSliceHits, `C2 Group E ${profile}.inline.pageSliceHits`) !== armEvidence.d.pageSliceHits ||
			traceInteger(pair.inline.pageSliceMisses, `C2 Group E ${profile}.inline.pageSliceMisses`) !== armEvidence.d.pageSliceMisses ||
			traceInteger(pair.inline.pageSliceHitsPerRound, `C2 Group E ${profile}.inline.pageSliceHitsPerRound`) !== armEvidence.d.pageSliceHitsPerRound) {
			throw new Error(`C2 Group E ${profile} C/D trace row fails raw-summary parity`);
		}
		const checkedElapsedNs = traceInteger(armEvidence.c.elapsedNs, `C2 Group E ${profile}.checked.elapsedNs`);
		const inlineElapsedNs = traceInteger(armEvidence.d.elapsedNs, `C2 Group E ${profile}.inline.elapsedNs`);
		const checkedWasmNs = traceInteger(armEvidence.c.operationWasmExecNs, `C2 Group E ${profile}.checked.operationWasmExecNs`);
		const inlineWasmNs = traceInteger(armEvidence.d.operationWasmExecNs, `C2 Group E ${profile}.inline.operationWasmExecNs`);
		const expectedWallRatio = checkedElapsedNs / inlineElapsedNs;
		const expectedWasmRatio = checkedWasmNs / inlineWasmNs;
		if (!Number.isFinite(Number(pair.checkedOverInlineWall)) || Number(pair.checkedOverInlineWall) <= 0 ||
			!Number.isFinite(Number(pair.checkedOverInlineWasm)) || Number(pair.checkedOverInlineWasm) <= 0 ||
			Number(pair.checkedOverInlineWall) !== expectedWallRatio || Number(pair.checkedOverInlineWasm) !== expectedWasmRatio) {
			throw new Error(`C2 Group E ${profile} measured ratio differs from raw C/D timings: ${JSON.stringify({
				actual: { wall: pair.checkedOverInlineWall, wasm: pair.checkedOverInlineWasm },
				expected: { wall: expectedWallRatio, wasm: expectedWasmRatio },
			})}`);
		}
		return { profile: profile.toUpperCase(), rounds: 64, bytesPerRound: 65536, bytesTotal: 4194304, contiguousPages: 16, sha256: sourceSha, arms: armEvidence, checkedOverInlineWall: Number(pair.checkedOverInlineWall), checkedOverInlineWasm: Number(pair.checkedOverInlineWasm) };
	});
	if (expectedProfiles.some((profile) => !seenProfiles.has(profile))) throw new Error("C2 Group E trace is missing UP32 or UP64");
	return {
		schema: "c3.c2-group-e-live-import/v1",
		status: "accepted",
		sourceSchema: trace.schema,
		source: trace.source,
		liveLinuxIntegration: true,
		classification: "live_abi10_linux",
		comparisonScope: "64 KiB contiguous fill vs per-u64 checked Mode C imports",
		scopeCaveat: "not stock kwemu or Wine speedup",
		profileCount: normalized.length,
		cleanHalts: 4,
		parityVerified: true,
		profiles: normalized,
	};
}

function parseC2GroupEArtifact(root) {
	const tracePath = findUniqueArtifactFile(root, "group-e-live-trace.json", "C2 Group E live");
	const trace = parseJson(tracePath);
	const logsByModeProfile = {};
	for (const [width, profile] of [[64, "up64"], [32, "up32"]]) {
		for (const [mode, arm] of [["c", "checked"], ["d", "inline"]]) {
			const name = `group-e-${width}-${arm}.out`;
			logsByModeProfile[`${mode}/${profile}`] = readFileSync(findUniqueArtifactFile(root, name, "C2 Group E live"), "utf8");
		}
	}
	return validateC2GroupETrace(trace, logsByModeProfile);
}

function parseZ3RealLibsSuiteMarker(marker, producerSchema) {
	const schemaContracts = {
		"kwfex-z3-real-libs-summary/v2": { workloads: 8, checks: 116, extendedFamilies: false },
		"kwfex-z3-real-libs-summary/v3": { workloads: 10, checks: 140, extendedFamilies: true },
	};
	const schemaContract = schemaContracts[producerSchema];
	if (!schemaContract) throw new Error(`Unsupported Z3 real-libraries producer schema ${producerSchema}`);
	if (typeof marker !== "string" || !marker.startsWith("PASS [Z3_REAL_LIBS_SUITE] ")) {
		throw new Error(`Z3 real-libraries suite marker has an invalid prefix: ${JSON.stringify(marker)}`);
	}
	const token = (name) => {
		const matches = [...marker.matchAll(new RegExp(`(?:^|\\s)${name}=([^\\s]+)`, "g"))];
		if (matches.length !== 1) throw new Error(`Z3 real-libraries marker requires exactly one ${name}= token`);
		return matches[0][1];
	};
	const positiveNumber = (value, label) => {
		if (!/^(?:\d+(?:\.\d+)?|\.\d+)$/.test(value)) throw new Error(`Z3 ${label} is not a decimal number: ${value}`);
		const number = Number(value);
		if (!Number.isFinite(number) || number <= 0) throw new Error(`Z3 ${label} must be positive and finite: ${value}`);
		return number;
	};
	const pair = (name) => {
		const match = token(name).match(/^((?:\d+(?:\.\d+)?|\.\d+))x\/((?:\d+(?:\.\d+)?|\.\d+))x$/);
		if (!match) throw new Error(`Z3 ${name} must contain UP64/UP32 positive speedups`);
		return { up64: positiveNumber(match[1], `${name}.up64`), up32: positiveNumber(match[2], `${name}.up32`), unit: "x" };
	};
	const workloads = Number(token("workloads"));
	const checks = Number(token("checks"));
	const imports = Number(token("imports"));
	const dummyWrites = Number(token("dummy_writes"));
	const codeFlagDirectWriteViolations = Number(token("code_flag_violations"));
	const variants = token("variants").split(",");
	const expectedVariants = ["up64", "up64_shared", "up32", "up32_shared"];
	if (workloads !== schemaContract.workloads || checks !== schemaContract.checks || imports !== 12 || dummyWrites !== 0 || codeFlagDirectWriteViolations !== 0 ||
		JSON.stringify(variants) !== JSON.stringify(expectedVariants)) {
		throw new Error(`Z3 real-libraries suite ${producerSchema} structural contract mismatch: ${JSON.stringify({ workloads, expectedWorkloads: schemaContract.workloads, checks, expectedChecks: schemaContract.checks, imports, dummyWrites, codeFlagDirectWriteViolations, variants })}`);
	}
	const sha256Span16Us = positiveNumber(token("sha256_64k").replace(/us$/, ""), "sha256_64k");
	const pthreadQueue128Span16Us = positiveNumber(token("queue128").replace(/us$/, ""), "queue128");
	const microsecondSample = (name) => {
		const match = token(name).match(/^((?:\d+(?:\.\d+)?|\.\d+))us(?:\(((?:\d+(?:\.\d+)?|\.\d+))x\))?$/);
		if (!match) throw new Error(`Z3 ${name} must be a positive microsecond sample with an optional positive x ratio`);
		return {
			microseconds: positiveNumber(match[1], `${name}.microseconds`),
			reportedRatio: match[2] === undefined ? null : positiveNumber(match[2], `${name}.reportedRatio`),
		};
	};
	const dxt1 = microsecondSample("dxt1");
	const idct8x8 = microsecondSample("idct8x8");
	const hasBc3 = /(?:^|\s)bc3=/.test(marker);
	const hasLz77 = /(?:^|\s)lz77=/.test(marker);
	if (hasBc3 !== schemaContract.extendedFamilies || hasLz77 !== schemaContract.extendedFamilies) {
		throw new Error(`Z3 ${producerSchema} real-libraries extended family tokens mismatch: ${JSON.stringify({ hasBc3, hasLz77 })}`);
	}
	return {
		...Z3_REAL_LIBS_SUITE_PIN,
		classification: "structuralOnly",
		producerSchema,
		workloads,
		checks,
		imports,
		dummyWrites,
		codeFlagDirectWriteViolations,
		variants,
		families: {
			zlib: { adler32_64k: pair("zlib_adler") },
			libpng: { gray256x256: pair("libpng_gray") },
			pixman: { srcOver256x256: pair("pixman_over") },
			textCrypto: { utf8_64k: pair("utf8"), sha256_64k_span16_us: sha256Span16Us },
			libcPthread: { queue128_span16_us: pthreadQueue128Span16Us },
			bc1Dxt1: { decode256x256Span16Us: dxt1.microseconds, span16OverSpan1: dxt1.reportedRatio },
			audioPcm: { mix16kScalarOverV128: pair("pcm_mix") },
			idct8x8: { blocks64Span16Us: idct8x8.microseconds, span16OverSpan1: idct8x8.reportedRatio },
			...(schemaContract.extendedFamilies ? {
				bc3Dxt5: (() => { const sample = microsecondSample("bc3"); return { decode256x256Span16Us: sample.microseconds, span16OverSpan1: sample.reportedRatio }; })(),
				lz77: (() => { const sample = microsecondSample("lz77"); return { inflate32kSpan16Us: sample.microseconds, span16OverSpan1: sample.reportedRatio }; })(),
			} : {}),
		},
		marker,
	};
}

function parseZ3RealLibsSuite(logPath) {
	if (!logPath || !existsSync(logPath)) throw new Error("Z3 real-libraries suite marker log is missing");
	const lines = readFileSync(logPath, "utf8").split(/\r?\n/).filter((line) => line.length > 0);
	if (lines.length !== 1) throw new Error(`Z3 real-libraries suite log must contain exactly one passing marker: ${JSON.stringify(lines)}`);
	return parseZ3RealLibsSuiteMarker(lines[0], Z3_REAL_LIBS_SUITE_PIN.producerSchema);
}

function parseZ3CrosspageWriteAtomicity(logPath) {
	if (!logPath || !existsSync(logPath)) throw new Error("Z3 cross-page atomicity marker log is missing");
	const lines = readFileSync(logPath, "utf8").split(/\r?\n/).filter((line) => line.length > 0);
	if (lines.length !== 1 || !lines[0].startsWith("PASS [Z3_CROSSPAGE_WRITE_ATOMICITY_CHECK] ")) {
		throw new Error(`Z3 cross-page atomicity log must contain exactly one passing marker: ${JSON.stringify(lines)}`);
	}
	const marker = lines[0];
	const token = (name) => {
		const matches = [...marker.matchAll(new RegExp(`(?:^|\\s)${name}=([^\\s]+)`, "g"))];
		if (matches.length !== 1) throw new Error(`Z3 cross-page atomicity marker requires exactly one ${name}= token`);
		return matches[0][1];
	};
	const checks = Number(token("checks"));
	const bytesMutated = Number(token("bytes_mutated"));
	const kRange = token("k_range");
	const faults = token("faults").split(",");
	const profiles = token("profiles").split(",");
	const modes = token("modes").split(",");
	if (checks !== 1848 || bytesMutated !== 0 || kRange !== "1..15" ||
		JSON.stringify(faults) !== JSON.stringify(["cow", "code", "unmapped"]) ||
		JSON.stringify(profiles) !== JSON.stringify(["up64", "up32"]) ||
		JSON.stringify(modes) !== JSON.stringify(["default", "write_probe"])) {
		throw new Error(`Z3 cross-page atomicity structural contract mismatch: ${JSON.stringify({ checks, bytesMutated, kRange, faults, profiles, modes })}`);
	}
	return {
		...Z3_CROSSPAGE_WRITE_ATOMICITY_PIN,
		checks,
		bytesMutated,
		kRange,
		faults,
		profiles,
		modes,
		marker,
	};
}

function parseZ3AdditionalSuiteMarkers(logPath) {
	if (!logPath || !existsSync(logPath)) throw new Error("Z3 additional suite marker log is missing");
	const lines = readFileSync(logPath, "utf8").split(/\r?\n/).filter((line) => line.length > 0);
	const expected = Z3_LATEST_STRUCTURAL_EVIDENCE.additionalSuiteMarkers;
	const markerCheckCounts = {
		Z3_BULK_BACKING_SHA3_BILINEAR_LTO_CHECK: 192,
		Z3_NARROW_STORE_BLAKE3_HMAC_PIXFMT_LTO_CHECK: 122,
		Z3_XCHACHA20_BC4_BWT_LTO_CHECK: 86,
		Z3_BC5_VP8L_RANGECODER_LTO_CHECK: 108,
		Z3_SIPHASH_FLAC_SOBEL_LTO_CHECK: 304,
		Z3_SHA384_MP3SUBBAND_LZMA_LTO_CHECK: 76,
		Z3_H264DEBLOCK_SHA1_DEFLATE_LTO_CHECK: 88,
		Z3_BC7_ARGON2_HKDF_AES256_LTO_CHECK: 44,
		Z3_DWT53_AES256GCM_HASHBATCH_LTO_CHECK: 68,
		Z3_VP9SUBPEL_SCRYPT_COLDEC_LTO_CHECK: 60,
		Z3_JSONSCAN_X25519_HEVC4X4_LTO_CHECK: 72,
	};
	if (lines.length !== expected.length) {
		throw new Error(`Z3 additional suite marker count differs: actual=${lines.length} expected=${expected.length}`);
	}
	const byMarker = new Map();
	for (const line of lines) {
		const match = line.match(/^PASS \[(Z3_[A-Z0-9_]+_CHECK)\] (.*)$/);
		if (!match || !expected.includes(match[1]) || byMarker.has(match[1])) {
			throw new Error(`Z3 additional suite marker is unknown or duplicated: ${line}`);
		}
		const fields = Object.fromEntries([...match[2].matchAll(/(?:^|\s)([A-Za-z0-9_]+)=([^\s]+)/g)]
			.map((field) => [field[1], field[2]]));
		const markerHasExactChecks = Object.hasOwn(markerCheckCounts, match[1]);
		const safetyFieldsValid = markerHasExactChecks
			? fields.dummy_writes === undefined && fields.code_flag_violations === undefined
			: fields.dummy_writes === "0" && fields.code_flag_violations === "0";
		if (!nonNegativeInteger(Number(fields.checks)) || Number(fields.checks) <= 0 ||
			fields.imports !== "12" || !safetyFieldsValid ||
			(markerHasExactChecks && Number(fields.checks) !== markerCheckCounts[match[1]]) ||
			fields.variants !== "up64,up64_shared,up32,up32_shared") {
			throw new Error(`Z3 additional suite marker failed structural contract: ${JSON.stringify({ marker: match[1], fields })}`);
		}
		byMarker.set(match[1], { checks: Number(fields.checks), marker: line });
	}
	if (expected.some((name) => !byMarker.has(name))) {
		throw new Error(`Z3 additional suite marker inventory mismatch: ${JSON.stringify([...byMarker.keys()])}`);
	}
	return {
		schema: "c3.z3-additional-suite-markers.v1",
		liveLinuxIntegration: false,
		classification: "v8_mock_tlb_only",
		artifactId: Z3_LATEST_STRUCTURAL_EVIDENCE.artifactId,
		checksTotal: [...byMarker.values()].reduce((sum, row) => sum + row.checks, 0),
		markers: Object.fromEntries(byMarker),
	};
}

function cleanHaltTuple(value) {
	return value?.code === 0 && value?.kind === "halt" && value?.reason === "halt";
}

function optionalArtifactFile(root, name, owner) {
	if (!root || !existsSync(root)) throw new Error(`${owner} artifact directory is missing`);
	const matches = [];
	const visit = (directory) => {
		for (const entry of readdirSync(directory, { withFileTypes: true })) {
			const path = join(directory, entry.name);
			if (entry.isDirectory()) visit(path);
			else if (entry.isFile() && entry.name === name) matches.push(path);
		}
	};
	visit(root);
	if (matches.length > 1) throw new Error(`${owner} artifact contains multiple ${name} files`);
	return matches[0] ?? null;
}

function parseC2QuietResidentTiming(root) {
	const path = optionalArtifactFile(root, "quiet-timing-summary.txt", "C2 quiet resident timing");
	if (!path) return { status: "not_emitted", measurementObserved: false, liveLinuxIntegration: true, rows: [] };
	const text = readText(path);
	const passPattern = /^KWFEX_INLINE_QUIET_TIMING_PASS profile=(up32|up64) checked=64\/64 inline=64\/64 sha256=matched .* halt=0$/gm;
	const passMarkers = [...text.matchAll(passPattern)].map((match) => match[1]);
	if (passMarkers.length !== 2 || new Set(passMarkers).size !== 2 || !["up32", "up64"].every((profile) => passMarkers.includes(profile))) {
		throw new Error(`C2 quiet resident timing lacks UP32 and UP64 parity/clean-halt markers: ${JSON.stringify(passMarkers)}`);
	}
	const quietGuestProof = {};
	for (const profile of ["up32", "up64"]) {
		const width = profile === "up64" ? "64" : "32";
		quietGuestProof[profile] = {};
		for (const [mode, arm] of [["c", "checked"], ["d", "inline"]]) {
			const path = findUniqueArtifactFile(root, `boot-${width}-${arm}-resident-quiet.out`, "C2 quiet resident timing");
			const guestLog = readText(path);
			if (!guestLog.includes("kernel exited: halt (code 0)")) {
				throw new Error(`C2 quiet ${profile}/${mode} log lacks clean halt code 0`);
			}
			const summaryPrefix = `KWFEX_INLINE_QUIET_TIMING_SUMMARY mode=${mode} profile=${profile} `;
			const summaryLines = guestLog.split(/\r?\n/).filter((line) => line.startsWith(summaryPrefix));
			if (summaryLines.length !== 1) throw new Error(`C2 quiet ${profile}/${mode} log requires one timing proof object`);
			let quiet;
			try { quiet = JSON.parse(summaryLines[0].slice(summaryPrefix.length)); }
			catch (error) { throw new Error(`C2 quiet ${profile}/${mode} timing proof JSON is invalid: ${error.message}`); }
			for (const [operation, key] of [["vkCmdCopyBuffer", "1"], ["vkUpdateDescriptorSets", "2"]]) {
				const proof = quiet?.[key];
				if (!proof || traceInteger(proof.dispatches, `C2 quiet ${profile}/${mode}/${operation}.dispatches`) !== 64 ||
					traceInteger(proof.completed, `C2 quiet ${profile}/${mode}/${operation}.completed`) !== 64 ||
					traceInteger(proof.outputPublishes, `C2 quiet ${profile}/${mode}/${operation}.outputPublishes`) !== 1 ||
					traceInteger(proof.intermediateOutputPublishesSkipped, `C2 quiet ${profile}/${mode}/${operation}.intermediateOutputPublishesSkipped`) !== 63 ||
					traceInteger(proof.lastOccurrence, `C2 quiet ${profile}/${mode}/${operation}.lastOccurrence`) !== 65 ||
					traceInteger(proof.outputBytes, `C2 quiet ${profile}/${mode}/${operation}.outputBytes`) <= 0 ||
					!shaPattern.test(proof.outputSha256 ?? "") ||
					traceInteger(proof.operationTlbBindingCallbacks, `C2 quiet ${profile}/${mode}/${operation}.operationTlbBindingCallbacks`) !== 0 ||
					traceInteger(proof.operationTlbBaseQueries, `C2 quiet ${profile}/${mode}/${operation}.operationTlbBaseQueries`) !== 0 ||
					(mode === "c" && traceInteger(proof.operationGuestAccessImports, `C2 quiet ${profile}/${mode}/${operation}.operationGuestAccessImports`) === 0) ||
					(mode === "d" && (traceInteger(proof.operationGuestAccessImports, `C2 quiet ${profile}/${mode}/${operation}.operationGuestAccessImports`) !== 0 ||
						traceInteger(proof.tlbPrebinds, `C2 quiet ${profile}/${mode}/${operation}.tlbPrebinds`) !== 64))) {
					throw new Error(`C2 quiet ${profile}/${mode}/${operation} failed per-operation dispatch, parity, callback, or GuestVA checks`);
				}
				quietGuestProof[profile][`${mode}/${operation}`] = {
					outputBytes: proof.outputBytes,
					outputSha256: proof.outputSha256,
				};
			}
		}
		for (const operation of ["vkCmdCopyBuffer", "vkUpdateDescriptorSets"]) {
			const checked = quietGuestProof[profile][`c/${operation}`];
			const inline = quietGuestProof[profile][`d/${operation}`];
			if (checked.outputBytes !== inline.outputBytes || checked.outputSha256 !== inline.outputSha256) {
				throw new Error(`C2 quiet ${profile}/${operation} checked/inline output parity failed`);
			}
		}
	}
	const pattern = /^KWFEX_INLINE_QUIET_RESIDENT_SUMMARY profile=(up32|up64) op=(vkCmdCopyBuffer|vkUpdateDescriptorSets) iterations=(\d+) quiet_C_elapsed_ns=(\d+) quiet_D_elapsed_ns=(\d+) quiet_C_over_D=([0-9]+(?:\.[0-9]+)?)x quiet_C_dispatch_wall_ns=(\d+) quiet_D_dispatch_wall_ns=(\d+) quiet_wasmExec_C_over_D=([0-9]+(?:\.[0-9]+)?)x output_bytes=(\d+) output_sha256=([0-9a-f]{64})$/gm;
	const matches = [...text.matchAll(pattern)];
	const expectedOps = ["vkCmdCopyBuffer", "vkUpdateDescriptorSets"];
	const expectedPairs = new Set(["up32/vkCmdCopyBuffer", "up32/vkUpdateDescriptorSets", "up64/vkCmdCopyBuffer", "up64/vkUpdateDescriptorSets"]);
	const rowPairs = matches.map((match) => `${match[1]}/${match[2]}`);
	if (matches.length !== expectedPairs.size || new Set(rowPairs).size !== expectedPairs.size || rowPairs.some((pair) => !expectedPairs.has(pair))) {
		throw new Error(`C2 quiet resident profile/operation inventory mismatch: ${JSON.stringify(rowPairs)}`);
	}
	const rows = matches.map((match) => {
		const [, profile, op, iterationsText, cElapsedText, dElapsedText, cOverDText, cWallText, dWallText, wasmRatioText, outputBytesText, outputSha256] = match;
		const iterations = Number(iterationsText);
		const cElapsedNs = Number(cElapsedText);
		const dElapsedNs = Number(dElapsedText);
		const cDispatchWallNs = Number(cWallText);
		const dDispatchWallNs = Number(dWallText);
		const outputBytes = Number(outputBytesText);
		const cOverDRatio = Number(cOverDText);
		const wasmExecCOverDRatio = Number(wasmRatioText);
		if (!expectedOps.includes(op) || iterations !== 64 ||
			![cElapsedNs, dElapsedNs, cDispatchWallNs, dDispatchWallNs, outputBytes].every((value) => Number.isSafeInteger(value) && value > 0) ||
			!Number.isFinite(cOverDRatio) || cOverDRatio <= 0 || !Number.isFinite(wasmExecCOverDRatio) || wasmExecCOverDRatio <= 0 ||
			Number((cElapsedNs / dElapsedNs).toFixed(2)) !== cOverDRatio || !shaPattern.test(outputSha256)) {
			throw new Error(`C2 quiet resident timing row is malformed for ${op}`);
		}
		return { profile: profile.toUpperCase(), op, iterations, cElapsedNs, dElapsedNs, cOverDRatio, cDispatchWallNs, dDispatchWallNs, wasmExecCOverDRatio, outputBytes, outputSha256 };
	});
	for (const row of rows) {
		const guestProof = quietGuestProof[row.profile.toLowerCase()][`c/${row.op}`];
		if (row.outputBytes !== guestProof.outputBytes || row.outputSha256 !== guestProof.outputSha256) {
			throw new Error(`C2 quiet ${row.profile}/${row.op} report row differs from checked/inline guest proof`);
		}
	}
	for (const op of expectedOps) {
		const hashes = new Set(rows.filter((row) => row.op === op).map((row) => row.outputSha256));
		if (hashes.size !== 1) throw new Error(`C2 quiet resident ${op} output SHA-256 differs between UP32 and UP64`);
	}
	const resetPattern = /^KWFEX_INLINE_RESET_SUMMARY profile=(up32|up64) op=(vkCmdCopyBuffer|vkUpdateDescriptorSets) iterations=(\d+) reset_strategy=([^ ]+) .*?\bquiet_dirty_pages_measured=(true|false)(?: .*)?$/gm;
	const resetMatches = [...text.matchAll(resetPattern)];
	const resetPairs = resetMatches.map((match) => `${match[1]}/${match[2]}`);
	if (resetMatches.length !== expectedPairs.size || new Set(resetPairs).size !== expectedPairs.size || resetPairs.some((pair) => !expectedPairs.has(pair))) {
		throw new Error(`C2 quiet resident reset metadata inventory mismatch: ${JSON.stringify(resetPairs)}`);
	}
	const resetMetadata = resetMatches.map((match) => {
		const [, profile, op, iterationsText, resetStrategy, dirtyPagesMeasuredText] = match;
		if (Number(iterationsText) !== 64 || resetStrategy !== "full-native-copy" || dirtyPagesMeasuredText !== "false") {
			throw new Error(`C2 quiet resident reset contract mismatch for ${profile}/${op}: strategy=${resetStrategy} dirtyPagesMeasured=${dirtyPagesMeasuredText}`);
		}
		return { profile: profile.toUpperCase(), op, iterations: Number(iterationsText), resetStrategy, quietDirtyPagesMeasured: dirtyPagesMeasuredText === "true" };
	});
	return {
		status: "observed_quiet_resident_up32_up64",
		measurementObserved: true,
		liveLinuxIntegration: true,
		classification: "live_kernel_c_d_quiet_resident_single_op",
		artifactId: C2_PINNED_TRACE.artifactId,
		sourceFile: basename(path),
		cleanHaltAndParityMarkers: passMarkers,
		resetMetadata,
		rows,
	};
}

function exactNumber(actual, expected, label) {
	const value = Number(actual);
	if (!Number.isFinite(value) || value !== expected) {
		throw new Error(`${label} mismatch: actual=${JSON.stringify(actual)} expected=${expected}`);
	}
	return value;
}

function parseC2FreetypeLive(root) {
	const reportPath = findUniqueArtifactFile(root, "m2-freetype-live.json", "C2 FreeType live");
	const summaryPath = findUniqueArtifactFile(root, "m2-freetype-live-summary.txt", "C2 FreeType live");
	const report = parseJson(reportPath);
	const guest = report.guest;
	const host = report.hostSummary;
	const compareLine = readText(summaryPath).trim().split(/\r?\n/);
	const marker = compareLine[0] ?? "";
	const match = /^KWFEX_M2_FREETYPE_LIVE_COMPARE profile=up64 font="DejaVu Sans" num_glyphs=6253 glyph=A metrics=matched bitmap_bytes=506 bitmap_sha256=([0-9a-f]{64}) mem0_pointer_escape=0 code_flag_direct_write_violations=0 resident_creates=1 page_slice_read_calls=191 page_slice_write_calls=35 liveLinuxIntegration=true$/.exec(marker);
	const expectedVerify = "KWFEX_M2_FREETYPE_LIVE_VERIFY_PASS profile=up64 direct_guest_struct_dereference=true native_parity=exact clean_halt=1 liveLinuxIntegration=true";
	const nativeBitmapHex = report.nativeGlyph?.bitmap?.hex;
	const nativeBitmapSha256 = typeof nativeBitmapHex === "string"
		? createHash("sha256").update(Buffer.from(nativeBitmapHex, "hex")).digest("hex") : "";
	const metricKeys = ["width", "height", "horiBearingX", "horiBearingY", "horiAdvance", "vertBearingX", "vertBearingY", "vertAdvance"];
	const sourceModuleSha256 = report.source?.moduleSha256;
	const hostModuleSha256 = host?.moduleSha256;
	const reportChecks = [];
	const checkReportField = (name, actual, expected) => reportChecks.push({ name, actual, expected, passed: actual === expected });
	checkReportField("schema", report.schema, "kwfex-c2-m2-freetype-live-linux/v1");
	checkReportField("liveLinuxIntegration", report.liveLinuxIntegration, true);
	checkReportField("cleanHalt", report.cleanHalt, true);
	checkReportField("profile", report.profile, "up64");
	checkReportField("source.z3Head", report.source?.z3Head, C2_M2_FREETYPE_LIVE.z3Head);
	checkReportField("source.z3Run", report.source?.z3Run, C2_M2_FREETYPE_LIVE.z3Run);
	checkReportField("source.z3ArtifactId", report.source?.z3ArtifactId, C2_M2_FREETYPE_LIVE.z3ArtifactId);
	checkReportField("source.z3ArtifactSha256", report.source?.z3ArtifactSha256, C2_M2_FREETYPE_LIVE.z3ArtifactSha256);
	if (sourceModuleSha256 !== undefined) checkReportField("source.moduleSha256", sourceModuleSha256, C2_M2_FREETYPE_LIVE.moduleSha256);
	checkReportField("source.freetypeVersion", report.source?.freetypeVersion, "2.13.3");
	checkReportField("guest.profile", guest?.profile, "up64");
	checkReportField("guest.version", guest?.version, "2.13.3");
	checkReportField("guest.font", guest?.font, "DejaVu Sans");
	checkReportField("guest.num_glyphs", guest?.num_glyphs, 6253);
	checkReportField("guest.glyph", guest?.glyph, "A");
	checkReportField("guest.bitmap_meta_projected", guest?.bitmap_meta_projected, true);
	checkReportField("guest.mem0_pointer_escape", guest?.mem0_pointer_escape, false);
	checkReportField("guest.bitmap_sha256", guest?.bitmap_sha256, "e2346683401920096fb0eb78b48e01dd895b56ed1815a4089db85ecae12a8bb7");
	checkReportField("nativeBitmapSha256", report.nativeBitmapSha256, guest?.bitmap_sha256);
	checkReportField("nativeGlyph.bitmap.hex sha256", nativeBitmapSha256, guest?.bitmap_sha256);
	checkReportField("nativeGlyph.bitmap present", Boolean(report.nativeGlyph?.bitmap), true);
	for (const key of metricKeys) checkReportField(`nativeGlyph.metrics.${key}`, report.nativeGlyph?.metrics?.[key], guest?.metrics?.[key]);
	checkReportField("summary line count", compareLine.length, 2);
	checkReportField("summary compare marker matched", Boolean(match), true);
	checkReportField("summary compare marker bitmap hash", match?.[1], guest?.bitmap_sha256);
	checkReportField("summary verify marker", compareLine[1], expectedVerify);
	const failedReportChecks = reportChecks.filter(({ passed }) => !passed);
	if (failedReportChecks.length > 0) {
		throw new Error(`C2 FreeType live report contract mismatch: ${JSON.stringify(failedReportChecks.map(({ name, actual, expected }) => ({ name, actual, expected })))}`);
	}
	if ((hostModuleSha256 !== undefined && hostModuleSha256 !== C2_M2_FREETYPE_LIVE.moduleSha256) ||
		exactNumber(host.dispatches, 6, "C2 FreeType dispatches") !== 6 ||
		exactNumber(host.completed, 6, "C2 FreeType completed dispatches") !== 6 ||
		exactNumber(host.rejected, 0, "C2 FreeType rejected dispatches") !== 0 ||
		exactNumber(host.residentInstanceCreates, 1, "C2 FreeType resident creates") !== 1 ||
		exactNumber(host.residentInstanceReuses, 5, "C2 FreeType resident reuses") !== 5 ||
		exactNumber(host.pageSliceReadCalls, 191, "C2 FreeType page-slice reads") !== 191 ||
		exactNumber(host.pageSliceWriteCalls, 35, "C2 FreeType page-slice writes") !== 35 ||
		exactNumber(host.pageSliceFailures, 0, "C2 FreeType page-slice failures") !== 0 ||
		exactNumber(host.kernelResolverFaults, 0, "C2 FreeType resolver faults") !== 0) {
		throw new Error(`C2 FreeType live host summary differs from the pinned 6-dispatch witness: ${JSON.stringify(host)}`);
	}
	return {
		status: "live_verified_published_view",
		liveLinuxIntegration: true,
		classification: "published_view_with_guest_bitmap_backfill",
		transparentSharedObjectStatus: "pending_producer_slot_bitmap_zero_backfill",
		realBitmapHashVerified: true,
		artifact: C2_M2_FREETYPE_LIVE,
		source: report.source,
		moduleSha256: C2_M2_FREETYPE_LIVE.moduleSha256,
		moduleSha256Evidence: hostModuleSha256 !== undefined || sourceModuleSha256 !== undefined
			? "serialized_report_field"
			: "pinned_producer_action_assertion",
		guest: {
			profile: guest.profile, version: guest.version, font: guest.font, numGlyphs: guest.num_glyphs,
			glyph: guest.glyph, bitmapBytes: guest.bitmap_bytes, bitmapSha256: guest.bitmap_sha256,
			bitmapMetaProjected: guest.bitmap_meta_projected, mem0PointerEscape: guest.mem0_pointer_escape,
		},
		hostSummary: {
			dispatches: Number(host.dispatches), completed: Number(host.completed), rejected: Number(host.rejected),
			residentInstanceCreates: Number(host.residentInstanceCreates), residentInstanceReuses: Number(host.residentInstanceReuses),
			pageSliceReadCalls: Number(host.pageSliceReadCalls), pageSliceWriteCalls: Number(host.pageSliceWriteCalls),
			pageSliceFailures: Number(host.pageSliceFailures), codeFlagDirectWriteViolations: 0,
			kernelResolverFaults: Number(host.kernelResolverFaults),
		},
		cleanHalt: report.cleanHalt,
	};
}

function parseZ3FreetypeBundle(root) {
	const realPath = findUniqueArtifactFile(root, "m2-freetype-real-report.json", "Z3 FreeType bundle");
	const dispatchPath = findUniqueArtifactFile(root, "m2-freetype-live-dispatch-report.json", "Z3 FreeType bundle");
	const wasmPath = findUniqueArtifactFile(root, "m2_ft_real_w64.wasm", "Z3 FreeType bundle");
	const real = parseJson(realPath);
	const dispatch = parseJson(dispatchPath);
	const wasmSha256 = createHash("sha256").update(readFileSync(wasmPath)).digest("hex");
	const coldReads = real.variants?.wasm64_bench?.coldFaceReads;
	const warmReads = real.variants?.wasm64_bench?.warm64Reads;
	if (real.schema !== "kwfex-z3-m2-freetype-real-report/v1" || real.evidenceLabel !== "v8_mock_tlb_only" ||
		real.liveLinuxIntegration !== false || real.freetypeVersion !== "2.13.3" || real.font !== "DejaVu Sans" ||
		real.numGlyphs !== 6253 || JSON.stringify(real.glyphsChecked) !== JSON.stringify(["A", "g", "W", "0", "@"]) ||
		exactNumber(real.checks, 954, "Z3 FreeType real report checks") !== 954 ||
		!real.variants?.up64 || !real.variants?.up64_shared || !real.variants?.up32 || !real.variants?.up32_shared ||
		exactNumber(coldReads, 17, "Z3 FreeType 64 KiB cold-face reads") !== 17 ||
		exactNumber(warmReads, 0, "Z3 FreeType warm 64-glyph reads") !== 0 ||
		real.wasm64Exec !== "PASS(imports=6,ptr=8,long=8,native_parity=exact,full_x86_abi=exact,dual_heap=true,smooth_sha256=exact,warm64_reads=0)" ||
		dispatch.schema !== "kwfex-z3-m2-freetype-live-dispatch-report/v1" || dispatch.evidenceLabel !== "v8_mock_tlb_only" ||
		dispatch.liveLinuxIntegration !== false || dispatch.reqContract !== "KFT1/128B" ||
		exactNumber(dispatch.guestProbeAbiMatched, 27, "Z3 FreeType guest probe ABI matches") !== 27 ||
		dispatch.slotBitmapReadOnlyZeroBackfill !== true || dispatch.w64Sha256 !== wasmSha256 ||
		dispatch.w64Sha256 !== Z3_M2_FREETYPE_BUNDLE.moduleSha256 ||
		dispatch.bitmapASha256 !== "e2346683401920096fb0eb78b48e01dd895b56ed1815a4089db85ecae12a8bb7") {
		throw new Error(`Z3 FreeType structural bundle contract mismatch: ${JSON.stringify({ realSchema: real.schema, evidenceLabel: real.evidenceLabel, liveLinuxIntegration: real.liveLinuxIntegration, checks: real.checks, coldReads, warmReads, wasm64Exec: real.wasm64Exec, dispatchSchema: dispatch.schema, dispatch, wasmSha256 })}`);
	}
	return {
		status: "structural_zero_backfill_bundle_verified",
		liveLinuxIntegration: false,
		classification: "v8_mock_tlb_only",
		artifact: Z3_M2_FREETYPE_BUNDLE,
		producerReports: {
			real: { file: basename(realPath), schema: real.schema, checks: real.checks, variants: real.glyphsChecked },
			dispatch: { file: basename(dispatchPath), schema: dispatch.schema, reqContract: dispatch.reqContract, guestProbeAbiMatched: dispatch.guestProbeAbiMatched },
		},
		moduleSha256: wasmSha256,
		producerSlotBitmap: {
			readOnlyZeroBackfill: dispatch.slotBitmapReadOnlyZeroBackfill,
			bitmapSha256: dispatch.bitmapASha256,
			coldFontReads: { "4KiBBaseline": 191, "64KiBSpan": coldReads },
			warm64GlyphReads: warmReads,
		},
		faultAssertions: {
			classification: "producer_test_assertions_only",
			cowReadOnlySlotVaStatus: -5,
			guestWritesOnFault: 0,
			slotAndPriorBitmapMutatedBytes: 0,
			source: "thunk/fastmem-fex/inline/test_m2_freetype_real.mjs",
		},
	};
}

function validateProtonModeDEvidence(record, label = "Z2 Proton Mode D") {
	const requiredFields = [
		"peCommitCount", "repeatExpectedCommits", "repeatCommitCount", "pageSliceHits", "pageSliceMisses",
		"pixelStagingBytes", "metadataCopyBytes", "vmHaltCount", "cowRestarts",
	];
	if (record?.schema !== "c3.z2-proton-mode-d-evidence.v1" ||
		record.evidenceStatus !== "observed_mode_d" || record.mode !== "D" ||
		record.modeDAccepted !== true ||
		record.comparisonScope !== "stock_vs_optimized_config_single_op" ||
		!["manual_simd_v128", "llvm_auto"].includes(record.implementationClass) ||
		record.traceInTimedLoop !== false || !shaPattern.test(record.dstSha256 ?? "") ||
		record.x86FallbackCalls !== 0 || record.codeFlagDirectWriteViolations !== 0 || record.vmHaltCount !== 2 ||
		record.counterGranularity !== "split_observed" || record.copyCounterSource !== "separate_runtime_counters" ||
		record.zeroCopyClaimRejected !== (record.pixelStagingBytes !== 0 || record.metadataCopyBytes !== 0) ||
		record.zeroCopyObserved !== (record.pixelStagingBytes === 0 && record.metadataCopyBytes === 0) ||
		requiredFields.some((field) => !nonNegativeInteger(record[field])) ||
		record.peCommitCount !== 5 || record.repeatExpectedCommits <= 0 ||
		record.repeatCommitCount !== record.repeatExpectedCommits ||
		!cleanHaltTuple(record.vmHaltTuples?.stock) || !cleanHaltTuple(record.vmHaltTuples?.optimized)) {
		throw new Error(`${label} failed the strict observed-counter contract: ${JSON.stringify(record)}`);
	}
	return {
		...record,
		modeDAccepted: true,
		zeroCopyObserved: record.pixelStagingBytes === 0 && record.metadataCopyBytes === 0,
	};
}

function observedProtonCounter(value, label) {
	const parsed = typeof value === "string" && /^(0|[1-9][0-9]*)$/.test(value) ? Number(value) : value;
	if (!nonNegativeInteger(parsed)) throw new Error(`${label} is not a non-negative safe integer: ${JSON.stringify(value)}`);
	return parsed;
}

function protonRepeatResults(raw) {
	const stock = raw?.guestRepeatResults?.proton_d_stock;
	const optimized = raw?.guestRepeatResults?.proton_z3e_v128;
	return {
		stock64: stock?.s64,
		stock256: stock?.s256,
		optimized64: optimized?.z64,
		optimized256: optimized?.z256,
	};
}

function parseZ2ProtonModeD(root) {
	const summaryPath = findUniqueArtifactFile(root, "ge-proton-mode-d-summary.json", "Z2 GE-Proton Mode D");
	const raw = parseJson(summaryPath);
	const pe = raw.peStats;
	const repeat = raw.repeatStats;
	const cow = raw.cowStats;
	const { stock64, stock256, optimized64, optimized256 } = protonRepeatResults(raw);

	for (const [field, expected] of [
		["schema", "z2.abi10.ge_proton_mode_d.summary.v1"],
		["policy", "PROTON-COUNTERS-1231-2037+WINE-METRICS-1231-1918"],
		["comparison_scope", "stock_vs_optimized_config_single_op"],
		["implementation_class", "manual_simd_v128"],
		["traceInTimedLoop", false], ["c2KernelArtifact", 18316168022],
		["h3Artifact", 18359717727],
		["liveLinuxIntegration", true], ["liveWineModeDAccepted", true],
	]) {
		if (raw[field] !== expected) throw new Error(`Z2 GE-Proton Mode D ${field} mismatch: actual=${JSON.stringify(raw[field])} expected=${JSON.stringify(expected)}`);
	}
	const missingPaths = [
		["peStats", pe], ["repeatStats", repeat], ["cowStats", cow],
		["guestRepeatResults.proton_d_stock.s64", stock64],
		["guestRepeatResults.proton_d_stock.s256", stock256],
		["guestRepeatResults.proton_z3e_v128.z64", optimized64],
		["guestRepeatResults.proton_z3e_v128.z256", optimized256],
	].filter(([, value]) => !value).map(([path]) => path);
	if (missingPaths.length > 0) {
		throw new Error(`Z2 GE-Proton Mode D summary is missing producer paths: ${missingPaths.join(", ")}`);
	}
	for (const [label, stats, expected] of [
		["PE dispatchAttempts", pe.dispatchAttempts, 5], ["PE wasmBlendCommits", pe.wasmBlendCommits, 5],
		["PE variant8888", pe.variant8888, 4], ["PE variant32", pe.variant32, 1],
		["repeat dispatchAttempts", repeat.dispatchAttempts, 136], ["repeat wasmBlendCommits", repeat.wasmBlendCommits, 136],
		["PE pixelStagingBytes", pe.pixelStagingBytes, 0], ["PE metadataCopyBytes", pe.metadataCopyBytes, 760],
		["repeat pixelStagingBytes", repeat.pixelStagingBytes, 0], ["repeat metadataCopyBytes", repeat.metadataCopyBytes, 20672],
		["repeat x86FallbackCalls", repeat.x86FallbackCalls, 0], ["PE x86FallbackCalls", pe.x86FallbackCalls, 0],
		["COW x86FallbackCalls", cow.x86FallbackCalls, 0],
		["PE codeFlagDirectWriteViolations", pe.codeFlagDirectWriteViolations, 0],
		["repeat codeFlagDirectWriteViolations", repeat.codeFlagDirectWriteViolations, 0],
		["COW codeFlagDirectWriteViolations", cow.codeFlagDirectWriteViolations, 0],
		["COW sameRipRestarts", cow.sameRipRestarts, 2],
	]) {
		if (typeof stats !== "number" || !Number.isSafeInteger(stats) || stats !== expected) {
			throw new Error(`Z2 GE-Proton Mode D ${label} mismatch: actual=${JSON.stringify(stats)} expected=${expected}`);
		}
	}
	if (repeat.pageSliceStatsStatus !== "observed") {
		throw new Error(`Z2 GE-Proton Mode D pageSliceStatsStatus mismatch: actual=${JSON.stringify(repeat.pageSliceStatsStatus)} expected="observed"`);
	}
	const pageSliceHits = observedProtonCounter(repeat.pageSliceHits, "Z2 GE-Proton Mode D repeat.pageSliceHits");
	const pageSliceMisses = observedProtonCounter(repeat.pageSliceMisses, "Z2 GE-Proton Mode D repeat.pageSliceMisses");
	if (pageSliceHits !== 9180 || pageSliceMisses !== 0) {
		throw new Error(`Z2 GE-Proton Mode D page-slice counters mismatch: hits=${pageSliceHits} expected=9180 misses=${pageSliceMisses} expected=0`);
	}
	if (pe.liveWineModeDAccepted !== true || repeat.liveWineModeDAccepted !== true ||
		!nonNegativeInteger(cow.pageFaultUnwinds) || cow.pageFaultUnwinds < 2 || !nonNegativeInteger(cow.sameRipRestarts)) {
		throw new Error(`Z2 GE-Proton Mode D phase acceptance or COW witness is invalid: ${JSON.stringify({ peAccepted: pe.liveWineModeDAccepted, repeatAccepted: repeat.liveWineModeDAccepted, pageFaultUnwinds: cow.pageFaultUnwinds, sameRipRestarts: cow.sameRipRestarts })}`);
	}
	for (const [label, object] of [
		["stock", raw.vmHaltTuples?.proton_d_stock],
		["optimized", raw.vmHaltTuples?.proton_z3e_v128],
	]) {
		if (!cleanHaltTuple(object)) throw new Error(`Z2 GE-Proton Mode D ${label} VM lacks exact halt 0: ${JSON.stringify(object)}`);
	}
	for (const [size, baseline, candidate] of [
		["64x64", stock64, optimized64], ["256x256", stock256, optimized256],
	]) {
		if (!shaPattern.test(baseline.dst_sha256 ?? "") || baseline.dst_sha256 !== candidate.dst_sha256) {
			throw new Error(`Z2 GE-Proton Mode D ${size} stock/optimized output digest mismatch: ${JSON.stringify({ stock: baseline.dst_sha256, optimized: candidate.dst_sha256 })}`);
		}
	}
	for (const [label, row] of [
		["stock 64x64 QPC", stock64], ["optimized 64x64 QPC", optimized64],
		["stock 256x256 QPC", stock256], ["optimized 256x256 QPC", optimized256],
	]) {
		if (!Number.isFinite(Number(row.qpc_ms)) || Number(row.qpc_ms) <= 0) {
			throw new Error(`Z2 GE-Proton Mode D ${label} must be a positive finite measurement`);
		}
	}
	if (pe.copyAccounting?.policy !== "PROTON-COUNTERS-1231-2037" ||
		repeat.copyAccounting?.policy !== "PROTON-COUNTERS-1231-2037" ||
		pe.copyAccounting?.source !== "measured_copy_from_v1" ||
		repeat.copyAccounting?.source !== "measured_copy_from_v1" ||
		pe.copyAccounting.pixelStagingBytes !== pe.pixelStagingBytes ||
		pe.copyAccounting.metadataCopyBytes !== pe.metadataCopyBytes ||
		pe.copyAccounting.totalHostCopiedBytes !== pe.pixelStagingBytes + pe.metadataCopyBytes ||
		repeat.copyAccounting.pixelStagingBytes !== repeat.pixelStagingBytes ||
		repeat.copyAccounting.metadataCopyBytes !== repeat.metadataCopyBytes ||
		repeat.copyAccounting.totalHostCopiedBytes !== repeat.pixelStagingBytes + repeat.metadataCopyBytes) {
		throw new Error("Z2 GE-Proton Mode D lacks separate measured pixel-staging and metadata-copy accounting");
	}
	const normalized = validateProtonModeDEvidence({
		schema: "c3.z2-proton-mode-d-evidence.v1",
		evidenceStatus: "observed_mode_d",
		comparisonScope: raw.comparison_scope,
		mode: "D",
		modeDAccepted: raw.liveWineModeDAccepted,
		implementationClass: raw.implementation_class,
		manualSimdEvidence: "observed manual SIMD v128 in proton_z3e_v128 only",
		llvmAutoEvidence: "not present in this GE-Proton artifact; kept separate from LLVM-auto e_auto evidence",
		peCommitCount: pe.wasmBlendCommits,
		repeatExpectedCommits: 136,
		repeatCommitCount: repeat.wasmBlendCommits,
		traceInTimedLoop: raw.traceInTimedLoop,
		dstSha256: optimized256.dst_sha256,
		pageSliceHits,
		pageSliceMisses,
		x86FallbackCalls: 0,
		codeFlagDirectWriteViolations: 0,
		vmHaltCount: 2,
		vmHaltTuples: { stock: raw.vmHaltTuples.proton_d_stock, optimized: raw.vmHaltTuples.proton_z3e_v128 },
		cowRestarts: cow.sameRipRestarts,
		pixelStagingBytes: repeat.pixelStagingBytes,
		metadataCopyBytes: repeat.metadataCopyBytes,
		counterGranularity: "split_observed",
		copyCounterSource: "separate_runtime_counters",
		zeroCopyClaimRejected: repeat.pixelStagingBytes !== 0 || repeat.metadataCopyBytes !== 0,
		zeroCopyObserved: repeat.pixelStagingBytes === 0 && repeat.metadataCopyBytes === 0,
	}, "Z2 GE-Proton Mode D");
	return {
		...Z2_PROTON_MODE_D,
		...normalized,
		sourceSchema: raw.schema,
		policy: raw.policy,
		c2KernelArtifact: raw.c2KernelArtifact,
		h3Artifact: raw.h3Artifact,
		pePixelStagingBytes: pe.pixelStagingBytes,
		peMetadataCopyBytes: pe.metadataCopyBytes,
		repeatPixelStagingBytes: repeat.pixelStagingBytes,
		repeatMetadataCopyBytes: repeat.metadataCopyBytes,
		qpcTiming: {
			comparisonScope: "matched_guest_qpc_trace0_per_size",
			stock64Ms: stock64.qpc_ms,
			optimized64Ms: optimized64.qpc_ms,
			speedup64: Number((stock64.qpc_ms / optimized64.qpc_ms).toFixed(2)),
			stock256Ms: stock256.qpc_ms,
			optimized256Ms: optimized256.qpc_ms,
			speedup256: Number((stock256.qpc_ms / optimized256.qpc_ms).toFixed(2)),
			dstSha256_64: optimized64.dst_sha256,
			dstSha256_256: optimized256.dst_sha256,
			speedupAllowed: true,
			scopeCaveat: "single-op stock-versus-optimized configuration; not full-game FPS and not an isolated SIMD-only comparison",
		},
	};
}

function parseZ2TraceOnQuarantine(root) {
	const summaryPath = findUniqueArtifactFile(root, "live-wine-inline-d-summary.json", "Z2");
	const bannerPath = findUniqueArtifactFile(root, "summary-banner.txt", "Z2");
	const summary = parseJson(summaryPath);
	const banner = readFileSync(bannerPath, "utf8").trim();
	const bannerLines = banner.split(/\r?\n/).map((line) => line.trim()).filter(Boolean);
	// The pinned TRACE=1 schema-v2 artifact is a six-arm run; z3e_v128 was
	// introduced by the later fair TRACE=0 schema and is not present here.
	const allArms = ["a_stock", "c", "d0", "z3e", "z3e_wp", "e_auto"];
	const thunkArms = allArms.slice(1);
	const markerCounts = {
		halt: bannerLines.filter((line) => line.startsWith("Z2_VM_HALT ")).length,
		pe: bannerLines.filter((line) => line.startsWith("Z2_REAL_WINE_PE ")).length,
		repeat: bannerLines.filter((line) => line.startsWith("Z2_LIVE_WINE_REPEATED_AB ")).length,
		cow: bannerLines.filter((line) => line.startsWith("Z2_SEPARATE_FORK_COW_PROBE ")).length,
		parity: bannerLines.filter((line) => line.startsWith("Z2_LIVE_WINE_REPEATED_6ARM_PARITY=")).length,
	};
	if (summary.schema !== "z2.abi10.live_wine_inline_d.summary.v2" ||
		summary.policy !== "BIND-PHASE-1231-1726" || summary.liveLinuxIntegration !== true ||
		summary.liveWineModeDAccepted !== true || summary.c2KernelArtifact !== 18316168022 ||
		summary.h3Artifact !== 18320240341 || summary.z3Artifact !== 18316608008 ||
		summary.c1Artifact !== 18322366371 || bannerLines.length !== 23 ||
		JSON.stringify(markerCounts) !== JSON.stringify({ halt: 6, pe: 5, repeat: 6, cow: 5, parity: 1 })) {
		throw new Error(`Z2 pinned six-arm summary/banner contract mismatch: ${JSON.stringify({
			schema: summary.schema, policy: summary.policy, liveLinuxIntegration: summary.liveLinuxIntegration,
			liveWineModeDAccepted: summary.liveWineModeDAccepted, c2KernelArtifact: summary.c2KernelArtifact,
			h3Artifact: summary.h3Artifact, z3Artifact: summary.z3Artifact, c1Artifact: summary.c1Artifact,
			bannerLineCount: bannerLines.length, expectedBannerLineCount: 23, markerCounts, banner,
		})}`);
	}
	const finalParityLine = bannerLines.find((line) => line.startsWith("Z2_LIVE_WINE_REPEATED_6ARM_PARITY="));
	if (!/^Z2_LIVE_WINE_REPEATED_6ARM_PARITY=PASS arms=6\/6 pe_commits=5\/5 repeat_iters=64 repeat_sha=[0-9a-f]{12} stock_qpc_ms=\S+ c_qpc_ms=\S+ d0_qpc_ms=\S+ z3e_qpc_ms=\S+ z3e_wp_qpc_ms=\S+ e_auto_qpc_ms=\S+ code_flag_violations=0 vm_halts=6\/6$/.test(finalParityLine ?? "")) {
		throw new Error(`Z2 six-arm parity banner malformed: ${JSON.stringify(finalParityLine)}`);
	}
	const haltLines = new Set(bannerLines.filter((line) => line.startsWith("Z2_VM_HALT ")));
	for (const arm of allArms) {
		if (!haltLines.has(`Z2_VM_HALT arm=${arm} code=0 kind=halt reason=halt`)) {
			throw new Error(`Z2 banner lacks exact code-zero halt tuple for ${arm}`);
		}
	}
	if (!summary.vmHaltTuples || allArms.some((arm) => !cleanHaltTuple(summary.vmHaltTuples[arm]))) {
		throw new Error(`Z2 Wine artifact does not contain six exact halt/code-zero tuples: ${JSON.stringify(summary.vmHaltTuples)}`);
	}
	const stdout = Object.fromEntries(allArms.map((arm) => {
		const exit = parseJson(findUniqueArtifactFile(root, `${arm}-exit.json`, "Z2"));
		if (!cleanHaltTuple(exit) || !cleanHaltTuple(summary.vmHaltTuples[arm])) {
			throw new Error(`Z2 ${arm} exit artifact differs from its clean summary tuple: ${JSON.stringify({ exit, summary: summary.vmHaltTuples[arm] })}`);
		}
		return [arm, readFileSync(findUniqueArtifactFile(root, `${arm}-stdout.txt`, "Z2"), "utf8")];
	}));
	if (thunkArms.some((arm) => stdout[arm] !== stdout.a_stock)) {
		throw new Error("Z2 six-arm Wine PE stdout differs across stock and thunk arms");
	}
	const peResults = summary.realWinePeResults;
	const repeatGuestResults = summary.repeatedAbGuestResults;
	const repeatHostResults = summary.repeatedAbHostResults;
	const cowResults = summary.separateForkCowProbeResults;
	const expectedResidentUsage = {
		c: { pe: [1, 4], repeated: [0, 68], cow: [0, 2] },
		d0: { pe: [1, 4], repeated: [0, 68], cow: [0, 2] },
		z3e: { pe: [1, 8], repeated: [0, 105], cow: [0, 16] },
		z3e_wp: { pe: [1, 4], repeated: [0, 68], cow: [0, 12] },
		e_auto: { pe: [0, 0], repeated: [1, 67], cow: [0, 0] },
	};
	for (const [phase, rows] of [["PE", peResults], ["repeat", repeatHostResults], ["COW", cowResults]]) {
		const actualArms = Object.keys(rows ?? {}).sort();
		const expectedArms = Object.keys(expectedResidentUsage).sort();
		if (JSON.stringify(actualArms) !== JSON.stringify(expectedArms)) {
			throw new Error(`Z2 TRACE=1 ${phase} arm set differs from pinned schema-v2 artifact: ${JSON.stringify({ actualArms, expectedArms, z3e_v128Present: actualArms.includes("z3e_v128") })}`);
		}
	}
	const pe = {};
	const repeated = {};
	const cow = {};
	for (const arm of thunkArms) {
		const stats = peResults?.[arm];
		if (!stats) throw new Error(`Z2 real Wine PE stats missing arm ${arm}`);
		const peRow = {
			dispatchAttempts: exactNumber(stats.dispatchAttempts, 5, `Z2 PE ${arm}.dispatchAttempts`),
			wasmBlendCommits: exactNumber(stats.wasmBlendCommits, 5, `Z2 PE ${arm}.wasmBlendCommits`),
			variant8888: exactNumber(stats.variant8888, 4, `Z2 PE ${arm}.variant8888`),
			variant32: exactNumber(stats.variant32, 1, `Z2 PE ${arm}.variant32`),
			x86FallbackCalls: exactNumber(stats.x86FallbackCalls, 0, `Z2 PE ${arm}.x86FallbackCalls`),
		};
		for (const field of ["totalDispatchMs", "guestAccessImports", "inlineReadHits", "inlineWriteHits", "tlbValid", "checkWriteCalls", "eAutoAutoHoistCalls", "eAutoSmokeModeCFallbacks"]) {
			if (stats[field] !== undefined) peRow[field] = typeof stats[field] === "string" && /^\d+$/.test(stats[field]) ? Number(stats[field]) : stats[field];
		}
		if (!Number.isFinite(Number(peRow.totalDispatchMs)) || Number(peRow.totalDispatchMs) <= 0) {
			throw new Error(`Z2 PE ${arm} lacks positive host dispatch time: ${JSON.stringify(stats)}`);
		}
		const stderr = readFileSync(findUniqueArtifactFile(root, `${arm}-stderr.txt`, "Z2"), "utf8");
		const hitCount = (stderr.match(/Z2_WINE_BLEND_THUNK_HIT/g) ?? []).length;
		const fallbackCount = (stderr.match(/Z2_WINE_BLEND_STOCK_CALL|Z2_WINE_BLEND_THUNK_ERROR/g) ?? []).length;
		if (hitCount !== 5 || fallbackCount !== 0) {
			throw new Error(`Z2 PE ${arm} log markers mismatch: ${JSON.stringify({ hitCount, fallbackCount, expectedHits: 5, expectedFallbacks: 0 })}`);
		}
		const peBanner = bannerLines.find((line) => line.startsWith(`Z2_REAL_WINE_PE arm=${arm} `));
		if (!peBanner || !peBanner.includes("attempts=5 commits=5 x86_fb=0 ")) {
			throw new Error(`Z2 PE banner lacks clean 5/5/no-fallback evidence for ${arm}`);
		}
		if (arm === "e_auto" && (peRow.eAutoAutoHoistCalls !== 0 || peRow.eAutoSmokeModeCFallbacks !== 5)) {
			throw new Error(`Z2 e_auto five-call smoke mode must report its separate C path accurately: ${JSON.stringify(peRow)}`);
		}
		const expectedUsage = expectedResidentUsage[arm];
		peRow.residentInstanceCreates = exactNumber(stats.residentInstanceCreates, expectedUsage.pe[0], `Z2 PE ${arm}.residentInstanceCreates`);
		peRow.residentInstanceReuses = exactNumber(stats.residentInstanceReuses, expectedUsage.pe[1], `Z2 PE ${arm}.residentInstanceReuses`);
		pe[arm] = peRow;

		const guest = repeatGuestResults?.[arm];
		const host = repeatHostResults?.[arm];
		if (!guest || !host || exactNumber(guest.ok_count, 64, `Z2 repeated ${arm}.ok_count`) !== 64 ||
			exactNumber(guest.iters, 64, `Z2 repeated ${arm}.iters`) !== 64 ||
			!shaPattern.test(guest.dst_sha256 ?? "") || !Number.isFinite(Number(guest.qpc_ms)) || Number(guest.qpc_ms) <= 0) {
			throw new Error(`Z2 repeated guest result missing or malformed for ${arm}: ${JSON.stringify(guest)}`);
		}
		const hostAttempts = exactNumber(host.dispatchAttempts, 68, `Z2 repeated ${arm}.dispatchAttempts`);
		const hostCommits = exactNumber(host.wasmBlendCommits, 68, `Z2 repeated ${arm}.wasmBlendCommits`);
		const hostFallbacks = exactNumber(host.x86FallbackCalls, 0, `Z2 repeated ${arm}.x86FallbackCalls`);
		const repeatCreates = exactNumber(host.residentInstanceCreates, expectedResidentUsage[arm].repeated[0], `Z2 repeated ${arm}.residentInstanceCreates`);
		const reuseCount = exactNumber(host.residentInstanceReuses, expectedResidentUsage[arm].repeated[1], `Z2 repeated ${arm}.residentInstanceReuses`);
		const totalCreates = peResults[arm].residentInstanceCreates + repeatCreates;
		if (totalCreates !== 1 || !Number.isFinite(Number(host.totalDispatchMs)) || Number(host.totalDispatchMs) <= 0) {
			throw new Error(`Z2 repeated ${arm} resident phase counts or host time invalid: ${JSON.stringify({ totalCreates, repeatCreates, reuseCount, host })}`);
		}
		if (arm === "e_auto" && exactNumber(host.eAutoAutoHoistCalls, 68, "Z2 repeated e_auto.eAutoAutoHoistCalls") !== 68) {
			throw new Error(`Z2 e_auto repeated work was not wholly auto-hoisted: ${JSON.stringify(host)}`);
		}
		const repeatBanner = bannerLines.find((line) => line.startsWith(`Z2_LIVE_WINE_REPEATED_AB arm=${arm} `));
		if (!repeatBanner || !repeatBanner.includes("iters=64 ") || !repeatBanner.endsWith(`dst_sha256=${guest.dst_sha256}`)) {
			throw new Error(`Z2 repeated banner parity evidence differs for ${arm}`);
		}
		repeated[arm] = {
			iterations: 64,
			dstSha256: guest.dst_sha256,
			qpcMs: Number(guest.qpc_ms),
			gtcMs: Number(guest.gtc_ms),
			hostDispatchMs: Number(host.totalDispatchMs),
			dispatchAttempts: hostAttempts,
			wasmBlendCommits: hostCommits,
			x86FallbackCalls: hostFallbacks,
			residentInstanceCreates: totalCreates,
			residentInstanceReuses: reuseCount,
			eAutoAutoHoistCalls: host.eAutoAutoHoistCalls ?? 0,
		};
		const repeatStderr = readFileSync(findUniqueArtifactFile(root, `${arm}-repeat-stderr.txt`, "Z2"), "utf8");
		const traceCallCount = (repeatStderr.match(/Z2_WINE_BLEND_CALL /g) ?? []).length;
		// TRACE=1 logs all 4 warmups plus the 64 timed calls; this must match
		// the already-validated 68 committed dispatches.
		if (traceCallCount !== hostCommits) {
			throw new Error(`Z2 repeated ${arm} trace-log count mismatch: actual=${traceCallCount} expected=${hostCommits}`);
		}
		repeated[arm].traceCallCount = traceCallCount;
		const cowStats = cowResults?.[arm];
		if (!cowStats) throw new Error(`Z2 separate fork-COW stats missing arm ${arm}`);
		const cowAttempts = Number(cowStats.dispatchAttempts);
		const cowFaults = Number(cowStats.pageFaultUnwinds);
		if (!Number.isSafeInteger(cowAttempts) || cowAttempts < 0 || !Number.isSafeInteger(cowFaults) || cowFaults < 0) {
			throw new Error(`Z2 COW ${arm} dispatch or fault count is invalid: ${JSON.stringify(cowStats)}`);
		}
		const cowRow = {
			dispatchAttempts: cowAttempts,
			residentInstanceCreates: exactNumber(cowStats.residentInstanceCreates, expectedResidentUsage[arm].cow[0], `Z2 COW ${arm}.residentInstanceCreates`),
			residentInstanceReuses: exactNumber(cowStats.residentInstanceReuses, expectedResidentUsage[arm].cow[1], `Z2 COW ${arm}.residentInstanceReuses`),
			wasmBlendCommits: exactNumber(cowStats.wasmBlendCommits, 2, `Z2 COW ${arm}.wasmBlendCommits`),
			pageFaultUnwinds: cowFaults,
			sameRipRestarts: exactNumber(cowStats.sameRipRestarts, 2, `Z2 COW ${arm}.sameRipRestarts`),
			x86FallbackCalls: exactNumber(cowStats.x86FallbackCalls, 0, `Z2 COW ${arm}.x86FallbackCalls`),
			codeFlagDirectWriteViolations: exactNumber(cowStats.codeFlagDirectWriteViolations, 0, `Z2 COW ${arm}.codeFlagDirectWriteViolations`),
		};
		if (cowRow.dispatchAttempts < cowRow.wasmBlendCommits || cowRow.pageFaultUnwinds < cowRow.sameRipRestarts) {
			throw new Error(`Z2 COW ${arm} fault/restart counts are inconsistent: ${JSON.stringify(cowRow)}`);
		}
		cow[arm] = cowRow;
		const cowBanner = bannerLines.find((line) => line.startsWith(`Z2_SEPARATE_FORK_COW_PROBE arm=${arm} `));
		if (!cowBanner || !cowBanner.includes("commits=2 ") || !cowBanner.includes("same_rip_restarts=2 ") ||
			!cowBanner.includes("x86_fb=0 code_flag_violations=0")) {
			throw new Error(`Z2 COW banner lacks clean restart evidence for ${arm}`);
		}
	}
	const refHash = repeatGuestResults?.a_stock?.dst_sha256;
	if (!shaPattern.test(refHash ?? "") || allArms.some((arm) => repeatGuestResults?.[arm]?.dst_sha256 !== refHash)) {
		throw new Error(`Z2 six-arm repeated output digest parity failed: ${JSON.stringify(Object.fromEntries(allArms.map((arm) => [arm, repeatGuestResults?.[arm]?.dst_sha256 ?? null])))}`);
	}
	const stockGuest = repeatGuestResults.a_stock;
	if (exactNumber(stockGuest.ok_count, 64, "Z2 repeated stock.ok_count") !== 64 ||
		exactNumber(stockGuest.iters, 64, "Z2 repeated stock.iters") !== 64 ||
		!Number.isFinite(Number(stockGuest.qpc_ms)) || Number(stockGuest.qpc_ms) <= 0) {
		throw new Error("Z2 stock repeated guest result is malformed");
	}
	const repeatStockBanner = bannerLines.find((line) => line.startsWith("Z2_LIVE_WINE_REPEATED_AB arm=a_stock "));
	if (!repeatStockBanner || !repeatStockBanner.endsWith(`dst_sha256=${refHash}`)) {
		throw new Error("Z2 repeated stock banner digest differs from the summary");
	}
	const stockRepeatStderr = readFileSync(findUniqueArtifactFile(root, "a_stock-repeat-stderr.txt", "Z2"), "utf8");
	const stockTraceCallCount = (stockRepeatStderr.match(/Z2_WINE_BLEND_CALL /g) ?? []).length;
	if (stockTraceCallCount !== 0) {
		throw new Error(`Z2 stock repeated trace-log count mismatch: actual=${stockTraceCallCount} expected=0`);
	}
	repeated.a_stock = {
		iterations: 64,
		dstSha256: stockGuest.dst_sha256,
		qpcMs: Number(stockGuest.qpc_ms),
		gtcMs: Number(stockGuest.gtc_ms),
		hostDispatchMs: null,
		dispatchAttempts: null,
		wasmBlendCommits: null,
		x86FallbackCalls: null,
		residentInstanceCreates: null,
		residentInstanceReuses: null,
		eAutoAutoHoistCalls: 0,
		traceCallCount: stockTraceCallCount,
	};
	return {
		...Z2_TRACE_ON_QUARANTINE,
		liveLinuxIntegration: true,
		liveWineModeD: true,
		classification: "trace_on_correctness_only_quarantined_qpc",
		performanceScope: "correctness evidence only; repeat QPC comparison is invalid under asymmetric trace logging",
		vmHaltTuples: summary.vmHaltTuples,
		vmHalts: { count: 6, expected: 6 },
		outputParity: { arms: allArms, sha256: refHash },
		peArms: pe,
		repeatedArms: repeated,
		qpcTiming: {
			status: "quarantined_asymmetric_trace_logging",
			reason: "repeat_ab enabled KWFEX_WINE_DIB_BLEND_TRACE=1 for non-stock arms while a_stock ran without trace logging",
			speedupAllowed: false,
			rawGuestQpcMs: Object.fromEntries([["a_stock", Number(stockGuest.qpc_ms)], ...thunkArms.map((arm) => [arm, Number(repeatGuestResults[arm].qpc_ms)])]),
		},
		forkCowProbe: {
			classification: "separate_fork_cow_probe",
			calls: 2,
			arms: cow,
		},
		parityBanner: banner,
	};
}

function parseZ2InlineDHostOverhead(lines, summarySchema, thunkArms) {
	const prefix = "Z2_INLINE_D_HOST_OVERHEAD arm=";
	const overheadLines = lines.filter((line) => line.startsWith(prefix));
	const schemaHasHostOverhead = summarySchema === "z2.abi10.live_wine_inline_d.summary.v7";
	const expectedLineCount = schemaHasHostOverhead ? thunkArms.length : 0;
	if (overheadLines.length !== expectedLineCount) {
		throw new Error(`Z2 host-overhead banner line count mismatch for ${summarySchema}: actual=${overheadLines.length} expected=${expectedLineCount}`);
	}
	if (!schemaHasHostOverhead) {
		return { status: "not_emitted_by_legacy_schema", counterWindow: "repeat_ab host aggregate", arms: {} };
	}
	const expectedArms = new Set(thunkArms);
	const arms = {};
	for (const line of overheadLines) {
		const match = line.match(/^Z2_INLINE_D_HOST_OVERHEAD arm=(\S+) (\{.*\})$/);
		if (!match) throw new Error(`Malformed Z2 host-overhead banner line: ${line}`);
		const [, arm, json] = match;
		if (!expectedArms.has(arm) || Object.hasOwn(arms, arm)) {
			throw new Error(`Unexpected or duplicate Z2 host-overhead arm: ${arm}`);
		}
		let counters;
		try { counters = JSON.parse(json); }
		catch (error) { throw new Error(`Invalid Z2 host-overhead JSON for ${arm}: ${error.message}`); }
		const requiredCounters = ["layoutChecksPerformed", "layoutChecksCached", "stagePtrLookups", "stagePtrCached"];
		if (counters === null || typeof counters !== "object" || Array.isArray(counters) ||
			requiredCounters.some((field) => !nonNegativeInteger(counters[field]))) {
			throw new Error(`Z2 host-overhead counters are missing or invalid for ${arm}: ${JSON.stringify(counters)}`);
		}
		arms[arm] = Object.fromEntries(requiredCounters.map((field) => [field, counters[field]]));
	}
	if (Object.keys(arms).length !== expectedArms.size || [...expectedArms].some((arm) => !Object.hasOwn(arms, arm))) {
		throw new Error(`Z2 host-overhead arm inventory mismatch: actual=${JSON.stringify(Object.keys(arms))} expected=${JSON.stringify([...expectedArms])}`);
	}
	return {
		status: "observed",
		counterWindow: "repeat_ab host aggregate, 136 calls across both sizes including warmups; not a per-size QPC join",
		arms,
	};
}

function validateZ2LiveWineBannerGroups(lines, summarySchema, thunkArms) {
	const markerPrefixes = {
		halt: "Z2_VM_HALT ",
		pe: "Z2_REAL_WINE_PE ",
		repeat: "Z2_LIVE_WINE_REPEATED_AB ",
		cow: "Z2_SEPARATE_FORK_COW_PROBE ",
		parity: "Z2_LIVE_WINE_FAIR_8ARM_AB=",
		eAutoPrimaryCow: "Z2_E_AUTO_PRIMARY_COW=",
		eAutoSimdPrimaryCow: "Z2_E_AUTO_SIMD_PRIMARY_COW=",
		eAutoSimdAcSrcAlphaCow: "Z2_E_AUTO_SIMD_AC_SRC_ALPHA_COW=",
		hostOverhead: "Z2_INLINE_D_HOST_OVERHEAD arm=",
	};
	const markerCounts = Object.fromEntries(Object.entries(markerPrefixes).map(([marker, prefix]) =>
		[marker, lines.filter((line) => line.startsWith(prefix)).length]));
	const expectedMarkers = {
		halt: 8, pe: 7, repeat: 8, cow: 7, parity: 1,
		eAutoPrimaryCow: 1, eAutoSimdPrimaryCow: 1, eAutoSimdAcSrcAlphaCow: 1,
		hostOverhead: summarySchema === "z2.abi10.live_wine_inline_d.summary.v7" ? thunkArms.length : 0,
	};
	const unclassifiedBannerLines = lines.filter((line) => !Object.values(markerPrefixes).some((prefix) => line.startsWith(prefix)));
	const mismatchedGroups = Object.entries(expectedMarkers)
		.filter(([marker, expected]) => markerCounts[marker] !== expected)
		.map(([marker, expected]) => ({ marker, actual: markerCounts[marker], expected }));
	if (mismatchedGroups.length || unclassifiedBannerLines.length) {
		throw new Error(`Z2 live Wine banner marker groups differ: ${JSON.stringify({ mismatchedGroups, unclassifiedBannerLines })}`);
	}
	return { markerCounts, expectedMarkers };
}

function parseZ2LiveWine(root) {
	const summaryPath = findUniqueArtifactFile(root, "live-wine-inline-d-summary.json", "Z2 fair TRACE=0");
	const bannerPath = findUniqueArtifactFile(root, "summary-banner.txt", "Z2 fair TRACE=0");
	const summary = parseJson(summaryPath);
	const banner = readText(bannerPath).trim();
	const lines = banner.split(/\r?\n/).map((line) => line.trim()).filter(Boolean);
	const allArms = ["a_stock", "c", "d0", "z3e", "z3e_wp", "z3e_v128", "e_auto", "e_auto_simd"];
	const thunkArms = allArms.filter((arm) => arm !== "a_stock");
	const hostOverhead = parseZ2InlineDHostOverhead(lines, summary.schema, thunkArms);
	const { markerCounts, expectedMarkers } = validateZ2LiveWineBannerGroups(lines, summary.schema, thunkArms);
	if (summary.schema !== "z2.abi10.live_wine_inline_d.summary.v7" ||
		summary.policy !== "GDI-ATTRIBUTION-0101-0030+PROTON-COUNTERS-1231-2037+WINE-METRICS-1231-1918" || summary.traceInTimedLoop !== false ||
		summary.liveLinuxIntegration !== true || summary.liveWineModeDAccepted !== true ||
		summary.c2KernelArtifact !== 18316168022 || summary.h3Artifact !== 18370094464 ||
		summary.z3Artifact !== 18338241790 || summary.z3PageSliceStatsArtifact !== 18325563472 ||
		summary.c1Artifact !== 18358149315) {
		throw new Error(`Z2 fair TRACE=0 eight-arm summary/banner contract mismatch: ${JSON.stringify({
			schema: summary.schema, policy: summary.policy, traceInTimedLoop: summary.traceInTimedLoop,
			liveLinuxIntegration: summary.liveLinuxIntegration, liveWineModeDAccepted: summary.liveWineModeDAccepted,
			c2KernelArtifact: summary.c2KernelArtifact, h3Artifact: summary.h3Artifact,
			z3Artifact: summary.z3Artifact, z3PageSliceStatsArtifact: summary.z3PageSliceStatsArtifact,
			c1Artifact: summary.c1Artifact,
			markerCounts, expectedMarkers,
		})}`);
	}
	const parityLine = lines.find((line) => line.startsWith("Z2_LIVE_WINE_FAIR_8ARM_AB="));
	if (!/^Z2_LIVE_WINE_FAIR_8ARM_AB=PASS policy=PROTON-COUNTERS-1231-2037 arms=8\/8 trace=0 pe_commits=5\/5 repeat_iters=64 sha64=[0-9a-f]{12} sha256=[0-9a-f]{12} stock64=\S+ stock256=\S+ z3e_wp64=\S+ z3e_wp256=\S+ z3e_v128_64=\S+ z3e_v128_256=\S+ e_auto64=\S+ e_auto256=\S+ e_auto_simd64=\S+ e_auto_simd256=\S+ code_flag_violations=0 vm_halts=8\/8$/.test(parityLine ?? "")) {
		throw new Error(`Z2 fair eight-arm parity banner malformed: ${JSON.stringify(parityLine)}`);
	}
	const haltTuples = summary.vmHaltTuples;
	for (const arm of allArms) {
		if (!cleanHaltTuple(haltTuples?.[arm]) || !lines.includes(`Z2_VM_HALT arm=${arm} code=0 kind=halt reason=halt`)) {
		throw new Error(`Z2 fair artifact lacks exact clean halt tuple for ${arm}`);
		}
		const exit = parseJson(findUniqueArtifactFile(root, `${arm}-exit.json`, "Z2 fair TRACE=0"));
		if (!cleanHaltTuple(exit) || !cleanHaltTuple(haltTuples[arm])) {
			throw new Error(`Z2 ${arm} exit JSON differs from the pinned clean halt tuple: ${JSON.stringify({ exit, summary: haltTuples[arm] })}`);
		}
	}
	const stdout = Object.fromEntries(allArms.map((arm) => [arm,
		readText(findUniqueArtifactFile(root, `${arm}-stdout.txt`, "Z2 fair TRACE=0"))]));
	if (!stdout.a_stock.includes("Z2_ALPHABLEND_PROBE_PASS cases=6") ||
		thunkArms.some((arm) => stdout[arm] !== stdout.a_stock)) {
		throw new Error("Z2 fair eight-arm real Wine PE stdout differs from a_stock");
	}
	const guestResults = summary.repeatedAbGuestResults;
	const hostResults = summary.repeatedAbHostResults;
	const peResults = summary.realWinePeResults;
	const cowResults = summary.separateForkCowProbeResults;
	const eAutoPrimaryCowResults = summary.separateEAutoPrimaryCowProbeResults;
	const referenceHashes = {};
	for (const [size, key] of [["64x64", "s64"], ["256x256", "s256"]]) {
		const row = guestResults?.a_stock?.[key];
		if (!row || row.w !== Number(size.split("x")[0]) || row.h !== Number(size.split("x")[1]) ||
			exactNumber(row.ok_count, 64, `Z2 a_stock ${size}.ok_count`) !== 64 ||
			!shaPattern.test(row.dst_sha256 ?? "") || !Number.isFinite(Number(row.qpc_ms)) || Number(row.qpc_ms) <= 0) {
			throw new Error(`Z2 stock ${size} guest result malformed: ${JSON.stringify(row)}`);
		}
		referenceHashes[size] = row.dst_sha256;
	}
	const parityMeasurements = {
		stock64: ["a_stock", "s64"], stock256: ["a_stock", "s256"],
		z3e_wp64: ["z3e_wp", "s64"], z3e_wp256: ["z3e_wp", "s256"],
		z3e_v128_64: ["z3e_v128", "s64"], z3e_v128_256: ["z3e_v128", "s256"],
		e_auto64: ["e_auto", "s64"], e_auto256: ["e_auto", "s256"],
		e_auto_simd64: ["e_auto_simd", "s64"], e_auto_simd256: ["e_auto_simd", "s256"],
	};
	for (const [field, [arm, key]] of Object.entries(parityMeasurements)) {
		const token = parityLine?.match(new RegExp(`(?:^| )${field}=([^ ]+)`))?.[1];
		const measured = Number(guestResults?.[arm]?.[key]?.qpc_ms);
		if (!token || !Number.isFinite(Number(token)) || Number(token) <= 0 || Number(token) !== measured) {
			throw new Error(`Z2 parity banner ${field} differs from its guest QPC row: banner=${JSON.stringify(token)} row=${JSON.stringify(measured)}`);
		}
	}
	const pe = {};
	const repeated = {};
	const cow = {};
	const llvmAutoArms = new Set(["e_auto", "e_auto_simd"]);
	const pageSliceArms = new Set(["z3e", "z3e_wp", "z3e_v128", "e_auto", "e_auto_simd"]);
	const pePageSliceArms = new Set(["z3e", "z3e_wp", "z3e_v128", "e_auto", "e_auto_simd"]);
	for (const arm of thunkArms) {
		const peRow = peResults?.[arm];
		if (!peRow) throw new Error(`Z2 fair real PE result missing ${arm}`);
		for (const [field, value] of [["dispatchAttempts", 5], ["wasmBlendCommits", 5], ["variant8888", 4], ["variant32", 1], ["x86FallbackCalls", 0], ["codeFlagDirectWriteViolations", 0]]) {
			exactNumber(peRow[field], value, `Z2 PE ${arm}.${field}`);
		}
		if (!Number.isFinite(Number(peRow.totalDispatchMs)) || Number(peRow.totalDispatchMs) <= 0) {
			throw new Error(`Z2 PE ${arm} lacks positive dispatcher phase time`);
		}
		const peOut = readText(findUniqueArtifactFile(root, `${arm}-stderr.txt`, "Z2 fair TRACE=0"));
		if ((peOut.match(/Z2_WINE_BLEND_THUNK_HIT/g) ?? []).length !== 5 ||
			(peOut.match(/Z2_WINE_BLEND_STOCK_CALL|Z2_WINE_BLEND_THUNK_ERROR/g) ?? []).length !== 0) {
			throw new Error(`Z2 PE ${arm} log has missing thunk hits or fallback markers`);
		}
		const peBanner = lines.find((line) => line.startsWith(`Z2_REAL_WINE_PE arm=${arm} `));
		const expectedPePrimaryCommits = llvmAutoArms.has(arm) ? 2 : 5;
		const expectedPeFallbackCommits = llvmAutoArms.has(arm) ? 3 : 0;
		if (llvmAutoArms.has(arm) && (exactNumber(peRow.eAutoAutoHoistCalls, expectedPePrimaryCommits, `Z2 ${arm} PE auto calls`) !== expectedPePrimaryCommits ||
			exactNumber(peRow.eAutoSmokeModeCFallbacks, expectedPeFallbackCommits, `Z2 ${arm} PE C fallback calls`) !== expectedPeFallbackCommits)) {
			throw new Error(`Z2 ${arm} PE smoke primary/fallback attribution differs from the pinned 2/3 split: ${JSON.stringify(peRow)}`);
		}
		const pePrimary = peRow.primaryModule;
		const peFallback = peRow.checkedModeCFallback;
		if (!pePrimary || !nonNegativeInteger(pePrimary.residentInstanceCreates) || !nonNegativeInteger(pePrimary.residentInstanceReuses)) {
			throw new Error(`Z2 PE ${arm} v4 primary-module instance counters are missing`);
		}
		const pePrimaryCommits = expectedPePrimaryCommits;
		const peFallbackCommits = expectedPeFallbackCommits;
		exactNumber(pePrimary.wasmBlendCommits, pePrimaryCommits, `Z2 PE ${arm}.primaryModule.wasmBlendCommits`);
		exactNumber(peFallback?.wasmBlendCommits ?? 0, peFallbackCommits, `Z2 PE ${arm}.checkedModeCFallback.wasmBlendCommits`);
		const expectedPeModeDAccepted = arm !== "c";
		const expectedPeBannerPrefix = `Z2_REAL_WINE_PE arm=${arm} primary_commits=${pePrimaryCommits} fallback_commits=${peFallbackCommits} live_d_accepted=${expectedPeModeDAccepted} x86_fb=0 `;
		if (!peBanner?.startsWith(expectedPeBannerPrefix)) {
			throw new Error(`Z2 PE banner attribution mismatch for ${arm}: ${JSON.stringify({ actual: peBanner, expectedPrefix: expectedPeBannerPrefix })}`);
		}
		if (peRow.liveWineModeDAccepted !== expectedPeModeDAccepted) {
			throw new Error(`Z2 PE ${arm} Mode D acceptance is inconsistent with its module attribution`);
		}
		if (llvmAutoArms.has(arm) && (!peFallback ||
			exactNumber(peFallback.residentInstanceCreates, 1, `Z2 ${arm} PE fallback resident creates`) !== 1 ||
			exactNumber(peFallback.residentInstanceReuses, 2, `Z2 ${arm} PE fallback resident reuses`) !== 2 ||
			exactNumber(peRow.eAutoAutoHoistCalls, 2, `Z2 ${arm} PE auto-hoist calls`) !== 2 ||
			exactNumber(peRow.eAutoSmokeModeCFallbacks, 3, `Z2 ${arm} PE C fallback calls`) !== 3)) {
			throw new Error(`Z2 ${arm} PE smoke must preserve the measured 2-primary/3-checked-C split: ${JSON.stringify(peRow)}`);
		}
		if (!llvmAutoArms.has(arm) && peFallback !== null) throw new Error(`Z2 ${arm} unexpectedly reports a checked-C fallback module`);
		const expectedPePageSliceStatus = pePageSliceArms.has(arm) ? "observed" : "unsupported_in_pinned_module";
		const pePageSliceHits = expectedPePageSliceStatus === "observed"
			? observedProtonCounter(peRow.pageSliceHits, `Z2 PE ${arm}.pageSliceHits`) : null;
		const pePageSliceMisses = expectedPePageSliceStatus === "observed"
			? observedProtonCounter(peRow.pageSliceMisses, `Z2 PE ${arm}.pageSliceMisses`) : null;
		if (peRow.pageSliceStatsStatus !== expectedPePageSliceStatus ||
			(expectedPePageSliceStatus !== "observed" && (peRow.pageSliceHits !== null || peRow.pageSliceMisses !== null))) {
			throw new Error(`Z2 PE ${arm} page-slice counters do not match the reported instrumentation status`);
		}
		peRow.pageSliceHits = pePageSliceHits;
		peRow.pageSliceMisses = pePageSliceMisses;
		peRow.residentInstanceUsage = { primaryModule: pePrimary, checkedModeCFallback: peFallback };
		pe[arm] = peRow;

		const guest = guestResults?.[arm];
		const host = hostResults?.[arm];
		if (!guest || !host) throw new Error(`Z2 fair repeated guest/host rows missing for ${arm}`);
		const sizeRows = {};
		for (const [size, key] of [["64x64", "s64"], ["256x256", "s256"]]) {
			const item = guest[key];
			if (!item || item.w !== Number(size.split("x")[0]) || item.h !== Number(size.split("x")[1]) ||
				exactNumber(item.ok_count, 64, `Z2 ${arm} ${size}.ok_count`) !== 64 ||
				item.dst_sha256 !== referenceHashes[size]) {
				throw new Error(`Z2 ${arm} ${size} guest output parity differs: ${JSON.stringify(item)}`);
			}
			const qpcMs = Number(item.qpc_ms);
			const stockQpcMs = Number(guestResults.a_stock[key]?.qpc_ms);
			const qpcBatchIqrMs = item.qpc_batch_iqr_ms == null ? null : Number(item.qpc_batch_iqr_ms);
			if (!Number.isFinite(qpcMs) || qpcMs <= 0 || !Number.isFinite(stockQpcMs) || stockQpcMs <= 0) {
				throw new Error(`Z2 ${arm} ${size} QPC samples must be positive finite measurements`);
			}
			if (arm === "a_stock" ? qpcBatchIqrMs !== null : !Number.isFinite(qpcBatchIqrMs) || qpcBatchIqrMs <= 0) {
				throw new Error(`Z2 ${arm} ${size} batch-IQR field does not match the producer's emitted sample summary: ${JSON.stringify(item.qpc_batch_iqr_ms ?? null)}`);
			}
			sizeRows[size] = {
				iterations: 64,
				qpcMs,
				qpcBatchIqrMs,
				stockQpcMs,
				qpcToStockRatio: Number((stockQpcMs / qpcMs).toFixed(2)),
				dstSha256: item.dst_sha256,
				clockScope: "guest QPC-to-QPC, matched size",
			};
		}
		for (const [field, value] of [["dispatchAttempts", 136], ["wasmBlendCommits", 136], ["x86FallbackCalls", 0], ["codeFlagDirectWriteViolations", 0]]) {
			exactNumber(host[field], value, `Z2 repeated ${arm}.${field}`);
		}
		const hostPrimary = host.primaryModule;
		const hostFallback = host.checkedModeCFallback;
		if (!hostPrimary || !nonNegativeInteger(hostPrimary.residentInstanceCreates) ||
			!nonNegativeInteger(hostPrimary.residentInstanceReuses) ||
			exactNumber(hostPrimary.wasmBlendCommits, 136, `Z2 repeated ${arm}.primaryModule.wasmBlendCommits`) !== 136 ||
			exactNumber(hostFallback?.wasmBlendCommits ?? 0, 0, `Z2 repeated ${arm}.checkedModeCFallback.wasmBlendCommits`) !== 0) {
			throw new Error(`Z2 repeated ${arm} module-specific commit attribution is invalid`);
		}
		const repeatCreates = hostPrimary.residentInstanceCreates;
		const reuse = hostPrimary.residentInstanceReuses;
		const primaryCreates = pePrimary.residentInstanceCreates + repeatCreates;
		if (primaryCreates !== 1 || reuse < 135) {
			throw new Error(`Z2 ${arm} primary-module resident reuse mismatch: creates=${primaryCreates} repeatReuses=${reuse}`);
		}
		if (!llvmAutoArms.has(arm) && hostFallback !== null) throw new Error(`Z2 repeated ${arm} unexpectedly reports a checked-C fallback module`);
		if (llvmAutoArms.has(arm) && (exactNumber(host.eAutoAutoHoistCalls, 136, `Z2 ${arm} repeat auto-hoist calls`) !== 136 ||
			exactNumber(host.eAutoSmokeModeCFallbacks, 0, `Z2 ${arm} repeat C fallback calls`) !== 0 ||
			host.liveWineModeDAccepted !== true || hostFallback?.wasmBlendCommits !== 0)) {
			throw new Error(`Z2 ${arm} repeated 136 calls were not exclusively auto-hoisted: ${JSON.stringify(host)}`);
		}
		const expectedRepeatPageSliceStatus = pageSliceArms.has(arm) ? "observed" : "unsupported_in_pinned_module";
		const repeatPageSliceHits = expectedRepeatPageSliceStatus === "observed"
			? observedProtonCounter(host.pageSliceHits, `Z2 repeated ${arm}.pageSliceHits`) : null;
		const repeatPageSliceMisses = expectedRepeatPageSliceStatus === "observed"
			? observedProtonCounter(host.pageSliceMisses, `Z2 repeated ${arm}.pageSliceMisses`) : null;
		if (host.pageSliceStatsStatus !== expectedRepeatPageSliceStatus ||
			(expectedRepeatPageSliceStatus !== "observed" && (host.pageSliceHits !== null || host.pageSliceMisses !== null))) {
			throw new Error(`Z2 repeated ${arm} page-slice counters do not match the reported instrumentation status`);
		}
		if (!Number.isFinite(Number(host.totalDispatchMs)) || Number(host.totalDispatchMs) <= 0 ||
			!Number.isFinite(Number(host.wasmOnlyMs)) || Number(host.wasmOnlyMs) <= 0) {
			throw new Error(`Z2 ${arm} host/Wasm phase times must be positive finite measurements`);
		}
		const repeatStderr = readText(findUniqueArtifactFile(root, `${arm}-repeat-stderr.txt`, "Z2 fair TRACE=0"));
		const repeatStdout = readText(findUniqueArtifactFile(root, `${arm}-repeat-stdout.txt`, "Z2 fair TRACE=0"));
		if (!repeatStdout.includes("Z2_ALPHABLEND_REPEAT_PASS cases=2 iters=64")) {
			throw new Error(`Z2 ${arm} repeat guest completion marker is missing`);
		}
		const traceCalls = (repeatStderr.match(/Z2_WINE_BLEND_CALL /g) ?? []).length;
		if (traceCalls !== 0) throw new Error(`Z2 ${arm} timed loop contains trace logging: count=${traceCalls}`);
		const repeatBanner = lines.find((line) => line.startsWith(`Z2_LIVE_WINE_REPEATED_AB arm=${arm} `));
		if (!repeatBanner?.includes("trace=0 ") || !repeatBanner.includes("host_ms=") || !repeatBanner.includes("wasm_ms=")) {
			throw new Error(`Z2 ${arm} fair repeat banner is malformed`);
		}
		if (arm === "a_stock") {
			if (repeatBanner.includes("iqr64_b=") || repeatBanner.includes("iqr256_b=")) {
				throw new Error("Z2 stock repeat banner unexpectedly reports optimized-arm batch IQR fields");
			}
		} else {
			for (const [field, size] of [["iqr64_b", "64x64"], ["iqr256_b", "256x256"]]) {
				const token = repeatBanner.match(new RegExp(`(?:^| )${field}=([^ ]+)`))?.[1];
				const expected = sizeRows[size].qpcBatchIqrMs;
				if (!token || Number(token) !== expected) {
					throw new Error(`Z2 ${arm} ${field} banner differs from its measured guest batch IQR: ${JSON.stringify({ token, expected })}`);
				}
			}
		}
		const expectedRepeatModeDAccepted = arm !== "c";
		if (host.liveWineModeDAccepted !== expectedRepeatModeDAccepted) {
			throw new Error(`Z2 repeated ${arm} per-phase Mode D acceptance differs from its module attribution`);
		}
		repeated[arm] = {
			sizes: sizeRows,
			hostDispatchMs: Number(host.totalDispatchMs),
			wasmOnlyMs: Number(host.wasmOnlyMs),
			dispatchAttempts: 136,
			wasmBlendCommits: 136,
			x86FallbackCalls: 0,
			residentInstanceCreates: primaryCreates,
			residentInstanceReuses: reuse,
			residentInstanceUsage: {
				pe: { primaryModule: pePrimary, checkedModeCFallback: peFallback },
				repeated: { primaryModule: hostPrimary, checkedModeCFallback: hostFallback },
			},
			primaryModule: host.primaryModule ?? null,
			checkedModeCFallback: host.checkedModeCFallback ?? null,
			eAutoAutoHoistCalls: host.eAutoAutoHoistCalls ?? 0,
			eAutoSimdAutoHoistCalls: host.eAutoSimdAutoHoistCalls ?? null,
			pageSliceStatsStatus: host.pageSliceStatsStatus,
			pageSliceHits: repeatPageSliceHits,
			pageSliceMisses: repeatPageSliceMisses,
			pixelStagingBytes: observedProtonCounter(host.pixelStagingBytes, `Z2 repeated ${arm}.pixelStagingBytes`),
			metadataCopyBytes: observedProtonCounter(host.metadataCopyBytes, `Z2 repeated ${arm}.metadataCopyBytes`),
			preflightFastTlbHits: host.preflightFastTlbHits == null ? null : observedProtonCounter(host.preflightFastTlbHits, `Z2 repeated ${arm}.preflightFastTlbHits`),
			preflightSlowGvaChecks: host.preflightSlowGvaChecks == null ? null : observedProtonCounter(host.preflightSlowGvaChecks, `Z2 repeated ${arm}.preflightSlowGvaChecks`),
			traceCallCount: traceCalls,
			counterWindow: {
				name: "repeat_ab host aggregate",
				calls: 136,
				warmupCalls: 8,
				timedCalls: 128,
				sizeCount: 2,
				includesWarmups: true,
				hostDispatchMs: Number(host.totalDispatchMs),
				wasmOnlyMs: Number(host.wasmOnlyMs),
				pageSliceHits: repeatPageSliceHits,
				pageSliceMisses: repeatPageSliceMisses,
				residentInstanceCreates: primaryCreates,
				residentInstanceReuses: reuse,
				pixelStagingBytes: observedProtonCounter(host.pixelStagingBytes, `Z2 repeated ${arm}.counterWindow.pixelStagingBytes`),
				metadataCopyBytes: observedProtonCounter(host.metadataCopyBytes, `Z2 repeated ${arm}.counterWindow.metadataCopyBytes`),
				copyAccountingStatus: "observed_for_136_call_repeat_host_aggregate",
				exactPerSizeQpcCounterJoin: false,
			},
		};

		const cowStats = cowResults?.[arm];
		if (!cowStats) throw new Error(`Z2 fair fork-COW result missing ${arm}`);
		const cowPrimary = cowStats.primaryModule;
		const cowFallback = cowStats.checkedModeCFallback;
		if (!cowPrimary || !nonNegativeInteger(cowPrimary.residentInstanceCreates) ||
			!nonNegativeInteger(cowPrimary.residentInstanceReuses)) {
			throw new Error(`Z2 COW ${arm} v4 primary-module instance counters are missing`);
		}
		const expectedCowPrimaryCommits = 2;
		const expectedCowFallbackCommits = 0;
		exactNumber(cowPrimary.wasmBlendCommits, expectedCowPrimaryCommits, `Z2 COW ${arm}.primaryModule.wasmBlendCommits`);
		exactNumber(cowFallback?.wasmBlendCommits ?? 0, expectedCowFallbackCommits, `Z2 COW ${arm}.checkedModeCFallback.wasmBlendCommits`);
		const expectedCowModeDAccepted = arm !== "c";
		if (cowStats.liveWineModeDAccepted !== expectedCowModeDAccepted) {
			throw new Error(`Z2 COW ${arm} per-phase Mode D acceptance differs from its module attribution`);
		}
		if (!llvmAutoArms.has(arm) && cowFallback !== null) throw new Error(`Z2 COW ${arm} unexpectedly reports a checked-C fallback module`);
		const cowRow = {
			dispatchAttempts: Number(cowStats.dispatchAttempts),
			residentInstanceCreates: cowPrimary.residentInstanceCreates + (cowFallback?.residentInstanceCreates ?? 0),
			residentInstanceReuses: cowPrimary.residentInstanceReuses + (cowFallback?.residentInstanceReuses ?? 0),
			wasmBlendCommits: cowPrimary.wasmBlendCommits + (cowFallback?.wasmBlendCommits ?? 0),
			pageFaultUnwinds: Number(cowStats.pageFaultUnwinds),
			sameRipRestarts: exactNumber(cowStats.sameRipRestarts, 2, `Z2 COW ${arm}.sameRipRestarts`),
			x86FallbackCalls: exactNumber(cowStats.x86FallbackCalls, 0, `Z2 COW ${arm}.x86FallbackCalls`),
			codeFlagDirectWriteViolations: exactNumber(cowStats.codeFlagDirectWriteViolations, 0, `Z2 COW ${arm}.codeFlagDirectWriteViolations`),
			eAutoAutoHoistCalls: cowStats.eAutoAutoHoistCalls ?? null,
			eAutoSmokeModeCFallbacks: cowStats.eAutoSmokeModeCFallbacks ?? null,
		};
		if (!Number.isSafeInteger(cowRow.dispatchAttempts) || cowRow.dispatchAttempts < 2 ||
			!Number.isSafeInteger(cowRow.pageFaultUnwinds) || cowRow.pageFaultUnwinds < 2) {
			throw new Error(`Z2 COW ${arm} lacks fault/restart evidence: ${JSON.stringify(cowStats)}`);
		}
		if (llvmAutoArms.has(arm)) {
			const expectedCowPageFaultUnwinds = 14;
			const expectedCowAutoCalls = expectedCowPrimaryCommits + expectedCowPageFaultUnwinds;
			if (cowRow.pageFaultUnwinds !== expectedCowPageFaultUnwinds ||
				exactNumber(cowStats.eAutoAutoHoistCalls, expectedCowAutoCalls, `Z2 ${arm} COW auto calls`) !== expectedCowAutoCalls ||
				exactNumber(cowStats.eAutoSmokeModeCFallbacks, 0, `Z2 ${arm} COW C fallback calls`) !== 0) {
				throw new Error(`Z2 ${arm} fork-COW must preserve ${expectedCowPrimaryCommits} primary commits, ${expectedCowPageFaultUnwinds} page-fault unwinds, ${expectedCowAutoCalls} auto calls, and zero C fallbacks: ${JSON.stringify(cowStats)}`);
			}
		}
		const cowBanner = lines.find((line) => line.startsWith(`Z2_SEPARATE_FORK_COW_PROBE arm=${arm} `));
		const expectedCowBannerPrefix = `Z2_SEPARATE_FORK_COW_PROBE arm=${arm} primary_commits=${expectedCowPrimaryCommits} fallback_commits=${expectedCowFallbackCommits} live_d_accepted=${expectedCowModeDAccepted} `;
		if (!cowBanner?.startsWith(expectedCowBannerPrefix) ||
			!cowBanner.includes("same_rip_restarts=2 x86_fb=0 code_flag_violations=0")) {
			throw new Error(`Z2 COW banner attribution mismatch for ${arm}: ${JSON.stringify({ actual: cowBanner, expectedPrefix: expectedCowBannerPrefix })}`);
		}
		cowRow.primaryModule = cowPrimary;
		cowRow.checkedModeCFallback = cowFallback;
		cow[arm] = cowRow;
	}
	const primaryCowProofs = {};
	for (const [arm, markerName] of [["e_auto", "Z2_E_AUTO_PRIMARY_COW"], ["e_auto_simd", "Z2_E_AUTO_SIMD_PRIMARY_COW"]]) {
		const stats = eAutoPrimaryCowResults?.[arm];
		if (!stats || stats.liveWineModeDAccepted !== true ||
			exactNumber(stats.primaryModule?.wasmBlendCommits, 1, `Z2 ${arm} primary COW commits`) !== 1 ||
			exactNumber(stats.checkedModeCFallback?.wasmBlendCommits, 0, `Z2 ${arm} primary COW fallback commits`) !== 0 ||
			!Number.isSafeInteger(stats.pageFaultUnwinds) || stats.pageFaultUnwinds < 1 ||
			!Number.isSafeInteger(stats.sameRipRestarts) || stats.sameRipRestarts < 1 ||
			exactNumber(stats.x86FallbackCalls, 0, `Z2 ${arm} primary COW x86 fallback`) !== 0 ||
			exactNumber(stats.codeFlagDirectWriteViolations, 0, `Z2 ${arm} primary COW code-flag violations`) !== 0) {
			throw new Error(`Z2 ${arm} separate primary-module fork-COW proof is missing or invalid: ${JSON.stringify(stats)}`);
		}
		const marker = lines.find((line) => line.startsWith(`${markerName}=PASS `));
		const expectedMarker = `${markerName}=PASS primary_commits=1 fallback_commits=0 live_d_accepted=true pf_unwinds=${stats.pageFaultUnwinds} same_rip_restarts=${stats.sameRipRestarts} parent_intact=1 pixel_exact=1 x86_fb=0 code_flag_violations=0`;
		if (marker !== expectedMarker) {
			throw new Error(`Z2 ${arm} primary COW banner differs from its JSON proof: ${JSON.stringify({ marker, expectedMarker })}`);
		}
		primaryCowProofs[arm] = {
			primaryCommits: 1,
			checkedModeCFallbackCommits: 0,
			liveWineModeDAccepted: true,
			pageFaultUnwinds: stats.pageFaultUnwinds,
			sameRipRestarts: stats.sameRipRestarts,
			parentIntact: true,
			pixelExact: true,
			x86FallbackCalls: 0,
			codeFlagDirectWriteViolations: 0,
		};
	}
	const eAutoSimdAcSrcAlphaMarker = parsePinnedMarker(
		lines.find((line) => line.startsWith("Z2_E_AUTO_SIMD_AC_SRC_ALPHA_COW=PASS ")),
		"Z2_E_AUTO_SIMD_AC_SRC_ALPHA_COW=PASS",
		"Z2 e_auto_simd source-alpha primary COW",
	);
	const eAutoSimdAcSrcAlphaCow = {
		primaryCommits: exactNumber(eAutoSimdAcSrcAlphaMarker.primary_commits, 2, "Z2 e_auto_simd source-alpha COW primary commits"),
		checkedModeCFallbackCommits: exactNumber(eAutoSimdAcSrcAlphaMarker.fallback_commits, 0, "Z2 e_auto_simd source-alpha COW fallback commits"),
		liveWineModeDAccepted: eAutoSimdAcSrcAlphaMarker.live_d_accepted === "true",
		pageFaultUnwinds: exactNumber(eAutoSimdAcSrcAlphaMarker.pf_unwinds, 14, "Z2 e_auto_simd source-alpha COW page-fault unwinds"),
		sameRipRestarts: exactNumber(eAutoSimdAcSrcAlphaMarker.same_rip_restarts, 2, "Z2 e_auto_simd source-alpha COW same-RIP restarts"),
		parentIntact: exactNumber(eAutoSimdAcSrcAlphaMarker.parent_intact, 1, "Z2 e_auto_simd source-alpha COW parent intact") === 1,
		pixelExact: exactNumber(eAutoSimdAcSrcAlphaMarker.pixel_exact, 1, "Z2 e_auto_simd source-alpha COW pixel exact") === 1,
		x86FallbackCalls: exactNumber(eAutoSimdAcSrcAlphaMarker.x86_fb, 0, "Z2 e_auto_simd source-alpha COW x86 fallback calls"),
		codeFlagDirectWriteViolations: exactNumber(eAutoSimdAcSrcAlphaMarker.code_flag_violations, 0, "Z2 e_auto_simd source-alpha COW code-flag violations"),
	};
	if (!eAutoSimdAcSrcAlphaCow.liveWineModeDAccepted ||
		eAutoSimdAcSrcAlphaCow.primaryCommits <= 0 || eAutoSimdAcSrcAlphaCow.checkedModeCFallbackCommits !== 0 ||
		eAutoSimdAcSrcAlphaCow.parentIntact !== true || eAutoSimdAcSrcAlphaCow.pixelExact !== true ||
		eAutoSimdAcSrcAlphaCow.x86FallbackCalls !== 0 || eAutoSimdAcSrcAlphaCow.codeFlagDirectWriteViolations !== 0) {
		throw new Error(`Z2 e_auto_simd source-alpha primary COW marker is not clean: ${JSON.stringify(eAutoSimdAcSrcAlphaCow)}`);
	}
	for (const arm of allArms) {
		const stock = guestResults?.[arm];
		if (!stock?.s64 || !stock?.s256 || stock.s64.dst_sha256 !== referenceHashes["64x64"] ||
			stock.s256.dst_sha256 !== referenceHashes["256x256"]) {
			throw new Error(`Z2 ${arm} per-size pixel hash parity failed`);
		}
	}
	const parityBannerTokens = [
		`sha64=${referenceHashes["64x64"].slice(0, 12)}`,
		`sha256=${referenceHashes["256x256"].slice(0, 12)}`,
	];
	if (parityBannerTokens.some((token) => !parityLine.includes(token))) {
		throw new Error(`Z2 fair parity banner output digests differ from per-size trace data: ${JSON.stringify({ parityLine, parityBannerTokens })}`);
	}
	const parityHashes = referenceHashes;
	const qpcRows = Object.fromEntries(allArms.map((arm) => [arm, Object.fromEntries(
		[["64x64", "s64"], ["256x256", "s256"]].map(([size, key]) => {
			const qpcMs = Number(guestResults[arm][key].qpc_ms);
			const stockQpcMs = Number(guestResults.a_stock[key].qpc_ms);
			return [size, {
				qpcMs,
				qpcBatchIqrMs: guestResults[arm][key].qpc_batch_iqr_ms == null ? null : Number(guestResults[arm][key].qpc_batch_iqr_ms),
				batchIqrScope: arm === "a_stock" ? "not_emitted_by_pinned_stock_arm" : "four-batch QPC IQR from same 4x16 probe",
				stockQpcMs,
				qpcToStockRatio: Number((stockQpcMs / qpcMs).toFixed(2)),
				dstSha256: guestResults[arm][key].dst_sha256,
				clockScope: "guest QPC-to-QPC, matched size",
			}];
		}),
	)]));
	return {
		...Z2_LIVE_WINE,
		liveLinuxIntegration: true,
		liveWineModeD: true,
		classification: "real_live_wine_pe_smoke_parity_and_fair_repeat_qpc",
		comparisonScope: "stock_vs_optimized_config_single_op",
		scopeCaveat: "different kernel and win32u.so configurations; not a pure SIMD ablation and not game FPS",
		implementationClassByArm: {
			a_stock: "stock", c: "checked", d0: "manual_scalar", z3e: "manual_scalar",
			z3e_wp: "manual_scalar", z3e_v128: "manual_simd", e_auto: "llvm_auto_scalar", e_auto_simd: "llvm_auto_simd",
		},
		performanceScope: "same-scope guest QPC-to-QPC by 64x64 and 256x256 workload; not full-game FPS",
		pageSliceCounters: { status: "unsupported_in_pinned_module", hits: null, misses: null },
		vmHaltTuples: haltTuples,
		vmHalts: { count: 8, expected: 8 },
		outputParity: { arms: allArms, sha256BySize: parityHashes },
		peArms: pe,
		repeatedArms: repeated,
		qpcTiming: {
			status: "accepted_same_scope_qpc_to_qpc_trace_zero",
			speedupAllowed: true,
			traceInTimedLoop: false,
			reason: "matched guest QPC measurements per image size with TRACE=0 in all eight arms; scope is the 64-iteration probe, not full-game FPS",
			sampling: { design: "4x16_steady_state_after_warmup4", warmupCallsPerSize: 4, timedIterationsPerSizeAndArm: 64, batchCount: 4, iterationsPerBatch: 16 },
			byArmAndSize: qpcRows,
			phaseTimingScope: "host_ms and wasm_ms are separate dispatcher phase counters and are not divided by stock guest QPC; qpc_batch_iqr_ms is reported only where emitted by the producer",
		},
		hostOverhead,
		forkCowProbe: { classification: "separate_fork_cow_probe", calls: 2, arms: cow },
		eAutoExecutionAttribution: {
			peSmoke: { calls: 5, primaryCommits: 2, checkedModeCFallbackCommits: 3, path: "mixed-primary-and-checked-mode-c", autoHoistCalls: 2 },
			forkCowProbe: {
				calls: 2,
				primaryCommits: cow.e_auto.primaryModule.wasmBlendCommits,
				checkedModeCFallbackCommits: cow.e_auto.checkedModeCFallback?.wasmBlendCommits ?? 0,
				autoHoistCalls: cow.e_auto.eAutoAutoHoistCalls,
				pageFaultUnwinds: cow.e_auto.pageFaultUnwinds,
				autoHoistCallsIncludeFaultUnwindRetries: true,
				path: "auto-hoist-mode-d-primary-module",
			},
			repeatAb: { calls: 136, primaryCommits: 136, checkedModeCFallbackCommits: 0, path: "wine-auto-hoist-mode-d-up64-c2.wasm", autoHoistCalls: 136 },
		},
		eAutoSimdExecutionAttribution: {
			arm: "e_auto_simd",
			implementationClass: "unmodified_wine_llvm_auto_simd",
			peSmoke: {
				calls: 5,
				primaryCommits: pe.e_auto_simd.eAutoAutoHoistCalls,
				checkedModeCFallbackCommits: pe.e_auto_simd.eAutoSmokeModeCFallbacks,
				path: "mixed-primary-and-checked-mode-c",
			},
			forkCowProbe: {
				calls: 2,
				primaryCommits: cow.e_auto_simd.primaryModule.wasmBlendCommits,
				checkedModeCFallbackCommits: cow.e_auto_simd.checkedModeCFallback?.wasmBlendCommits ?? 0,
				autoHoistCalls: cow.e_auto_simd.eAutoAutoHoistCalls,
				pageFaultUnwinds: cow.e_auto_simd.pageFaultUnwinds,
				autoHoistCallsIncludeFaultUnwindRetries: true,
				path: "auto-hoist-mode-d-primary-module",
				primaryCowProof: "separate_primary_module_probe_verified",
			},
			primaryCowProbe: primaryCowProofs.e_auto_simd,
			acSrcAlphaCow: eAutoSimdAcSrcAlphaCow,
			repeatAb: {
				calls: 136,
				primaryCommits: repeated.e_auto_simd.primaryModule.wasmBlendCommits,
				checkedModeCFallbackCommits: repeated.e_auto_simd.checkedModeCFallback?.wasmBlendCommits ?? 0,
				path: "auto-simd-mode-d-primary-module",
				comparisonReference: "stock kwemu a_stock at matched workload size",
				scope: "guest QPC-to-QPC 64-iteration probe; not full-game FPS",
				qpcBySize: qpcRows.e_auto_simd,
			},
			primaryCowProofs,
		},
		parityBanner: banner,
	};
}

function parseZ2GeLiveVtableM1(root) {
	const label = "Z2 GE-Proton M1";
	const file = (name) => findUniqueArtifactFile(root, name, label);
	const json = (name) => parseJson(file(name));
	const text = (name) => readText(file(name));
	const summary = json("ge-proton-vtable-m1-summary.json");
	const expected = {
		schema: "z2.abi10.ge_proton_vtable_m1.summary.v1",
		runtime: "GE-Proton11-20",
		geCommit: "328521370a8b98e5771add055d36ce598b2e3f41",
		wineCommit: "1d4d61c60193012ae453001e4fe90708e13cbd49",
		stagingCommit: "6cc805ea57132eeaf44764e9213823c9b8d0d300",
		zeroBitbltPatch: true,
		policy: "M1-FAULT-RECT-0101-1250+M1-PROVENANCE-0101-1347",
		c2KernelArtifact: 18316168022,
		h3ManualArtifact: 18370094464,
		h3UpstreamRun: 53089958974,
		h3UpstreamArtifact: 18381164727,
		upstreamWineAutoFastmemStatus: "pending_c1_upstream_c1_arm",
		cases: 14,
	};
	for (const [key, value] of Object.entries(expected)) {
		if (summary[key] !== value) throw new Error(label + " summary " + key + " mismatch");
	}
	const arms = ["ge_v_stock", "ge_v_m1_vtable", "ge_v_m1_upstream_h3"];
	const classes = { ge_v_m1_vtable: "manual_simd_v128", ge_v_m1_upstream_h3: "h3_mem1_bridge_arithmetic" };
	const moduleShas = {
		ge_v_m1_vtable: "73044ac20ab1591b9b6e022546edf90b7d814b3a8627af99b8c28c974f052eb2",
		ge_v_m1_upstream_h3: "6edd9b017c1f35712ee735475d1db88f8976d72ca928ad6a5d6da11f0d10f8ab",
	};
	for (const arm of arms.slice(1)) {
		if (summary.armImplementationClass?.[arm] !== classes[arm] || summary.armModuleSha256?.[arm] !== moduleShas[arm]) {
			throw new Error(label + " implementation or module provenance mismatch for " + arm);
		}
	}
	if (summary.upstreamH3?.implementationClass !== classes.ge_v_m1_upstream_h3) {
		throw new Error(label + " H3 arithmetic provenance mismatch");
	}
	const operations = [
		"vtable_solid_rects_32", "vtable_copy_rect_32_disjoint", "vtable_copy_rect_32_overlap",
		"vtable_blend_rects_8888_sca220", "vtable_blend_rects_8888_af255",
		"vtable_blend_rects_8888_af200", "vtable_blend_rects_8888_clipped_2rect",
	];
	const keys = operations.flatMap((op) => [op + "/64x64", op + "/256x256"]);
	const results = {};
	const vmHalts = {};
	for (const arm of arms) {
		const output = text(arm + "-stdout.txt");
		const lines = output.split(/\r?\n/).filter((line) => line.startsWith("Z2_VTABLE_M1_RESULT"));
		const map = new Map();
		for (const line of lines) {
			const match = /^Z2_VTABLE_M1_RESULT (\{.*\})$/.exec(line);
			if (!match) throw new Error(label + " malformed result in " + arm);
			const row = JSON.parse(match[1]);
			const key = row.op + "/" + row.w + "x" + row.h;
			if (!keys.includes(key) || map.has(key) || !shaPattern.test(row.dst_sha256 ?? "") ||
				!Number.isFinite(row.qpc_ms) || row.qpc_ms <= 0 ||
				!Number.isFinite(row.qpc_batch_median_ms) || row.qpc_batch_median_ms <= 0 ||
				!Number.isFinite(row.qpc_batch_iqr_ms) || row.qpc_batch_iqr_ms < 0 ||
				!Array.isArray(row.samples) || row.samples.length !== 4 || row.samples.some((n) => !Number.isFinite(n) || n <= 0) ||
				row.warmup !== 4 || row.rounds !== 4 || row.round_iters !== 16 || row.iters !== 64 || row.ok_count !== 64) {
				throw new Error(label + " invalid or duplicate result for " + arm + "/" + key);
			}
			map.set(key, row);
		}
		if (map.size !== 14 || !/^Z2_VTABLE_M1_PROBE_PASS cases=14 iters=64\r?$/m.test(output)) {
			throw new Error(label + " missing 14-case probe proof for " + arm);
		}
		const exit = json(arm + "-exit.json");
		if (!cleanHaltTuple(exit)) throw new Error(label + " unclean halt for " + arm);
		vmHalts[arm] = exit;
		results[arm] = map;
	}
	if (!Array.isArray(summary.rows) || summary.rows.length !== 14) throw new Error(label + " summary row count mismatch");
	const summaryRows = new Map(summary.rows.map((row) => [row.op + "/" + row.size, row]));
	if (summaryRows.size !== 14 || keys.some((key) => !summaryRows.has(key))) throw new Error(label + " summary inventory mismatch");
	const rows = keys.map((key) => {
		const stock = results.ge_v_stock.get(key);
		const manual = results.ge_v_m1_vtable.get(key);
		const h3 = results.ge_v_m1_upstream_h3.get(key);
		const row = summaryRows.get(key);
		if (stock.dst_sha256 !== manual.dst_sha256 || stock.dst_sha256 !== h3.dst_sha256) {
			throw new Error(label + " full SHA-256 parity failed for " + key);
		}
		const manualRatio = Number((stock.qpc_ms / manual.qpc_ms).toFixed(2));
		const h3Ratio = Number((stock.qpc_ms / h3.qpc_ms).toFixed(2));
		if (row.stock_ms !== stock.qpc_ms || row.vtable_ms !== manual.qpc_ms || row.h3_up_ms !== h3.qpc_ms ||
			row.spd !== manualRatio.toFixed(2) + "x" || row.h3_up_spd !== h3Ratio.toFixed(2) + "x" ||
			row.sha !== stock.dst_sha256.slice(0, 12)) {
			throw new Error(label + " summary differs from raw QPC results for " + key);
		}
		return {
			op: stock.op, size: stock.w + "x" + stock.h, outputSha256: stock.dst_sha256,
			stockQpcMs: stock.qpc_ms, manualVtableQpcMs: manual.qpc_ms, h3BridgeQpcMs: h3.qpc_ms,
			manualSpeedupVsStock: manualRatio, h3BridgeSpeedupVsStock: h3Ratio,
			samplesByArm: { stock: stock.samples, manualV128: manual.samples, h3Bridge: h3.samples },
			batchIqrMsByArm: { stock: stock.qpc_batch_iqr_ms, manualV128: manual.qpc_batch_iqr_ms, h3Bridge: h3.qpc_batch_iqr_ms },
		};
	});
	const expectedCommits = { solid_rects: 136, copy_rect_disjoint: 136, copy_rect_overlap: 272, blend_rects: 680 };
	const faultHandling = {};
	const copyAccounting = {};
	for (const [arm, summaryKey, vtableArm] of [
		["ge_v_m1_vtable", "manual", "manual_v128"],
		["ge_v_m1_upstream_h3", "upstreamH3", "upstream_h3"],
	]) {
		const stats = json(arm + "-stats.json");
		const cow = json(arm + "-cow-stats.json");
		const proof = summary[summaryKey];
		const validateStats = (s) => {
			if (s?.schema !== "z2.abi10.vtable_m1.stats.v1" || s.policy !== "WINE-METRICS-1231-1918" ||
				s.moduleSha256 !== moduleShas[arm] || s.profile !== "up64" || s.vtableArm !== vtableArm ||
				s.implementationClass !== classes[arm] || s.contract !== "kwfex_dibdrv_prim_contract_v1 (KPF1 192B)" ||
				s.m1LiveRoute !== "multi_mem_c2_mem1_page_slice" || s.liveWineModeDAccepted !== true ||
				s.pageSliceStatsStatus !== "observed" || s.x86FallbackCalls !== 0 ||
				s.preAcceptUnsupportedCalls !== 0 || s.postAcceptFaultCalls !== 0 ||
				s.copyAccounting?.policy !== "PROTON-COUNTERS-1231-2037" ||
				s.copyAccounting?.source !== "measured_copy_from_v1" || s.copyAccounting?.pixelStagingBytes !== 0 ||
				s.copyAccounting?.metadataCopyBytes !== 228480 || s.copyAccounting?.totalHostCopiedBytes !== 228480 ||
				!s.perOp || !Object.keys(s.perOp).length ||
				Object.values(s.perOp).some((op) => !/^\d+$/.test(String(op.pageSliceHits)) || Number(op.pageSliceHits) <= 0 ||
					String(op.pageSliceMisses) !== "0")) {
				throw new Error(label + " live route, copy, or fallback evidence mismatch for " + arm);
			}
		};
		validateStats(stats);
		if (Object.entries(expectedCommits).some(([k, v]) => stats.slotCommits?.[k] !== v || proof?.slotCommits?.[k] !== v) ||
			stats.copyRectSizes?.["64x64"] !== 68 || stats.copyRectSizes?.["256x256"] !== 68 ||
			stats.multiRectCalls !== 136 || proof?.multiRectCalls !== stats.multiRectCalls) {
			throw new Error(label + " slot accounting mismatch for " + arm);
		}
		if (cow?.schema !== stats.schema || cow.moduleSha256 !== moduleShas[arm] ||
			cow.liveWineModeDAccepted !== true || cow.pageSliceStatsStatus !== "observed" ||
			cow.pageFaultUnwinds !== 17 || cow.sameRipRestarts !== 4 || cow.multiRectPreflightFaults !== 1 ||
			cow.preAcceptUnsupportedCalls !== 0 || cow.postAcceptFaultCalls !== 0 || cow.x86FallbackCalls !== 0 ||
			cow.copyAccounting?.pixelStagingBytes !== 0 ||
			!/^code=0\r?\nZ2_LIVE_VTABLE_M1_COW_FORK_PASS=1 multi_rect_single_blend=1 parent_intact=1\r?$/m.test(text(arm + "-cow-probe.log"))) {
			throw new Error(label + " COW safety proof mismatch for " + arm);
		}
		const trace = cow.faultTrace;
		if (!Array.isArray(trace) || trace.filter((e) => e.event === "multi_rect_preflight_fault").length !== 1) {
			throw new Error(label + " missing unique multi-rectangle fault for " + arm);
		}
		const faultIdx = trace.findIndex((e) => e.event === "multi_rect_preflight_fault");
		const fault = trace[faultIdx];
		const commitIdx = trace.findIndex((e, i) => i > faultIdx && e.event === "same_rip_restart_commit" &&
			e.cpuPtr === fault.cpuPtr && e.reqVa === fault.reqVa && e.op === fault.op && e.numRects === fault.numRects);
		if (fault.faultRect !== 1 || fault.numRects !== 2 || fault.faultAccess !== 1 && fault.faultAccess !== "write" ||
			commitIdx <= faultIdx || proof?.orderedMultiRectCow?.faultIdx !== faultIdx ||
			proof?.orderedMultiRectCow?.commitIdx !== commitIdx || proof?.orderedMultiRectCow?.faultRect !== 1) {
			throw new Error(label + " ordered COW restart mismatch for " + arm);
		}
		const stderr = text(arm + "-stderr.txt").split(/\r?\n/).filter((line) => line.startsWith("Z2_VTABLE_M1_GUEST_COUNTERS"));
		const counter = /^Z2_VTABLE_M1_GUEST_COUNTERS accepted=1092 stock_x86=0 pre_accept_fb=0 post_accept_err=0$/.exec(stderr[0] ?? "");
		if (stderr.length !== 1 || !counter || proof.mainGuestCounter?.raw !== stderr[0] ||
			proof.mainGuestCounter?.accepted !== 1092 || proof.mainGuestCounter?.stock_x86 !== 0 ||
			proof.mainGuestCounter?.pre_accept_fb !== 0 || proof.mainGuestCounter?.post_accept_err !== 0) {
			throw new Error(label + " guest fallback counter mismatch for " + arm);
		}
		faultHandling[arm] = { pageFaultUnwinds: cow.pageFaultUnwinds, sameRipRestarts: cow.sameRipRestarts,
			multiRectPreflightFaults: cow.multiRectPreflightFaults, faultRect: fault.faultRect, faultIdx, commitIdx,
			parentIntact: true, x86FallbackCalls: cow.x86FallbackCalls };
		copyAccounting[arm] = stats.copyAccounting;
	}
	const bannerLines = text("summary-banner.txt").split(/\r?\n/).filter((line) => line.startsWith("Z2_GE_PROTON11_20_VTABLE_M1=PASS"));
	if (bannerLines.length !== 1) throw new Error(label + " missing unique PASS banner");
	const banner = parsePinnedMarker(bannerLines[0], "Z2_GE_PROTON11_20_VTABLE_M1=PASS", label);
	const bannerExpected = { zero_bitblt_patch: "1", h3_class: "h3_mem1_bridge_arithmetic", upstream_c1_status: "pending",
		arms: "3/3", cases: "14/14", solid: "136", copy_disjoint: "136", copy_overlap: "272", blend: "680",
		pixel_staging_bytes: "0", man_accepted: "1092", man_stock_x86: "0", man_fault_rect: "1", man_multi_pf: "1",
		h3_up_accepted: "1092", h3_up_stock_x86: "0", h3_up_post_accept_err: "0", h3_up_fault_rect: "1", h3_up_multi_pf: "1",
		vm_halts: "3/3" };
	if (Object.keys(banner).length !== Object.keys(bannerExpected).length ||
		Object.entries(bannerExpected).some(([key, value]) => banner[key] !== value)) throw new Error(label + " PASS banner mismatch");
	return {
		schema: "c3.z2-ge-live-vtable-m1-import.v1", status: "live_verified_m1", liveLinuxIntegration: true,
		evidenceClass: "live_abi10_linux", runtime: summary.runtime, provenance: Z2_GE_LIVE_VTABLE_M1,
		arithmeticProvenance: "h3_mem1_bridge_arithmetic",
		upstreamWineArithmeticLiveStatus: "pending_c1_upstream_c1_arm", stockArithmeticFastmemStatus: "not_demonstrated",
		provenanceDetail: "GE Wine primitive_funcs vtable dispatch uses H3 dibdrv_zc.o mem1 bridge arithmetic, not compiled upstream Wine primitives.c arithmetic.",
		producerInputs: { geCommit: summary.geCommit, wineCommit: summary.wineCommit, stagingCommit: summary.stagingCommit,
			c2KernelArtifact: summary.c2KernelArtifact, h3ManualArtifact: summary.h3ManualArtifact,
			h3UpstreamRun: summary.h3UpstreamRun, h3UpstreamArtifact: summary.h3UpstreamArtifact, armModuleSha256: moduleShas },
		arms: { stock: "ge_v_stock", manualV128: "ge_v_m1_vtable", h3Bridge: "ge_v_m1_upstream_h3" },
		caseCount: rows.length, parityCases: rows.length, rows, faultHandling, copyAccounting,
		vmHalts: { count: Object.keys(vmHalts).length, expected: arms.length, arms: vmHalts },
		comparisonScope: "Same GE-Proton11-20 run, operation and size; 64 timed iterations after 4 warmups, four batches of 16. Stock is a timing reference; no whole-game or stock arithmetic FastMem claim.",
		banner,
	};
}

// GE uses its own matched guest and timings; Wine 11 timings are never pooled here.
function parseZ2GeC1(root) {
	const label = "Z2 GE-Proton C1";
	const file = name => findUniqueArtifactFile(root, name, label);
	const json = name => parseJson(file(name)), text = name => readText(file(name));
	const require = (ok, detail) => { if (!ok) throw new Error(label + ": " + detail); };
	const summary = json("ge-proton-vtable-m1-summary.json");
	require(summary.schema === "z2.abi10.ge_proton_vtable_m1.summary.v1" && summary.runtime === "GE-Proton11-20" &&
		summary.geCommit === "328521370a8b98e5771add055d36ce598b2e3f41" &&
		summary.wineCommit === "1d4d61c60193012ae453001e4fe90708e13cbd49" &&
		summary.stagingCommit === "6cc805ea57132eeaf44764e9213823c9b8d0d300" && summary.zeroBitbltPatch === true &&
		summary.cases === 14, "runtime identity");
	const checkedSource = Z2_CHECKED_BACKING.checkedBackingSource, upSource = Z2_UP_PROBE.upSource;
	const source = summary.c1WriteProbeSource, up = summary.c1CheckedVsReadReuse?.source;
	require(source?.runId === checkedSource.runId && source.artifact === checkedSource.artifact && source.sha256 === checkedSource.sha256 &&
		up?.runId === upSource.runId && up.ref === upSource.mergeRef && up.sha256 === upSource.sha256 &&
		checkedSource.sha256 !== upSource.sha256, "C1 source pins");
	const arms = [
		["stock", "ge_v_stock", null, null],
		["manual", "ge_v_m1_vtable", "manual_simd_v128", "73044ac20ab1591b9b6e022546edf90b7d814b3a8627af99b8c28c974f052eb2"],
		["h3", "ge_v_m1_upstream_h3", "h3_mem1_bridge_arithmetic", "6edd9b017c1f35712ee735475d1db88f8976d72ca928ad6a5d6da11f0d10f8ab"],
		["checked", "ge_v_m1_upstream_c1", "llvm_auto_simd_upstream_primitives_c", checkedSource.sha256],
		["readReuse", "ge_v_m1_upstream_c1_read_reuse", "llvm_auto_simd_upstream_primitives_c", upSource.sha256],
	];
	const ops = ["vtable_solid_rects_32", "vtable_copy_rect_32_disjoint", "vtable_copy_rect_32_overlap",
		"vtable_blend_rects_8888_sca220", "vtable_blend_rects_8888_af255", "vtable_blend_rects_8888_af200", "vtable_blend_rects_8888_clipped_2rect"];
	const keys = ops.flatMap(op => [64, 256].map(n => op + "/" + n + "x" + n));
	const slots = { solid_rects: 136, copy_rect_disjoint: 136, copy_rect_overlap: 272, blend_rects: 680 };
	const median = a => { const v = [...a].sort((x, y) => x - y); return (v[1] + v[2]) / 2; };
	const data = {}, halts = {}, safety = {};
	for (const [name, arm, cls, sha] of arms) {
		const output = text(arm + "-stdout.txt"), map = new Map();
		require(text(arm + "-startup-stdout.txt").includes("Z2_VTABLE_M1_INIT_ONLY=PASS"), arm + " startup");
		require(/^Z2_VTABLE_M1_PROBE_PASS cases=14 iters=64\r?$/m.test(output), arm + " pass");
		for (const m of output.matchAll(/^Z2_VTABLE_M1_RESULT (\{.*\})$/gm)) {
			const r = JSON.parse(m[1]), key = r.op + "/" + r.w + "x" + r.h;
			require(keys.includes(key) && !map.has(key) && shaPattern.test(r.dst_sha256 ?? "") && r.warmup === 4 && r.rounds === 4 &&
				r.round_iters === 16 && r.iters === 64 && r.ok_count === 64 && Array.isArray(r.samples) && r.samples.length === 4 &&
				r.samples.every(x => Number.isFinite(x) && x > 0) && Number.isFinite(r.qpc_ms) && r.qpc_ms > 0 &&
				Math.abs(4 * median(r.samples) - r.qpc_ms) <= 0.00031, arm + " sample " + key);
			map.set(key, r);
		}
		require(map.size === 14, arm + " incomplete");
		const exit = json(arm + "-exit.json");
		require(cleanHaltTuple(exit), arm + " halt");
		halts[name] = exit; data[name] = map;
		if (!cls) continue;
		const stats = json(arm + "-stats.json"), cow = json(arm + "-cow-stats.json");
		for (const s of [json(arm + "-startup-stats.json"), stats, cow]) {
			require(s.moduleSha256 === sha && s.implementationClass === cls && s.x86FallbackCalls === 0 &&
				(s.preAcceptUnsupportedCalls ?? 0) === 0 && (s.postAcceptFaultCalls ?? 0) === 0, arm + " module/fallback");
			if (name === "checked" || name === "readReuse") require(s.wasmFile === "wine-m1-vtable-auto-simd-up64-wp.wasm", arm + " wasm file");
		}
		require(stats.liveWineModeDAccepted === true && stats.pageSliceStatsStatus === "observed" &&
			stats.copyAccounting?.pixelStagingBytes === 0 && Object.entries(slots).every(([k, v]) => stats.slotCommits?.[k] === v) &&
			stats.copyRectSizes?.["64x64"] === 68 && stats.copyRectSizes?.["256x256"] === 68, arm + " commits");
		const lines = text(arm + "-stderr.txt").match(/Z2_VTABLE_M1_GUEST_COUNTERS .*/g) ?? [];
		const counts = lines.map(l => l.match(/^Z2_VTABLE_M1_GUEST_COUNTERS accepted=(\d+) stock_x86=0 pre_accept_fb=0 post_accept_err=0\r?$/));
		require(counts.length && counts.every(Boolean) && Math.max(...counts.map(m => Number(m[1]))) >= 1088, arm + " guest fallback");
		const trace = cow.faultTrace ?? [], f = trace.findIndex(e => e.event === "multi_rect_preflight_fault"), fault = trace[f];
		const c = trace.findIndex((e, i) => i > f && e.event === "same_rip_restart_commit" && e.cpuPtr === fault?.cpuPtr &&
			e.reqVa === fault?.reqVa && e.op === fault?.op && e.numRects === fault?.numRects);
		require(/^code=0\r?\nZ2_LIVE_VTABLE_M1_COW_FORK_PASS=1 multi_rect_single_blend=1 parent_intact=1\r?$/m.test(text(arm + "-cow-probe.log")) &&
			cow.pageFaultUnwinds >= 4 && cow.sameRipRestarts >= 4 && cow.multiRectPreflightFaults === 1 && cow.copyAccounting?.pixelStagingBytes === 0 &&
			f >= 0 && fault?.faultRect === 1 && fault.numRects === 2 && c > f, arm + " ordered COW");
		if (name === "checked" || name === "readReuse") require(cow.hostOverhead?.writeProbeCalls > 0, arm + " COW write probe");
		safety[name] = { accepted: Math.max(...counts.map(m => Number(m[1]))), faultIdx: f, commitIdx: c, copyExecution: stats.copyExecution };
	}
	const rows = keys.map(key => {
		const [op, size] = key.split("/"), r = Object.fromEntries(arms.map(([name]) => [name, data[name].get(key)]));
		require(arms.every(([name]) => r[name].dst_sha256 === r.stock.dst_sha256), "pixel parity " + key);
		const ratio = r.checked.qpc_ms / r.readReuse.qpc_ms;
		return { op, size, sha256: r.stock.dst_sha256, qpcMs: Object.fromEntries(arms.map(([name]) => [name, r[name].qpc_ms])),
			samplesMs: Object.fromEntries(arms.map(([name]) => [name, r[name].samples])),
			checkedVsStock: r.stock.qpc_ms / r.checked.qpc_ms, readReuseVsStock: r.stock.qpc_ms / r.readReuse.qpc_ms,
			readReuseVsChecked: ratio, readReuseSlower: ratio < 1 };
	});
	for (const [kind, sizes, commits] of [["disjoint", ["64x64", "256x256"], 68], ["overlap", ["60x60", "252x252"], 136]]) {
		const before = safety.checked.copyExecution[kind], after = safety.readReuse.copyExecution[kind];
		require(before.total.commits === 2 * commits && after.total.commits === 2 * commits, kind + " total");
		for (const size of sizes) {
			const b = before.bySize[size], a = after.bySize[size];
			require(b?.commits === commits && a?.commits === commits && a.dispatchCalls >= commits && b.dispatchCalls >= commits &&
				a.dispatchesWithoutStats === 0 && a.logicalBytesPerPlane === b.logicalBytesPerPlane, kind + "/" + size);
		}
	}
	const banner = text("summary-banner.txt").split(/\r?\n/).filter(l => l.startsWith("Z2_GE_PROTON11_20_VTABLE_M1=PASS"));
	require(banner.length === 1 && /\barms=5\/5\b/.test(banner[0]) && /\bvm_halts=5\/5\b/.test(banner[0]), "five-arm banner");
	return { status: "verified", runtime: "GE-Proton11-20", sources: { checkedSource, upSource }, halts, safety, rows,
		scope: "GE only; four batches of 16 after four warmups. Ratios use guest QPC times; counters describe safety and traffic, not speed. Stock arithmetic fastmem is unproven.",
		copyRows: rows.filter(r => r.op.includes("copy_rect")), slowdowns: rows.filter(r => r.readReuseSlower) };
}

// Optional repeat evidence is read from the guest outputs, never the producer report.
function parseZ2RowRepeats(root) {
	const require = (ok, message) => { if (!ok) throw new Error("Z2 repeats: " + message); };
	const read = (file) => readText(findUniqueArtifactFile(root, file, "Z2 repeats"));
	const json = (file) => JSON.parse(read(file));
	const halt = (arm) => {
		const e = json(arm + "-exit.json");
		require(e.code === 0 && e.kind === "halt" && e.reason === "halt", arm + " halt");
		return e;
	};
	const ops = ["vtable_solid_rects_32", "vtable_copy_rect_32_disjoint", "vtable_copy_rect_32_overlap",
		"vtable_blend_rects_8888_sca220", "vtable_blend_rects_8888_af255", "vtable_blend_rects_8888_af200",
		"vtable_blend_rects_8888_clipped_2rect"];
	const keys = ops.flatMap(op => [64, 256].map(n => op + "/" + n + "x" + n));
	const median = (a) => { const v = [...a].sort((x, y) => x - y), n = v.length; return (v[(n - 1) >> 1] + v[n >> 1]) / 2; };
	const results = (arm) => {
		const out = read(arm + "-stdout.txt"), map = new Map();
		require(out.includes("Z2_VTABLE_M1_PROBE_PASS cases=14 iters=64"), arm + " pass");
		for (const m of out.matchAll(/^Z2_VTABLE_M1_RESULT (\{.*\})$/gm)) {
			const r = JSON.parse(m[1]), key = r.op + "/" + r.w + "x" + r.h;
			require(keys.includes(key) && !map.has(key) && shaPattern.test(r.dst_sha256 ?? "") &&
				r.warmup === 4 && r.rounds === 4 && r.round_iters === 16 && r.iters === 64 && r.ok_count === 64 &&
				Array.isArray(r.samples) && r.samples.length === 4 && r.samples.every(x => Number.isFinite(x) && x > 0) &&
				Number.isFinite(r.qpc_ms) && r.qpc_ms > 0 && Math.abs(4 * median(r.samples) - r.qpc_ms) <= 0.00031, arm + " record " + key);
			map.set(key, r);
		}
		require(map.size === 14, arm + " incomplete");
		return map;
	};
	const stockHalt = halt("v_stock"), stock = results("v_stock");
	const slots = { solid_rects: 136, copy_rect_disjoint: 136, copy_rect_overlap: 272, blend_rects: 680 };
	const arms = {};
	for (const [label, arm, sha] of [["up", "v_m1_upstream_c1_up", Z2_UP_PROBE.upSource.sha256],
		["rows", "v_m1_upstream_c1_rows", "28ce2c7eeac78215cd8dfd647faf8157c8eb3e96d64658871193bae1f8b43456"]]) {
		const exit = halt(arm), rounds = [], counters = [];
		for (let i = 1; i <= 4; ++i) {
			const stem = i === 1 ? arm : arm + "-repeat-" + i, records = results(stem), s = json(stem + "-stats.json");
			const lines = read(stem + "-stderr.txt").match(/Z2_VTABLE_M1_GUEST_COUNTERS .*/g) ?? [];
			const counts = lines.map(l => l.match(/^Z2_VTABLE_M1_GUEST_COUNTERS accepted=(\d+) stock_x86=0 pre_accept_fb=0 post_accept_err=0\r?$/));
			require(counts.length && counts.every(Boolean), stem + " guest fallback");
			const accepted = Math.max(...counts.map(m => Number(m[1])));
			require(accepted >= 1088 && s.moduleSha256 === sha && s.implementationClass === "llvm_auto_simd_upstream_primitives_c" &&
				s.liveWineModeDAccepted === true && s.pageSliceStatsStatus === "observed" && s.x86FallbackCalls === 0 &&
				s.preAcceptUnsupportedCalls === 0 && s.postAcceptFaultCalls === 0 && s.copyAccounting?.pixelStagingBytes === 0 &&
				Object.entries(slots).every(([k, v]) => s.slotCommits?.[k] === v) &&
				s.copyRectSizes?.["64x64"] === 68 && s.copyRectSizes?.["256x256"] === 68, stem + " stats");
			for (const key of keys) require(records.get(key).dst_sha256 === stock.get(key).dst_sha256, stem + " pixels " + key);
			rounds.push(records); counters.push({ round: i, accepted, slotCommits: s.slotCommits });
		}
		const startup = json(arm + "-startup-stats.json"), cow = json(arm + "-cow-stats.json"), log = read(arm + "-cow-probe.log");
		const trace = cow.faultTrace ?? [], f = trace.findIndex(e => e.event === "multi_rect_preflight_fault"), fault = trace[f];
		const c = trace.findIndex((e, i) => i > f && e.event === "same_rip_restart_commit" && e.cpuPtr === fault?.cpuPtr &&
			e.reqVa === fault?.reqVa && e.op === fault?.op && e.numRects === fault?.numRects);
		require(/^code=0\r?\nZ2_LIVE_VTABLE_M1_COW_FORK_PASS=1 multi_rect_single_blend=1 parent_intact=1\r?$/m.test(log) &&
			startup.moduleSha256 === sha && cow.moduleSha256 === sha && cow.hostOverhead?.writeProbeCalls > 0 &&
			cow.x86FallbackCalls === 0 && cow.preAcceptUnsupportedCalls === 0 && cow.postAcceptFaultCalls === 0 &&
			cow.pageFaultUnwinds >= 4 && cow.sameRipRestarts >= 4 && cow.multiRectPreflightFaults === 1 &&
			f >= 0 && fault?.faultRect === 1 && fault.numRects === 2 && c > f, arm + " COW");
		arms[label] = { exit, sha, rounds, counters, cow: { faultIdx: f, commitIdx: c } };
	}
	const rows = keys.map(key => {
		const [op, size] = key.split("/");
		const summarize = (arm) => {
			const rounds = arm.rounds.map(m => ({ qpcMs: m.get(key).qpc_ms, samplesMs: m.get(key).samples }));
			const samples = rounds.slice(1).flatMap(r => r.samplesMs);
			return { rounds, postFirstSampleCount: samples.length, postFirstBatchMedianMs: median(samples), postFirstQpcMs: 4 * median(samples) };
		};
		const up = summarize(arms.up), optimized = summarize(arms.rows);
		const perRound = up.rounds.map((r, i) => ({ round: i + 1, speedup: r.qpcMs / optimized.rounds[i].qpcMs }));
		return { op, size, actualCopySize: op.includes("copy_rect_overlap") ? (size === "64x64" ? "60x60" : "252x252") : op.includes("copy_rect_disjoint") ? size : null,
			sha256: stock.get(key).dst_sha256, up, rows: optimized, perRound, coldSpeedup: perRound[0].speedup,
			postFirstSpeedup: up.postFirstQpcMs / optimized.postFirstQpcMs };
	});
	const copyRelative = ["64x64", "256x256"].map(size => {
		const find = kind => rows.find(r => r.op === "vtable_copy_rect_32_" + kind && r.size === size);
		const disjoint = find("disjoint"), overlap = find("overlap");
		return { size, overlapActualSize: overlap.actualCopySize, coldOverlapOverDisjoint: overlap.coldSpeedup / disjoint.coldSpeedup,
			postFirstOverlapOverDisjoint: overlap.postFirstSpeedup / disjoint.postFirstSpeedup };
	});
	return { status: "verified", scope: "One VM per arm; each invocation starts a new Wine process and stops wineserver. First means first measured PE after init, not a cold VM guarantee. Post-first pools 12 timed batches across three invocations, not one warmed process. Speedup = UP / rows.",
		vmHalts: { stock: stockHalt, up: arms.up.exit, rows: arms.rows.exit },
		arms: Object.fromEntries(Object.entries(arms).map(([k, a]) => [k, { moduleSha256: a.sha, counters: a.counters, cow: a.cow }])),
		rows, copyRelative, slowdowns: rows.filter(r => r.coldSpeedup < 1 || r.postFirstSpeedup < 1 || r.perRound.some(p => p.speedup < 1)) };
}

function parseZ2LiveVtableM1(root, pinnedArtifact = Z2_LIVE_VTABLE_M1, { checkedBacking = false, upProbe = false } = {}) {
	if (upProbe && (!checkedBacking || pinnedArtifact.artifactId === Z2_CHECKED_BACKING.artifactId ||
		pinnedArtifact.artifactSha256 === Z2_CHECKED_BACKING.artifactSha256 || pinnedArtifact.commit === Z2_CHECKED_BACKING.commit ||
		!/^\d+$/.test(pinnedArtifact.upSource?.runId ?? "") || !/^[0-9a-f]{40}$/.test(pinnedArtifact.upSource?.mergeRef ?? "") ||
		!pinnedArtifact.upSource?.artifact || !shaPattern.test(pinnedArtifact.upSource?.sha256 ?? "") ||
		pinnedArtifact.upSource.sha256 === pinnedArtifact.checkedBackingSource.sha256 ||
		pinnedArtifact.upSource.sha256 === "34f6a5740a171a90405347802550aaae534b8a01f4ec4f8a26b59fe6216cdf71")) {
		throw new Error("Z2 M1 UP comparison requires distinct artifact and module pins");
	}
	const withC1 = checkedBacking || pinnedArtifact === Z2_LIVE_VTABLE_M1_C1;
	if (checkedBacking && (!/^\d+$/.test(pinnedArtifact?.runId ?? "") || !/^\d+$/.test(pinnedArtifact?.jobId ?? "") ||
		!/^\d+$/.test(pinnedArtifact?.artifactId ?? "") || !/^[0-9a-f]{40}$/.test(pinnedArtifact?.commit ?? "") ||
		!shaPattern.test(pinnedArtifact?.artifactSha256 ?? "") || pinnedArtifact.artifactId === Z2_LIVE_VTABLE_M1_C1.artifactId ||
		pinnedArtifact.artifactSha256 === Z2_LIVE_VTABLE_M1_C1.artifactSha256 || pinnedArtifact.commit === Z2_LIVE_VTABLE_M1_C1.commit ||
		!/^\d+$/.test(pinnedArtifact.checkedBackingSource?.runId ?? "") || !pinnedArtifact.checkedBackingSource?.artifact ||
		!/^[0-9a-f]{40}$/.test(pinnedArtifact.checkedBackingSource?.mergeRef ?? "") ||
		!shaPattern.test(pinnedArtifact.checkedBackingSource?.sha256 ?? "") ||
		pinnedArtifact.checkedBackingSource.sha256 === "34f6a5740a171a90405347802550aaae534b8a01f4ec4f8a26b59fe6216cdf71")) {
		throw new Error("Z2 M1 checked backing comparison requires a distinct artifact and write-probe source pin");
	}
	const summary = parseJson(findUniqueArtifactFile(root, "live-wine-vtable-m1-summary.json", "Z2 live M1 vtable"));
	const bannerPath = findUniqueArtifactFile(root, "summary-banner.txt", "Z2 live M1 vtable");
	const bannerLines = readText(bannerPath).split(/\r?\n/).filter((line) => line.startsWith("Z2_LIVE_WINE_VTABLE_M1=PASS"));
	if (bannerLines.length !== 1) throw new Error(`Z2 live M1 vtable banner must contain exactly one PASS marker; found ${bannerLines.length}`);
	const fields = parsePinnedMarker(bannerLines[0], "Z2_LIVE_WINE_VTABLE_M1=PASS", "Z2 live M1 vtable");
	const expectedSummary = {
		schema: withC1 ? "z2.abi10.live_wine_vtable_m1.summary.v6" : "z2.abi10.live_wine_vtable_m1.summary.v4",
		policy: withC1 ? "M1-FAULT-RECT-0101-1250+M1-PROVENANCE-0101-1347" : "M1-FAULT-RECT-0101-1250",
		contract: "kwfex_dibdrv_prim_contract_v1 (KPF1 192B)",
		m1LiveRoute: "multi_mem_c2_mem1_page_slice",
		c2KernelArtifact: 18316168022,
		h3ManualArtifact: 18370094464,
		h3UpstreamRun: 53089958974,
		h3UpstreamArtifact: 18381164727,
		cases: 14,
	};
	for (const [key, expected] of Object.entries(expectedSummary)) {
		if (summary[key] !== expected) throw new Error("Z2 M1 summary " + key + " mismatch: actual=" + JSON.stringify(summary[key]) + " expected=" + JSON.stringify(expected));
	}
	if (!pinnedArtifact || (!checkedBacking && pinnedArtifact.artifactId !== (withC1 ? "18389014362" : "18382108195")) ||
		!summary.armModuleSha256 || (summary.armModuleSha256.v_m1_vtable != null && !shaPattern.test(summary.armModuleSha256.v_m1_vtable)) ||
		summary.armModuleSha256.v_m1_upstream_h3 !== "6edd9b017c1f35712ee735475d1db88f8976d72ca928ad6a5d6da11f0d10f8ab") {
		throw new Error("Z2 M1 summary lacks the pinned artifact or exact upstream H3 KPF1 module digest");
	}
	if (withC1 && (summary.c1UpstreamRun !== 53100983823 || summary.c1UpstreamArtifact !== 18385754368 ||
		summary.armImplementationClass?.v_m1_vtable !== "manual_simd_v128" ||
		summary.armImplementationClass?.v_m1_upstream_h3 !== "h3_mem1_bridge_arithmetic" ||
		summary.armImplementationClass?.v_m1_upstream_c1 !== "llvm_auto_simd_upstream_primitives_c" ||
		summary.armModuleSha256?.v_m1_vtable !== "73044ac20ab1591b9b6e022546edf90b7d814b3a8627af99b8c28c974f052eb2" ||
		summary.armModuleSha256?.v_m1_upstream_c1 !== "34f6a5740a171a90405347802550aaae534b8a01f4ec4f8a26b59fe6216cdf71")) {
		throw new Error("Z2 four-arm M1 producer or module provenance mismatch");
	}
	const expectedOperations = [
		"vtable_solid_rects_32", "vtable_copy_rect_32_disjoint", "vtable_copy_rect_32_overlap",
		"vtable_blend_rects_8888_sca220", "vtable_blend_rects_8888_af255",
		"vtable_blend_rects_8888_af200", "vtable_blend_rects_8888_clipped_2rect",
	];
	const expectedKeys = new Set(expectedOperations.flatMap((op) => [op + "/64x64", op + "/256x256"]));
	const arms = ["v_stock", "v_m1_vtable", "v_m1_upstream_h3"];
	if (withC1) arms.push("v_m1_upstream_c1");
	if (checkedBacking) arms.push("v_m1_upstream_c1_directional");
	if (upProbe) arms.push("v_m1_upstream_c1_up");
	const resultMaps = {};
	for (const arm of arms) {
		const output = readText(findUniqueArtifactFile(root, arm + "-stdout.txt", "Z2 live M1 vtable"));
		const records = [...output.matchAll(/^Z2_VTABLE_M1_RESULT (\{.*\})$/gm)].map((match) => JSON.parse(match[1]));
		const map = new Map();
		for (const record of records) {
			const key = record.op + "/" + record.w + "x" + record.h;
			const validSamples = Array.isArray(record.samples) && record.samples.length === 4 &&
				record.samples.every((sample) => Number.isFinite(sample) && sample > 0);
			if (!expectedKeys.has(key) || map.has(key) || !shaPattern.test(record.dst_sha256 ?? "") ||
				!Number.isFinite(record.qpc_ms) || record.qpc_ms <= 0 ||
				record.warmup !== 4 || record.rounds !== 4 || record.round_iters !== 16 ||
				record.iters !== 64 || record.ok_count !== 64 || !validSamples ||
				!Number.isFinite(record.qpc_batch_median_ms) || record.qpc_batch_median_ms <= 0 ||
				(record.qpc_batch_iqr_ms != null && (!Number.isFinite(record.qpc_batch_iqr_ms) || record.qpc_batch_iqr_ms < 0))) {
				throw new Error("Z2 M1 " + arm + " has an invalid or duplicate QPC record: " + JSON.stringify(record));
			}
			map.set(key, record);
		}
		if (map.size !== 14 || [...expectedKeys].some((key) => !map.has(key))) {
			throw new Error("Z2 M1 " + arm + " must contain the exact 14 operation/size pairs; actual=" + JSON.stringify([...map.keys()].sort()));
		}
		resultMaps[arm] = map;
	}
	const rows = [...expectedKeys].map((key) => {
		const stock = resultMaps.v_stock.get(key);
		const manual = resultMaps.v_m1_vtable.get(key);
		const upstream = resultMaps.v_m1_upstream_h3.get(key);
		const c1 = withC1 ? resultMaps.v_m1_upstream_c1.get(key) : null;
		const dir = checkedBacking ? resultMaps.v_m1_upstream_c1_directional.get(key) : null;
		const up = upProbe ? resultMaps.v_m1_upstream_c1_up.get(key) : null;
		if (stock.dst_sha256 !== manual.dst_sha256 || stock.dst_sha256 !== upstream.dst_sha256 ||
			(withC1 && stock.dst_sha256 !== c1.dst_sha256) || (checkedBacking && stock.dst_sha256 !== dir.dst_sha256) ||
			(upProbe && stock.dst_sha256 !== up.dst_sha256)) {
			throw new Error("Z2 M1 same-case output SHA-256 parity failed for " + key);
		}
		return {
			op: stock.op,
			size: stock.w + "x" + stock.h,
			stockQpcMs: stock.qpc_ms,
			manualVtableQpcMs: manual.qpc_ms,
			manualVtableSpeedupVsStock: Number((stock.qpc_ms / manual.qpc_ms).toFixed(2)),
			upstreamH3QpcMs: upstream.qpc_ms,
			upstreamH3SpeedupVsStock: Number((stock.qpc_ms / upstream.qpc_ms).toFixed(2)),
			manualVtableBatchIqrMs: manual.qpc_batch_iqr_ms ?? null,
			upstreamH3BatchIqrMs: upstream.qpc_batch_iqr_ms ?? null,
			samples: manual.samples,
			outputSha256: stock.dst_sha256,
			...(withC1 ? {
				upstreamC1QpcMs: c1.qpc_ms,
				upstreamC1SpeedupVsStock: Number((stock.qpc_ms / c1.qpc_ms).toFixed(2)),
				upstreamC1BatchIqrMs: c1.qpc_batch_iqr_ms,
				upstreamC1Samples: c1.samples,
				upstreamC1SlowerThanStock: c1.qpc_ms > stock.qpc_ms,
			} : {}),
			...(checkedBacking ? {
				checkedBackingQpcMs: dir.qpc_ms,
				checkedBackingSpeedupVsStock: Number((stock.qpc_ms / dir.qpc_ms).toFixed(2)),
				checkedBackingSpeedupVsControl: Number((c1.qpc_ms / dir.qpc_ms).toFixed(2)),
				checkedBackingBatchIqrMs: dir.qpc_batch_iqr_ms,
				checkedBackingSamples: dir.samples,
				checkedBackingSlowerThanStock: dir.qpc_ms > stock.qpc_ms,
				checkedBackingSlowerThanControl: dir.qpc_ms > c1.qpc_ms,
			} : {}),
			...(upProbe ? {
				upQpcMs: up.qpc_ms, upSpeedupVsCheckedBacking: Number((dir.qpc_ms / up.qpc_ms).toFixed(2)),
				upSpeedupVsStock: Number((stock.qpc_ms / up.qpc_ms).toFixed(2)), upBatchIqrMs: up.qpc_batch_iqr_ms,
				upSamples: up.samples, upSlowerThanCheckedBacking: up.qpc_ms > dir.qpc_ms, upSlowerThanStock: up.qpc_ms > stock.qpc_ms,
			} : {}),
		};
	});
	const summaryRows = summary.rows;
	if (!Array.isArray(summaryRows) || summaryRows.length !== 14) throw new Error("Z2 M1 summary must contain exactly 14 measured rows");
	const summaryMap = new Map(summaryRows.map((row) => [row.op + "/" + row.size, row]));
	if (summaryMap.size !== 14 || [...expectedKeys].some((key) => !summaryMap.has(key))) {
		throw new Error("Z2 M1 summary row inventory differs from raw guest results");
	}
	for (const row of rows) {
		const summaryRow = summaryMap.get(row.op + "/" + row.size);
		const manual = resultMaps.v_m1_vtable.get(row.op + "/" + row.size);
		const upstream = resultMaps.v_m1_upstream_h3.get(row.op + "/" + row.size);
		const c1 = withC1 ? resultMaps.v_m1_upstream_c1.get(row.op + "/" + row.size) : null;
		const dir = checkedBacking ? resultMaps.v_m1_upstream_c1_directional.get(row.op + "/" + row.size) : null;
		if (summaryRow.stock_ms !== row.stockQpcMs || summaryRow.vtable_ms !== row.manualVtableQpcMs ||
			summaryRow.h3_up_ms !== row.upstreamH3QpcMs ||
			summaryRow.spd !== row.manualVtableSpeedupVsStock.toFixed(2) + "x" ||
			summaryRow.h3_up_spd !== row.upstreamH3SpeedupVsStock.toFixed(2) + "x" ||
			(summaryRow.iqr_b ?? null) !== (manual.qpc_batch_iqr_ms ?? null) ||
			(summaryRow.h3_up_iqr_b ?? null) !== (upstream.qpc_batch_iqr_ms ?? null) ||
			JSON.stringify(summaryRow.samples) !== JSON.stringify(manual.samples) || summaryRow.sha !== row.outputSha256.slice(0, 12) ||
			(withC1 && (summaryRow.c1_up_ms !== row.upstreamC1QpcMs ||
				summaryRow.c1_up_spd !== row.upstreamC1SpeedupVsStock.toFixed(2) + "x" ||
				summaryRow.c1_up_iqr_b !== c1.qpc_batch_iqr_ms)) ||
			(checkedBacking && (summaryRow.c1_directional_ms !== row.checkedBackingQpcMs ||
				summaryRow.c1_directional_spd !== row.checkedBackingSpeedupVsStock.toFixed(2) + "x" ||
				summaryRow.c1_directional_iqr_b !== dir.qpc_batch_iqr_ms ||
				summaryRow.c1_directional_speedup_vs_control !== row.checkedBackingSpeedupVsControl.toFixed(2) + "x"))) {
			throw new Error("Z2 M1 summary/raw QPC row mismatch for " + row.op + "/" + row.size + ": " + JSON.stringify(summaryRow));
		}
	}
	const expectedCommits = { solid_rects: 136, copy_rect_disjoint: 136, copy_rect_overlap: 272, blend_rects: 680 };
	const validatePe = (stats, label) => {
		if (stats?.liveWineModeDAccepted !== true || stats.pageSliceStatsStatus !== "observed" ||
			exactNumber(stats.x86FallbackCalls, 0, label + ".x86FallbackCalls") !== 0 ||
			exactNumber(stats.copyAccounting?.pixelStagingBytes, 0, label + ".pixelStagingBytes") !== 0 ||
			!nonNegativeInteger(stats.copyAccounting?.metadataCopyBytes) || stats.copyAccounting.metadataCopyBytes <= 0 ||
			!stats.slotCommits || Object.entries(expectedCommits).some(([name, value]) => stats.slotCommits[name] !== value) ||
			!stats.copyRectSizes || stats.copyRectSizes["64x64"] !== 68 || stats.copyRectSizes["256x256"] !== 68 ||
			!Number.isSafeInteger(stats.multiRectCalls) || stats.multiRectCalls < 136) {
			throw new Error("Z2 M1 " + label + " PE accounting/parity contract mismatch: " + JSON.stringify(stats));
		}
	};
	validatePe(summary.peStats, "manual_v128");
	validatePe(summary.upstreamH3?.peStats, "upstream_h3");
	const validateCow = (cow, ordered, label) => {
		if (!cow || !ordered || !Number.isSafeInteger(cow.pageFaultUnwinds) || cow.pageFaultUnwinds < 4 ||
			!Number.isSafeInteger(cow.sameRipRestarts) || cow.sameRipRestarts < 4 ||
			exactNumber(cow.multiRectPreflightFaults, 1, label + ".multiRectPreflightFaults") !== 1 ||
			exactNumber(cow.preAcceptUnsupportedCalls, 0, label + ".preAcceptUnsupportedCalls") !== 0 ||
			exactNumber(cow.postAcceptFaultCalls, 0, label + ".postAcceptFaultCalls") !== 0 ||
			exactNumber(cow.x86FallbackCalls, 0, label + ".x86FallbackCalls") !== 0 ||
			exactNumber(ordered.faultRect, 1, label + ".faultRect") !== 1 ||
			!Number.isSafeInteger(ordered.faultIdx) || !Number.isSafeInteger(ordered.commitIdx) || ordered.commitIdx <= ordered.faultIdx) {
			throw new Error("Z2 M1 " + label + " ordered fault-rectangle COW proof is invalid: " + JSON.stringify({ cow, ordered }));
		}
		return { pageFaultUnwinds: cow.pageFaultUnwinds, sameRipRestarts: cow.sameRipRestarts,
			multiRectPreflightFaults: cow.multiRectPreflightFaults, faultRect: ordered.faultRect,
			faultIndex: ordered.faultIdx, commitIndex: ordered.commitIdx, x86FallbackCalls: cow.x86FallbackCalls };
	};
	const manualFault = validateCow(summary.cowStats, summary.orderedMultiRectCow, "manual_v128");
	const upstreamFault = validateCow(summary.upstreamH3?.cowStats, summary.upstreamH3?.orderedMultiRectCow, "upstream_h3");
	if (!checkedBacking && (manualFault.faultIndex !== 3 || manualFault.commitIndex !== 4 || upstreamFault.faultIndex !== 19 || upstreamFault.commitIndex !== 20)) {
		throw new Error("Z2 M1 strict fault/commit ordering indices differ from the reviewed run: " + JSON.stringify({ manualFault, upstreamFault }));
	}
	const validateGuestCounter = (counter, label) => {
		if (!counter || !Number.isSafeInteger(counter.accepted) || counter.accepted < 1088 || (!checkedBacking && counter.accepted !== 1092) ||
			exactNumber(counter.stock_x86, 0, label + ".stock_x86") !== 0 ||
			exactNumber(counter.pre_accept_fb, 0, label + ".pre_accept_fb") !== 0 ||
			exactNumber(counter.post_accept_err, 0, label + ".post_accept_err") !== 0) {
			throw new Error("Z2 M1 guest counter contract mismatch for " + label + ": " + JSON.stringify(counter));
		}
	};
	validateGuestCounter(summary.mainGuestCounter, "manual_v128");
	validateGuestCounter(summary.upstreamH3?.mainGuestCounter, "upstream_h3");
	let c1Fault = null;
	let checkedBackingFault = null;
	let copyCounters = null;
	let upFault = null;
	let upEvidence = null;
	if (withC1) {
		const c1 = summary.upstreamC1;
		const provenance = c1?.provenance;
		const manifest = c1?.manifest;
		const emission = parseJson(findUniqueArtifactFile(root, "c1-write-probe.json", "Z2 M1 C1"));
		const rawSha = "43417bcd1107089437b2cbd1ef355dfffbb0f8d9d74d6ff1fde5c777b574f3d2";
		const liveSha = "34f6a5740a171a90405347802550aaae534b8a01f4ec4f8a26b59fe6216cdf71";
		if (c1?.implementationClass !== "llvm_auto_simd_upstream_primitives_c" ||
			c1.selectedExport !== "kwfex_wine_dib_prim_dispatch_v1" ||
			provenance?.schema !== "kwfex.c1.wine-m1-provenance.v1" ||
			provenance.c1CheckoutCommit !== "b31ac75c332dd967c941751f38493c39e0e39470" ||
			provenance.upstreamWine?.repository !== "https://github.com/wine-mirror/wine" ||
			provenance.upstreamWine?.commit !== "db11d0fe6a169c457e23d007e20404643d067aa8" ||
			provenance.upstreamWine?.sourceFile !== "dlls/win32u/dibdrv/primitives.c" ||
			provenance.upstreamWine?.sourceSha256 !== "68528dac692d2aeccde99cc364dcd886a0334305b4c0c251e4963dfb244e650b" ||
			provenance.upstreamWine?.pixel_math_changes !== 0 || provenance.adaptedBoundary?.pixel_math_changes !== 0 ||
			provenance.c1PreflightShim?.sha256 !== "78ff8437f02dbb80aec6568e8eb53951efbe1bec7b23148b71c741f48884670e" ||
			provenance.objects?.simdWine?.sha256 !== "dbbe1f9e35c05d1276058b561afa1f9d4ec1f8b3125af1b441518814364d436d" ||
			provenance.objects?.preflightShim?.sha256 !== "0938d2ecead7bda10dc670ea0d71791b2a4e807fcad78fc9da06487120defbee" ||
			provenance.dispatcher?.callPaths?.solid?.at(-1) !== "solid_rects_32" ||
			provenance.dispatcher?.callPaths?.copy?.at(-1) !== "copy_rect_32" ||
			provenance.dispatcher?.callPaths?.blend?.at(-1) !== "blend_rects_8888" ||
			provenance.finalWasmSha256?.["wine-m1-vtable-auto-simd-up64.wasm"] !== rawSha ||
			provenance.dispatcher?.export !== c1.selectedExport || provenance.dispatcher?.requestBytes !== 192 ||
			manifest?.schema !== "kwfex.c1.wine-m1-vtable-artifact.v1" ||
			manifest.upstreamWine?.commit !== provenance.upstreamWine.commit || manifest.upstreamWine?.pixel_math_changes !== 0 ||
			manifest.scalar_control_and_auto_simd?.["wine-m1-vtable-auto-simd-up64.wasm"] !== rawSha ||
			JSON.stringify(c1.liveEmission) !== JSON.stringify(emission) ||
			emission.file !== "wine-m1-vtable-auto-simd-up64-wp.wasm" || emission.emitWriteProbeImport !== true ||
			emission.rawSha256 !== "2fc2af10465b115b414fe758ffe4908e974096f6662566f35d6f3fb48f82f1bd" ||
			emission.reproducedSha256 !== rawSha || emission.liveSha256 !== liveSha ||
			emission.emitterRevision !== "cab9dcb72203d8d272fdd285e645e56ad4e88662") {
			throw new Error("Z2 M1 C1 upstream Wine arithmetic or live write-probe provenance mismatch");
		}
		validatePe(c1.peStats, "upstream_c1");
		c1Fault = validateCow(c1.cowStats, c1.orderedMultiRectCow, "upstream_c1");
		validateGuestCounter(c1.mainGuestCounter, "upstream_c1");
		if (!checkedBacking && (c1Fault.faultIndex !== 19 || c1Fault.commitIndex !== 20)) {
			throw new Error("Z2 M1 C1 ordered COW indices mismatch");
		}
		for (const [arm, startup, pe, cow] of [
			["v_m1_vtable", summary.startupStats, summary.peStats, summary.cowStats],
			["v_m1_upstream_h3", summary.upstreamH3.startupStats, summary.upstreamH3.peStats, summary.upstreamH3.cowStats],
			["v_m1_upstream_c1", c1.startupStats, c1.peStats, c1.cowStats],
			...(checkedBacking ? [["v_m1_upstream_c1_directional", summary.upstreamC1Directional?.startupStats,
				summary.upstreamC1Directional?.peStats, summary.upstreamC1Directional?.cowStats]] : []),
		]) {
			for (const [suffix, embedded] of [["startup-stats.json", startup], ["stats.json", pe], ["cow-stats.json", cow]]) {
				const raw = parseJson(findUniqueArtifactFile(root, arm + "-" + suffix, "Z2 M1 " + arm));
				if (JSON.stringify(raw) !== JSON.stringify(embedded)) throw new Error("Z2 M1 raw stats mismatch: " + arm + "/" + suffix);
				if (arm === "v_m1_upstream_c1" && (raw.moduleSha256 !== liveSha || raw.wasmFile !== emission.file ||
					!(raw.hostOverhead?.writeProbeCalls > 0))) throw new Error("Z2 M1 C1 live module or write probe mismatch");
				if (arm === "v_m1_upstream_c1_directional" && (raw.moduleSha256 !== pinnedArtifact.checkedBackingSource.sha256 ||
					raw.wasmFile !== emission.file || raw.implementationClass !== "llvm_auto_simd_upstream_primitives_c" ||
					(suffix !== "startup-stats.json" && !(raw.hostOverhead?.writeProbeCalls > 0)))) throw new Error("Z2 M1 checked backing module or write probe mismatch");
			}
			const stderr = readText(findUniqueArtifactFile(root, arm + "-stderr.txt", "Z2 M1 " + arm)).trim();
			const counter = stderr.match(/^Z2_VTABLE_M1_GUEST_COUNTERS accepted=(\d+) stock_x86=0 pre_accept_fb=0 post_accept_err=0$/);
			const expectedAccepted = arm === "v_m1_vtable" ? summary.mainGuestCounter.accepted : arm === "v_m1_upstream_h3"
				? summary.upstreamH3.mainGuestCounter.accepted : arm === "v_m1_upstream_c1" ? c1.mainGuestCounter.accepted
				: summary.upstreamC1Directional.mainGuestCounter.accepted;
			if (!counter || Number(counter[1]) !== expectedAccepted || (!checkedBacking && expectedAccepted !== 1092)) {
				throw new Error("Z2 M1 raw guest fallback counters mismatch: " + arm);
			}
			const cowLog = readText(findUniqueArtifactFile(root, arm + "-cow-probe.log", "Z2 M1 " + arm));
			if (!/^code=0\r?\nZ2_LIVE_VTABLE_M1_COW_FORK_PASS=1 multi_rect_single_blend=1 parent_intact=1\r?$/m.test(cowLog)) {
				throw new Error("Z2 M1 COW parent integrity proof missing: " + arm);
			}
			const trace = cow.faultTrace;
			const faultIdx = trace?.findIndex((e) => e.event === "multi_rect_preflight_fault") ?? -1;
			const fault = trace?.[faultIdx];
			const commitIdx = trace?.findIndex((e, i) => i > faultIdx && e.event === "same_rip_restart_commit" &&
				e.cpuPtr === fault?.cpuPtr && e.reqVa === fault?.reqVa && e.op === fault?.op && e.numRects === fault?.numRects) ?? -1;
			if (faultIdx < 0 || fault?.faultRect !== 1 || fault?.numRects !== 2 || commitIdx <= faultIdx) {
				throw new Error("Z2 M1 raw ordered COW restart missing: " + arm);
			}
		}
	}
	if (checkedBacking) {
		const dir = summary.upstreamC1Directional;
		const source = pinnedArtifact.checkedBackingSource;
		const manifest = dir?.manifest;
		const comparison = summary.c1ControlVsDirectional;
		if (dir?.implementationClass !== "llvm_auto_simd_upstream_primitives_c" || dir.copyImplementation !== "checked_backing_memmove" ||
			dir.selectedExport !== "kwfex_wine_dib_prim_dispatch_v1" ||
			summary.armImplementationClass?.v_m1_upstream_c1_directional !== dir.implementationClass ||
			summary.armModuleSha256?.v_m1_upstream_c1_directional !== source.sha256 ||
			dir.source?.runId !== source.runId || dir.source?.artifact !== source.artifact ||
			dir.source?.mergeRef !== source.mergeRef || dir.source?.sha256 !== source.sha256 ||
			manifest?.schema !== "kwfex.c1.wine-m1-vtable-live.v1" || manifest.c1CheckoutCommit !== source.mergeRef ||
			manifest.modules?.up64?.sha256 !== source.sha256 || manifest.modules?.up64?.file !== "wine-m1-vtable-auto-simd-up64-wp.wasm" ||
			manifest.options?.emitWriteProbeImport !== true || manifest.addedImport?.module !== "kwfex_guestva" ||
			manifest.addedImport?.name !== "check_write" || manifest.addedImport?.kind !== "function" ||
			!shaPattern.test(summary.armModuleSha256.v_m1_upstream_c1 ?? "") ||
			summary.armModuleSha256.v_m1_upstream_c1 === source.sha256 ||
			!comparison || comparison.controlSha256 !== summary.armModuleSha256.v_m1_upstream_c1 ||
			comparison.directionalSha256 !== source.sha256 || comparison.qpcUnit !== "ms" ||
			comparison.speedup !== "control_ms / directional_ms" || !Array.isArray(comparison.rows) || comparison.rows.length !== 14) {
			throw new Error("Z2 M1 checked backing C1 source, module or comparison provenance mismatch");
		}
		validatePe(dir.peStats, "upstream_c1_directional");
		checkedBackingFault = validateCow(dir.cowStats, dir.orderedMultiRectCow, "upstream_c1_directional");
		validateGuestCounter(dir.mainGuestCounter, "upstream_c1_directional");
		const count = (value) => {
			if (!(Number.isSafeInteger(value) && value >= 0) && !(typeof value === "string" && /^\d+$/.test(value))) {
				throw new Error("Z2 M1 invalid copy counter: " + JSON.stringify(value));
			}
			return BigInt(value);
		};
		const validateCopyCounters = (stats, label) => {
			const execution = stats?.copyExecution;
			if (!execution?.attribution || !execution.scope) throw new Error("Z2 M1 missing copy telemetry: " + label);
			for (const [kind, sizes, commits] of [["disjoint", ["64x64", "256x256"], 136], ["overlap", ["60x60", "252x252"], 272]]) {
				const group = execution[kind];
				if (!group?.total || !group.bySize || Object.keys(group.bySize).sort().join() !== sizes.slice().sort().join() ||
					count(group.total.commits) !== BigInt(commits) || count(group.total.dispatchCalls) < BigInt(commits)) {
					throw new Error("Z2 M1 copy counter inventory mismatch: " + label + "/" + kind);
				}
				for (const [size, bucket] of Object.entries(group.bySize)) {
					const [w, h] = size.split("x").map(BigInt);
					if (count(bucket.commits) === 0n || count(bucket.requests) < count(bucket.commits) ||
						count(bucket.dispatchCalls) < count(bucket.commits) || count(bucket.dispatchesWithoutStats) !== 0n ||
						count(bucket.hostPreflightsWithoutStats) !== 0n || count(bucket.logicalBytesPerPlane) !== count(bucket.requests) * w * h * 4n ||
						(kind === "disjoint" && count(bucket.commits) !== count(stats.copyRectSizes[size]))) {
						throw new Error("Z2 M1 copy counter bucket mismatch: " + label + "/" + kind + "/" + size);
					}
				}
				for (const field of ["rawReadBytes", "rawWriteBytes", "pageSliceHits", "pageSliceMisses", "writePermissionProbes", "successfulRawStoreBytes"]) count(group.total[field]);
				for (const [field, total] of Object.entries(group.total)) {
					const sum = Object.values(group.bySize).reduce((n, bucket) => n + count(bucket[field]), 0n);
					if (sum !== count(total)) throw new Error("Z2 M1 copy counter total mismatch: " + label + "/" + kind + "/" + field);
				}
			}
			return { disjoint: execution.disjoint, overlap: execution.overlap };
		};
		copyCounters = { bytewise: validateCopyCounters(summary.upstreamC1.peStats, "bytewise"),
			checkedBacking: validateCopyCounters(dir.peStats, "checked_backing") };
		const comparisonRows = new Map(comparison.rows.map((r) => [r.op + "/" + r.size, r]));
		if (comparisonRows.size !== 14) throw new Error("Z2 M1 checked backing comparison has duplicate rows");
		for (const row of rows) {
			const c = comparisonRows.get(row.op + "/" + row.size);
			if (!c || c.control_ms !== row.upstreamC1QpcMs || c.directional_ms !== row.checkedBackingQpcMs ||
				c.speedup !== row.checkedBackingSpeedupVsControl.toFixed(2) + "x") {
				throw new Error("Z2 M1 checked backing comparison differs from raw QPC: " + row.op + "/" + row.size);
			}
		}
		if (upProbe) {
			const source = pinnedArtifact.upSource;
			const probe = summary.upProbe;
			if (probe?.run !== source.runId || probe.ref !== source.mergeRef || probe.sha256 !== source.sha256 ||
				!Array.isArray(probe.rows) || probe.rows.length !== 14) throw new Error("Z2 M1 UP source or rows mismatch");
			const arm = "v_m1_upstream_c1_up";
			const readArm = (suffix) => parseJson(findUniqueArtifactFile(root, arm + "-" + suffix, "Z2 M1 UP"));
			const [startup, pe, cow] = ["startup-stats.json", "stats.json", "cow-stats.json"].map(readArm);
			for (const raw of [startup, pe, cow]) {
				if (raw.moduleSha256 !== source.sha256 || raw.wasmFile !== "wine-m1-vtable-auto-simd-up64-wp.wasm" ||
					raw.implementationClass !== "llvm_auto_simd_upstream_primitives_c" || raw.x86FallbackCalls !== 0 ||
					raw.preAcceptUnsupportedCalls !== 0 || raw.postAcceptFaultCalls !== 0) throw new Error("Z2 M1 UP raw module or fallback mismatch");
			}
			validatePe(pe, "up");
			if (!(cow.hostOverhead?.writeProbeCalls > 0)) throw new Error("Z2 M1 UP missing COW write probes");
			const trace = cow.faultTrace ?? [];
			const faultIdx = trace.findIndex((e) => e.event === "multi_rect_preflight_fault");
			const fault = trace[faultIdx];
			const commitIdx = trace.findIndex((e, i) => i > faultIdx && e.event === "same_rip_restart_commit" &&
				e.cpuPtr === fault?.cpuPtr && e.reqVa === fault?.reqVa && e.op === fault?.op && e.numRects === fault?.numRects);
			if (faultIdx < 0 || fault?.faultRect !== 1 || fault?.numRects !== 2 || commitIdx <= faultIdx ||
				["rip", "pgd"].some((key) => fault[key] != null && fault[key] !== trace[commitIdx][key])) throw new Error("Z2 M1 UP ordered COW mismatch");
			upFault = validateCow(cow, { faultIdx, commitIdx, faultRect: fault.faultRect }, "up");
			const textFile = (suffix) => readText(findUniqueArtifactFile(root, arm + "-" + suffix, "Z2 M1 UP"));
			if (!textFile("startup-stdout.txt").includes("Z2_VTABLE_M1_INIT_ONLY=PASS") ||
				!textFile("stdout.txt").includes("Z2_VTABLE_M1_PROBE_PASS cases=14") ||
				!/^code=0\r?\nZ2_LIVE_VTABLE_M1_COW_FORK_PASS=1 multi_rect_single_blend=1 parent_intact=1\r?$/m.test(textFile("cow-probe.log"))) {
				throw new Error("Z2 M1 UP guest or COW proof missing");
			}
			const counters = (textFile("stderr.txt").match(/Z2_VTABLE_M1_GUEST_COUNTERS .*/g) ?? [])
				.map((line) => line.match(/^Z2_VTABLE_M1_GUEST_COUNTERS accepted=(\d+) stock_x86=0 pre_accept_fb=0 post_accept_err=0\r?$/));
			if (!counters.length || counters.some((counter) => !counter)) throw new Error("Z2 M1 UP guest counter mismatch");
			const accepted = Math.max(...counters.map((counter) => Number(counter[1])));
			if (accepted < 1088) throw new Error("Z2 M1 UP guest accepted count too low");
			const upCounters = validateCopyCounters(pe, "up");
			if (JSON.stringify(probe.counters) !== JSON.stringify(pe.copyExecution)) throw new Error("Z2 M1 UP raw copy counters differ from summary");
			for (const kind of ["disjoint", "overlap"]) {
				for (const [size, before] of Object.entries(copyCounters.checkedBacking[kind].bySize)) {
					const after = upCounters[kind].bySize[size];
					if (!after || after.commits !== before.commits || after.logicalBytesPerPlane !== before.logicalBytesPerPlane) {
						throw new Error("Z2 M1 UP copy counter differs: " + kind + "/" + size);
					}
				}
			}
			const probeRows = new Map(probe.rows.map((r) => [r.op + "/" + r.size, r]));
			if (probeRows.size !== 14) throw new Error("Z2 M1 UP duplicate summary rows");
			for (const row of rows) {
				const r = probeRows.get(row.op + "/" + row.size);
				if (!r || r.checked_ms !== row.checkedBackingQpcMs || r.up_ms !== row.upQpcMs ||
					r.speedup !== row.checkedBackingQpcMs / row.upQpcMs) throw new Error("Z2 M1 UP summary QPC mismatch: " + row.op + "/" + row.size);
			}
			const upBanner = readText(bannerPath).split(/\r?\n/).filter((line) => line.startsWith("Z2_UP_PROBE=PASS"));
			if (upBanner.length !== 1 || upBanner[0] !== "Z2_UP_PROBE=PASS cases=14/14 vm_halts=6/6") throw new Error("Z2 M1 UP banner mismatch");
			upEvidence = { source, copyCounters: upCounters, guestAccepted: accepted,
				writeProbeCalls: pe.hostOverhead.writeProbeCalls, cowWriteProbeCalls: cow.hostOverhead.writeProbeCalls };
		}
	}
	const vmHalts = {};
	for (const arm of arms) {
		const exit = parseJson(findUniqueArtifactFile(root, arm + "-exit.json", "Z2 live M1 vtable"));
		if (!cleanHaltTuple(exit)) throw new Error("Z2 M1 VM did not halt cleanly for " + arm + ": " + JSON.stringify(exit));
		vmHalts[arm] = exit;
	}
	const bannerChecks = withC1 ? {
		arms: "4/4", h3_class: "h3_mem1_bridge_arithmetic", c1_class: "llvm_auto_simd_upstream_primitives_c",
		c1_sha: summary.armModuleSha256.v_m1_upstream_c1.slice(0, 12), c1_pixel_math_changes: "0",
		cases: "14/14", solid: "136", copy_disjoint: "136", copy_overlap: "272", blend: "680",
		multi_rect_calls: String(summary.multiRectCalls), pixel_staging_bytes: "0",
		cow_pf: String(summary.cowStats.pageFaultUnwinds), cow_restarts: String(summary.cowStats.sameRipRestarts),
		multi_pf: "1", fault_rect: "1", man_stock_x86: "0", h3_up_accepted: checkedBacking ? String(summary.upstreamH3.mainGuestCounter.accepted) : "1092", h3_up_stock_x86: "0",
		h3_up_fault_rect: "1", h3_up_multi_pf: "1", c1_up_accepted: checkedBacking ? String(summary.upstreamC1.mainGuestCounter.accepted) : "1092", c1_up_stock_x86: "0",
		c1_up_pre_accept_fb: "0", c1_up_post_accept_err: "0", c1_up_fault_rect: "1", c1_up_multi_pf: "1",
		c1_up_cow_pf: String(c1Fault.pageFaultUnwinds), c1_up_cow_restarts: String(c1Fault.sameRipRestarts), vm_halts: "4/4",
		...(checkedBacking ? { arms: "5/5", vm_halts: "5/5", c1_dir_sha: pinnedArtifact.checkedBackingSource.sha256.slice(0, 12),
			c1_dir_accepted: String(summary.upstreamC1Directional.mainGuestCounter.accepted), c1_dir_fault_rect: "1", c1_dir_cow_pf: String(checkedBackingFault.pageFaultUnwinds),
			c1_dir_cow_restarts: String(checkedBackingFault.sameRipRestarts) } : {}),
	} : {
		arms: "3/3", cases: "14/14", solid: String(summary.peStats.slotCommits.solid_rects),
		copy_disjoint: String(summary.peStats.slotCommits.copy_rect_disjoint),
		copy_overlap: String(summary.peStats.slotCommits.copy_rect_overlap),
		blend: String(summary.peStats.slotCommits.blend_rects),
		multi_rect_calls: String(summary.peStats.multiRectCalls),
		layout_checks: String(summary.hostOverhead.totalLayoutChecks),
		layout_cached: String(summary.hostOverhead.totalLayoutCached),
		pixel_staging_bytes: "0", metadata_copy_bytes: String(summary.peStats.copyAccounting.metadataCopyBytes),
		cow_pf: String(summary.cowStats.pageFaultUnwinds), cow_restarts: String(summary.cowStats.sameRipRestarts),
		multi_pf: "1", fault_rect: "1", man_stock_x86: "0",
		h3_up_accepted: "1092", h3_up_stock_x86: "0", h3_up_pre_accept_fb: "0", h3_up_post_accept_err: "0",
		h3_up_fault_rect: "1", h3_up_multi_pf: "1",
		h3_up_cow_pf: String(summary.upstreamH3.cowStats.pageFaultUnwinds),
		h3_up_cow_restarts: String(summary.upstreamH3.cowStats.sameRipRestarts), vm_halts: "3/3",
	};
	for (const [key, expected] of Object.entries(bannerChecks)) {
		if (fields[key] !== expected) throw new Error("Z2 M1 banner " + key + " mismatch: actual=" + JSON.stringify(fields[key]) + " expected=" + JSON.stringify(expected));
	}
	if (Object.keys(fields).length !== Object.keys(bannerChecks).length) throw new Error("Z2 M1 summary banner has unexpected or missing fields");
	return {
		schema: upProbe ? "c3.z2-live-vtable-m1-up-probe-import.v1" : checkedBacking ? "c3.z2-live-vtable-m1-checked-backing-import.v1"
			: withC1 ? "c3.z2-live-vtable-m1-c1-import.v1" : "c3.z2-live-vtable-m1-import.v1",
		status: "live_verified_m1",
		liveLinuxIntegration: true,
		evidenceClass: "live_abi10_linux",
		classification: upProbe ? "live_abi10_linux_six_arm_wine11_m1_vtable" : checkedBacking ? "live_abi10_linux_five_arm_wine11_m1_vtable"
			: withC1 ? "live_abi10_linux_four_arm_wine11_m1_vtable" : "live_abi10_linux_three_arm_wine11_m1_vtable",
		arithmeticProvenance: "h3_mem1_bridge_arithmetic",
		upstreamWineArithmeticLiveStatus: withC1 ? "live_verified_c1_upstream_primitives_c" : "pending_c1_upstream_c1_arm",
		provenanceDetail: withC1
			? "H3 uses mem1 bridge arithmetic from dibdrv_zc.o. C1 uses LLVM auto SIMD compiled from upstream Wine primitives.c pixel bodies with an adapted GuestVA boundary and request-wide preflight shim; the live write-probe module is distinct from the reproduced C1 module."
			: "Wine primitive_funcs vtable dispatch uses the H3 KPF1 component linked from dibdrv_zc.o; its reported mem1 bridge path is KPF1 -> zc_dispatch_single -> kwfex_dib_zc_blend_8888 -> zc_blend_8888_px. This is not compiled upstream Wine primitives.c arithmetic.",
		producerSchema: summary.schema,
		policy: summary.policy,
		contract: summary.contract,
		m1LiveRoute: summary.m1LiveRoute,
		provenance: { ...pinnedArtifact, upstreamH3ModuleSha256: summary.armModuleSha256.v_m1_upstream_h3 },
		producerInputs: {
			c2KernelArtifact: summary.c2KernelArtifact,
			h3ManualArtifact: summary.h3ManualArtifact,
			h3UpstreamRun: summary.h3UpstreamRun,
			h3UpstreamArtifact: summary.h3UpstreamArtifact,
			armModuleSha256: summary.armModuleSha256,
			...(withC1 ? { c1UpstreamRun: summary.c1UpstreamRun, c1UpstreamArtifact: summary.c1UpstreamArtifact } : {}),
		},
		artifactId: pinnedArtifact.artifactId,
		runId: pinnedArtifact.runId,
		jobId: pinnedArtifact.jobId,
		caseCount: rows.length,
		arms: arms,
		rows,
		parityCases: rows.length,
		pixelStagingBytes: summary.peStats.copyAccounting.pixelStagingBytes,
		metadataCopyBytes: summary.peStats.copyAccounting.metadataCopyBytes,
		copyAccountingScope: "M1 PE probe aggregate; same producer window as its copy accounting counters",
		faultHandling: { manualV128: manualFault, upstreamH3: upstreamFault, ...(withC1 ? { upstreamC1: c1Fault } : {}),
			...(checkedBacking ? { checkedBackingC1: checkedBackingFault } : {}), ...(upProbe ? { upProbe: upFault } : {}) },
		vmHalts: { count: Object.keys(vmHalts).length, expected: arms.length, arms: vmHalts },
		upstreamC1M1Status: withC1 ? "live_verified_c1_upstream_primitives_c" : "pending_live_c1_wiring",
		...(withC1 ? {
			c1ArithmeticProvenance: "llvm_auto_simd_upstream_primitives_c",
			c1Provenance: {
				upstreamWine: summary.upstreamC1.provenance.upstreamWine,
				adaptedBoundary: summary.upstreamC1.provenance.adaptedBoundary,
				preflightShim: summary.upstreamC1.provenance.c1PreflightShim,
				dispatcher: summary.upstreamC1.provenance.dispatcher,
				liveEmission: summary.upstreamC1.liveEmission,
				writeProbeCalls: summary.upstreamC1.peStats.hostOverhead.writeProbeCalls,
				cowWriteProbeCalls: summary.upstreamC1.cowStats.hostOverhead.writeProbeCalls,
			},
			c1SlowerThanStock: rows.filter((row) => row.upstreamC1SlowerThanStock).map(({ op, size, stockQpcMs, upstreamC1QpcMs }) =>
				({ op, size, stockQpcMs, upstreamC1QpcMs })),
			comparisonScope: "Same Wine 11 run, operation and size; C1 versus stock uses 64 timed calls after four warmups. Regressions use unrounded QPC values. No whole-game claim.",
		} : {}),
		...(checkedBacking ? {
			checkedBackingProvenance: { source: pinnedArtifact.checkedBackingSource, manifest: summary.upstreamC1Directional.manifest,
				controlSha256: summary.armModuleSha256.v_m1_upstream_c1, copyImplementation: "checked_backing_memmove",
				writeProbeCalls: summary.upstreamC1Directional.peStats.hostOverhead.writeProbeCalls,
				cowWriteProbeCalls: summary.upstreamC1Directional.cowStats.hostOverhead.writeProbeCalls },
			copyCounters,
			copyCounterScope: "Per kind and rectangle size, including failed requests; logical bytes describe geometry. Raw kernel bytes include preflight; inline stores are not raw stores.",
			copyComparisons: rows.filter((r) => ["vtable_copy_rect_32_disjoint", "vtable_copy_rect_32_overlap"].includes(r.op))
				.map((r) => {
					const kind = r.op === "vtable_copy_rect_32_overlap" ? "overlap" : "disjoint";
					const counterSize = kind === "overlap" ? ({ "64x64": "60x60", "256x256": "252x252" })[r.size] : r.size;
					return { op: r.op, size: r.size, kind, counterSize, bytewiseQpcMs: r.upstreamC1QpcMs,
						checkedBackingQpcMs: r.checkedBackingQpcMs, speedup: r.checkedBackingSpeedupVsControl,
						slowerThanControl: r.checkedBackingSlowerThanControl };
				}),
			checkedBackingSlowerThanControl: rows.filter((r) => r.checkedBackingSlowerThanControl)
				.map(({ op, size, upstreamC1QpcMs, checkedBackingQpcMs }) => ({ op, size, upstreamC1QpcMs, checkedBackingQpcMs })),
			checkedBackingSlowerThanStock: rows.filter((r) => r.checkedBackingSlowerThanStock)
				.map(({ op, size, stockQpcMs, checkedBackingQpcMs }) => ({ op, size, stockQpcMs, checkedBackingQpcMs })),
			checkedBackingComparisonScope: "Same run and operation/size across separate boots; speedup is control QPC / checked backing QPC. Slowdowns use unrounded QPC.",
		} : {}),
		...(upProbe ? {
			upProvenance: { source: upEvidence.source, checkedBackingSha256: pinnedArtifact.checkedBackingSource.sha256,
				guestAccepted: upEvidence.guestAccepted, writeProbeCalls: upEvidence.writeProbeCalls, cowWriteProbeCalls: upEvidence.cowWriteProbeCalls },
			upCopyCounters: upEvidence.copyCounters,
			upComparisons: rows.map(({ op, size, checkedBackingQpcMs, upQpcMs, upSpeedupVsCheckedBacking, upSlowerThanCheckedBacking }) =>
				({ op, size, checkedBackingQpcMs, upQpcMs, speedup: upSpeedupVsCheckedBacking, slowerThanCheckedBacking: upSlowerThanCheckedBacking })),
			upSlowerThanCheckedBacking: rows.filter((r) => r.upSlowerThanCheckedBacking)
				.map(({ op, size, checkedBackingQpcMs, upQpcMs }) => ({ op, size, checkedBackingQpcMs, upQpcMs })),
			upSlowerThanStock: rows.filter((r) => r.upSlowerThanStock)
				.map(({ op, size, stockQpcMs, upQpcMs }) => ({ op, size, stockQpcMs, upQpcMs })),
			upComparisonScope: "Same Wine operation and size across separate boots; speedup is checked backing QPC / UP QPC. Slowdowns use unrounded QPC.",
		} : {}),
		banner: fields,
	};
}

function parseZ2WineMultiOp(root, pinnedArtifact = Z2_WINE_MULTIOP) {
	const summaryPath = findUniqueArtifactFile(root, "live-wine-multiop-summary.json", "Z2 live Wine multi-op");
	const bannerPath = findUniqueArtifactFile(root, "summary-banner.txt", "Z2 live Wine multi-op");
	const summary = parseJson(summaryPath);
	const isV6 = summary.schema === "z2.abi10.live_wine_multiop.summary.v6";
	const isV5 = summary.schema === "z2.abi10.live_wine_multiop.summary.v5" || isV6;
	const lines = readText(bannerPath).trim().split(/\r?\n/).map((line) => line.trim()).filter(Boolean);
	const v5Contract = isV5 ? Z2_MULTIOP_V5_CONTRACTS[summary.ops] : null;
	const operations = isV5
		? (v5Contract?.operations ?? [])
		: ["blend_8888", "blend_32", "solid_32", "copy_rect_32_disjoint", "copy_rect_32_overlap", "rop_xor_32", "stretch_up_32"];
	const dimensions = ["64x64", "256x256"];
	const expectedPairs = new Set(operations.flatMap((op) => dimensions.map((size) => `${op}/${size}`)));
	const validStats = (stats, label) => {
		if (!stats || stats.liveWineModeDAccepted !== true || stats.pageSliceStatsStatus !== "observed" ||
			!stats.copyAccounting || !nonNegativeInteger(stats.copyAccounting.pixelStagingBytes) ||
			stats.copyAccounting.pixelStagingBytes !== 0 || !nonNegativeInteger(stats.copyAccounting.metadataCopyBytes) ||
			stats.copyAccounting.metadataCopyBytes <= 0 || exactNumber(stats.x86FallbackCalls, 0, `${label}.x86FallbackCalls`) !== 0) {
			throw new Error(`Z2 multi-op ${label} fails WINE-METRICS/PROTON-COUNTERS: ${JSON.stringify(stats)}`);
		}
	};
	const expectedSchema = isV6 ? "z2.abi10.live_wine_multiop.summary.v6"
		: isV5 ? "z2.abi10.live_wine_multiop.summary.v5" : "z2.abi10.live_wine_multiop.summary.v1";
	const expectedPolicy = isV5
		? "GDI-ATTRIBUTION-0101-0030+PROTON-COUNTERS-1231-2037+WINE-METRICS-1231-1918"
		: "PROTON-COUNTERS-1231-2037+WINE-METRICS-1231-1918";
	const expectedH3Artifact = isV5 ? v5Contract?.expectedH3Artifact : 18332166783;
	if (summary.schema !== expectedSchema || summary.policy !== expectedPolicy ||
		summary.c2KernelArtifact !== 18316168022 || summary.h3Artifact !== expectedH3Artifact ||
		!Array.isArray(summary.rows) || summary.rows.length !== expectedPairs.size ||
		(isV5 && (!v5Contract || summary.ops !== operations.length || summary.cases !== expectedPairs.size ||
			pinnedArtifact.expectedOps !== summary.ops || pinnedArtifact.expectedCases !== summary.cases || pinnedArtifact.expectedH3Artifact !== summary.h3Artifact)) ||
		(isV5 && (!summary.startupStats || !summary.processInitStats || !summary.peStats || !summary.cowStats))) {
		throw new Error(`Z2 live multi-op summary provenance/schema/inventory mismatch: ${JSON.stringify({
			schema: summary.schema, policy: summary.policy, c2KernelArtifact: summary.c2KernelArtifact,
			h3Artifact: summary.h3Artifact, rows: summary.rows?.length,
		})}`);
	}
	const parseResultRows = (arm) => {
		const path = findUniqueArtifactFile(root, `${arm}-stdout.txt`, "Z2 live Wine multi-op");
		const text = readText(path);
		return [...text.matchAll(/^Z2_MULTIOP_RESULT (\{.*\})$/gm)].map((match) => {
			try {
				return JSON.parse(match[1]);
			} catch (error) {
				throw new Error(`Z2 multi-op ${arm} has malformed result JSON: ${String(error)}`);
			}
		});
	};
	const baseRows = parseResultRows("m_stock");
	const optimizedRows = parseResultRows("multi_z3e_v128");
	const indexRows = (rows, arm) => {
		if (rows.length !== expectedPairs.size) throw new Error(`Z2 multi-op ${arm} must have ${expectedPairs.size} result rows, got ${rows.length}`);
		const indexed = new Map();
		for (const row of rows) {
			const size = `${row.w}x${row.h}`;
			const key = `${row.op}/${size}`;
			if (!expectedPairs.has(key) || indexed.has(key) || !shaPattern.test(row.dst_sha256 ?? "") ||
				!Number.isFinite(Number(row.qpc_ms)) || Number(row.qpc_ms) <= 0 ||
				(isV5 && (Number(row.warmup) !== 4 || Number(row.iters) !== 64 || Number(row.ok_count) !== 64))) {
				throw new Error(`Z2 multi-op ${arm} result row is malformed or duplicated: ${JSON.stringify(row)}`);
			}
			indexed.set(key, row);
		}
		if (indexed.size !== expectedPairs.size || [...expectedPairs].some((key) => !indexed.has(key))) {
			throw new Error(`Z2 multi-op ${arm} result coverage differs from ${operations.length} operations by two sizes`);
		}
		return indexed;
	};
	const base = indexRows(baseRows, "m_stock");
	const optimized = indexRows(optimizedRows, "multi_z3e_v128");
	const summaryRows = new Map();
	for (const row of summary.rows) {
		const key = `${row.op}/${row.size}`;
		if (!expectedPairs.has(key) || summaryRows.has(key) ||
			![row.stock_ms, row.multi_ms].every((value) => Number.isFinite(Number(value)) && Number(value) > 0) ||
			!/^\d+\.\d{2}x$/.test(row.speedup ?? "") || !/^[0-9a-f]{12}$/.test(row.sha ?? "")) {
			throw new Error(`Z2 multi-op summary row is malformed or duplicated: ${JSON.stringify(row)}`);
		}
		summaryRows.set(key, row);
	}
	const rows = [...expectedPairs].map((key) => {
		const stock = base.get(key);
		const candidate = optimized.get(key);
		const recorded = summaryRows.get(key);
		if (!recorded || candidate.dst_sha256 !== stock.dst_sha256 ||
			Number(recorded.stock_ms) !== Number(stock.qpc_ms) || Number(recorded.multi_ms) !== Number(candidate.qpc_ms) ||
			recorded.sha !== stock.dst_sha256.slice(0, 12) ||
			(isV5 && (Number(stock.warmup) !== Number(candidate.warmup) || Number(stock.iters) !== Number(candidate.iters) ||
				Number(stock.ok_count) !== Number(candidate.ok_count)))) {
			throw new Error(`Z2 multi-op byte/timing summary parity failed for ${key}: ${JSON.stringify({
				stockSha256: stock.dst_sha256, optimizedSha256: candidate.dst_sha256, summary: recorded,
			})}`);
		}
		const stockQpcMs = Number(stock.qpc_ms);
		const optimizedQpcMs = Number(candidate.qpc_ms);
		const stockOverOptimizedRatio = Number((stockQpcMs / optimizedQpcMs).toFixed(2));
		if (recorded.speedup !== `${stockOverOptimizedRatio.toFixed(2)}x`) {
			throw new Error(`Z2 multi-op derived ratio differs for ${key}: recorded=${recorded.speedup} derived=${stockOverOptimizedRatio.toFixed(2)}x`);
		}
		return { op: stock.op, size: `${stock.w}x${stock.h}`, stockQpcMs, optimizedQpcMs, stockOverOptimizedRatio,
			sha256: stock.dst_sha256, warmupCalls: isV5 ? Number(stock.warmup) : null,
			timedIterations: isV5 ? Number(stock.iters) : null, successfulIterations: isV5 ? Number(stock.ok_count) : null };
	});
	const peStatsPath = findUniqueArtifactFile(root, "multi_z3e_v128-stats.json", "Z2 live Wine multi-op");
	const cowStatsPath = findUniqueArtifactFile(root, "multi_z3e_v128-cow-stats.json", "Z2 live Wine multi-op");
	const startupStats = isV5
		? parseJson(findUniqueArtifactFile(root, "multi_z3e_v128-startup-stats.json", "Z2 live Wine multi-op v5"))
		: null;
	const peStats = parseJson(peStatsPath);
	const cowStats = parseJson(cowStatsPath);
	validStats(peStats, "peStats");
	if (!cowStats || exactNumber(cowStats.x86FallbackCalls, 0, "Z2 multi-op cowStats.x86FallbackCalls") !== 0 ||
		!cowStats.copyAccounting || !nonNegativeInteger(cowStats.copyAccounting.metadataCopyBytes) || cowStats.copyAccounting.metadataCopyBytes <= 0 ||
		!nonNegativeInteger(cowStats.pageFaultUnwinds) || cowStats.pageFaultUnwinds < 2 ||
		!nonNegativeInteger(cowStats.sameRipRestarts) || cowStats.sameRipRestarts < 2) {
		throw new Error(`Z2 multi-op cowStats fails PROTON-COUNTERS-1231-2037: ${JSON.stringify(cowStats)}`);
	}
	if ((!isV5 && exactNumber(peStats.residentInstanceCreates, 1, "Z2 multi-op peStats.residentInstanceCreates") !== 1) ||
		!nonNegativeInteger(peStats.residentInstanceCreates) || !nonNegativeInteger(peStats.residentInstanceReuses)) {
		throw new Error(`Z2 multi-op resident instance counters are invalid: ${JSON.stringify(peStats)}`);
	}
	const v5PhaseStats = isV5 ? [startupStats, summary.processInitStats, peStats] : [];
	const v5PhaseCountersValid = isV5 && v5PhaseStats.every((stats) =>
		nonNegativeInteger(stats?.residentInstanceCreates) && nonNegativeInteger(stats?.residentInstanceReuses));
	const v5Totals = isV5 && v5PhaseCountersValid ? {
		creates: v5PhaseStats.reduce((sum, stats) => sum + stats.residentInstanceCreates, 0),
		reuses: v5PhaseStats.reduce((sum, stats) => sum + stats.residentInstanceReuses, 0),
	} : null;
	if (isV5 && (!v5PhaseCountersValid || v5Totals.creates !== 1 ||
		summary.startupStats?.residentInstanceCreates !== startupStats.residentInstanceCreates ||
		summary.startupStats?.residentInstanceReuses !== startupStats.residentInstanceReuses ||
		summary.processInitStats?.residentInstanceCreates !== peStats.processInitStats?.residentInstanceCreates ||
		summary.processInitStats?.residentInstanceReuses !== peStats.processInitStats?.residentInstanceReuses ||
		summary.peStats?.residentInstanceCreates !== peStats.residentInstanceCreates ||
		summary.peStats?.residentInstanceReuses !== peStats.residentInstanceReuses ||
		summary.peStats?.copyAccounting?.pixelStagingBytes !== peStats.copyAccounting.pixelStagingBytes ||
		summary.peStats?.copyAccounting?.metadataCopyBytes !== peStats.copyAccounting.metadataCopyBytes ||
		summary.cowStats?.pageFaultUnwinds !== cowStats.pageFaultUnwinds ||
		summary.cowStats?.sameRipRestarts !== cowStats.sameRipRestarts)) {
		throw new Error(`Z2 multi-op v5 phase summary differs from the pinned stats artifacts: ${JSON.stringify({
			phaseCreates: v5PhaseStats.map((stats) => stats?.residentInstanceCreates),
			phaseReuses: v5PhaseStats.map((stats) => stats?.residentInstanceReuses), total: v5Totals,
			peSummary: summary.peStats, peStats, cowSummary: summary.cowStats, cowStats,
		})}`);
	}
	const passLine = lines.find((line) => line.startsWith("Z2_LIVE_WINE_MULTIOP_GDI="));
	const passMatch = isV5
		? passLine?.match(new RegExp(`^Z2_LIVE_WINE_MULTIOP_GDI=PASS cases=${v5Contract?.cases}\\/${v5Contract?.cases} ops=${summary.ops} startup_reuses=(\\d+) proc_init_reuses=(\\d+) probe_reuses=(\\d+) res_creates=(\\d+) res_reuses=(\\d+) pixel_staging_bytes=(\\d+) metadata_copy_bytes=(\\d+) cow_pf=(\\d+) cow_restarts=(\\d+) vm_halts=2\\/2$`))
		: passLine?.match(/^Z2_LIVE_WINE_MULTIOP_GDI=PASS cases=14\/14 res_creates=(\d+) res_reuses=(\d+) pixel_staging_bytes=(\d+) metadata_copy_bytes=(\d+) cow_pf=(\d+) cow_restarts=(\d+) vm_halts=2\/2$/);
	const rowBannerCount = lines.filter((line) => line.startsWith("Z2_MULTIOP_AB op=")).length;
	const passLineCount = lines.filter((line) => line.startsWith("Z2_LIVE_WINE_MULTIOP_GDI=")).length;
	const phaseBannerChecks = isV5 ? [
		["Z2_MULTIOP_STARTUP_PEROP=", summary.startupPerOp],
		["Z2_MULTIOP_PROCESS_INIT_PEROP=", summary.processInitPerOp],
		["Z2_MULTIOP_PROCESS_INIT_COPY_RECT_SIZES=", summary.processInitStats.copyRect32Sizes ?? {}],
		["Z2_MULTIOP_PROBE_PEROP=", summary.probePerOp],
		["Z2_MULTIOP_PROBE_COPY_RECT_SIZES=", summary.peStats.copyRect32Sizes ?? {}],
		...(isV6 ? [["Z2_MULTIOP_HOST_OVERHEAD=", summary.hostOverhead]] : []),
	] : [];
	const canonicalizeJson = (value) => Array.isArray(value) ? value.map(canonicalizeJson)
		: value && typeof value === "object"
			? Object.fromEntries(Object.keys(value).sort().map((key) => [key, canonicalizeJson(value[key])]))
			: value;
	const phaseBannerMismatches = [];
	for (const [prefix, expected] of phaseBannerChecks) {
		const matchingLines = lines.filter((line) => line.startsWith(prefix));
		if (matchingLines.length !== 1) {
			phaseBannerMismatches.push({ prefix, count: matchingLines.length, expectedCount: 1 });
			continue;
		}
		let actual;
		try { actual = JSON.parse(matchingLines[0].slice(prefix.length)); }
		catch (error) {
			phaseBannerMismatches.push({ prefix, parseError: String(error) });
			continue;
		}
		if (JSON.stringify(canonicalizeJson(actual)) !== JSON.stringify(canonicalizeJson(expected))) {
			phaseBannerMismatches.push({ prefix, actual, expected });
		}
	}
	const bannerCountersMatch = isV5
		? Number(passMatch?.[1]) === summary.startupStats.residentInstanceReuses &&
			Number(passMatch?.[2]) === summary.processInitStats.residentInstanceReuses &&
			Number(passMatch?.[3]) === peStats.residentInstanceReuses &&
			Number(passMatch?.[4]) === v5Totals.creates && Number(passMatch?.[5]) === v5Totals.reuses &&
			Number(passMatch?.[6]) === peStats.copyAccounting.pixelStagingBytes &&
			Number(passMatch?.[7]) === peStats.copyAccounting.metadataCopyBytes &&
			Number(passMatch?.[8]) === cowStats.pageFaultUnwinds && Number(passMatch?.[9]) === cowStats.sameRipRestarts
		: Number(passMatch?.[1]) === peStats.residentInstanceCreates && Number(passMatch?.[2]) === peStats.residentInstanceReuses &&
			Number(passMatch?.[3]) === peStats.copyAccounting.pixelStagingBytes && Number(passMatch?.[4]) === peStats.copyAccounting.metadataCopyBytes &&
			Number(passMatch?.[5]) === cowStats.pageFaultUnwinds && Number(passMatch?.[6]) === cowStats.sameRipRestarts;
	const expectedBannerLines = expectedPairs.size + (isV6 ? 7 : isV5 ? 6 : 1);
	if (!passMatch || passLineCount !== 1 || rowBannerCount !== expectedPairs.size || lines.length !== expectedBannerLines ||
		phaseBannerMismatches.length !== 0 || !bannerCountersMatch ||
		(isV5 && v5Totals.creates !== 1)) {
		throw new Error(`Z2 multi-op summary banner differs from measured counters: ${JSON.stringify({
			passLine, passLineCount, rowBannerCount, phaseBannerMismatches, lines: lines.length, expectedBannerLines,
		})}`);
	}
	const exitTuples = {};
	for (const arm of ["m_stock", "multi_z3e_v128"]) {
		const exit = parseJson(findUniqueArtifactFile(root, `${arm}-exit.json`, "Z2 live Wine multi-op"));
		if (!cleanHaltTuple(exit)) throw new Error(`Z2 multi-op ${arm} did not cleanly halt: ${JSON.stringify(exit)}`);
		exitTuples[arm] = exit;
	}
	return {
		...pinnedArtifact,
		liveLinuxIntegration: true,
		liveWineMultiOp: true,
		comparisonScope: `${rows.length} byte-exact Wine GDI cases across ${operations.length} operations and two sizes; one paired QPC observation per row; not full-game FPS`,
		implementationClass: "manual_simd_v128",
		parityCases: rows.length,
		operationCount: operations.length,
		residentInstanceCreates: isV5 ? v5Totals.creates : peStats.residentInstanceCreates,
		residentInstanceReuses: isV5 ? v5Totals.reuses : peStats.residentInstanceReuses,
		phaseReuseAttribution: isV5 ? {
			startup: startupStats.residentInstanceReuses,
			processInit: summary.processInitStats.residentInstanceReuses,
			probe: peStats.residentInstanceReuses,
		} : null,
		pixelStagingBytes: peStats.copyAccounting.pixelStagingBytes,
		metadataCopyBytes: peStats.copyAccounting.metadataCopyBytes,
		pageSliceHits: Object.values(isV5 ? summary.probePerOp : {}).reduce((sum, row) => sum + (isV5 ? traceInteger(row.pageSliceHits, "Z2 multi-op probePerOp.pageSliceHits") : 0), 0),
		pageSliceMisses: Object.values(isV5 ? summary.probePerOp : {}).reduce((sum, row) => sum + (isV5 ? traceInteger(row.pageSliceMisses, "Z2 multi-op probePerOp.pageSliceMisses") : 0), 0),
		probeWindow: isV5 ? {
			name: "probePerOp aggregate",
			rowCount: rows.length,
			warmupCallsPerRow: 4,
			timedIterationsPerRow: 64,
			successfulIterationsPerRow: 64,
			exactPerRowTimedCounterJoin: false,
			residentInstanceCreates: v5Totals.creates,
			residentInstanceReuses: peStats.residentInstanceReuses,
			pageSliceHits: Object.values(summary.probePerOp).reduce((sum, row) => sum + traceInteger(row.pageSliceHits, "Z2 multi-op probePerOp.pageSliceHits"), 0),
			pageSliceMisses: Object.values(summary.probePerOp).reduce((sum, row) => sum + traceInteger(row.pageSliceMisses, "Z2 multi-op probePerOp.pageSliceMisses"), 0),
			pixelStagingBytes: peStats.copyAccounting.pixelStagingBytes,
			metadataCopyBytes: peStats.copyAccounting.metadataCopyBytes,
			counterScope: "all v5 probePerOp operations and sizes; not attributed to an individual QPC row",
			sampling: isV6 ? summary.sampling : null,
			hostOverhead: isV6 ? summary.hostOverhead : null,
		} : null,
		x86FallbackCalls: peStats.x86FallbackCalls,
		cow: { pageFaultUnwinds: cowStats.pageFaultUnwinds, sameRipRestarts: cowStats.sameRipRestarts, x86FallbackCalls: cowStats.x86FallbackCalls, metadataCopyBytes: cowStats.copyAccounting.metadataCopyBytes },
		vmHalts: { count: 2, expected: 2, tuples: exitTuples },
		rows,
	};
}

function buildZ2SmallRectRegression(current, reference) {
	if (!current?.liveLinuxIntegration || !reference?.liveLinuxIntegration ||
		current.comparisonScope?.includes("byte-exact") !== true || reference.comparisonScope?.includes("byte-exact") !== true) {
		throw new Error("Z2 small-rect regression requires two validated live byte-parity multi-op snapshots");
	}
	const rowsAt64 = (artifact) => new Map(artifact.rows.filter((row) => row.size === "64x64").map((row) => [row.op, row]));
	const oldRows = rowsAt64(reference);
	const newRows = rowsAt64(current);
	const sharedOps = [...oldRows.keys()].filter((op) => newRows.has(op)).sort();
	if (sharedOps.length !== reference.operationCount || current.operationCount < reference.operationCount ||
		oldRows.size !== reference.operationCount || newRows.size !== current.operationCount) {
		throw new Error(`Z2 64x64 snapshot operation overlap is incomplete: ${JSON.stringify({ oldRows: oldRows.size, newRows: newRows.size, sharedOps: sharedOps.length })}`);
	}
	const snapshots = [
		{ label: "historical_reference", artifactId: reference.artifactId, runId: reference.runId, commit: reference.commit, rows: oldRows },
		{ label: "current", artifactId: current.artifactId, runId: current.runId, commit: current.commit, rows: newRows },
	];
	const perOperation = sharedOps.map((op) => {
		const prior = oldRows.get(op);
		const latest = newRows.get(op);
		return {
			op,
			prior: { stockQpcMs: prior.stockQpcMs, optimizedQpcMs: prior.optimizedQpcMs, stockOverOptimizedRatio: prior.stockOverOptimizedRatio, sha256: prior.sha256 },
			current: { stockQpcMs: latest.stockQpcMs, optimizedQpcMs: latest.optimizedQpcMs, stockOverOptimizedRatio: latest.stockOverOptimizedRatio, sha256: latest.sha256 },
			outputDigestMatchesAcrossSnapshots: prior.sha256 === latest.sha256,
			priorOptimizedSlower: prior.stockOverOptimizedRatio < 1,
			currentOptimizedSlower: latest.stockOverOptimizedRatio < 1,
		};
	});
	const priorSlowerOperations = perOperation.filter((row) => row.priorOptimizedSlower).map((row) => row.op);
	const currentSlowerOperations = perOperation.filter((row) => row.currentOptimizedSlower).map((row) => row.op);
	const currentOnlyOperations = [...newRows.keys()].filter((op) => !oldRows.has(op)).sort();
	const currentOnlySlowerOperations = currentOnlyOperations
		.filter((op) => newRows.get(op).stockOverOptimizedRatio < 1);
	return {
		schema: "c3.z2-small-rect-regression.v1",
		liveLinuxIntegration: true,
		classification: "per-run matched stock-versus-manual-simd-small-rect-observations",
		size: "64x64",
		implementationClass: "manual_simd_v128",
		matchedWithinEachSnapshot: true,
		crossRunInputsProvenIdentical: false,
		crossRunPoolingAllowed: false,
		observationDesign: "one paired QPC result per operation per artifact; two producer revisions are separate snapshots, not independent repeated samples",
		snapshots: snapshots.map(({ label, artifactId, runId, commit }) => ({ label, artifactId, runId, commit, sampleCountPerOperation: 1 })),
		sharedOperationCount: sharedOps.length,
		currentOperationCount: newRows.size,
		comparisonOperationCount: sharedOps.length,
		outputDigestMatchesAcrossSnapshotsCount: perOperation.filter((row) => row.outputDigestMatchesAcrossSnapshots).length,
		priorSlowerOperationCount: priorSlowerOperations.length,
		priorSlowerOperations,
		currentSlowerOperationCount: currentSlowerOperations.length,
		currentSlowerOperations,
		currentOnlyOperationCount: currentOnlyOperations.length,
		currentOnlySlowerOperationCount: currentOnlySlowerOperations.length,
		currentOnlySlowerOperations,
		perOperation,
	};
}

function buildMatchedStageCostAblation(z2LiveWine, z2MultiOp, c1, h3, h3CenturyUiEvidence) {
	if (z2LiveWine?.liveLinuxIntegration !== true || z2LiveWine?.liveWineModeD !== true ||
		z2LiveWine.qpcTiming?.status !== "accepted_same_scope_qpc_to_qpc_trace_zero" ||
		z2LiveWine.qpcTiming?.speedupAllowed !== true || z2LiveWine.qpcTiming?.traceInTimedLoop !== false ||
		z2LiveWine.qpcTiming?.sampling?.batchCount !== 4 || z2LiveWine.qpcTiming?.sampling?.iterationsPerBatch !== 16 ||
		c1?.liveLinuxIntegration !== false || h3?.liveLinuxIntegration !== false ||
		c1?.crossCheck?.liveLinuxIntegration !== false || h3CenturyUiEvidence?.liveLinuxIntegration !== false) {
		throw new Error("Matched stage-cost report requires validated live Z2 plus separate C1/H3 structural-only artifacts");
	}
	const armMap = [
		{ id: "stock", z2Arm: "a_stock", producer: "stock kwemu", moduleArtifactId: null },
		{ id: "manual_simd", z2Arm: "z3e_v128", producer: "manual SIMD module in same Z2 run", moduleArtifactId: z2LiveWine.h3Artifact },
		{ id: "automatic_scalar", z2Arm: "e_auto", producer: "LLVM-auto scalar module in same Z2 run", moduleArtifactId: z2LiveWine.c1Artifact },
		{ id: "automatic_simd", z2Arm: "e_auto_simd", producer: "LLVM-auto SIMD module in same Z2 run", moduleArtifactId: z2LiveWine.c1Artifact },
	];
	const sizes = ["64x64", "256x256"];
	const steadyRows = sizes.map((size) => {
		const expectedSha = z2LiveWine.outputParity.sha256BySize[size];
		if (!shaPattern.test(expectedSha ?? "")) throw new Error(`Matched Z2 ${size} output digest is unavailable`);
		const arms = armMap.map(({ id, z2Arm, producer, moduleArtifactId }) => {
			const measured = z2LiveWine.qpcTiming.byArmAndSize[z2Arm]?.[size];
			if (!measured || !Number.isFinite(measured.qpcMs) || measured.qpcMs <= 0 || measured.dstSha256 !== expectedSha) {
				throw new Error(`Matched Z2 ${size} ${id} arm lacks same-run timing or byte parity: ${JSON.stringify(measured)}`);
			}
			return {
				id, z2Arm, producer, moduleArtifactId, qpcMs: measured.qpcMs, outputSha256: measured.dstSha256,
				sampleCount: 1, aggregateTimedIterations: 64,
				qpcBatchIqrMs: measured.qpcBatchIqrMs,
				qpcToStockRatio: measured.qpcToStockRatio,
			};
		});
		if (new Set(arms.map((arm) => arm.outputSha256)).size !== 1) {
			throw new Error(`Matched Z2 ${size} stock/manual/automatic output hashes differ`);
		}
		return {
			size,
			withinSameProducerArtifactAndScenario: true,
			samePEScenarioDefinition: true,
			sameImmutableInputIdentityProven: false,
			inputDigestEmitted: false,
			outputSha256: expectedSha,
			arms,
		};
	});
	const peSmokeArms = ["z3e_v128", "e_auto_simd"].map((arm) => {
		const row = z2LiveWine.peArms[arm];
		if (!row || !Number.isFinite(Number(row.totalDispatchMs)) || Number(row.totalDispatchMs) <= 0 ||
			!row.residentInstanceUsage?.primaryModule || row.x86FallbackCalls !== 0 || row.codeFlagDirectWriteViolations !== 0) {
			throw new Error(`Matched PE-smoke stage lacks a positive dispatch duration for ${arm}`);
		}
		const primaryCommits = Number(row.residentInstanceUsage.primaryModule.wasmBlendCommits);
		const checkedModeCFallbackCommits = Number(row.residentInstanceUsage.checkedModeCFallback?.wasmBlendCommits ?? 0);
		return {
			arm,
			implementationClass: z2LiveWine.implementationClassByArm[arm],
			totalDispatchMs: Number(row.totalDispatchMs),
			dispatchAttempts: Number(row.dispatchAttempts),
			wasmBlendCommits: Number(row.wasmBlendCommits),
			primaryCommits,
			checkedModeCFallbackCommits,
			x86FallbackCalls: Number(row.x86FallbackCalls),
			codeFlagDirectWriteViolations: Number(row.codeFlagDirectWriteViolations),
		};
	});
	if (peSmokeArms.some((row) => row.dispatchAttempts !== 5 || row.wasmBlendCommits !== 5 ||
		row.primaryCommits + row.checkedModeCFallbackCommits !== 5 || row.x86FallbackCalls !== 0 ||
		row.codeFlagDirectWriteViolations !== 0) ||
		peSmokeArms.find((row) => row.arm === "z3e_v128")?.primaryCommits !== 5 ||
		peSmokeArms.find((row) => row.arm === "z3e_v128")?.checkedModeCFallbackCommits !== 0 ||
		peSmokeArms.find((row) => row.arm === "e_auto_simd")?.primaryCommits !== 2 ||
		peSmokeArms.find((row) => row.arm === "e_auto_simd")?.checkedModeCFallbackCommits !== 3) {
		throw new Error(`Matched PE smoke arm counts or safety fields differ: ${JSON.stringify(peSmokeArms)}`);
	}
	const packedChannelRows = ["blend_8888", "blend_32"].map((op) => {
		const row = c1.crossCheck.fullReport.wine_auto_hoist?.[`${op}_v8_mock_tlb_microbench_only`];
		if (!row || row.sha256_parity !== true || row.warm_0_c_calls !== true ||
			!Number.isFinite(Number(row.auto_e_us)) || !Number.isFinite(Number(row.auto_e_simd_us)) ||
			Number(row.auto_e_us) <= 0 || Number(row.auto_e_simd_us) <= 0) {
			throw new Error(`C1 structural packed-channel row lacks matched parity/guard evidence for ${op}`);
		}
		return { op, scalarMedianUs: Number(row.auto_e_us), automaticSimdMedianUs: Number(row.auto_e_simd_us),
			scalarOverAutomaticSimd: Number((Number(row.auto_e_us) / Number(row.auto_e_simd_us)).toFixed(3)),
			sha256Parity: true, warmZeroCCalls: true };
	});
	const h3PackedRows = [
		{ op: "blend_8888_v128", parityOp: "blend_8888" },
		{ op: "blend_32_v128", parityOp: "blend_32" },
	].map(({ op, parityOp }) => {
		const row = h3.results?.["64x64"]?.[op];
		const scalarMedianUs = Number(row?.F_SCALAR?.medianUs);
		const manualSimdMedianUs = Number(row?.F_SIMD?.medianUs);
		const digest = h3.parityHashes?.["64x64"]?.[parityOp];
		if (![scalarMedianUs, manualSimdMedianUs].every((value) => Number.isFinite(value) && value > 0) || !shaPattern.test(digest ?? "")) {
			throw new Error(`H3 structural packed-channel row lacks scalar/SIMD medians or parity digest for ${op}`);
		}
		return { op, scalarMedianUs, manualSimdMedianUs,
			scalarOverManualSimd: Number((scalarMedianUs / manualSimdMedianUs).toFixed(3)),
			paritySha256: digest };
	});
	const coalescing = C1_MULTI_PAGE_SPAN_EVIDENCE.coalescingMarker.match(/pages=(\d+) bytes=(\d+) scalar_hits=(\d+) simd_hits=(\d+) max_span_pages=(\d+) misses=(\d+) exact_sha256=(\d+) warm_0_c_calls=(true|false)/);
	if (!coalescing || C1_MULTI_PAGE_SPAN_EVIDENCE.liveLinuxIntegration !== false ||
		C1_MULTI_PAGE_SPAN_EVIDENCE.maxSpanPages !== 16 || C1_MULTI_PAGE_SPAN_EVIDENCE.hitsLe8 !== 1 ||
		Number(coalescing[1]) !== 64 || Number(coalescing[2]) !== 262144 ||
		Number(coalescing[3]) !== 8 || Number(coalescing[4]) !== 8 || Number(coalescing[5]) !== 16 ||
		Number(coalescing[6]) !== 0 || Number(coalescing[7]) !== 1 || coalescing[8] !== "true") {
		throw new Error(`C1 structural packed positive-stride span/coalescing marker is malformed: ${C1_MULTI_PAGE_SPAN_EVIDENCE.coalescingMarker}`);
	}
	const multiOpCounterWindow = z2MultiOp?.probeWindow;
	if (!multiOpCounterWindow || multiOpCounterWindow.rowCount !== z2MultiOp.parityCases ||
		multiOpCounterWindow.timedIterationsPerRow !== 64 || multiOpCounterWindow.warmupCallsPerRow !== 4 ||
		multiOpCounterWindow.pixelStagingBytes !== z2MultiOp.pixelStagingBytes ||
		multiOpCounterWindow.metadataCopyBytes !== z2MultiOp.metadataCopyBytes ||
		multiOpCounterWindow.exactPerRowTimedCounterJoin !== false) {
		throw new Error("Z2 multi-op counters are missing their exact probe phase window");
	}
	const repeatCounterArms = ["z3e_v128", "e_auto_simd"].map((arm) => {
		const window = z2LiveWine.repeatedArms[arm]?.counterWindow;
		if (!window || window.calls !== 136 || window.warmupCalls !== 8 || window.timedCalls !== 128 ||
			window.sizeCount !== 2 || window.includesWarmups !== true || window.exactPerSizeQpcCounterJoin !== false ||
			![window.hostDispatchMs, window.wasmOnlyMs].every((value) => Number.isFinite(value) && value > 0)) {
			throw new Error(`Z2 repeat counters for ${arm} do not declare their exact aggregate window`);
		}
		return { arm, ...window };
	});
	return {
		schema: "c3.matched-stage-cost-ablation.v1",
		classification: "matched_live_stage_cost_plus_separate_structural_ablation",
		liveLinuxIntegration: true,
		provenance: { z2ArtifactId: z2LiveWine.artifactId, z2RunId: z2LiveWine.runId,
			z2EmbeddedC1ArtifactId: z2LiveWine.c1Artifact, z2EmbeddedH3ArtifactId: z2LiveWine.h3Artifact,
			c1StructuralArtifactId: c1.artifactId, h3StructuralArtifactId: h3.artifactId,
			c1StructuralArtifactMatchesEmbeddedLiveModule: String(c1.artifactId) === String(z2LiveWine.c1Artifact),
			h3StructuralArtifactMatchesEmbeddedLiveModule: String(h3.artifactId) === String(z2LiveWine.h3Artifact),
			c1AndH3StructuralLiveLinuxIntegration: false },
			stageWindows: {
			peSmoke: {
				callsPerInstrumentedArm: 5,
				stockArmDispatchTiming: "not_emitted",
				sameProducerRunAndPinnedPeScenario: true,
				inputDigestEmitted: false,
				arms: peSmokeArms,
				startupOrTieringIncluded: false,
				note: "Manual and LLVM-auto SIMD PE dispatch counters are reported separately. Stock PE dispatch timing was not emitted, so this is not a three-arm PE timing comparison.",
			},
			repeatedProbe: { traceInTimedLoop: false, iterationsPerSizeAndArm: 64, aggregateSampleCountPerSizeAndArm: 1,
				sampling: z2LiveWine.qpcTiming.sampling,
				armsAndSizes: steadyRows,
				startupTieringSeparated: true,
				warmupCallsPerSize: 4,
				inputDigestEmitted: false,
				note: "Each QPC value is one 64-iteration per-size aggregate after four warmups. The producer also emits a four-batch QPC IQR for non-stock arms; raw samples, stock IQR, and input digests are absent. Output SHA-256 parity is verified.",
			},
		},
		matchedOutcomeGuards: {
			withinLiveZ2Run: true,
			byteExactAcrossStockManualAutomaticPerSize: true,
			allArmsCleanHalt: z2LiveWine.vmHalts.count === z2LiveWine.vmHalts.expected,
			manualAndAutomaticImplementationClasses: { manual: "manual_simd", automatic: "unmodified_wine_llvm_auto_simd" },
			separateC1H3StructuralGuardIdentityClaim: false,
			guardScopeNote: "C1 coalescing and C1 packed-channel SIMD both require exact SHA-256 parity and warm-zero-C guards. H3 retains its own parity digest, zero extract/replace-lane audit, and DIBDRV/COW fault guards. Cross-artifact immutable input identity and identical C1/H3 guard identity are not proven; structural medians are not joined to live Wine QPC values.",
		},
		counterWindows: {
			z2MultiOpProbe: { ...multiOpCounterWindow, liveLinuxIntegration: true,
				pixelStagingBytes: multiOpCounterWindow.pixelStagingBytes,
				metadataCopyBytes: multiOpCounterWindow.metadataCopyBytes,
				pageSliceHits: multiOpCounterWindow.pageSliceHits,
				pageSliceMisses: multiOpCounterWindow.pageSliceMisses,
				windowIncludesWarmups: true,
				counterTimingJoin: "probe phase aggregate across all operations and both sizes; not attached to individual per-size QPC rows" },
			fairWineRepeat: {
				perArmAcrossBothSizes: repeatCounterArms,
				pixelStagingBytes: "per-arm 136-call aggregate; see perArmAcrossBothSizes",
				metadataCopyBytes: "per-arm 136-call aggregate; see perArmAcrossBothSizes",
				copyAccountingStatus: "observed_for_136_call_repeat_host_aggregate",
				exactPerSizeQpcCounterJoin: false,
				counterCoverage: {
					callsPerArm: 136,
					warmupCallsAcrossBothSizes: 8,
					timedCallsAcrossBothSizes: 128,
					sizeCount: 2,
					sameRepeatHostAggregate: ["hostDispatchMs", "wasmOnlyMs", "pageSliceHits", "pageSliceMisses", "residentInstanceCreates", "residentInstanceReuses", "pixelStagingBytes", "metadataCopyBytes"],
					timingFieldsShareExactAggregateWithCounters: true,
					windowScope: "same repeat_ab host stats record; 136 calls across both sizes including 8 warmups",
					sameAsSinglePerSizeQpcWindow: false,
					exactPerSizeCounterAllocation: false,
				},
				counterTimingJoin: "hostDispatchMs and wasmOnlyMs share the exact 136-call repeat_ab stats aggregate with all listed counters; includes 8 warmups and 128 timed calls across both sizes, so it is not joined to a single 64-call per-size QPC row",
			},
		},
		structuralAblation: {
			evidenceClass: "v8_mock_tlb_only",
			rowCoalescing: {
				producer: "C1 LLVM frontend", liveLinuxIntegration: false,
				mechanism: "verified packed positive-stride flattening",
				positivePackedRowsVerified: true, negativeStrideCaseIncluded: false,
				pages: Number(coalescing[1]), bytes: Number(coalescing[2]), scalarHits: Number(coalescing[3]),
				simdHits: Number(coalescing[4]), maxSpanPages: Number(coalescing[5]), misses: Number(coalescing[6]),
				exactSha256: Number(coalescing[7]) === 1, warmZeroCCalls: coalescing[8] === "true",
				parityAndWarmGuardContract: "exact_sha256=1,warm_0_c_calls=true,misses=0",
				marker: C1_MULTI_PAGE_SPAN_EVIDENCE.coalescingMarker,
			},
			packedChannelSimd: {
				c1LlvmAutoSimd: { liveLinuxIntegration: false, classification: "v8_mock_tlb_microbench_only", sameProducerParityAndWarmGuard: true, rows: packedChannelRows },
				h3ManualSimd: { liveLinuxIntegration: false, classification: "v8_mock_tlb_and_private_wasm_ceiling_only", rows: h3PackedRows,
					inputsMatchedToC1Artifact: false,
					zeroExtractLane: h3.simdInstructionAudit.ops.extract_lane === 0,
					zeroReplaceLane: h3.simdInstructionAudit.ops.replace_lane === 0 },
				liveZ2SamePeArms: steadyRows,
				crossProducerTimingJoinAllowed: false,
			},
			faultOutcomes: {
				c1: { bytesMutated: c1.atomicWinePreflight.bytesMutated, sourceAlphaBytesMutated: c1.atomicWinePreflight.sourceAlpha.bytesMutated,
					liveLinuxIntegration: false },
				h3: { upstreamMisses: h3CenturyUiEvidence.upstreamDibdrvDiff.misses,
					bytesMutated: h3CenturyUiEvidence.upstreamDibdrvDiff.bytesMutated,
					cowResumeExact: h3CenturyUiEvidence.stressCowResume.cowResumeExact,
					parentIntact: h3CenturyUiEvidence.stressCowResume.parentIntact,
					liveLinuxIntegration: false },
				liveZ2: { cleanHalts: z2LiveWine.vmHalts.count, expectedHalts: z2LiveWine.vmHalts.expected,
					x86FallbackCalls: 0, codeFlagDirectWriteViolations: 0 },
			},
		},
	};
}

function parseH3DibdrvStageAttribution(logPath) {
	if (!logPath || !existsSync(logPath)) throw new Error("H3 DIBDRV stage attribution marker log is missing");
	const lines = readText(logPath).split(/\r?\n/).map((line) => line.trim()).filter(Boolean);
	const privateMarkers = [...new Set(lines.filter((line) => line.startsWith("PASS [H3_WINE_DIBDRV_LIB_PARITY]")))];
	const fastmemMarkers = lines.filter((line) => line.startsWith("H3_DIBDRV_FASTMEM_ZC=PASS "));
	if (privateMarkers.length !== 1 || fastmemMarkers.length !== 1) {
		throw new Error(`H3 stage marker inventory mismatch: ${JSON.stringify({ privateMarkers, fastmemMarkers })}`);
	}
	const privateFields = parsePinnedMarker(privateMarkers[0], "PASS [H3_WINE_DIBDRV_LIB_PARITY]", "H3 DIBDRV private-Wasm component");
	const fastmemFields = parsePinnedMarker(fastmemMarkers[0], "H3_DIBDRV_FASTMEM_ZC=PASS", "H3 DIBDRV FastMem structural component");
	const privateCounts = {
		checks: exactNumber(privateFields.checks, 655, "H3 DIBDRV component parity checks"),
		imports: exactNumber(privateFields.imports, 0, "H3 DIBDRV private component imports"),
		invokedImports: exactNumber(privateFields.invoked_imports, 0, "H3 DIBDRV private component invoked imports"),
		instances: exactNumber(privateFields.instances, 1, "H3 DIBDRV private component instances"),
		wasmBytes: exactNumber(privateFields.wasm_bytes, 105448, "H3 DIBDRV private component Wasm bytes"),
	};
	const fastmem = {
		checks: exactNumber(fastmemFields.checks, 28, "H3 DIBDRV structural FastMem checks"),
		imports: exactNumber(fastmemFields.imports, 13, "H3 DIBDRV structural FastMem imports"),
		staging: exactNumber(fastmemFields.staging, 0, "H3 DIBDRV structural FastMem staging"),
	};
	return {
		...H3_DIBDRV_STAGE_ATTRIBUTION,
		source: "pinned_actions_job_log",
		liveLinuxIntegration: false,
		classification: "v8_mock_tlb_only",
		privateMemoryComponentWasm: { ...privateCounts, memoryClass: "private_wasm_component", outputParityChecks: privateCounts.checks },
		fastMemStructuralBaseline: { ...fastmem, liveLinuxIntegration: false, classification: "v8_mock_tlb_only" },
		liveM1Status: "pending_live_m1",
		rawMarkers: privateMarkers.concat(fastmemMarkers),
	};
}

function buildFiveWayAttributionMatrix(z2LiveWine, h3DibdrvStage, m1Live) {
	if (z2LiveWine?.liveLinuxIntegration !== true || z2LiveWine.liveWineModeD !== true ||
		z2LiveWine.qpcTiming?.traceInTimedLoop !== false || z2LiveWine.qpcTiming?.speedupAllowed !== true ||
		h3DibdrvStage?.liveLinuxIntegration !== false || h3DibdrvStage.classification !== "v8_mock_tlb_only" ||
		m1Live?.status !== "live_verified_m1" || m1Live.liveLinuxIntegration !== true ||
		m1Live.evidenceClass !== "live_abi10_linux" || m1Live.caseCount !== 14 || m1Live.rows?.length !== 14 ||
		m1Live.arithmeticProvenance !== "h3_mem1_bridge_arithmetic" ||
		m1Live.upstreamWineArithmeticLiveStatus !== "pending_c1_upstream_c1_arm" ||
		m1Live.vmHalts?.count !== 3 || m1Live.vmHalts?.expected !== 3) {
		throw new Error("Five-way attribution requires validated live Wine, live M1 evidence, and separately tagged structural H3 stages");
	}
	const sizes = ["64x64", "256x256"];
	const stockRows = z2LiveWine.qpcTiming.byArmAndSize.a_stock;
	const liveResultFor = (arm) => Object.fromEntries(sizes.map((size) => {
		const row = z2LiveWine.qpcTiming.byArmAndSize[arm]?.[size];
		const stock = stockRows?.[size];
		if (!row || !stock || !Number.isFinite(row.qpcMs) || row.qpcMs <= 0 || !Number.isFinite(stock.qpcMs) || stock.qpcMs <= 0 ||
			row.dstSha256 !== stock.dstSha256 || row.qpcToStockRatio !== Number((stock.qpcMs / row.qpcMs).toFixed(2))) {
			throw new Error(`Five-way live result ${arm}/${size} lacks same-run QPC and byte parity: ${JSON.stringify({ row, stock })}`);
		}
		return [size, { qpcMs: row.qpcMs, stockQpcMs: stock.qpcMs, ratioVsStock: row.qpcToStockRatio,
			qpcBatchIqrMs: row.qpcBatchIqrMs, batchIqrScope: row.batchIqrScope, outputSha256: row.dstSha256 }];
	}));
	const stockTiming = Object.fromEntries(sizes.map((size) => {
		const row = stockRows?.[size];
		if (!row || !Number.isFinite(row.qpcMs) || row.qpcMs <= 0) throw new Error(`Five-way stock QPC missing for ${size}`);
		return [size, { qpcMs: row.qpcMs, outputSha256: row.dstSha256 }];
	}));
	return {
		schema: "c3.five-way-attribution-matrix.v1",
		liveLinuxIntegration: true,
		classification: "separate_live_abi10_linux_and_v8_mock_tlb_only_evidence",
		z2RunId: z2LiveWine.runId,
		z2ArtifactId: z2LiveWine.artifactId,
		liveTimingC1Provenance: {
			z2LiveWineRunId: z2LiveWine.runId,
			z2LiveWineArtifactId: z2LiveWine.artifactId,
			embeddedC1ArtifactId: z2LiveWine.c1Artifact,
			relatedPinnedRuns: [
				{ runId: "53087199762", jobId: "164390660645" },
				{ runId: z2LiveWine.runId, jobId: z2LiveWine.jobId },
			],
			newerC1I16x8NarrowingRevisionsNotRepresented: ["bdde9f0b", "3e408b43", "d579c81f"],
			note: "The listed fair Z2 live Wine runs embed earlier C1 artifact 18358149315; newer C1 i16x8 narrowing revisions are not attributed to those timings. The historical M1 row proves H3 mem1 bridge arithmetic. The separate four-arm M1 artifact reports live C1 upstream Wine arithmetic.",
		},
		liveComparisonsUseSameArtifactAndScenario: false,
		withinEachLiveArtifactComparisonsUseMatchedScenario: true,
		crossScopeRatiosAllowed: false,
		qpcSampling: z2LiveWine.qpcTiming.sampling,
		m1RunId: m1Live.runId,
		m1ArtifactId: m1Live.artifactId,
		counterWindowCaveat: "Page hits/misses, resident reuses, pixel staging, and metadata copies are aggregate 136-call repeat-host counters across both sizes including 8 warmups. They are not per-size exact joins to the 64-call QPC windows; no per-size counter ratio is computed.",
		rows: [
			{
				id: "stock_x86_wine",
				label: "Stock x86 Wine",
				liveLinuxIntegration: true,
				evidenceClass: "live_abi10_linux",
				implementationClass: "stock_kwemu",
				resultsBySize: stockTiming,
				comparisonReference: "baseline",
			},
			{
				id: "manual_wasm_live_fastmem",
				label: "Manual Wasm SIMD + live FastMem",
				liveLinuxIntegration: true,
				evidenceClass: "live_abi10_linux",
				implementationClass: "manual_simd_v128",
				arm: "z3e_v128",
				resultsBySize: liveResultFor("z3e_v128"),
				comparisonReference: "same-run stock x86 Wine at matched size",
			},
			{
				id: "llvm_auto_wasm_live_fastmem",
				label: "LLVM-auto Wasm + live FastMem",
				liveLinuxIntegration: true,
				evidenceClass: "live_abi10_linux",
				arms: {
					e_auto: { implementationClass: "llvm_auto_scalar", resultsBySize: liveResultFor("e_auto") },
					e_auto_simd: { implementationClass: "llvm_auto_simd", resultsBySize: liveResultFor("e_auto_simd") },
				},
				comparisonReference: "same-run stock x86 Wine at matched size; scalar and auto-SIMD rows remain separate",
			},
			{
				id: "upstream_dibdrv_component_wasm_private_memory",
				label: "Upstream Wine dibdrv component Wasm + private memory",
				liveLinuxIntegration: false,
				evidenceClass: "v8_mock_tlb_only",
				artifactId: h3DibdrvStage.artifactId,
				stage: h3DibdrvStage.privateMemoryComponentWasm,
				ratioVsLiveStock: null,
			},
			{
				id: "upstream_dibdrv_component_wasm_fastmem",
				label: "Wine primitive_funcs vtable + H3 mem1 bridge arithmetic + live FastMem",
				liveLinuxIntegration: true,
				evidenceClass: "live_abi10_linux",
				implementationClass: "wine_primitive_funcs_vtable_h3_mem1_bridge_arithmetic",
				arithmeticProvenance: m1Live.arithmeticProvenance,
				upstreamWineArithmeticLiveStatus: m1Live.upstreamWineArithmeticLiveStatus,
				arm: "v_m1_upstream_h3",
				artifactId: m1Live.artifactId,
				runId: m1Live.runId,
				resultsByCase: m1Live.rows,
				comparisonReference: "same-run v_stock at the same operation and image size; QPC timings are not full-game FPS",
				faultHandling: m1Live.faultHandling,
				copyAccounting: {
					pixelStagingBytes: m1Live.pixelStagingBytes,
					metadataCopyBytes: m1Live.metadataCopyBytes,
					scope: m1Live.copyAccountingScope,
				},
				vmHalts: m1Live.vmHalts,
				structuralBaseline: {
					artifactId: h3DibdrvStage.artifactId,
					liveLinuxIntegration: false,
					evidenceClass: "v8_mock_tlb_only",
					stage: h3DibdrvStage.fastMemStructuralBaseline,
				},
				liveM1Status: "live_verified_m1",
				upstreamC1M1Status: m1Live.upstreamC1M1Status,
			},
		],
	};
}

function parseH3MultisizeCeiling(root) {
	const path = findUniqueArtifactFile(root, "multisize-wine-ablation.json", "H3 structural ceiling");
	const source = parseJson(path);
	const sizes = ["4x2", "64x64", "256x256"];
	const operations = ["blend_8888", "blend_8888_v128", "blend_32", "blend_32_v128", "solid_32", "solid_32_v128", "copy_rect_32", "rop_xor_32", "rop_xor_32_v128", "conv_555_8888", "conv_555_8888_v128", "conv_565_8888", "conv_565_8888_v128", "conv_24_8888", "conv_8888_24", "conv_8888_565", "stretch_up_32", "shrink_dn_32"];
	const arms = ["C", "D0_UP64_C2", "D1_UP64_C2", "D2_UP64_C2", "D4_UP64_C2", "Z3E_UP64_C2", "Z3E_UP32_C2", "E_SCALAR", "F_SCALAR", "F_SIMD", "F_BULK"];
	const referenceOnlyArms = ["F_BULK", "F_SCALAR", "F_SIMD", "Z3E_UP32_C2", "Z3E_UP64_C2"];
	const fullMatrixOperations = ["blend_8888", "blend_32", "solid_32", "copy_rect_32"];
	const referenceOnlyOperations = operations.filter((op) => !fullMatrixOperations.includes(op));
	const parityOperations = operations.filter((op) => !op.endsWith("_v128"));
	if (source.schema !== "kwfex.wine-multisize-ablation.v5" ||
		source.evidenceLabel !== "v8_mock_tlb_and_private_wasm_ceiling_only" ||
		source.liveLinuxIntegration !== false || !source.results || !source.parityHashes) {
		throw new Error(`H3 multisize artifact failed its structural-only evidence contract: ${JSON.stringify({ schema: source.schema, evidenceLabel: source.evidenceLabel, liveLinuxIntegration: source.liveLinuxIntegration })}`);
	}
	if (JSON.stringify(Object.keys(source.results).sort()) !== JSON.stringify([...sizes].sort()) ||
		JSON.stringify(Object.keys(source.parityHashes).sort()) !== JSON.stringify([...sizes].sort())) {
		throw new Error("H3 multisize ceiling must contain exactly the pinned three dimensions");
	}
	const d0VsMru = [];
	for (const size of sizes) {
		const sizeResults = source.results[size];
		const sizeParityHashes = source.parityHashes[size];
		if (!sizeResults || JSON.stringify(Object.keys(sizeResults).sort()) !== JSON.stringify([...operations].sort())) {
			throw new Error(`H3 ${size} ceiling operation inventory differs from the 18-op contract`);
		}
		if (!sizeParityHashes || JSON.stringify(Object.keys(sizeParityHashes).sort()) !== JSON.stringify([...parityOperations].sort())) {
			throw new Error(`H3 ${size} parity digest inventory differs from the 13 base-operation contract: ${JSON.stringify({ actual: sizeParityHashes ? Object.keys(sizeParityHashes).sort() : null, expected: [...parityOperations].sort() })}`);
		}
		for (const op of operations) {
			const row = sizeResults[op];
			const expectedArms = fullMatrixOperations.includes(op) ? arms : referenceOnlyArms;
			if (!row || JSON.stringify(Object.keys(row).sort()) !== JSON.stringify([...expectedArms].sort())) {
				throw new Error(`H3 ${size}/${op} ceiling arm inventory differs from its ${expectedArms.length}-arm contract: ${JSON.stringify({ actual: row ? Object.keys(row).sort() : null, expected: [...expectedArms].sort() })}`);
			}
			for (const arm of expectedArms) {
				if (!Number.isFinite(Number(row[arm]?.medianUs)) || Number(row[arm].medianUs) <= 0) {
					throw new Error(`H3 ${size}/${op}/${arm} lacks a positive medianUs`);
				}
			}
			const parityOperation = op.endsWith("_v128") ? op.slice(0, -5) : op;
			if (!shaPattern.test(sizeParityHashes[parityOperation] ?? "")) {
				throw new Error(`H3 ${size}/${op} lacks its parity digest for base operation ${parityOperation}`);
			}
		}
		const comparisons = Object.fromEntries(["D1_UP64_C2", "D2_UP64_C2", "D4_UP64_C2"].map((arm) => {
			const fasterOps = fullMatrixOperations.filter((op) => Number(sizeResults[op].D0_UP64_C2.medianUs) < Number(sizeResults[op][arm].medianUs));
			return [arm, { d0FasterOperationCount: fasterOps.length, operations: fasterOps }];
		}));
		d0VsMru.push({ size, operationsCompared: fullMatrixOperations.length, comparisons });
	}
	const auditPath = findUniqueArtifactFile(root, "multi-z3e-simd-audit.json", "H3 unified SIMD audit");
	const simdAudit = parseJson(auditPath);
	const simdAuditSha256 = createHash("sha256").update(readFileSync(auditPath)).digest("hex");
	const expectedSimdOps = {
		v128_any: 7465, extract_lane: 0, replace_lane: 0, v128_load: 637, v128_store: 670,
		load32_zero: 34, load8x8_u: 1, load16x4_u: 2, load64_zero: 0, store64_lane: 2,
		i16x8_mul: 290, u8x16_narrow: 120, i8x16_shuffle: 294, i8x16_swizzle: 15, v128_bitselect: 46,
		memory_copy: 11, memory_fill: 12,
	};
	const simdAuditMismatches = Object.fromEntries(Object.entries(expectedSimdOps)
		.filter(([name, expected]) => simdAudit?.ops?.[name] !== expected)
		.map(([name, expected]) => [name, { actual: simdAudit?.ops?.[name] ?? null, expected }]));
	if (simdAudit.schema !== "kwfex.multi-z3e-simd-audit.v1" ||
		simdAuditSha256 !== H3_MULTISIZE_CEILING.simdAuditSha256 ||
		Object.keys(simdAuditMismatches).length > 0 || !Array.isArray(simdAudit.ops?.top15)) {
		throw new Error(`H3 unified SIMD instruction audit differs from the pinned WAT report: ${JSON.stringify({
			schema: simdAudit.schema, sha256: simdAuditSha256,
			mismatches: simdAuditMismatches,
		})}`);
	}
	const highlight = source.results["256x256"].blend_8888_v128;
	const z3eUp64MedianUs = Number(highlight.Z3E_UP64_C2.medianUs);
	const fScalarMedianUs = Number(highlight.F_SCALAR.medianUs);
	if (![z3eUp64MedianUs, fScalarMedianUs].every((value) => Number.isFinite(value) && value > 0)) {
		throw new Error(`H3 256x256 blend_8888_v128 highlight requires positive finite medians: ${JSON.stringify({ z3eUp64MedianUs, fScalarMedianUs })}`);
	}
	const z3eOverFScalar = fScalarMedianUs / z3eUp64MedianUs;
	return {
		...H3_MULTISIZE_CEILING,
		liveLinuxIntegration: false,
		evidenceLabel: source.evidenceLabel,
		schema: source.schema,
		shape: {
			sizes,
			armCount: arms.length,
			armNames: arms,
			referenceOnlyArmCount: referenceOnlyArms.length,
			referenceOnlyArmNames: referenceOnlyArms,
			operationCount: operations.length,
			operations,
			parityOperationCount: parityOperations.length,
			parityOperations,
			fullMatrixOperations,
			referenceOnlyOperations,
		},
		ceilingHighlight: { size: "256x256", operation: "blend_8888_v128", arm: "Z3E_UP64_C2", medianUs: z3eUp64MedianUs, fScalarMedianUs, fasterThanFScalar: Number(z3eOverFScalar.toFixed(2)) },
		d0VsMru,
		parityHashes: source.parityHashes,
		results: source.results,
		simdInstructionAudit: {
			schema: simdAudit.schema,
			liveLinuxIntegration: false,
			classification: "unified_wasm_simd_instruction_audit_structural_only",
			sha256: simdAuditSha256,
			ops: simdAudit.ops,
		},
		classification: "structuralOnly",
	};
}

function parseH3CenturyUiEvidence(logPath) {
	if (!logPath || !existsSync(logPath)) throw new Error("H3 century-export/UI-frame marker log is missing");
	const lines = readFileSync(logPath, "utf8").split(/\r?\n/).filter((line) => line.length > 0);
	if (lines.length !== 5) throw new Error(`H3 century-export/UI-frame/DIBDRV/COW evidence requires exactly five markers: ${JSON.stringify(lines)}`);
	const century = parsePinnedMarker(lines.find((line) => line.startsWith("H3_CENTURY_100_EXPORTS_CHECK=PASS")),
		"H3_CENTURY_100_EXPORTS_CHECK=PASS", "H3 century exports");
	const hud = parsePinnedMarker(lines.find((line) => line.startsWith("H3_WINE_UI_HUD_FRAME=PASS")),
		"H3_WINE_UI_HUD_FRAME=PASS", "H3 Wine UI HUD frame");
	const upstream = parsePinnedMarker(lines.find((line) => line.startsWith("H3_UPSTREAM_DIBDRV_DIFF=PASS")),
		"H3_UPSTREAM_DIBDRV_DIFF=PASS", "H3 upstream DIBDRV parity");
	const proton = parsePinnedMarker(lines.find((line) => line.startsWith("H3_PROTON_DIBDRV_DIFF=PASS")),
		"H3_PROTON_DIBDRV_DIFF=PASS", "H3 GE-Proton DIBDRV parity");
	const stress = parsePinnedMarker(lines.find((line) => line.startsWith("H3_WINE_STRESS_60FPS_COW_RESUME=PASS")),
		"H3_WINE_STRESS_60FPS_COW_RESUME=PASS", "H3 Wine stress COW resume");
	const positiveMillis = (value) => Number.isFinite(Number(value)) && Number(value) > 0;
	if (Number(century.up64_exports) !== H3_MULTISIZE_CEILING.exportCount || Number(century.up32_exports) !== H3_MULTISIZE_CEILING.exportCount ||
		Number(century.up64_checks) !== 30 || Number(century.up32_checks) !== 30 ||
		Number(century.bytes_mutated) !== 0 || Number(century.dummy_writes) !== 0 ||
		!/^[0-9a-f]{12}$/.test(hud.sha256 ?? "") || !positiveMillis(hud.up64_ms) || !positiveMillis(hud.up64_batch_ms) ||
		!positiveMillis(hud.up32_ms) || !positiveMillis(hud.up32_batch_ms) ||
		Number(hud.up64_hits10) !== 510 || Number(hud.up64_batch_hits10) !== 220 || Number(hud.up32_hits10) !== 510 ||
		Number(hud.misses) !== 0 || Number(hud.bytes_mutated) !== 0 || Number(hud.exports) !== H3_MULTISIZE_CEILING.exportCount ||
		Number(upstream.up64_checks) !== 2605 || Number(upstream.up32_checks) !== 2605 ||
		Number(upstream.misses) !== 0 || Number(upstream.bytes_mutated) !== 0 ||
		Number(upstream.exports) !== H3_MULTISIZE_CEILING.exportCount ||
		Number(proton.checks) !== 625 || Number(proton.imports) !== 0 ||
		Number(stress.frames) !== 60 || Number(stress.ops) !== 840 || !positiveMillis(stress.up64_p50_ms) ||
		!positiveMillis(stress.up64_p99_ms) || !positiveMillis(stress.up32_p50_ms) || !positiveMillis(stress.up32_p99_ms) ||
		Number(stress.up64_eq_up32) !== 1 || Number(stress.cow_resume_exact) !== 1 || Number(stress.parent_intact) !== 1 ||
		Number(stress.code_flag_rc) !== -6 || Number(stress.misses) !== 0 || Number(stress.bytes_mutated) !== 0 ||
		Number(stress.exports) !== H3_MULTISIZE_CEILING.exportCount) {
		throw new Error(`H3 101-export/UI-frame/DIBDRV/COW-resume marker contract mismatch: ${JSON.stringify({ century, hud, upstream, proton, stress })}`);
	}
	return {
		schema: "c3.h3-century-ui-evidence.v1",
		liveLinuxIntegration: false,
		classification: "v8_mock_tlb_only",
		runId: H3_MULTISIZE_CEILING.runId,
		artifactId: H3_MULTISIZE_CEILING.artifactId,
		dispatchManifestSha256: H3_MULTISIZE_CEILING.dispatchManifestSha256,
		exports: { up64: Number(century.up64_exports), up32: Number(century.up32_exports), checksUp64: Number(century.up64_checks), checksUp32: Number(century.up32_checks) },
		hudFrame: {
			sha256Prefix: hud.sha256,
			up64Ms: Number(hud.up64_ms), up32Ms: Number(hud.up32_ms),
			up64Hits10: Number(hud.up64_hits10), up32Hits10: Number(hud.up32_hits10),
			up64BatchMs: Number(hud.up64_batch_ms), up32BatchMs: Number(hud.up32_batch_ms),
			up64BatchHits10: Number(hud.up64_batch_hits10),
			misses: Number(hud.misses), bytesMutated: Number(hud.bytes_mutated), exports: Number(hud.exports),
		},
		upstreamDibdrvDiff: {
			checksUp64: Number(upstream.up64_checks), checksUp32: Number(upstream.up32_checks),
			desktop640x480Up64Ms: Number(upstream.desktop640x480_up64_ms),
			desktop640x480Up32Ms: Number(upstream.desktop640x480_up32_ms),
			misses: Number(upstream.misses), bytesMutated: Number(upstream.bytes_mutated),
		},
		protonDibdrvDiff: { checks: Number(proton.checks), imports: Number(proton.imports) },
		stressCowResume: {
			frames: Number(stress.frames), ops: Number(stress.ops),
			up64P50Ms: Number(stress.up64_p50_ms), up64P99Ms: Number(stress.up64_p99_ms),
			up32P50Ms: Number(stress.up32_p50_ms), up32P99Ms: Number(stress.up32_p99_ms),
			widthsEqual: true, cowResumeExact: true, parentIntact: true,
			codeFlagRc: Number(stress.code_flag_rc), misses: Number(stress.misses), bytesMutated: Number(stress.bytes_mutated),
		},
		markers: lines,
	};
}

function validateC2ArtifactHalts(root) {
	if (!root) throw new Error("C2 live trace import requires the verified artifact directory");
	const modes = [
		["UP64", "checked", false, "boot-64-checked.out"],
		["UP64", "inline", false, "boot-64-inline.out"],
		["UP32", "checked", false, "boot-32-checked.out"],
		["UP32", "inline", false, "boot-32-inline.out"],
		["UP64", "checked", true, "boot-64-checked-resident.out"],
		["UP64", "inline", true, "boot-64-inline-resident.out"],
		["UP32", "checked", true, "boot-32-checked-resident.out"],
		["UP32", "inline", true, "boot-32-inline-resident.out"],
	];
	return modes.map(([profile, mode, resident, file]) => {
		const path = findUniqueArtifactFile(root, file);
		const text = readFileSync(path, "utf8");
		if (!text.includes("kernel exited: halt (code 0)")) {
			throw new Error(`C2 ${profile}/${mode}/${resident ? "resident" : "fresh"} artifact log lacks clean halt 0`);
		}
		const passArm = mode === "checked" ? "checked" : "inline";
		const pass = text.match(new RegExp(`KWFEX_FT_LIVE_PASS arm=${passArm} cases=(\\d+) fallback=(\\d+)`));
		if (!pass || Number(pass[1]) !== 146 || Number(pass[2]) !== 3) {
			throw new Error(`C2 ${profile}/${mode}/${resident ? "resident" : "fresh"} artifact log lacks its pinned 146-case pass marker`);
		}
		const modeLabel = mode === "checked" ? "c" : "d";
		const summaryPrefix = `KWFEX_INLINE_HOST_SUMMARY mode=${modeLabel} profile=${profile.toLowerCase()} `;
		const summaryLine = text.split(/\r?\n/).find((line) => line.includes(summaryPrefix));
		const jsonStart = summaryLine?.indexOf("{") ?? -1;
		if (jsonStart < 0) throw new Error(`C2 ${profile}/${mode}/${resident ? "resident" : "fresh"} host summary JSON is missing`);
		const counters = JSON.parse(summaryLine.slice(jsonStart));
		const expectedMode = resident === true;
		const expectedCreates = expectedMode ? 1 : 0;
		const expectedReuses = expectedMode ? 150 : 0;
		if (counters.residentInstanceMode !== expectedMode ||
			counters.residentInstanceCreates !== expectedCreates || counters.residentInstanceReuses !== expectedReuses ||
			counters.residentInstanceEvictions !== 0 || counters.reentrancyRejects !== 0 ||
			counters.dispatchAttempts !== 151 || counters.dispatchCompleted !== 139 ||
			counters.operationGuestAccessImports !== (mode === "checked" ? 4218 : 28) ||
			counters.codeFlagDirectWriteViolations !== 0) {
			throw new Error(`C2 ${profile}/${mode}/${resident ? "resident" : "fresh"} host summary mismatch: ${JSON.stringify({
				actual: counters,
				expected: { residentInstanceMode: expectedMode, residentInstanceCreates: expectedCreates,
					residentInstanceReuses: expectedReuses, residentInstanceEvictions: 0, reentrancyRejects: 0,
					dispatchAttempts: 151, dispatchCompleted: 139,
					operationGuestAccessImports: mode === "checked" ? 4218 : 28, codeFlagDirectWriteViolations: 0 },
			})}`);
		}
		return { profile, mode, instance: expectedMode ? "resident" : "fresh", cases: Number(pass[1]), fallback: Number(pass[2]), halt: { code: 0, kind: "halt", reason: "halt" } };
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
			tlbBindingCallbacks: timed.reduce((sum, event) => sum + Number(event.tlb_binding_callbacks ?? 0), 0),
			operationTlbBindingCallbacks: timed.reduce((sum, event) => sum + Number(event.operation_tlb_binding_callbacks ?? 0), 0),
			postOperationTlbBindingCallbacks: timed.reduce((sum, event) => sum + Number(event.post_operation_tlb_binding_callbacks ?? 0), 0),
			tlbBaseQueries: timed.reduce((sum, event) => sum + Number(event.tlb_base_queries ?? 0), 0),
			operationTlbBaseQueries: timed.reduce((sum, event) => sum + Number(event.operation_tlb_base_queries ?? 0), 0),
			postOperationTlbBaseQueries: timed.reduce((sum, event) => sum + Number(event.post_operation_tlb_base_queries ?? 0), 0),
			tlbPrebinds: timed.reduce((sum, event) => sum + Number(event.tlb_prebinds ?? 0), 0),
		};
	});
}

function validateResidentInstanceProfiles(trace, importedProfiles) {
	if (trace.residentInstanceProfiles === undefined) return { available: false, profiles: [] };
	const residentRows = trace.residentInstanceProfiles;
	if (Array.isArray(residentRows) && residentRows.length === 0) {
		return { available: false, profiles: [], reason: "producer included no resident profile pair" };
	}
	if (!Array.isArray(residentRows) || residentRows.length !== 2 ||
		new Set(residentRows.map((row) => row.profile)).size !== 2 ||
		!["up32", "up64"].every((profile) => residentRows.some((row) => row.profile === profile))) {
		throw new Error("C2 resident-instance evidence must contain one UP32 and one UP64 profile");
	}
	const canonicalCases = (cases) => Object.entries(cases ?? {}).sort(([a], [b]) => a.localeCompare(b));
	const fields = ["residentInstanceMode", "residentInstanceCreates", "residentInstanceReuses", "residentInstanceEvictions", "reentrancyRejects"];
	const attribution = residentRows.map((resident) => {
		const fresh = trace.profiles.find((row) => row.profile === resident.profile);
		const imported = importedProfiles.find((row) => row.profile.toLowerCase() === resident.profile);
		if (!fresh || !imported || !resident.counters?.c || !resident.counters?.d ||
			!resident.timings?.checked || !resident.timings?.inline ||
			!Array.isArray(resident.events?.checked) || !Array.isArray(resident.events?.inline) ||
			!resident.cases || typeof resident.cases !== "object" || Array.isArray(resident.cases)) {
			throw new Error(`C2 ${resident.profile} resident-instance evidence is incomplete`);
		}
		for (const arm of ["c", "d"]) {
			for (const [row, expectedMode, kind] of [[fresh.counters?.[arm], false, "fresh"], [resident.counters[arm], true, "resident"]]) {
				if (!row || row.residentInstanceMode !== expectedMode) {
					throw new Error(`C2 ${resident.profile}/${arm} ${kind} residentInstanceMode mismatch: actual=${JSON.stringify(row?.residentInstanceMode)} expected=${expectedMode}`);
				}
				const attempts = traceInteger(row.dispatchAttempts, `C2 ${resident.profile}/${arm}/${kind}.dispatchAttempts`);
				const expected = {
					residentInstanceCreates: expectedMode ? 1 : 0,
					residentInstanceReuses: expectedMode ? attempts - 1 : 0,
					residentInstanceEvictions: 0,
					reentrancyRejects: 0,
				};
				for (const field of fields.slice(1)) {
					exactNumber(row[field], expected[field], `C2 ${resident.profile}/${arm}/${kind}.${field}`);
				}
			}
			if (resident.counters[arm].dispatchAttempts !== fresh.counters?.[arm]?.dispatchAttempts ||
				resident.counters[arm].dispatchCompleted !== fresh.counters?.[arm]?.dispatchCompleted) {
				throw new Error(`C2 ${resident.profile}/${arm}: fresh/resident dispatch totals differ`);
			}
		}
		if (JSON.stringify(canonicalCases(resident.cases)) !== JSON.stringify(canonicalCases(fresh.cases))) {
			throw new Error(`C2 ${resident.profile}: fresh/resident case output evidence differs`);
		}
		const perArm = {};
		for (const [mode, timingsKey, eventsKey] of [["c", "checked", "checked"], ["d", "inline", "inline"]]) {
			const freshTimings = fresh.timings[timingsKey];
			const residentTimings = resident.timings[timingsKey];
			const timingShape = (rows) => rows.map((row) => [row.op, row.iterations, row.bytes]);
			if (JSON.stringify(timingShape(freshTimings)) !== JSON.stringify(timingShape(residentTimings))) {
				throw new Error(`C2 ${resident.profile}/${mode}: fresh/resident timed phase shapes differ`);
			}
			const freshProof = timedEventProof(fresh.events[eventsKey], freshTimings, mode, resident.profile);
			const residentProof = timedEventProof(resident.events[eventsKey], residentTimings, mode, resident.profile);
			const proofShape = (rows) => rows.map(({ op, iterations, dispatches, valid, bytes, outputSha256 }) =>
				[op, iterations, dispatches, valid, bytes, outputSha256]);
			if (JSON.stringify(proofShape(freshProof)) !== JSON.stringify(proofShape(residentProof)) ||
				residentProof.some((row) => !row.valid || row.dispatches !== 64)) {
				throw new Error(`C2 ${resident.profile}/${mode}: fresh/resident timed output or dispatch proof differs`);
			}
			perArm[mode] = {
				freshElapsedNs: freshTimings.map((row) => ({ op: row.op, elapsedNs: row.elapsedNs })),
				residentElapsedNs: residentTimings.map((row) => ({ op: row.op, elapsedNs: row.elapsedNs })),
				matchedDispatchesPerOp: residentProof.map(({ op, dispatches }) => ({ op, dispatches })),
			};
		}
		return { profile: imported.profile, freshResidentIdentity: "fresh-vs-resident-instance", outputAndDispatchParity: true, arms: perArm };
	});
	for (const attributionRow of attribution) {
		const sourceFresh = trace.profiles.find((row) => row.profile === attributionRow.profile.toLowerCase());
		const sourceResident = residentRows.find((row) => row.profile === attributionRow.profile.toLowerCase());
		const counterFields = [
			...fields,
			"tlbBindingCallbacks", "operationTlbBindingCallbacks", "postOperationTlbBindingCallbacks",
			"tlbBaseQueries", "operationTlbBaseQueries", "postOperationTlbBaseQueries", "tlbPrebinds",
		];
		const copyCounters = (row) => Object.fromEntries(counterFields.map((field) => [field, row[field]]));
		attributionRow.instanceCounters = {
			fresh: Object.fromEntries(["c", "d"].map((arm) => [arm, copyCounters(sourceFresh.counters[arm])])),
			resident: Object.fromEntries(["c", "d"].map((arm) => [arm, copyCounters(sourceResident.counters[arm])])),
		};
	}
	return { available: true, profiles: attribution };
}

function importC2Trace(trace, { artifactHalts = [], provenance = null } = {}) {
	if (trace?.schema !== "kwfex-c-vs-d-live-trace/v1" || trace?.pins?.unkernel !== "242405bba3ba617b63044c03e6d7d8ce53bf82f1") {
		throw new Error("C2 trace schema or ABI 10 unkernel pin mismatch");
	}
	if (provenance && (provenance.commit !== C2_PINNED_TRACE.commit ||
		provenance.runId !== C2_PINNED_TRACE.runId || provenance.artifactId !== C2_PINNED_TRACE.artifactId ||
		provenance.artifactName !== C2_PINNED_TRACE.artifactName ||
		provenance.zipBytes !== C2_PINNED_TRACE.zipBytes ||
		provenance.zipSha256 !== C2_PINNED_TRACE.zipSha256)) {
		throw new Error("C2 pinned artifact provenance mismatch");
	}
	if (!Array.isArray(trace.profiles) || trace.profiles.length !== 2 ||
		new Set(trace.profiles.map((profile) => profile.profile)).size !== 2 ||
		!(["up32", "up64"].every((profile) => trace.profiles.some((row) => row.profile === profile)))) {
		throw new Error("C2 trace must contain exactly one UP32 and one UP64 profile");
	}
	const residentSourceRows = trace.residentInstanceProfiles ?? [];
	for (const source of trace.profiles) {
		for (const [arm, eventsKey] of [["c", "checked"], ["d", "inline"]]) {
			validateC2HostPhaseEvents(source.counters?.[arm], source.events?.[eventsKey], `C2 ${source.profile}/${arm}/fresh`);
		}
	}
	for (const source of residentSourceRows) {
		for (const [arm, eventsKey] of [["c", "checked"], ["d", "inline"]]) {
			validateC2HostPhaseEvents(source.counters?.[arm], source.events?.[eventsKey], `C2 ${source.profile}/${arm}/resident`);
		}
	}
	const hostPhaseAttribution = {
		freshInstance: validateC2HostPhaseAttribution(trace.hostPhaseAttribution?.freshInstance, trace.profiles, "freshInstance"),
		residentInstance: validateC2HostPhaseAttribution(trace.hostPhaseAttribution?.residentInstance, residentSourceRows, "residentInstance"),
	};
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
				...normalizeC2BindingCounters(raw, `${profile.profile}/${arm}`),
				outputBytes: traceInteger(raw.outputBytes, `${profile.profile}/${arm}.outputBytes`),
				readHits: traceDecimal(raw.readHits, `${profile.profile}/${arm}.readHits`),
				writeHits: traceDecimal(raw.writeHits, `${profile.profile}/${arm}.writeHits`),
				codeFlagDirectWriteViolations: traceInteger(raw.codeFlagDirectWriteViolations, `${profile.profile}/${arm}.codeFlagDirectWriteViolations`),
				residentInstanceMode: typeof raw.residentInstanceMode === "boolean" ? raw.residentInstanceMode : null,
				residentInstanceCreates: raw.residentInstanceCreates === undefined ? null : traceInteger(raw.residentInstanceCreates, `${profile.profile}/${arm}.residentInstanceCreates`),
				residentInstanceReuses: raw.residentInstanceReuses === undefined ? null : traceInteger(raw.residentInstanceReuses, `${profile.profile}/${arm}.residentInstanceReuses`),
				residentInstanceEvictions: raw.residentInstanceEvictions === undefined ? null : traceInteger(raw.residentInstanceEvictions, `${profile.profile}/${arm}.residentInstanceEvictions`),
				reentrancyRejects: raw.reentrancyRejects === undefined ? null : traceInteger(raw.reentrancyRejects, `${profile.profile}/${arm}.reentrancyRejects`),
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
			const commonMalformed = events.some((event, index) => event.mode !== expectedMode || event.profile !== profile.profile ||
				event.ordinal !== index + 1 || !nonNegativeInteger(event.operation) || !nonNegativeInteger(event.occurrence) ||
				!nonNegativeInteger(event.operation_guest_access_imports) || !shaPattern.test(event.key_sha256 ?? "") ||
				!nonNegativeInteger(event.status) || !nonNegativeInteger(event.output_bytes) ||
				!(event.output_sha256 === null || shaPattern.test(event.output_sha256 ?? "")) || typeof event.required_page_fault !== "boolean");
			if (commonMalformed) throw new Error(`C2 ${profile.profile}/${arm}: malformed dispatch event evidence`);
			const eventBindingRows = events.map((event, index) => normalizeC2EventBindingCounters(event, `${profile.profile}/${arm}.events[${index}]`));
			if (eventBindingRows.some((row) => row.bindingModel !== armCounters.bindingModel)) {
				throw new Error(`C2 ${profile.profile}/${arm}: mixed legacy and split TLB binding evidence`);
			}
			if (events.length !== armCounters.dispatchAttempts ||
				events.filter((event) => event.status === 0).length !== armCounters.dispatchCompleted) {
				throw new Error(`C2 ${profile.profile}/${arm}: dispatch event rows disagree with counters`);
			}
			const operationImports = events.reduce((sum, event) => sum + Number(event.operation_guest_access_imports ?? 0), 0);
			const outputBytes = events.reduce((sum, event) => sum + Number(event.output_bytes ?? 0), 0);
			const bindingMismatches = armCounters.bindingModel === "legacy_binding_imports"
				? (() => {
					const actual = eventBindingRows.reduce((sum, row) => sum + row.bindingImports, 0);
					return actual === armCounters.bindingImports ? {} : { tlbBindingImports: { actual, expected: armCounters.bindingImports } };
				})()
				: Object.fromEntries(C2_SPLIT_BINDING_COUNTERS.map(([summaryField, eventField]) => {
					const actual = eventBindingRows.reduce((sum, row) => sum + row[eventField], 0);
					return [summaryField, { actual, expected: armCounters[summaryField] }];
				}).filter(([, value]) => value.actual !== value.expected));
			if (operationImports !== armCounters.operationGuestAccessImports || Object.keys(bindingMismatches).length > 0 || outputBytes !== armCounters.outputBytes) {
				throw new Error(`C2 ${profile.profile}/${arm}: dispatch summary differs from event totals ${JSON.stringify({
					operationGuestAccessImports: { actual: operationImports, expected: armCounters.operationGuestAccessImports },
					bindingMismatches,
					outputBytes: { actual: outputBytes, expected: armCounters.outputBytes },
				})}`);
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
			imports: {
				checked: {
					bindingModel: counters.checked.bindingModel,
					bindingImports: counters.checked.bindingImports,
					tlbBindingCallbacks: counters.checked.tlbBindingCallbacks,
					operationTlbBindingCallbacks: counters.checked.operationTlbBindingCallbacks,
					postOperationTlbBindingCallbacks: counters.checked.postOperationTlbBindingCallbacks,
					tlbBaseQueries: counters.checked.tlbBaseQueries,
					operationTlbBaseQueries: counters.checked.operationTlbBaseQueries,
					postOperationTlbBaseQueries: counters.checked.postOperationTlbBaseQueries,
					tlbPrebinds: counters.checked.tlbPrebinds,
					translationImports: counters.checked.translationImports,
				},
				inline: {
					bindingModel: counters.inline.bindingModel,
					bindingImports: counters.inline.bindingImports,
					tlbBindingCallbacks: counters.inline.tlbBindingCallbacks,
					operationTlbBindingCallbacks: counters.inline.operationTlbBindingCallbacks,
					postOperationTlbBindingCallbacks: counters.inline.postOperationTlbBindingCallbacks,
					tlbBaseQueries: counters.inline.tlbBaseQueries,
					operationTlbBaseQueries: counters.inline.operationTlbBaseQueries,
					postOperationTlbBaseQueries: counters.inline.postOperationTlbBaseQueries,
					tlbPrebinds: counters.inline.tlbPrebinds,
					translationImports: counters.inline.translationImports,
				},
			},
		};
		if (provenance) {
			const pinnedExpected = {
				"checked.dispatchAttempts": 151, "inline.dispatchAttempts": 151,
				"checked.dispatchCompleted": 139, "inline.dispatchCompleted": 139,
				"checked.operationGuestAccessImports": 4218, "inline.operationGuestAccessImports": 28,
				"checked.tlbBindingCallbacks": 0, "checked.operationTlbBindingCallbacks": 0,
				"checked.postOperationTlbBindingCallbacks": 0, "checked.tlbBaseQueries": 0,
				"checked.operationTlbBaseQueries": 0, "checked.postOperationTlbBaseQueries": 0, "checked.tlbPrebinds": 0,
				"inline.tlbBindingCallbacks": 51, "inline.operationTlbBindingCallbacks": 21,
				"inline.postOperationTlbBindingCallbacks": 30, "inline.tlbBaseQueries": 68,
				"inline.operationTlbBaseQueries": 28, "inline.postOperationTlbBaseQueries": 40, "inline.tlbPrebinds": 151,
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
			if (counters.checked.bindingModel !== "split_callbacks_and_base_queries" ||
				counters.inline.bindingModel !== "split_callbacks_and_base_queries") {
				pinnedMismatches.bindingModel = {
					actual: { checked: counters.checked.bindingModel, inline: counters.inline.bindingModel },
					expected: "split_callbacks_and_base_queries",
				};
			}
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
			hostPhaseNs: hostPhaseAttribution.freshInstance.find((row) => row.profile.toLowerCase() === profile.profile),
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
	const residentInstanceAttribution = validateResidentInstanceProfiles(trace, profiles);
	if (provenance && (!residentInstanceAttribution.available || artifactHalts.length !== 8)) {
		throw new Error(`Pinned C2 artifact requires resident UP32/UP64 evidence and eight clean halts: ${JSON.stringify({
			residentEvidenceAvailable: residentInstanceAttribution.available,
			cleanHaltCount: artifactHalts.length, expectedCleanHaltCount: 8,
		})}`);
	}
	if (provenance) {
		const pinnedResidentCounters = {
			c: {
				tlbBindingCallbacks: 0, operationTlbBindingCallbacks: 0, postOperationTlbBindingCallbacks: 0,
				tlbBaseQueries: 0, operationTlbBaseQueries: 0, postOperationTlbBaseQueries: 0, tlbPrebinds: 0,
			},
			d: {
				tlbBindingCallbacks: 51, operationTlbBindingCallbacks: 21, postOperationTlbBindingCallbacks: 30,
				tlbBaseQueries: 68, operationTlbBaseQueries: 28, postOperationTlbBaseQueries: 40, tlbPrebinds: 151,
			},
		};
		for (const resident of trace.residentInstanceProfiles ?? []) {
			for (const [arm, expected] of Object.entries(pinnedResidentCounters)) {
				for (const [field, value] of Object.entries(expected)) {
					exactNumber(resident.counters?.[arm]?.[field], value, `C2 ${resident.profile}/${arm}/resident.${field}`);
				}
			}
		}
	}
	if (artifactHalts.length && artifactHalts.length !== 8) throw new Error("C2 artifact must prove all eight UP32/UP64 fresh/resident C/D clean halts");
	return {
		schema: "c3-c2-trace-import/v1",
		sourceSchema: trace.schema,
		pins: trace.pins,
		provenance: provenance ?? C2_PINNED_TRACE,
		cleanHaltEvidence: artifactHalts.length ? { count: artifactHalts.length, modes: artifactHalts } : null,
		hostPhaseAttribution,
		liveC2KernelInlineD: true,
		liveWineModeD: false,
		priorIncomparableRunsQuarantined: ["52918799441", "52921351640"],
		liveWineEvidence: false,
		greenC2AcceptanceClaimed: Boolean(provenance),
		residentInstanceAttribution,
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
					dispatch_wall_ns: "10", wasm_exec_ns: "2", instance_setup_ns: "3",
					diagnostic_overhead_ns: "4", other_host_ns: "1",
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
			const hostPhases = (events) => ({
				dispatchWallNs: events.length * 10,
				wasmExecNs: events.length * 2,
				instanceSetupNs: events.length * 3,
				diagnosticOverheadNs: events.length * 4,
				otherHostNs: events.length,
			});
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
					c: { dispatchAttempts: cAttempts, dispatchCompleted: cCompleted, guestAccessImports: 20, operationGuestAccessImports: operationImports(checkedEvents), tlbBindingImports: Math.min(cAttempts, 3), outputBytes: checkedEvents.reduce((sum, event) => sum + event.output_bytes, 0), readHits: "0", writeHits: "0", codeFlagDirectWriteViolations: 0, ...hostPhases(checkedEvents) },
					d: { dispatchAttempts: dAttempts, dispatchCompleted: dCompleted, guestAccessImports: 10, operationGuestAccessImports: operationImports(inlineEvents), tlbBindingImports: Math.min(dAttempts, 5), outputBytes: inlineEvents.reduce((sum, event) => sum + event.output_bytes, 0), readHits: "24", writeHits: "12", codeFlagDirectWriteViolations: 0, ...hostPhases(inlineEvents) },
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
		const profiles = [makeProfile("up64"), makeProfile("up32")];
		const phaseProjection = (profile) => ({
			profile: profile.profile,
			c: Object.fromEntries(C2_HOST_PHASE_FIELDS.map((field) => [field, profile.counters.c[field]])),
			d: Object.fromEntries(C2_HOST_PHASE_FIELDS.map((field) => [field, profile.counters.d[field]])),
		});
		return {
			schema: "kwfex-c-vs-d-live-trace/v1",
			pins: { unkernel: "242405bba3ba617b63044c03e6d7d8ce53bf82f1" },
			profiles,
			hostPhaseAttribution: { freshInstance: profiles.map(phaseProjection), residentInstance: [] },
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
	const decimalStringC2 = c2TraceFixture(151, 139, 151, 139);
	for (const profile of decimalStringC2.profiles) {
		for (const arm of ["c", "d"]) for (const field of C2_HOST_PHASE_FIELDS) profile.counters[arm][field] = String(profile.counters[arm][field]);
	}
	for (const profile of decimalStringC2.hostPhaseAttribution.freshInstance) {
		for (const arm of ["c", "d"]) for (const field of C2_HOST_PHASE_FIELDS) profile[arm][field] = String(profile[arm][field]);
	}
	const parsedDecimalStringC2 = importC2Trace(decimalStringC2);
	if (parsedDecimalStringC2.hostPhaseAttribution.freshInstance[0].c.dispatchWallNs !== 1510) {
		throw new Error("C2 canonical decimal-string phase totals did not normalize exactly");
	}
	const nonCanonicalPhase = c2TraceFixture(151, 139, 151, 139);
	nonCanonicalPhase.profiles[0].events.checked[0].dispatch_wall_ns = "010";
	let rejectedNonCanonicalPhase = false;
	try { importC2Trace(nonCanonicalPhase); } catch (error) { rejectedNonCanonicalPhase = String(error).includes("canonical decimal integer string"); }
	if (!rejectedNonCanonicalPhase) throw new Error("C2 phase parser accepted a non-canonical decimal string");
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
	const splitBindingTrace = JSON.parse(JSON.stringify(c2TraceFixture(151, 139, 151, 139)));
	for (const profile of splitBindingTrace.profiles) {
		for (const [arm, eventsKey] of [["c", "checked"], ["d", "inline"]]) {
			const events = profile.events[eventsKey];
			for (const event of events) {
				event.tlb_binding_callbacks = event.tlb_binding_imports;
				event.operation_tlb_binding_callbacks = 0;
				event.post_operation_tlb_binding_callbacks = 0;
				event.tlb_base_queries = 0;
				event.operation_tlb_base_queries = 0;
				event.post_operation_tlb_base_queries = 0;
				event.tlb_prebinds = arm === "d" ? 1 : 0;
				delete event.tlb_binding_imports;
			}
			const counters = profile.counters[arm];
			counters.tlbBindingCallbacks = events.reduce((sum, event) => sum + event.tlb_binding_callbacks, 0);
			counters.operationTlbBindingCallbacks = 0;
			counters.postOperationTlbBindingCallbacks = 0;
			counters.tlbBaseQueries = 0;
			counters.operationTlbBaseQueries = 0;
			counters.postOperationTlbBaseQueries = 0;
			counters.tlbPrebinds = events.reduce((sum, event) => sum + event.tlb_prebinds, 0);
			counters.residentInstanceMode = false;
			counters.residentInstanceCreates = 0;
			counters.residentInstanceReuses = 0;
			counters.residentInstanceEvictions = 0;
			counters.reentrancyRejects = 0;
			delete counters.tlbBindingImports;
		}
	}
	splitBindingTrace.residentInstanceProfiles = JSON.parse(JSON.stringify(splitBindingTrace.profiles));
	for (const profile of splitBindingTrace.residentInstanceProfiles) {
		for (const arm of ["c", "d"]) {
			const counters = profile.counters[arm];
			counters.residentInstanceMode = true;
			counters.residentInstanceCreates = 1;
			counters.residentInstanceReuses = counters.dispatchAttempts - 1;
			counters.residentInstanceEvictions = 0;
			counters.reentrancyRejects = 0;
		}
	}
	splitBindingTrace.hostPhaseAttribution.residentInstance = splitBindingTrace.residentInstanceProfiles.map((profile) => ({
		profile: profile.profile,
		c: Object.fromEntries(C2_HOST_PHASE_FIELDS.map((field) => [field, profile.counters.c[field]])),
		d: Object.fromEntries(C2_HOST_PHASE_FIELDS.map((field) => [field, profile.counters.d[field]])),
	}));
	const splitAndResidentC2 = importC2Trace(splitBindingTrace);
	if (splitAndResidentC2.profiles.some((profile) => profile.counters.checked.bindingModel !== "split_callbacks_and_base_queries" ||
		profile.counters.inline.tlbPrebinds !== profile.counters.inline.dispatchAttempts) ||
		!splitAndResidentC2.residentInstanceAttribution.available || splitAndResidentC2.residentInstanceAttribution.profiles.length !== 2) {
		throw new Error(`C2 split callback/base-query or resident-instance compatibility self-test failed: ${JSON.stringify({
			profiles: splitAndResidentC2.profiles.map((profile) => ({ profile: profile.profile, checked: profile.counters.checked, inline: profile.counters.inline })),
			residentInstanceAttribution: splitAndResidentC2.residentInstanceAttribution,
		})}`);
	}
	const protonModeDBase = {
		schema: "c3.z2-proton-mode-d-evidence.v1",
		evidenceStatus: "observed_mode_d",
		comparisonScope: "stock_vs_optimized_config_single_op",
		mode: "D",
		modeDAccepted: true,
		implementationClass: "manual_simd_v128",
		peCommitCount: 5,
		repeatExpectedCommits: 64,
		repeatCommitCount: 64,
		traceInTimedLoop: false,
		dstSha256: "a".repeat(64),
		pageSliceHits: 256,
		pageSliceMisses: 0,
		x86FallbackCalls: 0,
		codeFlagDirectWriteViolations: 0,
		vmHaltCount: 2,
		vmHaltTuples: {
			stock: { code: 0, kind: "halt", reason: "halt" },
			optimized: { code: 0, kind: "halt", reason: "halt" },
		},
		cowRestarts: 2,
		pixelStagingBytes: 0,
		metadataCopyBytes: 0,
		counterGranularity: "split_observed",
		copyCounterSource: "separate_runtime_counters",
		zeroCopyClaimRejected: false,
		zeroCopyObserved: true,
	};
	const producerRepeatShape = protonRepeatResults({
		guestRepeatResults: {
			proton_d_stock: { s64: { qpc_ms: 1 }, s256: { qpc_ms: 2 } },
			proton_z3e_v128: { z64: { qpc_ms: 3 }, z256: { qpc_ms: 4 } },
		},
	});
	if (producerRepeatShape.stock64?.qpc_ms !== 1 || producerRepeatShape.stock256?.qpc_ms !== 2 ||
		producerRepeatShape.optimized64?.qpc_ms !== 3 || producerRepeatShape.optimized256?.qpc_ms !== 4) {
		throw new Error(`Z2 Proton producer repeat-result paths differ from the pinned shape: ${JSON.stringify(producerRepeatShape)}`);
	}
	const protonManual = validateProtonModeDEvidence(protonModeDBase, "Proton Mode D self-test/manual");
	const protonAuto = validateProtonModeDEvidence({ ...protonModeDBase, implementationClass: "llvm_auto" }, "Proton Mode D self-test/auto");
	if (!protonManual.zeroCopyObserved || protonManual.implementationClass === protonAuto.implementationClass) {
		throw new Error("Proton manual-SIMD and LLVM-auto Mode D evidence was not kept distinct");
	}
	const protonRejectedCases = [
		["PE commit count", { ...protonModeDBase, peCommitCount: 4 }],
		["repeat commit parity", { ...protonModeDBase, repeatCommitCount: 63 }],
		["timed-loop trace", { ...protonModeDBase, traceInTimedLoop: true }],
		["output digest", { ...protonModeDBase, dstSha256: "not-a-digest" }],
		["page-slice counters", { ...protonModeDBase, pageSliceHits: "unknown" }],
		["x86 fallback", { ...protonModeDBase, x86FallbackCalls: 1 }],
		["code-flag violation", { ...protonModeDBase, codeFlagDirectWriteViolations: 1 }],
		["halt tuple", { ...protonModeDBase, vmHaltTuples: { ...protonModeDBase.vmHaltTuples, optimized: { code: 1, kind: "halt", reason: "halt" } } }],
		["COW restart counter", { ...protonModeDBase, cowRestarts: "unknown" }],
		["pixel staging counter", { ...protonModeDBase, pixelStagingBytes: "unknown" }],
		["metadata copy counter", { ...protonModeDBase, metadataCopyBytes: "unknown" }],
		["comparison scope", { ...protonModeDBase, comparisonScope: "full_game_fps" }],
	];
	const protonUnexpectedlyAccepted = protonRejectedCases.filter(([, record]) => {
		try {
			validateProtonModeDEvidence(record, "Proton Mode D negative self-test");
			return true;
		} catch {
			return false;
		}
	}).map(([name]) => name);
	if (protonUnexpectedlyAccepted.length) {
		throw new Error("Proton Mode D contract accepted invalid cases: " + protonUnexpectedlyAccepted.join(", "));
	}
	let literalZeroRejected = false;
	try {
		validateProtonModeDEvidence({
			...protonModeDBase,
			pixelStagingBytes: "unknown",
			metadataCopyBytes: "unknown",
			counterGranularity: "legacy_unmeasured_literal",
			copyCounterSource: "legacy_aggregate_only",
			zeroCopyClaimRejected: true,
			zeroCopyObserved: false,
			copied_bytes: 0,
		}, "Proton Mode D literal-zero negative self-test");
	} catch {
		literalZeroRejected = true;
	}
	if (!literalZeroRejected) throw new Error("A legacy copied_bytes=0 literal was accepted as split-counter zero-copy evidence");
	const c1AtomicE2e = parsePinnedMarker(C1_C11_ATOMICS_EVIDENCE.e2eMarker,
		"KWFEX_GUESTVA_C11_ATOMICS_E2E=PASS", "C1 C11 atomic self-test");
	const c1AtomicWat = parsePinnedMarker(C1_C11_ATOMICS_EVIDENCE.wasmMarker,
		"GUESTVA_C11_ATOMICS_WAT=PASS", "C1 C11 atomic WAT self-test");
	if (Number(c1AtomicE2e.ops) !== 18 || Number(c1AtomicE2e.imports) !== 12 ||
		c1AtomicE2e.variants !== "up64,up64_shared,up32,up32_shared" ||
		Number(c1AtomicE2e.bytes_mutated) !== 0 || c1AtomicE2e.liveLinuxIntegration !== "false" ||
		Number(c1AtomicWat.shared_0xfe) !== 1 || Number(c1AtomicWat.unshared_0xfe) !== 0 ||
		Z3_LATEST_STRUCTURAL_EVIDENCE.guestVaAtomicEvidence.operations !== 18 ||
		Z3_LATEST_STRUCTURAL_EVIDENCE.guestVaAtomicEvidence.liveLinuxIntegration !== false) {
		throw new Error("C1/Z3 structural C11 atomic contract self-test failed");
	}
	const capabilityMatrixC1Fixture = {
		artifactId: "c1-self-test",
		report: { markedWasm: { memory1_guest_loads: 12, memory1_guest_stores: 7 } },
		atomicWinePreflight: { kernels: 6, kernelEntries: 14 },
		c11Atomics: { operations: 18, imports: 12, bytesMutated: 0, sharedFeOpcodeCount: 1, unsharedFeOpcodeCount: 0 },
	};
	const capabilityMatrixZ3Fixture = {
		artifactId: "z3-self-test",
		guestVaAtomicEvidence: { operations: 18, checks: 60, consumerChecks: 20, liveLinuxIntegration: false, markers: ["structural fixture"] },
	};
	const capabilityMatrixSelfTest = buildFrontendBackendCapabilityMatrix(capabilityMatrixC1Fixture, capabilityMatrixZ3Fixture);
	const atomicPreflightCapability = capabilityMatrixSelfTest.rows.find((row) => row.capability === "2D atomic preflight");
	if (capabilityMatrixSelfTest.schema !== "c3.frontend-backend-capability-matrix.v1" ||
		capabilityMatrixSelfTest.rows.length !== 7 || !atomicPreflightCapability?.c1Frontend.includes("6 kernels") ||
		!atomicPreflightCapability.c1Frontend.includes("structural C1 Wine atomic preflight") ||
		capabilityMatrixSelfTest.columns.find((column) => column.id === "c1Frontend")?.liveLinuxIntegration !== false) {
		throw new Error(`Frontend/backend capability matrix property contract failed: ${JSON.stringify({
			schema: capabilityMatrixSelfTest.schema, rowCount: capabilityMatrixSelfTest.rows.length,
			atomicPreflightCapability,
		})}`);
	}
	const c2C11AtomicsFixture = () => ({
		schema: "kwfex.live-abi10-c11-atomics.v1",
		c1Run: "53037290213", c1Head: "f6ac91e3573f0a993d366b8085c012bc1a03a3b5",
		c1Artifact: "18358149315", c1ArtifactDigest: "sha256:990ac93e45f69bcc25bafbc326daf23deec96d41ee5d3c68dc86b009b736146b",
		operationsPerProfile: 18,
		profiles: [
			{ profile: "up64", width: 64, liveLinuxIntegration: true, operations: 18,
				warm: { guestVaImports: 0, tlbCallbacks: 0, tlbBaseQueries: 0, readHits: 8, writeHits: 4 },
				failures: { readOnlyMutated: 0, codeFlagMutated: 0, codeFlagViolations: 0, unmappedTrap: true, misalignedTrap: true },
				guestMarker: "KWFEX_LIVE_C11_ATOMICS_PASS profile=up64 ops=18 warm_guestva_imports=0 warm_tlb_callbacks=0 warm_tlb_base_queries=0 ro_mutated=0 code_flag_mutated=0 unmapped_trap=1 misaligned_trap=1 halt=0 liveLinuxIntegration=true", cleanHalt: true },
			{ profile: "up32", width: 32, liveLinuxIntegration: true, operations: 18,
				warm: { guestVaImports: 0, tlbCallbacks: 0, tlbBaseQueries: 0, readHits: 5, writeHits: 3 },
				failures: { readOnlyMutated: 0, codeFlagMutated: 0, codeFlagViolations: 0, unmappedTrap: true, misalignedTrap: true },
				guestMarker: "KWFEX_LIVE_C11_ATOMICS_PASS profile=up32 ops=18 warm_guestva_imports=0 warm_tlb_callbacks=0 warm_tlb_base_queries=0 ro_mutated=0 code_flag_mutated=0 unmapped_trap=1 misaligned_trap=1 halt=0 liveLinuxIntegration=true", cleanHalt: true },
		],
	});
	const c2C11PinnedFixture = parseC2C11AtomicsLive(c2C11AtomicsFixture(), {
		owner: "C2", commit: "c2-self-test", runId: "c2-run-self-test", jobId: "c2-job-self-test",
		artifactId: "c2-artifact-self-test", zipSha256: `sha256:${"c".repeat(64)}`,
	});
	const liveC11Matrix = buildFrontendBackendCapabilityMatrix(capabilityMatrixC1Fixture,
		capabilityMatrixZ3Fixture, c2C11PinnedFixture);
	const pendingC11Matrix = buildFrontendBackendCapabilityMatrix(capabilityMatrixC1Fixture,
		capabilityMatrixZ3Fixture);
	const c11LiveRow = liveC11Matrix.rows.find((row) => row.capability === "18 C11 atomics");
	const c11PendingRow = pendingC11Matrix.rows.find((row) => row.capability === "18 C11 atomics");
	if (c2C11PinnedFixture.status !== "pinned_live_abi10_linux" ||
		!c11LiveRow?.liveAbi10Linux.includes("PASS LIVE ABI 10 LINUX") ||
		!c11PendingRow?.liveAbi10Linux.includes("Pending live C2 C11 atomics; no validated C2 C11 report was imported")) {
		throw new Error("C2 live C11 atomics did not flip the capability row only when pinned evidence was supplied");
	}
	const c2C11NegativeMutations = [
		["UP64 warm GuestVA imports", (value) => { value.profiles[0].warm.guestVaImports = 1; }],
		["UP32 TLB callbacks", (value) => { value.profiles[1].warm.tlbCallbacks = 1; }],
		["UP64 TLB base queries", (value) => { value.profiles[0].warm.tlbBaseQueries = 1; }],
		["read-only mutation", (value) => { value.profiles[0].failures.readOnlyMutated = 1; }],
		["code-flag mutation", (value) => { value.profiles[1].failures.codeFlagMutated = 1; }],
		["code-flag violation", (value) => { value.profiles[0].failures.codeFlagViolations = 1; }],
		["non-live profile", (value) => { value.profiles[1].liveLinuxIntegration = false; }],
		["unmapped trap", (value) => { value.profiles[0].failures.unmappedTrap = false; }],
		["misaligned trap", (value) => { value.profiles[1].failures.misalignedTrap = false; }],
		["clean halt", (value) => { value.profiles[0].guestMarker = value.profiles[0].guestMarker.replace("halt=0", "halt=1"); }],
		["missing UP32", (value) => { value.profiles.pop(); }],
	];
	const c2C11UnexpectedlyAccepted = c2C11NegativeMutations.filter(([, mutate]) => {
		const invalid = c2C11AtomicsFixture();
		mutate(invalid);
		try { parseC2C11AtomicsLive(invalid, { artifactId: "negative-self-test" }); return true; }
		catch { return false; }
	}).map(([name]) => name);
	if (c2C11UnexpectedlyAccepted.length) {
		throw new Error(`C2 live C11 atomics importer accepted invalid cases: ${c2C11UnexpectedlyAccepted.join(", ")}`);
	}
	const c2RealLibLtoFixture = () => ({
		schema: "kwfex-live-real-lib-lto-compare-v1",
		liveLinuxIntegration: true,
		traceMode: 0,
		zeroCopy: true,
		sourceLicense: "MIT",
		algorithm: "shared C CRC32 plus Adler-32 over 64 KiB, 64 measured rounds",
		pairs: ["up64", "up32"].map((profile) => ({
			profile, algorithm: "shared-C-CRC32-Adler32", inputBytes: 65536, rounds: 64, outputBytes: 65536,
			outputSha256: "a".repeat(64), stockElapsedNs: "400", inlineElapsedNs: "100", stockOverInline: 4,
			inlineWasmExecNs: "80", pageSliceHits: "4", pageSliceMisses: "0",
			operationGuestVaImports: 0, totalGuestVaImports: 36,
			operationTlbBindingCallbacks: 0, operationTlbBaseQueries: 0,
			residentInstanceCreates: 1, residentInstanceReuses: 3,
			readOnlyMutated: 0, codeFlagMutated: 0, cleanHalts: 2,
		})),
	});
	const c2RealLibLtoPinnedFixture = validateC2RealLibLto(c2RealLibLtoFixture(), {
		owner: "C2", commit: "c2-lto-self-test", runId: "c2-lto-run-self-test", jobId: "c2-lto-job-self-test",
		artifactId: "c2-lto-artifact-self-test", artifactName: "c2-lto-self-test",
		zipBytes: 1, zipSha256: `sha256:${"d".repeat(64)}`,
	});
	if (c2RealLibLtoPinnedFixture.status !== "pinned_live_abi10_linux" ||
		c2RealLibLtoPinnedFixture.profiles.length !== 2 ||
		c2RealLibLtoPinnedFixture.profiles.some((profile) => profile.stockOverInline !== 4 || profile.cleanHalts !== 2) ||
		!c2RealLibLtoPinnedFixture.comparisonScope.includes("stock_kwemu")) {
		throw new Error("C2 live real-library LTO positive importer fixture failed");
	}
	const c2RealLibLtoNegativeMutations = [
		["non-live evidence", (value) => { value.liveLinuxIntegration = false; }],
		["nonzero trace mode", (value) => { value.traceMode = 1; }],
		["non-zero-copy path", (value) => { value.zeroCopy = false; }],
		["non-MIT source", (value) => { value.sourceLicense = "GPL"; }],
		["GuestVA imports", (value) => { value.pairs[0].operationGuestVaImports = 1; }],
		["TLB callbacks", (value) => { value.pairs[1].operationTlbBindingCallbacks = 1; }],
		["TLB base queries", (value) => { value.pairs[0].operationTlbBaseQueries = 1; }],
		["page-slice miss", (value) => { value.pairs[0].pageSliceMisses = "1"; }],
		["read-only mutation", (value) => { value.pairs[1].readOnlyMutated = 1; }],
		["code-flag mutation", (value) => { value.pairs[0].codeFlagMutated = 1; }],
		["incorrect raw ratio", (value) => { value.pairs[1].stockOverInline = 3; }],
		["string ratio", (value) => { value.pairs[0].stockOverInline = "4"; }],
		["cross-width digest mismatch", (value) => { value.pairs[1].outputSha256 = "b".repeat(64); }],
		["unclean halt", (value) => { value.pairs[0].cleanHalts = 1; }],
		["duplicate profile", (value) => { value.pairs[1].profile = "up64"; }],
	];
	const c2RealLibLtoUnexpectedlyAccepted = c2RealLibLtoNegativeMutations.filter(([, mutate]) => {
		const invalid = c2RealLibLtoFixture();
		mutate(invalid);
		try { validateC2RealLibLto(invalid, { artifactId: "negative-self-test" }); return true; }
		catch { return false; }
	}).map(([name]) => name);
	if (c2RealLibLtoUnexpectedlyAccepted.length) {
		throw new Error(`C2 real-library LTO importer accepted invalid cases: ${c2RealLibLtoUnexpectedlyAccepted.join(", ")}`);
	}
	const z2InlineDHostArms = ["c", "d0", "z3e", "z3e_wp", "z3e_v128", "e_auto", "e_auto_simd"];
	const z2InlineDHostOverheadLines = z2InlineDHostArms.map((arm, index) =>
		`Z2_INLINE_D_HOST_OVERHEAD arm=${arm} ${JSON.stringify({
			layoutChecksPerformed: 0,
			layoutChecksCached: 136 + (index === 2 ? 2 : 0),
			stagePtrLookups: 0,
			stagePtrCached: 272,
		})}`);
	const z2InlineDHostOverheadGood = parseZ2InlineDHostOverhead(
		z2InlineDHostOverheadLines,
		"z2.abi10.live_wine_inline_d.summary.v7",
		z2InlineDHostArms,
	);
	const z2InlineDMarkerLines = [
		...Array.from({ length: 8 }, () => "Z2_VM_HALT "),
		...Array.from({ length: 7 }, () => "Z2_REAL_WINE_PE "),
		...Array.from({ length: 8 }, () => "Z2_LIVE_WINE_REPEATED_AB "),
		...Array.from({ length: 7 }, () => "Z2_SEPARATE_FORK_COW_PROBE "),
		"Z2_LIVE_WINE_FAIR_8ARM_AB=",
		"Z2_E_AUTO_PRIMARY_COW=",
		"Z2_E_AUTO_SIMD_PRIMARY_COW=",
		"Z2_E_AUTO_SIMD_AC_SRC_ALPHA_COW=",
		...z2InlineDHostOverheadLines,
	];
	const z2InlineDMarkerGroupsGood = validateZ2LiveWineBannerGroups(
		z2InlineDMarkerLines, "z2.abi10.live_wine_inline_d.summary.v7", z2InlineDHostArms);
	if (z2InlineDHostOverheadGood.status !== "observed" || Object.keys(z2InlineDHostOverheadGood.arms).length !== 7 ||
		z2InlineDHostOverheadGood.arms.z3e.layoutChecksCached !== 138 ||
		z2InlineDHostOverheadGood.arms.e_auto_simd.stagePtrCached !== 272 ||
		z2InlineDMarkerGroupsGood.markerCounts.hostOverhead !== z2InlineDHostArms.length ||
		z2InlineDMarkerGroupsGood.markerCounts.eAutoSimdAcSrcAlphaCow !== 1) {
		throw new Error("Z2 inline-D v7 positive host-overhead attribution fixture failed");
	}
	let rejectedUnknownZ2BannerMarker = false;
	try {
		validateZ2LiveWineBannerGroups([...z2InlineDMarkerLines, "Z2_UNRECOGNIZED=PASS"], "z2.abi10.live_wine_inline_d.summary.v7", z2InlineDHostArms);
	} catch { rejectedUnknownZ2BannerMarker = true; }
	if (!rejectedUnknownZ2BannerMarker) throw new Error("Z2 inline-D banner validator accepted an unclassified marker line");
	let rejectedMissingHostOverheadArm = false;
	try {
		parseZ2InlineDHostOverhead(z2InlineDHostOverheadLines.slice(1), "z2.abi10.live_wine_inline_d.summary.v7", z2InlineDHostArms);
	} catch { rejectedMissingHostOverheadArm = true; }
	if (!rejectedMissingHostOverheadArm) throw new Error("Z2 inline-D v7 host-overhead importer accepted a missing arm");
	let rejectedInvalidHostOverheadCounter = false;
	try {
		parseZ2InlineDHostOverhead([
			...z2InlineDHostOverheadLines.slice(0, 6),
			z2InlineDHostOverheadLines[6].replace('"stagePtrCached":272', '"stagePtrCached":-1'),
		], "z2.abi10.live_wine_inline_d.summary.v7", z2InlineDHostArms);
	} catch { rejectedInvalidHostOverheadCounter = true; }
	if (!rejectedInvalidHostOverheadCounter) throw new Error("Z2 inline-D v7 host-overhead importer accepted a negative counter");
	const z2InlineDLegacyHostOverhead = parseZ2InlineDHostOverhead([], "z2.abi10.live_wine_inline_d.summary.v6", z2InlineDHostArms);
	if (z2InlineDLegacyHostOverhead.status !== "not_emitted_by_legacy_schema" ||
		Object.keys(z2InlineDLegacyHostOverhead.arms).length !== 0) {
		throw new Error("Z2 legacy inline-D schema host-overhead fixture did not preserve the no-counter shape");
	}

	const z2MultiOpV4Fixture = () => ({
		schema: "z2.abi10.live_wine_multiop.summary.v4",
		policy: "GDI-ATTRIBUTION-0101-0030+PROTON-COUNTERS-1231-2037+WINE-METRICS-1231-1918",
		startupPerOp: { blend_8888: { commits: 5 }, blend_32: { commits: 4 } },
		probePerOp: Object.fromEntries(Object.entries(Z2_MULTIOP_V4_PROBE_COMMITS)
			.map(([op, commits]) => [op, { commits }])),
	});
	const z2MultiOpV4Good = validateZ2MultiOpV4PhaseAttribution(z2MultiOpV4Fixture());
	if (z2MultiOpV4Good.status !== "validated_optional_unpinned" ||
		z2MultiOpV4Good.startupPerOp.blend_8888.commits !== 5 ||
		z2MultiOpV4Good.probePerOp.blend_8888.commits !== 136 ||
		z2MultiOpV4Good.probePerOp.copy_rect_32_memmove.commits !== 272 ||
		Object.keys(z2MultiOpV4Good.probePerOp).length !== 7) {
		throw new Error("Z2 multi-op v4 positive phase-attribution fixture failed");
	}
	const z2MultiOpV4MissingBlend32 = z2MultiOpV4Fixture();
	delete z2MultiOpV4MissingBlend32.probePerOp.blend_32;
	let rejectedMissingBlend32 = false;
	try { validateZ2MultiOpV4PhaseAttribution(z2MultiOpV4MissingBlend32); }
	catch { rejectedMissingBlend32 = true; }
	if (!rejectedMissingBlend32) throw new Error("Z2 multi-op v4 importer accepted missing blend_32 probe attribution");
	const z2MultiOpV4StretchDrift = z2MultiOpV4Fixture();
	z2MultiOpV4StretchDrift.probePerOp.stretch_blit_32.commits = 135;
	let rejectedStretchDrift = false;
	try { validateZ2MultiOpV4PhaseAttribution(z2MultiOpV4StretchDrift); }
	catch { rejectedStretchDrift = true; }
	if (!rejectedStretchDrift) throw new Error("Z2 multi-op v4 importer accepted stretch_blit_32 probe commit drift");
	const z2MultiOpV4UnexpectedOp = z2MultiOpV4Fixture();
	z2MultiOpV4UnexpectedOp.probePerOp.extra_op = { commits: 136 };
	let rejectedUnexpectedProbeOp = false;
	try { validateZ2MultiOpV4PhaseAttribution(z2MultiOpV4UnexpectedOp); }
	catch { rejectedUnexpectedProbeOp = true; }
	if (!rejectedUnexpectedProbeOp) throw new Error("Z2 multi-op v4 importer accepted an unexpected probePerOp entry");
	const z2MultiOpV5Fixture = (operationCount = 11) => {
		const contract = Z2_MULTIOP_V5_CONTRACTS[operationCount];
		return ({
		schema: "z2.abi10.live_wine_multiop.summary.v5",
		policy: "GDI-ATTRIBUTION-0101-0030+PROTON-COUNTERS-1231-2037+WINE-METRICS-1231-1918",
		ops: operationCount,
		cases: contract.cases,
		startupPerOp: { blend_8888: { commits: 5 }, blend_32: { commits: 4 } },
		processInitPerOp: { blend_8888: { commits: 136 }, blend_32: { commits: 136 } },
		probePerOp: Object.fromEntries(Object.entries(contract.probeCommits)
			.map(([op, commits]) => [op, { commits }])),
		peStats: { copyRect32Sizes: { "64x64": 136, "256x256": 136 } },
		});
	};
	const z2MultiOpV5Good = validateZ2MultiOpV5PhaseAttribution(z2MultiOpV5Fixture());
	if (z2MultiOpV5Good.status !== "validated_optional_unpinned" ||
		z2MultiOpV5Good.producerSchema !== "z2.abi10.live_wine_multiop.summary.v5" ||
		z2MultiOpV5Good.processInitPerOp.blend_8888.commits !== 136 ||
		z2MultiOpV5Good.probePerOp.copy_rect_32.commits !== 272 ||
		JSON.stringify(z2MultiOpV5Good.copyRect32Sizes) !== JSON.stringify({ "64x64": 136, "256x256": 136 })) {
		throw new Error("Z2 multi-op v5 positive three-phase attribution fixture failed");
	}
	const z2MultiOpV6Fixture = () => {
		const fixture = z2MultiOpV5Fixture(25);
		fixture.schema = "z2.abi10.live_wine_multiop.summary.v6";
		fixture.sampling = "4x16_steady_state_after_warmup4";
		fixture.hostOverhead = {
			totalLayoutChecks: 1,
			totalLayoutCached: 3773,
			startup: { layoutChecksPerformed: 1, layoutChecksCached: 32, stagePtrLookups: 1, stagePtrCached: 65 },
			processInit: { layoutChecksPerformed: 0, layoutChecksCached: 6 },
			probe: { layoutChecksPerformed: 0, layoutChecksCached: 3735, stagePtrLookups: 0, stagePtrCached: 7466 },
		};
		return fixture;
	};
	const z2MultiOpV6Good = validateZ2MultiOpV5PhaseAttribution(z2MultiOpV6Fixture());
	if (z2MultiOpV6Good.producerSchema !== "z2.abi10.live_wine_multiop.summary.v6" ||
		z2MultiOpV6Good.sampling !== "4x16_steady_state_after_warmup4" ||
		z2MultiOpV6Good.hostOverhead?.totalLayoutChecks !== 1 ||
		z2MultiOpV6Good.hostOverhead?.totalLayoutCached !== 3773 ||
		z2MultiOpV6Good.hostOverhead?.probe?.stagePtrCached !== 7466) {
		throw new Error("Z2 multi-op v6 positive host-layout attribution fixture failed");
	}
	const z2MultiOpV6StagePtrDrift = z2MultiOpV6Fixture();
	z2MultiOpV6StagePtrDrift.hostOverhead.probe.stagePtrCached = 7465;
	let rejectedV6StagePtrDrift = false;
	try { validateZ2MultiOpV5PhaseAttribution(z2MultiOpV6StagePtrDrift); }
	catch { rejectedV6StagePtrDrift = true; }
	if (!rejectedV6StagePtrDrift) throw new Error("Z2 multi-op v6 importer accepted probe stage-pointer cache drift");
	for (const operationCount of [21, 25]) {
		const expandedGood = validateZ2MultiOpV5PhaseAttribution(z2MultiOpV5Fixture(operationCount));
		const expectedContract = Z2_MULTIOP_V5_CONTRACTS[operationCount];
		if (expandedGood.operationCount !== operationCount || expandedGood.parityCases !== expectedContract.cases ||
			Object.keys(expandedGood.probePerOp).length !== Object.keys(expectedContract.probeCommits).length) {
			throw new Error(`Z2 multi-op v5 ${operationCount}-operation positive phase fixture failed`);
		}
	}
	const z2MultiOpV5MissingBlend32 = z2MultiOpV5Fixture();
	delete z2MultiOpV5MissingBlend32.probePerOp.blend_32;
	let rejectedV5MissingBlend32 = false;
	try { validateZ2MultiOpV5PhaseAttribution(z2MultiOpV5MissingBlend32); }
	catch { rejectedV5MissingBlend32 = true; }
	if (!rejectedV5MissingBlend32) throw new Error("Z2 multi-op v5 importer accepted missing blend_32 probe attribution");
	const z2MultiOpV5StretchDrift = z2MultiOpV5Fixture();
	z2MultiOpV5StretchDrift.probePerOp.stretch_blit_32.commits = 135;
	let rejectedV5StretchDrift = false;
	try { validateZ2MultiOpV5PhaseAttribution(z2MultiOpV5StretchDrift); }
	catch { rejectedV5StretchDrift = true; }
	if (!rejectedV5StretchDrift) throw new Error("Z2 multi-op v5 importer accepted stretch_blit_32 probe commit drift");
	const z2MultiOpV5ExpandedMissing = z2MultiOpV5Fixture(25);
	delete z2MultiOpV5ExpandedMissing.probePerOp.copy_rect_24;
	let rejectedV5ExpandedMissing = false;
	try { validateZ2MultiOpV5PhaseAttribution(z2MultiOpV5ExpandedMissing); }
	catch { rejectedV5ExpandedMissing = true; }
	if (!rejectedV5ExpandedMissing) throw new Error("Z2 multi-op v5 importer accepted missing 25-op probe attribution");
	const z2MultiOpV5MisplacedCopySizes = z2MultiOpV5Fixture();
	z2MultiOpV5MisplacedCopySizes.probePerOp.copyRect32Sizes = { "64x64": 136, "256x256": 136 };
	let rejectedV5MisplacedCopySizes = false;
	try { validateZ2MultiOpV5PhaseAttribution(z2MultiOpV5MisplacedCopySizes); }
	catch { rejectedV5MisplacedCopySizes = true; }
	if (!rejectedV5MisplacedCopySizes) throw new Error("Z2 multi-op v5 importer accepted copyRect32Sizes inside probePerOp");
	const z2MultiOpV5CopySizeDrift = z2MultiOpV5Fixture();
	z2MultiOpV5CopySizeDrift.peStats.copyRect32Sizes["64x64"] = 135;
	let rejectedV5CopySizeDrift = false;
	try { validateZ2MultiOpV5PhaseAttribution(z2MultiOpV5CopySizeDrift); }
	catch { rejectedV5CopySizeDrift = true; }
	if (!rejectedV5CopySizeDrift) throw new Error("Z2 multi-op v5 importer accepted copyRect32Sizes drift");
	const z2MultiOpV5SizeLeak = z2MultiOpV5Fixture();
	z2MultiOpV5SizeLeak.peStats.copyRect32Sizes["32x32"] = 136;
	let rejectedV5SizeLeak = false;
	try { validateZ2MultiOpV5PhaseAttribution(z2MultiOpV5SizeLeak); }
	catch { rejectedV5SizeLeak = true; }
	if (!rejectedV5SizeLeak) throw new Error("Z2 multi-op v5 importer accepted an unexpected 32x32 copyRect32Sizes entry");
	const smallRectSnapshot = (artifactId, operationCount, currentRatio) => ({
		artifactId,
		runId: `run-${artifactId}`,
		commit: `commit-${artifactId}`,
		liveLinuxIntegration: true,
		comparisonScope: "byte-exact live Wine GDI per-size paired observations",
		operationCount,
		rows: [
			{ op: "blend_8888", size: "64x64", stockQpcMs: 1, optimizedQpcMs: 1 / currentRatio, stockOverOptimizedRatio: currentRatio, sha256: "a".repeat(64) },
			...(operationCount > 1 ? [{ op: "blend_32", size: "64x64", stockQpcMs: 1, optimizedQpcMs: 2, stockOverOptimizedRatio: 0.5, sha256: "b".repeat(64) }] : []),
		],
	});
	const smallRectReport = buildZ2SmallRectRegression(
		smallRectSnapshot("current", 2, 0.8), smallRectSnapshot("reference", 1, 0.44),
	);
	if (smallRectReport.sharedOperationCount !== 1 || smallRectReport.comparisonOperationCount !== 1 ||
		smallRectReport.priorSlowerOperationCount !== 1 || smallRectReport.currentSlowerOperationCount !== 1 ||
		smallRectReport.currentOnlyOperationCount !== 1 || smallRectReport.currentOnlySlowerOperationCount !== 1 ||
		smallRectReport.outputDigestMatchesAcrossSnapshotsCount !== 1 || smallRectReport.crossRunPoolingAllowed !== false ||
		smallRectReport.snapshots.some((snapshot) => snapshot.sampleCountPerOperation !== 1)) {
		throw new Error("Z2 small-rect matched snapshot report lost separate per-run regression counts");
	}
	const testOutput64 = "1".repeat(64);
	const testOutput256 = "2".repeat(64);
	const testArmRows = (ratio) => ({
		"64x64": { qpcMs: 2 / ratio, qpcToStockRatio: ratio, dstSha256: testOutput64 },
		"256x256": { qpcMs: 8 / ratio, qpcToStockRatio: ratio, dstSha256: testOutput256 },
	});
	const repeatCounter = () => ({
		name: "repeat_ab host aggregate", calls: 136, warmupCalls: 8, timedCalls: 128, sizeCount: 2,
		includesWarmups: true, hostDispatchMs: 12, wasmOnlyMs: 8, pageSliceHits: 10, pageSliceMisses: 1, residentInstanceCreates: 1,
		residentInstanceReuses: 140, pixelStagingBytes: 0, metadataCopyBytes: 1024,
		copyAccountingStatus: "observed_for_136_call_repeat_host_aggregate", exactPerSizeQpcCounterJoin: false,
	});
	const matchedStageFixture = buildMatchedStageCostAblation(
		{
			liveLinuxIntegration: true,
			liveWineModeD: true,
			artifactId: "z2-stage-test",
			runId: "z2-run-stage-test",
			qpcTiming: { status: "accepted_same_scope_qpc_to_qpc_trace_zero", speedupAllowed: true, traceInTimedLoop: false,
				sampling: { design: "4x16_steady_state_after_warmup4", batchCount: 4, iterationsPerBatch: 16 },
				byArmAndSize: { a_stock: testArmRows(1), z3e_v128: testArmRows(1.5), e_auto: testArmRows(1.1), e_auto_simd: testArmRows(1.25) } },
			outputParity: { sha256BySize: { "64x64": testOutput64, "256x256": testOutput256 } },
			implementationClassByArm: { z3e_v128: "manual_simd", e_auto: "llvm_auto_scalar", e_auto_simd: "llvm_auto_simd" },
			peArms: {
				z3e_v128: { totalDispatchMs: 5, dispatchAttempts: 5, wasmBlendCommits: 5, x86FallbackCalls: 0,
					codeFlagDirectWriteViolations: 0, residentInstanceUsage: { primaryModule: { wasmBlendCommits: 5 }, checkedModeCFallback: null } },
				e_auto_simd: { totalDispatchMs: 4, dispatchAttempts: 5, wasmBlendCommits: 5, x86FallbackCalls: 0,
					codeFlagDirectWriteViolations: 0, residentInstanceUsage: { primaryModule: { wasmBlendCommits: 2 }, checkedModeCFallback: { wasmBlendCommits: 3 } } },
			},
			repeatedArms: { z3e_v128: { counterWindow: repeatCounter() }, e_auto_simd: { counterWindow: repeatCounter() } },
			vmHalts: { count: 8, expected: 8 },
		},
		{ liveLinuxIntegration: true, artifactId: "multiop-stage-test", parityCases: 50, pixelStagingBytes: 0, metadataCopyBytes: 512,
			probeWindow: { rowCount: 50, timedIterationsPerRow: 64, warmupCallsPerRow: 4, pixelStagingBytes: 0,
				metadataCopyBytes: 512, pageSliceHits: 500, pageSliceMisses: 0, residentInstanceCreates: 1,
			residentInstanceReuses: 1300, exactPerRowTimedCounterJoin: false } },
		{ liveLinuxIntegration: false, artifactId: "c1-stage-test", crossCheck: { liveLinuxIntegration: false,
			fullReport: { wine_auto_hoist: {
				blend_8888_v8_mock_tlb_microbench_only: { sha256_parity: true, warm_0_c_calls: true, auto_e_us: 2, auto_e_simd_us: 1 },
				blend_32_v8_mock_tlb_microbench_only: { sha256_parity: true, warm_0_c_calls: true, auto_e_us: 4, auto_e_simd_us: 2 },
			} } },
			atomicWinePreflight: { bytesMutated: 0, sourceAlpha: { bytesMutated: 0 } } },
		{ liveLinuxIntegration: false, artifactId: "h3-stage-test", results: { "64x64": {
			blend_8888_v128: { F_SCALAR: { medianUs: 10 }, F_SIMD: { medianUs: 5 } },
			blend_32_v128: { F_SCALAR: { medianUs: 12 }, F_SIMD: { medianUs: 6 } },
		} }, parityHashes: { "64x64": { blend_8888: "3".repeat(64), blend_32: "4".repeat(64) } },
			simdInstructionAudit: { ops: { extract_lane: 0, replace_lane: 0 } } },
		{ liveLinuxIntegration: false, upstreamDibdrvDiff: { misses: 0, bytesMutated: 0 },
			stressCowResume: { cowResumeExact: true, parentIntact: true } },
	);
	if (matchedStageFixture.stageWindows.repeatedProbe.armsAndSizes.length !== 2 ||
		matchedStageFixture.stageWindows.repeatedProbe.armsAndSizes.some((row) => !["stock", "manual_simd", "automatic_scalar", "automatic_simd"].every((id) => row.arms.some((arm) => arm.id === id))) ||
		matchedStageFixture.stageWindows.peSmoke.arms.some((row) => row.arm === "a_stock") ||
		matchedStageFixture.stageWindows.peSmoke.stockArmDispatchTiming !== "not_emitted" ||
		matchedStageFixture.stageWindows.repeatedProbe.armsAndSizes.some((row) => row.inputDigestEmitted !== false || row.sameImmutableInputIdentityProven !== false) ||
		matchedStageFixture.counterWindows.fairWineRepeat.perArmAcrossBothSizes.some((row) => row.exactPerSizeQpcCounterJoin !== false) ||
		matchedStageFixture.structuralAblation.rowCoalescing.liveLinuxIntegration !== false ||
		matchedStageFixture.structuralAblation.rowCoalescing.exactSha256 !== true ||
		matchedStageFixture.structuralAblation.rowCoalescing.warmZeroCCalls !== true ||
		matchedStageFixture.structuralAblation.rowCoalescing.misses !== 0 ||
		matchedStageFixture.provenance.c1StructuralArtifactMatchesEmbeddedLiveModule !== false ||
		matchedStageFixture.provenance.h3StructuralArtifactMatchesEmbeddedLiveModule !== false ||
		matchedStageFixture.counterWindows.fairWineRepeat.counterCoverage.sameAsSinglePerSizeQpcWindow !== false ||
		matchedStageFixture.counterWindows.fairWineRepeat.counterCoverage.callsPerArm !== 136 ||
		matchedStageFixture.counterWindows.fairWineRepeat.counterCoverage.timingFieldsShareExactAggregateWithCounters !== true ||
		matchedStageFixture.counterWindows.fairWineRepeat.perArmAcrossBothSizes.some((row) => row.hostDispatchMs !== 12 || row.wasmOnlyMs !== 8) ||
		matchedStageFixture.counterWindows.fairWineRepeat.perArmAcrossBothSizes.some((row) => row.pixelStagingBytes !== 0 || row.metadataCopyBytes !== 1024) ||
		matchedStageFixture.structuralAblation.packedChannelSimd.h3ManualSimd.inputsMatchedToC1Artifact !== false) {
		throw new Error("Matched automatic/manual stage report overstated PE timing, input identity, or counter scope");
	}
	const fiveWayM1Fixture = {
		status: "live_verified_m1", liveLinuxIntegration: true, evidenceClass: "live_abi10_linux",
		arithmeticProvenance: "h3_mem1_bridge_arithmetic",
		upstreamWineArithmeticLiveStatus: "pending_c1_upstream_c1_arm",
		artifactId: "m1-fiveway-test", runId: "m1-run-test", caseCount: 14,
		rows: Array.from({ length: 14 }, (_, index) => ({ op: "fixture_op_" + index, size: index < 7 ? "64x64" : "256x256",
			stockQpcMs: 10, manualVtableQpcMs: 8, manualVtableSpeedupVsStock: 1.25,
			upstreamH3QpcMs: 7, upstreamH3SpeedupVsStock: 1.43, outputSha256: index < 7 ? testOutput64 : testOutput256 })),
		faultHandling: { manualV128: { faultRect: 1, multiRectPreflightFaults: 1 }, upstreamH3: { faultRect: 1, multiRectPreflightFaults: 1 } },
		pixelStagingBytes: 0, metadataCopyBytes: 228480, copyAccountingScope: "fixture aggregate",
		vmHalts: { count: 3, expected: 3 }, upstreamC1M1Status: "pending_live_c1_wiring",
	};
	const fiveWayFixture = buildFiveWayAttributionMatrix({
		liveLinuxIntegration: true, liveWineModeD: true, runId: "z2-fiveway-test", artifactId: "z2-fiveway-artifact",
		jobId: "z2-fiveway-job",
		c1Artifact: "18358149315",
		qpcTiming: {
			traceInTimedLoop: false, speedupAllowed: true,
			sampling: { design: "4x16_steady_state_after_warmup4", batchCount: 4, iterationsPerBatch: 16 },
			byArmAndSize: { a_stock: testArmRows(1), z3e_v128: testArmRows(1.5), e_auto: testArmRows(1.1), e_auto_simd: testArmRows(1.25) },
		},
	}, {
		artifactId: "h3-fiveway-test", liveLinuxIntegration: false, classification: "v8_mock_tlb_only",
		privateMemoryComponentWasm: { checks: 655 }, fastMemStructuralBaseline: { checks: 28 }, liveM1Status: "pending_live_m1",
	}, fiveWayM1Fixture);
	if (fiveWayFixture.rows.length !== 5 || fiveWayFixture.crossScopeRatiosAllowed !== false ||
		fiveWayFixture.liveTimingC1Provenance.embeddedC1ArtifactId !== "18358149315" ||
		fiveWayFixture.liveTimingC1Provenance.relatedPinnedRuns[0].runId !== "53087199762" ||
		fiveWayFixture.liveTimingC1Provenance.relatedPinnedRuns[0].jobId !== "164390660645" ||
		fiveWayFixture.liveTimingC1Provenance.newerC1I16x8NarrowingRevisionsNotRepresented.join(",") !== "bdde9f0b,3e408b43,d579c81f" ||
		fiveWayFixture.rows.slice(0, 3).some((row) => row.liveLinuxIntegration !== true || row.evidenceClass !== "live_abi10_linux") ||
		fiveWayFixture.rows[3].liveLinuxIntegration !== false || fiveWayFixture.rows[3].evidenceClass !== "v8_mock_tlb_only" ||
		fiveWayFixture.rows[4].liveLinuxIntegration !== true || fiveWayFixture.rows[4].evidenceClass !== "live_abi10_linux" ||
		fiveWayFixture.rows[4].implementationClass !== "wine_primitive_funcs_vtable_h3_mem1_bridge_arithmetic" ||
		fiveWayFixture.rows[4].arithmeticProvenance !== "h3_mem1_bridge_arithmetic" ||
		fiveWayFixture.rows[4].upstreamWineArithmeticLiveStatus !== "pending_c1_upstream_c1_arm" ||
		fiveWayFixture.rows[4].liveM1Status !== "live_verified_m1" || fiveWayFixture.rows[4].resultsByCase.length !== 14 ||
		fiveWayFixture.rows[4].upstreamC1M1Status !== "pending_live_c1_wiring" ||
		fiveWayFixture.rows[3].ratioVsLiveStock !== null) {
		throw new Error("Five-way attribution fixture mixed live and structural evidence or misreported the C1-pending M1 path");
	}
	const z3RealLibsMarkerBase = "PASS [Z3_REAL_LIBS_SUITE] workloads=8 checks=116 imports=12 dummy_writes=0 code_flag_violations=0 zlib_adler=7.8x/8.48x libpng_gray=1.5x/2.2x pixman_over=4.29x/4.88x utf8=39.09x/40.79x dxt1=150.74us(1.02x) pcm_mix=14.62x/11.03x idct8x8=14.42us(1.01x) sha256_64k=371.3us queue128=9.55us variants=up64,up64_shared,up32,up32_shared";
	const z3RealLibsV2 = parseZ3RealLibsSuiteMarker(z3RealLibsMarkerBase, "kwfex-z3-real-libs-summary/v2");
	const z3RealLibsV3 = parseZ3RealLibsSuiteMarker(
		z3RealLibsMarkerBase.replace("workloads=8 checks=116", "workloads=10 checks=140") + " bc3=173.25us(1.01x) lz77=187.42us(0.89x)",
		"kwfex-z3-real-libs-summary/v3",
	);
	if (z3RealLibsV2.workloads !== 8 || z3RealLibsV2.checks !== 116 || z3RealLibsV2.families.bc3Dxt5 ||
		z3RealLibsV3.workloads !== 10 || z3RealLibsV3.checks !== 140 ||
		z3RealLibsV3.families.bc3Dxt5?.decode256x256Span16Us !== 173.25 ||
		z3RealLibsV3.families.bc3Dxt5?.span16OverSpan1 !== 1.01 ||
		z3RealLibsV3.families.lz77?.inflate32kSpan16Us !== 187.42 ||
		z3RealLibsV3.families.lz77?.span16OverSpan1 !== 0.89) {
		throw new Error("Z3 real-libraries v2/v3 marker compatibility self-test failed");
	}
	const groupEFixture = () => {
		const sha256 = "c".repeat(64);
		const pairs = ["up64", "up32"].map((profile) => ({
			profile, rounds: 64, bytesPerRound: 65536, bytesTotal: 4194304, contiguousPages: 16, sha256,
			checked: { elapsedNs: "2000", dispatchWallNs: "1800", operationWasmExecNs: "1200", guestVaImports: 64 },
			inline: { elapsedNs: "1000", dispatchWallNs: "900", operationWasmExecNs: "600", guestVaImports: 0, tlbBindingCallbacks: 0, pageSliceHits: "64", pageSliceHitsPerRound: 1, pageSliceMisses: "0" },
			checkedOverInlineWall: 2, checkedOverInlineWasm: 2,
		}));
		const logsByModeProfile = {};
		for (const profile of ["up64", "up32"]) {
			for (const mode of ["c", "d"]) {
				const guestVaImports = mode === "c" ? 64 : 0;
				const elapsedNs = mode === "c" ? "2000" : "1000";
				const dispatchWallNs = mode === "c" ? "1800" : "900";
				const operationWasmExecNs = mode === "c" ? "1200" : "600";
				const operationTlbBindingCallbacks = 0;
				const operationTlbBaseQueries = 0;
				const summary = { mode, profile, status: 0, completed: true, bytesPerRound: 65536, rounds: 64, maxSpanPages: 16,
					dispatchWallNs, operationWasmExecNs, operationGuestVaImports: guestVaImports,
					operationTlbBindingCallbacks, operationTlbBaseQueries,
					pageSliceHits: mode === "c" ? "0" : "64", pageSliceHitsPerRound: mode === "c" ? 0 : 1,
					pageSliceMisses: "0" };
				logsByModeProfile[`${mode}/${profile}`] = [
					"kernel exited: halt (code 0)",
					`KWFEX_GROUP_E_LIVE_PASS rounds=64 bytes_per_round=65536 bytes_total=4194304 contiguous_pages=16 va=4096 pfn=7 sha256=${sha256} elapsed_ns=${elapsedNs}`,
					`KWFEX_GROUP_E_HOST_SUMMARY mode=${mode} profile=${profile} ${JSON.stringify(summary)}`,
			].join("\n");
			}
		}
		return { trace: { schema: "kwfex-group-e-live-c-d-v1", source: "real ABI 10 Linux guest and current-CPU TLB", pairs }, logsByModeProfile };
	};
	const groupEGoodFixture = groupEFixture();
	const groupEGood = validateC2GroupETrace(groupEGoodFixture.trace, groupEGoodFixture.logsByModeProfile);
	if (!groupEGood.liveLinuxIntegration || groupEGood.comparisonScope !== "64 KiB contiguous fill vs per-u64 checked Mode C imports" ||
		groupEGood.scopeCaveat !== "not stock kwemu or Wine speedup" || groupEGood.profileCount !== 2 || groupEGood.cleanHalts !== 4 ||
		groupEGood.profiles.some((profile) => profile.arms.d.operationGuestVaImports !== 0 || profile.arms.d.operationTlbBindingCallbacks !== 0 || profile.arms.d.operationTlbBaseQueries !== 0)) {
		throw new Error("C2 Group E positive UP64/UP32 fixture did not pass strict parity/import/halt checks");
	}
	const groupENegativeTraceGuestVa = groupEFixture();
	groupENegativeTraceGuestVa.trace.pairs[0].inline.guestVaImports = 1;
	let rejectedTraceGuestVa = false;
	try { validateC2GroupETrace(groupENegativeTraceGuestVa.trace, groupENegativeTraceGuestVa.logsByModeProfile); }
	catch (error) { rejectedTraceGuestVa = String(error).includes("imported GuestVA count differs from trace row"); }
	if (!rejectedTraceGuestVa) throw new Error("C2 Group E importer accepted a nonzero inline trace guestVaImports count");
	for (const [summaryField, pairField, label] of [
		["operationGuestVaImports", "guestVaImports", "operation GuestVA import"],
		["operationTlbBindingCallbacks", "tlbBindingCallbacks", "operation TLB callback"],
		["operationTlbBaseQueries", "tlbBaseQueries", "operation TLB base query"],
	]) {
		const negative = groupEFixture();
		const summaryNeedle = `"${summaryField}":0`;
		if (!negative.logsByModeProfile["d/up64"].includes(summaryNeedle)) {
			throw new Error(`C2 Group E negative fixture lacks zero ${summaryField} host-summary field`);
		}
		negative.logsByModeProfile["d/up64"] = negative.logsByModeProfile["d/up64"].replace(summaryNeedle, `"${summaryField}":1`);
		if (pairField) negative.trace.pairs[0].inline[pairField] = 1;
		let rejectedCounter = false;
		try { validateC2GroupETrace(negative.trace, negative.logsByModeProfile); }
		catch (error) { rejectedCounter = String(error).includes("zero GuestVA imports, TLB callbacks, and base queries"); }
		if (!rejectedCounter) throw new Error(`C2 Group E importer accepted a nonzero inline operation ${label} count`);
	}
	const groupENegativeDigest = groupEFixture();
	groupENegativeDigest.logsByModeProfile["d/up64"] = groupENegativeDigest.logsByModeProfile["d/up64"].replace("sha256=" + "c".repeat(64), "sha256=" + "d".repeat(64));
	let rejectedGroupEDigest = false;
	try { validateC2GroupETrace(groupENegativeDigest.trace, groupENegativeDigest.logsByModeProfile); }
	catch (error) { rejectedGroupEDigest = String(error).includes("guest/host summary or halt contract mismatch"); }
	if (!rejectedGroupEDigest) throw new Error("C2 Group E importer accepted a C/D SHA-256 mismatch");
	const groupENegativeHalt = groupEFixture();
	groupENegativeHalt.logsByModeProfile["c/up32"] = groupENegativeHalt.logsByModeProfile["c/up32"].replace("kernel exited: halt (code 0)", "kernel exited: halt (code 1)");
	let rejectedGroupEHalt = false;
	try { validateC2GroupETrace(groupENegativeHalt.trace, groupENegativeHalt.logsByModeProfile); }
	catch (error) { rejectedGroupEHalt = String(error).includes("lacks a clean halt 0"); }
	if (!rejectedGroupEHalt) throw new Error("C2 Group E importer accepted a nonzero guest halt code");
	const groupENegativeRatio = groupEFixture();
	groupENegativeRatio.trace.pairs[0].checkedOverInlineWall = 2.5;
	let rejectedGroupERatio = false;
	try { validateC2GroupETrace(groupENegativeRatio.trace, groupENegativeRatio.logsByModeProfile); }
	catch (error) { rejectedGroupERatio = String(error).includes("measured ratio differs from raw C/D timings"); }
	if (!rejectedGroupERatio) throw new Error("C2 Group E importer accepted a ratio that differs from raw timings");
	console.log("GUESTVA_CANDIDATE_CONTRACT_PASS arms=9 parity=8 mockTlbRejected=1 variantChecks=4");
	console.log("GUESTVA_C2_TIMING_GATE_PASS mismatch=23-vs-151 delta=128 quarantined=1 balanced=151-139-vs-151-139 per_op=64/64 accepted=1");
	console.log("GUESTVA_C2_ACCESS_TRAFFIC_PASS resolverBytes=retained-per-arm timingShape=op-iterations-output-bytes");
	console.log("GUESTVA_C2_FORWARD_SCHEMA_PASS legacy=preserved splitCallbacksBaseQueries=accepted freshResidentPairs=2 parity=verified");
	console.log("GUESTVA_PROTON_MODE_D_CONTRACT_PASS splitCounters=required legacyLiteralZero=rejected manualSimdSeparateFromLlvmAuto=1 producerRepeatPaths=stock.s64,s256-optimized.z64,z256 negativeCases=" + protonRejectedCases.length);
	console.log("GUESTVA_C1_C11_ATOMICS_CONTRACT_PASS ops=18 variants=up64,up64_shared,up32,up32_shared imports=12 bytes_mutated=0 shared_0xfe=1 unshared_0xfe=0 liveLinuxIntegration=false z3Ops=18 z3Checks=60");
	console.log(`GUESTVA_C2_C11_ATOMICS_IMPORT_PASS profiles=${c2C11PinnedFixture.profiles.length} opsPerProfile=18 zeroWarmImportsCallbacksBaseQueries=1 faults=ro,code_flag,unmapped,misaligned halt0=1 pinnedMatrixFlip=1 negativeCases=${c2C11NegativeMutations.length}`);
	console.log(`GUESTVA_C2_REAL_LIB_LTO_IMPORT_PASS profiles=${c2RealLibLtoPinnedFixture.profiles.length} scope=stock_kwemu_vs_live_abi10_inline_D cleanHalts=4 zeroWarmImportsCallbacksBaseQueries=1 MIT=1 negativeCases=${c2RealLibLtoNegativeMutations.length}`);
	console.log("GUESTVA_Z2_MULTIOP_PHASE_IMPORT_PASS v4=compatible v5=startup+processInit+probe v6=4x16+hostLayout contracts=11/21/25 ops cases=22/42/50 tested=1 pinnedV6Artifact=18374956989 smallRectIntermediateArtifact=18372567123 smallRectReferenceArtifact=18370169450 rejectedMissingBlend32=1 rejectedStretchDrift=1 rejectedCopySizeDrift=1 rejected32x32ProbeLeak=1 rejectedUnexpectedV4Op=1 rejectedV6StagePtrDrift=1");
	console.log("GUESTVA_Z2_SMALL_RECT_REGRESSION_PASS snapshots=2 crossRunPooling=0 matchedSharedOps=1 currentOps=2 oneAggregatePerOperation=1");
	console.log("GUESTVA_MATCHED_STAGE_COST_ABLATION_PASS arms=stock,manual_simd,automatic_simd sizes=64x64,256x256 qpcSamples=oneAggregatePerSizeAndArm warmupsSeparated=1 inputDigestEmitted=0 perSizeCounterJoin=0 structuralC1H3Separate=1");
	console.log("GUESTVA_CAPABILITY_MATRIX_CONTRACT_PASS rows=7 c1_atomic_preflight_kernels=6 structural_only=1");
	console.log("GUESTVA_Z3_REAL_LIBS_SCHEMA_COMPAT_PASS v2=8/116 v3=10/140 extendedFamilies=bc3,lz77");
	console.log("GUESTVA_C2_GROUP_E_SCHEMA_CONTRACT_PASS schema=kwfex-group-e-live-c-d-v1 profiles=up64,up32 rounds=64 inlineImports=0 callbacks=0 baseQueries=0 halts=4 negativeChecks=7 pinned=1");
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
const c2C11PathIsPinned = c2C11AtomicsJsonPath && c2ArtifactDir &&
	(c2C11AtomicsJsonPath.startsWith(`${c2ArtifactDir}/`) || c2C11AtomicsJsonPath === c2ArtifactDir);
const c2C11AtomicsParsed = c2C11AtomicsJsonPath
	? parseC2C11AtomicsLive(parseJson(c2C11AtomicsJsonPath), c2C11PathIsPinned ? C2_PINNED_TRACE : null)
	: null;
const c2C11AtomicsLive = c2C11AtomicsParsed ?? {
	schema: "c3.c2-c11-atomics-live-import.v1",
	status: "not_pinned",
	liveLinuxIntegration: false,
	classification: "optional_evidence_absent",
	currentPinnedArtifactId: C2_PINNED_TRACE.artifactId,
	operationsPerProfile: 18,
	profiles: [],
};
const c2RealLibLtoPathIsPinned = c2RealLibLtoJsonPath && c2ArtifactDir &&
	(c2RealLibLtoJsonPath.startsWith(`${c2ArtifactDir}/`) || c2RealLibLtoJsonPath === c2ArtifactDir);
const c2RealLibLtoParsed = c2RealLibLtoJsonPath
	? validateC2RealLibLto(parseJson(c2RealLibLtoJsonPath), c2RealLibLtoPathIsPinned ? C2_PINNED_TRACE : null)
	: null;
const c2RealLibLto = c2RealLibLtoParsed ?? {
	schema: "c3.c2-real-lib-lto-live-import.v1",
	status: "not_pinned",
	liveLinuxIntegration: false,
	classification: "optional_evidence_absent",
	comparisonScope: "C2 real MIT C library LTO vs stock_kwemu",
	scopeCaveat: "no validated live C2 real-library LTO report was imported",
	currentPinnedArtifactId: C2_PINNED_TRACE.artifactId,
	profiles: [],
	cleanHalts: 0,
};
const c2QuietResidentTiming = c2ArtifactDir ? parseC2QuietResidentTiming(c2ArtifactDir) : null;
const c2GroupELive = c2GroupEArtifactDir ? parseC2GroupEArtifact(c2GroupEArtifactDir) : {
	schema: "c3.c2-group-e-live-import/v1",
	status: "not_pinned",
	liveLinuxIntegration: false,
	classification: "optional_evidence_absent",
	comparisonScope: "64 KiB contiguous fill vs per-u64 checked Mode C imports",
	scopeCaveat: "not stock kwemu or Wine speedup",
	profileCount: 0,
	cleanHalts: 0,
	pendingProducer: { runId: C2_PINNED_TRACE.runId, commit: C2_PINNED_TRACE.commit, artifactId: C2_PINNED_TRACE.artifactId, state: "pinned_C2_artifact_contains_Group_E_report" },
	profiles: [],
};
const liveFreetypeSharedObjectEvidence = {
	schema: "c3.freetype-shared-object-evidence.v1",
	status: "both_evidence_records_validated_with_scope_separation",
	crossScopeComparisonAllowed: false,
	c2LiveLinux: parseC2FreetypeLive(c2FreetypeLiveDir),
	z3StructuralProducerBundle: parseZ3FreetypeBundle(z3FreetypeBundleDir),
	provenanceBoundary: "C2 is live ABI 10 Linux but its x86 guest backfills bitmap metadata from the returned projection; Z3 verifies a separate v8_mock_tlb_only producer-side zero-backfill bundle. C2 transparent shared-object status remains pending until C2 consumes that producer bundle and validates slot->bitmap with zero repair.",
};
const c1AtomicWinePreflight = parseC1AtomicWinePreflight(c1AtomicPreflightLogPath);
const c1MarkedFrontend = c1FrontendDir ? parseC1MarkedFrontend(c1FrontendDir, c1AtomicWinePreflight) : null;
const z2LiveWine = z2LiveWineDir ? parseZ2LiveWine(z2LiveWineDir) : null;
const z2LiveVtableM1 = z2VtableM1Dir ? parseZ2LiveVtableM1(z2VtableM1Dir) : null;
const z2LiveVtableC1 = parseZ2LiveVtableM1(z2VtableC1Dir, Z2_LIVE_VTABLE_M1_C1);
const z2CheckedBacking = parseZ2LiveVtableM1(z2CheckedBackingDir, Z2_CHECKED_BACKING, { checkedBacking: true });
for (const row of z2CheckedBacking.rows) {
	console.log("WINE_CHECKED_BACKING_QPC " + JSON.stringify({ op: row.op, size: row.size, stock: row.stockQpcMs,
		control: row.upstreamC1QpcMs, checkedBacking: row.checkedBackingQpcMs, speedup: row.checkedBackingSpeedupVsControl }));
}
const z2UpProbe = parseZ2LiveVtableM1(z2UpProbeDir, Z2_UP_PROBE, { checkedBacking: true, upProbe: true });
const z2RowRepeats = z2RepeatDir ? parseZ2RowRepeats(z2RepeatDir) : null;
for (const row of z2UpProbe.rows) {
	console.log("WINE_UP_QPC " + JSON.stringify({ op: row.op, size: row.size, checkedBacking: row.checkedBackingQpcMs,
		up: row.upQpcMs, speedup: row.upSpeedupVsCheckedBacking, slower: row.upSlowerThanCheckedBacking }));
}
const z2GeLiveVtableM1 = parseZ2GeLiveVtableM1(z2GeVtableM1Dir);
const z2GeC1 = z2GeC1Dir ? parseZ2GeC1(z2GeC1Dir) : null;
const z2WineMultiOp = z2MultiOpDir ? parseZ2WineMultiOp(z2MultiOpDir) : null;
const z2WineMultiOpIntermediate = z2MultiOpIntermediateDir
	? parseZ2WineMultiOp(z2MultiOpIntermediateDir, Z2_WINE_MULTIOP_INTERMEDIATE) : null;
const z2WineMultiOpReference = z2MultiOpReferenceDir
	? parseZ2WineMultiOp(z2MultiOpReferenceDir, Z2_WINE_MULTIOP_SMALL_RECT_REFERENCE)
	: null;

const z2SmallRectRegression = z2WineMultiOpIntermediate && z2WineMultiOpReference
	? buildZ2SmallRectRegression(z2WineMultiOpIntermediate, z2WineMultiOpReference)
	: {
		schema: "c3.z2-small-rect-regression.v1",
		status: "pending_historical_and_intermediate_live_multiop_snapshots",
		liveLinuxIntegration: false,
		crossRunPoolingAllowed: false,
	};
const z2SmallRectLatestRegression = z2WineMultiOp && z2WineMultiOpIntermediate
	? buildZ2SmallRectRegression(z2WineMultiOp, z2WineMultiOpIntermediate)
	: {
		schema: "c3.z2-small-rect-regression.v1",
		status: "pending_intermediate_and_latest_live_multiop_snapshots",
		liveLinuxIntegration: false,
		crossRunPoolingAllowed: false,
	};
const z2MultiOpPhasePathIsPinned = z2MultiOpPhaseJsonPath && z2MultiOpDir &&
	(z2MultiOpPhaseJsonPath.startsWith(`${z2MultiOpDir}/`) || z2MultiOpPhaseJsonPath === z2MultiOpDir);
const z2MultiOpPhaseParsed = z2MultiOpPhaseJsonPath
	? validateZ2MultiOpPhaseAttribution(parseJson(z2MultiOpPhaseJsonPath), z2MultiOpPhasePathIsPinned ? Z2_WINE_MULTIOP : null)
	: null;
const z2MultiOpPhaseAttribution = z2MultiOpPhaseParsed ?? {
	schema: "c3.z2-multiop-phase-import.pending.v1",
	status: "not_imported",
	liveLinuxIntegration: false,
	classification: "optional_live_multiop_phase_evidence_absent",
	currentPinnedArtifactId: Z2_WINE_MULTIOP.artifactId,
	producerRun: { runId: Z2_WINE_MULTIOP.runId, state: "pinned artifact metadata verified" },
	startupPerOp: {},
	processInitPerOp: {},
	probePerOp: {},
};
const z2ProtonModeD = z2ProtonDir ? parseZ2ProtonModeD(z2ProtonDir) : null;
const z2TraceOnQuarantine = z2TraceOnDir ? parseZ2TraceOnQuarantine(z2TraceOnDir) : null;
const h3MultisizeCeiling = h3MultisizeDir ? parseH3MultisizeCeiling(h3MultisizeDir) : null;
const h3CenturyUiEvidence = parseH3CenturyUiEvidence(h3CenturyUiLogPath);
const h3DibdrvStageAttribution = parseH3DibdrvStageAttribution(h3DibdrvStageLogPath);
const z3RealLibsSuite = parseZ3RealLibsSuite(z3RealLibsSummaryLogPath);
const z3CrosspageWriteAtomicity = parseZ3CrosspageWriteAtomicity(z3CrosspageWriteAtomicityLogPath);
const z3AdditionalSuiteMarkers = parseZ3AdditionalSuiteMarkers(z3AdditionalSuiteMarkersLogPath);
const frontendBackendCapabilityMatrix = c1MarkedFrontend
	? buildFrontendBackendCapabilityMatrix(c1MarkedFrontend, Z3_LATEST_STRUCTURAL_EVIDENCE, c2C11AtomicsParsed)
	: null;
const matchedStageCostAblation = z2LiveWine && z2WineMultiOp && c1MarkedFrontend && h3MultisizeCeiling && h3CenturyUiEvidence
	? buildMatchedStageCostAblation(z2LiveWine, z2WineMultiOp, c1MarkedFrontend, h3MultisizeCeiling, h3CenturyUiEvidence)
	: {
		schema: "c3.matched-stage-cost-ablation.v1",
		status: "pending_required_pinned_artifacts",
		liveLinuxIntegration: false,
	};
const fiveWayAttributionMatrix = buildFiveWayAttributionMatrix(z2LiveWine, h3DibdrvStageAttribution, z2LiveVtableM1);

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
	c2C11AtomicsLive,
	c2RealLibLto,
	c2QuietResidentTiming,
	c2GroupELive,
	c1MarkedFrontend,
	c1AtomicWinePreflight,
	c1MultiPageSpanEvidence: c1MarkedFrontend?.multiPageSpan ?? null,
	frontendBackendCapabilityMatrix,
	c1SimdWatLogEvidence: C1_SIMD_WAT_LOG_EVIDENCE,
	z2LiveWine,
	z2LiveVtableM1,
	z2LiveVtableC1,
	z2CheckedBacking,
	z2UpProbe,
	z2RowRepeats,
	z2GeLiveVtableM1,
	z2GeC1,
	z2WineMultiOp,
	z2WineMultiOpIntermediate,
	z2WineMultiOpReference,
	z2SmallRectRegression,
	z2SmallRectLatestRegression,
	matchedStageCostAblation,
	fiveWayAttributionMatrix,
	liveFreetypeSharedObjectEvidence,
	z2MultiOpPhaseAttribution,
	z2ProtonModeD,
	liveProtonModeD: z2ProtonModeD?.modeDAccepted === true,
	z2TraceOnQuarantine,
	liveWineModeD: z2LiveWine?.liveWineModeD === true,
	h3MultisizeCeiling,
	h3CenturyUiEvidence,
	h3DibdrvStageAttribution,
	z3GroupEConsumer: Z3_GROUP_E_CONSUMER,
	z3PreflightLogEvidence: Z3_PREFLIGHT_LOG_EVIDENCE,
	z3LatestStructuralEvidence: Z3_LATEST_STRUCTURAL_EVIDENCE,
	z3RealLibsSuite,
	z3CrosspageWriteAtomicity,
	z3AdditionalSuiteMarkers,
	structuralOnly: STRUCTURAL_ONLY,
	candidateArtifactManifest,
	additionalCandidateArtifacts: acceptedCandidates,
	candidateGroups,
	validationPassed: acceptedCandidates.every((row) => row.status === "accepted-live-trace") && candidateGroups.every((group) => !group.duplicateArms && (!group.comparisons.length || (!group.missingBaselineReference && group.comparisons.every((row) => row.exactOutputParityWithA)))),
	missingGenericCandidateLiveDEvidence: liveDRecords.length === 0,
	missingLiveDEvidence: liveDRecords.length === 0 && z2LiveWine?.liveWineModeD !== true,
	matching: {
		policy: "Arms pair only inside one comparisonId and only when profile, source revision, workload ID, binary SHA-256, and access-mix SHA-256 all match; exact byte length and output digest must also match baseline A. No speedup is computed.",
		pairs: candidateGroups,
	},
};
mkdirSync(dirname(outPath), { recursive: true });
writeFileSync(outPath, `${JSON.stringify(report, null, 2)}\n`);
console.log(`GUESTVA_COMPARE_REPORT_WRITTEN candidates=${candidates.length} accepted=${acceptedCandidates.filter((row) => row.status === "accepted-live-trace").length} genericLiveD=${liveDRecords.length} missingLiveD=${report.missingLiveDEvidence} liveWineModeD=${report.liveWineModeD} c2Profiles=${c2TraceImport?.profiles.length ?? 0}`);
console.log(`GUESTVA_FREETYPE_C2_LIVE artifact=${liveFreetypeSharedObjectEvidence.c2LiveLinux.artifact.artifactId} liveLinuxIntegration=true classification=${liveFreetypeSharedObjectEvidence.c2LiveLinux.classification} transparentSharedObjectStatus=${liveFreetypeSharedObjectEvidence.c2LiveLinux.transparentSharedObjectStatus} dispatches=${liveFreetypeSharedObjectEvidence.c2LiveLinux.hostSummary.dispatches} bitmapSha256=${liveFreetypeSharedObjectEvidence.c2LiveLinux.guest.bitmapSha256}`);
console.log(`GUESTVA_FREETYPE_Z3_STRUCTURAL artifact=${liveFreetypeSharedObjectEvidence.z3StructuralProducerBundle.artifact.artifactId} liveLinuxIntegration=false classification=${liveFreetypeSharedObjectEvidence.z3StructuralProducerBundle.classification} moduleSha256=${liveFreetypeSharedObjectEvidence.z3StructuralProducerBundle.moduleSha256} producerSlotZeroBackfill=${liveFreetypeSharedObjectEvidence.z3StructuralProducerBundle.producerSlotBitmap.readOnlyZeroBackfill}`);
if (c1MarkedFrontend) {
	console.log("GUESTVA_C1_STRUCTURAL_FRONTEND liveLinuxIntegration=false artifact=" + c1MarkedFrontend.artifactId + " run=" + c1MarkedFrontend.runId + " zipSha256=" + c1MarkedFrontend.zipSha256 + " provenanceSha256=" + c1MarkedFrontend.report.provenanceReportSha256 + " markedWasmSha256=" + c1MarkedFrontend.report.markedWasm.sha256);
	const atomicWine = c1MarkedFrontend.atomicWinePreflight;
	console.log("GUESTVA_C1_ATOMIC_WINE_PREFLIGHT liveLinuxIntegration=" + atomicWine.liveLinuxIntegration + " artifact=" + atomicWine.artifactId + " kernels=" + atomicWine.kernels + " variants=" + atomicWine.variants.join(",") + " widths=" + atomicWine.widths.join(",") + " faults=" + atomicWine.faults.join(",") + " bytesMutated=" + atomicWine.bytesMutated + " imports=" + atomicWine.imports + " pages=" + atomicWine.spans.pages + " maxSpanPages=" + atomicWine.spans.maxSpanPages);
	const genericMitLibs = atomicWine.genericMitLibs;
	console.log(`GUESTVA_C1_GENERIC_MIT_LIBS liveLinuxIntegration=${genericMitLibs.liveLinuxIntegration} classification=${genericMitLibs.classification} kernels=${genericMitLibs.kernels} types=${genericMitLibs.types.join(",")} autoSimdV128=${genericMitLibs.autoSimdV128} widths=${genericMitLibs.widths.join(",")} extractLane=${genericMitLibs.extractLane} replaceLane=${genericMitLibs.replaceLane} imports=${genericMitLibs.imports} cowCodeAliasExact=${genericMitLibs.cowCodeAliasExact}`);
	console.log(`GUESTVA_C1_WINE_AC_SRC_ALPHA liveLinuxIntegration=false modes=${atomicWine.sourceAlpha.modes.join(",")} widths=${atomicWine.sourceAlpha.widths.join(",")} atomicPreflight=${atomicWine.sourceAlpha.atomicPreflight} bytesMutated=${atomicWine.sourceAlpha.bytesMutated} pixelMathChanges=${atomicWine.sourceAlpha.pixelMathChanges}`);
	console.log(`GUESTVA_C1_C11_ATOMICS liveLinuxIntegration=${c1MarkedFrontend.c11Atomics.liveLinuxIntegration} classification=${c1MarkedFrontend.c11Atomics.classification} artifact=${c1MarkedFrontend.c11Atomics.artifactId} ops=${c1MarkedFrontend.c11Atomics.operations} variants=${c1MarkedFrontend.c11Atomics.variants.join(",")} imports=${c1MarkedFrontend.c11Atomics.imports} faultTraps=${c1MarkedFrontend.c11Atomics.faultTraps.join(",")} bytesMutated=${c1MarkedFrontend.c11Atomics.bytesMutated} shared_0xfe=${c1MarkedFrontend.c11Atomics.sharedFeOpcodeCount} unshared_0xfe=${c1MarkedFrontend.c11Atomics.unsharedFeOpcodeCount} provenanceSha256=${c1MarkedFrontend.c11Atomics.provenanceSha256}`);
	console.log(`GUESTVA_C1_SIMD_WAT_EVIDENCE liveLinuxIntegration=${C1_SIMD_WAT_LOG_EVIDENCE.liveLinuxIntegration} classification=${C1_SIMD_WAT_LOG_EVIDENCE.classification} run=${C1_SIMD_WAT_LOG_EVIDENCE.runId} artifact=${C1_SIMD_WAT_LOG_EVIDENCE.artifactId}`);
	for (const line of C1_SIMD_WAT_LOG_EVIDENCE.functions) console.log(line);
	for (const line of C1_SIMD_WAT_LOG_EVIDENCE.auditMarkers) console.log(line);
	console.log(`GUESTVA_C1_MULTI_PAGE_SPAN liveLinuxIntegration=${C1_MULTI_PAGE_SPAN_EVIDENCE.liveLinuxIntegration} classification=${C1_MULTI_PAGE_SPAN_EVIDENCE.classification} run=${C1_MULTI_PAGE_SPAN_EVIDENCE.runId} artifact=${C1_MULTI_PAGE_SPAN_EVIDENCE.artifactId} maxSpanPages=${C1_MULTI_PAGE_SPAN_EVIDENCE.maxSpanPages} hitsLe8=${C1_MULTI_PAGE_SPAN_EVIDENCE.hitsLe8}`);
	console.log(C1_MULTI_PAGE_SPAN_EVIDENCE.marker);
	console.log(C1_MULTI_PAGE_SPAN_EVIDENCE.coalescingMarker);
}
if (frontendBackendCapabilityMatrix) {
	console.log(`GUESTVA_FRONTEND_BACKEND_CAPABILITY_MATRIX schema=${frontendBackendCapabilityMatrix.schema} evidenceInventoryOnly=true rows=${frontendBackendCapabilityMatrix.rows.length} c1Class=v8_mock_tlb_only z3Class=v8_mock_tlb_only liveClass=live_abi10_linux`);
	for (const row of frontendBackendCapabilityMatrix.rows) console.log(`GUESTVA_CAPABILITY capability=${JSON.stringify(row.capability)} C1=${JSON.stringify(row.c1Frontend)} Z3=${JSON.stringify(row.z3Backend)} liveABI10=${JSON.stringify(row.liveAbi10Linux)}`);
}
if (c2C11AtomicsLive.status === "pinned_live_abi10_linux") {
	console.log(`GUESTVA_C2_C11_ATOMICS_LIVE status=${c2C11AtomicsLive.status} liveLinuxIntegration=${c2C11AtomicsLive.liveLinuxIntegration} artifact=${c2C11AtomicsLive.pinnedArtifact?.artifactId ?? "un-pinned"} profiles=${c2C11AtomicsLive.profiles.length} opsPerProfile=${c2C11AtomicsLive.operationsPerProfile} cleanHalts=${c2C11AtomicsLive.profiles.filter((profile) => profile.cleanHalt).length}/${c2C11AtomicsLive.profiles.length}`);
	for (const profile of c2C11AtomicsLive.profiles) {
		console.log(`GUESTVA_C2_C11_ATOMICS_PROFILE profile=${profile.profile} width=${profile.width} ops=${profile.operations} warmGuestVaImports=${profile.warm.guestVaImports} warmTlbCallbacks=${profile.warm.tlbCallbacks} warmTlbBaseQueries=${profile.warm.tlbBaseQueries} readOnlyMutated=${profile.failures.readOnlyMutated} codeFlagMutated=${profile.failures.codeFlagMutated} unmappedTrap=${profile.failures.unmappedTrap} misalignedTrap=${profile.failures.misalignedTrap} cleanHalt=${profile.cleanHalt}`);
	}
}
console.log(`GUESTVA_C2_GROUP_E_LIVE status=${c2GroupELive.status ?? "accepted"} liveLinuxIntegration=${c2GroupELive.liveLinuxIntegration} classification=${c2GroupELive.classification} comparisonScope=${JSON.stringify(c2GroupELive.comparisonScope)} scopeCaveat=${JSON.stringify(c2GroupELive.scopeCaveat)} profiles=${c2GroupELive.profileCount} cleanHalts=${c2GroupELive.cleanHalts}`);
for (const profile of c2GroupELive.profiles) console.log(`GUESTVA_C2_GROUP_E_PROFILE profile=${profile.profile} rounds=${profile.rounds} bytesPerRound=${profile.bytesPerRound} contiguousPages=${profile.contiguousPages} sha256=${profile.sha256} checkedOverInlineWall=${profile.checkedOverInlineWall}x checkedOverInlineWasm=${profile.checkedOverInlineWasm}x D_guestVaImports=${profile.arms.d.operationGuestVaImports} D_tlbBindingCallbacks=${profile.arms.d.operationTlbBindingCallbacks} D_tlbBaseQueries=${profile.arms.d.operationTlbBaseQueries} scope=64KiB_contiguous_fill_vs_per_u64_checked_Mode_C_imports_not_stock_or_Wine`);
console.log(`GUESTVA_C2_REAL_LIB_LTO status=${c2RealLibLto.status} liveLinuxIntegration=${c2RealLibLto.liveLinuxIntegration} classification=${c2RealLibLto.classification} artifact=${c2RealLibLto.pinnedArtifact?.artifactId ?? c2RealLibLto.currentPinnedArtifactId ?? "none"} cleanHalts=${c2RealLibLto.cleanHalts} scope=${JSON.stringify(c2RealLibLto.comparisonScope)} caveat=${JSON.stringify(c2RealLibLto.scopeCaveat)}`);
for (const profile of c2RealLibLto.profiles) console.log(`GUESTVA_C2_REAL_LIB_LTO_PROFILE profile=${profile.profile} bytes=${profile.inputBytes} rounds=${profile.rounds} stockElapsedNs=${profile.stockElapsedNs} inlineElapsedNs=${profile.inlineElapsedNs} stockOverInline=${profile.stockOverInline.toFixed(3)}x inlineWasmExecNs=${profile.inlineWasmExecNs} outputSha256=${profile.outputSha256} warmGuestVaImports=${profile.operationGuestVaImports} totalGuestVaImports=${profile.totalGuestVaImports} warmTlbCallbacks=${profile.operationTlbBindingCallbacks} warmTlbBaseQueries=${profile.operationTlbBaseQueries} pageSliceHits=${profile.pageSliceHits} pageSliceMisses=${profile.pageSliceMisses} readOnlyMutated=${profile.readOnlyMutated} codeFlagMutated=${profile.codeFlagMutated} residentCreates=${profile.residentInstanceCreates} residentReuses=${profile.residentInstanceReuses} cleanHalts=${profile.cleanHalts} scope=stock_kwemu_vs_live_abi10_inline_D`);
if (z2LiveWine) {
	console.log(`GUESTVA_Z2_WINE_SCOPE liveWineModeD=true classification=${z2LiveWine.classification} peCalls=5 vmHalts=${z2LiveWine.vmHalts.count}/${z2LiveWine.vmHalts.expected} repeatArms=8/8 repeatCallsPerThunkArm=136 performanceScope=${JSON.stringify(z2LiveWine.performanceScope)} artifact=${z2LiveWine.artifactId} sha256=${z2LiveWine.zipSha256}`);
	console.log(`GUESTVA_Z2_QPC_TIMING status=${z2LiveWine.qpcTiming.status} speedupAllowed=${z2LiveWine.qpcTiming.speedupAllowed} scope=${JSON.stringify(z2LiveWine.qpcTiming.reason)}`);
	console.log(`GUESTVA_Z2_HOST_OVERHEAD status=${z2LiveWine.hostOverhead.status} window=${JSON.stringify(z2LiveWine.hostOverhead.counterWindow)} arms=${Object.keys(z2LiveWine.hostOverhead.arms).length}`);
	for (const [arm, counters] of Object.entries(z2LiveWine.hostOverhead.arms)) {
		console.log(`GUESTVA_Z2_HOST_OVERHEAD_ARM arm=${arm} layoutChecksPerformed=${counters.layoutChecksPerformed} layoutChecksCached=${counters.layoutChecksCached} stagePtrLookups=${counters.stagePtrLookups} stagePtrCached=${counters.stagePtrCached}`);
	}
	for (const [arm, stats] of Object.entries(z2LiveWine.peArms)) {
		console.log(`GUESTVA_Z2_WINE_PE arm=${arm} attempts=${stats.dispatchAttempts} commits=${stats.wasmBlendCommits} hostDispatchMs=${stats.totalDispatchMs} guestAccessImports=${stats.guestAccessImports ?? "n/a"} readHits=${stats.inlineReadHits ?? "not-instrumented"} writeHits=${stats.inlineWriteHits ?? "not-instrumented"} tlbValid=${stats.tlbValid ?? "not-instrumented"} checkWrite=${stats.checkWriteCalls ?? "not-instrumented"} eAutoHoistCalls=${stats.eAutoAutoHoistCalls ?? "n/a"} eAutoSmokeCFallbacks=${stats.eAutoSmokeModeCFallbacks ?? "n/a"} x86FallbackCalls=${stats.x86FallbackCalls}`);
	}
	for (const [arm, stats] of Object.entries(z2LiveWine.repeatedArms)) {
		for (const [size, qpc] of Object.entries(z2LiveWine.qpcTiming.byArmAndSize[arm])) {
			console.log(`GUESTVA_Z2_REPEAT_QPC arm=${arm} size=${size} qpcMs=${qpc.qpcMs} stockOverArm=${qpc.qpcToStockRatio}x sha256=${qpc.dstSha256} scope=matched_guest_qpc_trace0`);
		}
		if (arm !== "a_stock") console.log(`GUESTVA_Z2_REPEAT_PHASE arm=${arm} calls=${stats.wasmBlendCommits} hostDispatchMs=${stats.hostDispatchMs} wasmOnlyMs=${stats.wasmOnlyMs} residentReuses=${stats.residentInstanceReuses} traceCalls=${stats.traceCallCount} eAutoHoistCalls=${stats.eAutoAutoHoistCalls} pf_fast_tlb=${stats.preflightFastTlbHits ?? "not-emitted"} pf_slow_gva=${stats.preflightSlowGvaChecks ?? "not-emitted"}`);
	}
	for (const [arm, stats] of Object.entries(z2LiveWine.forkCowProbe.arms)) {
		console.log(`GUESTVA_Z2_FORK_COW arm=${arm} logicalCalls=2 attempts=${stats.dispatchAttempts} commits=${stats.wasmBlendCommits} pageFaultUnwinds=${stats.pageFaultUnwinds} sameRipRestarts=${stats.sameRipRestarts} x86FallbackCalls=${stats.x86FallbackCalls} codeFlagDirectWriteViolations=${stats.codeFlagDirectWriteViolations}`);
	}
	for (const [arm, proof] of Object.entries(z2LiveWine.eAutoSimdExecutionAttribution.primaryCowProofs)) {
		console.log(`GUESTVA_Z2_PRIMARY_MODULE_COW arm=${arm} primaryCommits=${proof.primaryCommits} checkedModeCFallbackCommits=${proof.checkedModeCFallbackCommits} pageFaultUnwinds=${proof.pageFaultUnwinds} sameRipRestarts=${proof.sameRipRestarts} parentIntact=${proof.parentIntact} pixelExact=${proof.pixelExact} x86FallbackCalls=${proof.x86FallbackCalls} codeFlagDirectWriteViolations=${proof.codeFlagDirectWriteViolations}`);
	}
}
if (z2WineMultiOp) {
	console.log(`GUESTVA_Z2_MULTIOP_SCOPE liveLinuxIntegration=${z2WineMultiOp.liveLinuxIntegration} status=pass parityCases=${z2WineMultiOp.parityCases}/${z2WineMultiOp.parityCases} operations=${z2WineMultiOp.operationCount} implementation=${z2WineMultiOp.implementationClass} resCreates=${z2WineMultiOp.residentInstanceCreates} resReuses=${z2WineMultiOp.residentInstanceReuses} pixelStagingBytes=${z2WineMultiOp.pixelStagingBytes} metadataCopyBytes=${z2WineMultiOp.metadataCopyBytes} x86FallbackCalls=${z2WineMultiOp.x86FallbackCalls} cowPageFaultUnwinds=${z2WineMultiOp.cow.pageFaultUnwinds} cowSameRipRestarts=${z2WineMultiOp.cow.sameRipRestarts} cleanHalts=${z2WineMultiOp.vmHalts.count}/${z2WineMultiOp.vmHalts.expected} artifact=${z2WineMultiOp.artifactId} sha256=${z2WineMultiOp.zipSha256} scope=${JSON.stringify(z2WineMultiOp.comparisonScope)}`);
	for (const row of z2WineMultiOp.rows) {
		console.log(`GUESTVA_Z2_MULTIOP_ROW op=${row.op} size=${row.size} stockQpcMs=${row.stockQpcMs} optimizedQpcMs=${row.optimizedQpcMs} stockOverOptimized=${row.stockOverOptimizedRatio}x sha256=${row.sha256} scope=matched_guest_qpc_multiop_not_full_game_fps`);
	}
}
if (z2LiveVtableM1) {
	console.log(`GUESTVA_Z2_LIVE_M1 status=${z2LiveVtableM1.status} liveLinuxIntegration=${z2LiveVtableM1.liveLinuxIntegration} arithmeticProvenance=${z2LiveVtableM1.arithmeticProvenance} upstreamWineArithmeticLiveStatus=${z2LiveVtableM1.upstreamWineArithmeticLiveStatus} artifact=${z2LiveVtableM1.artifactId} run=${z2LiveVtableM1.runId} cases=${z2LiveVtableM1.parityCases}/14 pixelStagingBytes=${z2LiveVtableM1.pixelStagingBytes} metadataCopyBytes=${z2LiveVtableM1.metadataCopyBytes} faultRect=${z2LiveVtableM1.faultHandling.manualV128.faultRect}/${z2LiveVtableM1.faultHandling.upstreamH3.faultRect} multiPf=${z2LiveVtableM1.faultHandling.manualV128.multiRectPreflightFaults}/${z2LiveVtableM1.faultHandling.upstreamH3.multiRectPreflightFaults} halts=${z2LiveVtableM1.vmHalts.count}/${z2LiveVtableM1.vmHalts.expected} upstreamC1=${z2LiveVtableM1.upstreamC1M1Status}`);
	for (const row of z2LiveVtableM1.rows) {
		console.log(`GUESTVA_Z2_LIVE_M1_ROW op=${row.op} size=${row.size} stockQpcMs=${row.stockQpcMs} manualVtableQpcMs=${row.manualVtableQpcMs} stockOverManual=${row.manualVtableSpeedupVsStock}x upstreamH3QpcMs=${row.upstreamH3QpcMs} stockOverUpstreamH3=${row.upstreamH3SpeedupVsStock}x samples=${row.samples} outputSha256=${row.outputSha256}`);
	}
}
if (z2ProtonModeD) {
	console.log(`GUESTVA_Z2_PROTON_SCOPE status=${z2ProtonModeD.evidenceStatus} modeDAccepted=${z2ProtonModeD.modeDAccepted} comparisonScope=${z2ProtonModeD.comparisonScope} PE=${z2ProtonModeD.peCommitCount}/5 repeat=${z2ProtonModeD.repeatCommitCount}/${z2ProtonModeD.repeatExpectedCommits} traceInTimedLoop=${z2ProtonModeD.traceInTimedLoop} pageSlices=${z2ProtonModeD.pageSliceHits}/${z2ProtonModeD.pageSliceMisses} x86FallbackCalls=${z2ProtonModeD.x86FallbackCalls} codeFlagViolations=${z2ProtonModeD.codeFlagDirectWriteViolations} halts=${z2ProtonModeD.vmHaltCount}/2 cowRestarts=${z2ProtonModeD.cowRestarts} pixelStagingBytes=${z2ProtonModeD.pixelStagingBytes} metadataCopyBytes=${z2ProtonModeD.metadataCopyBytes} granularity=${z2ProtonModeD.counterGranularity} zeroCopyClaimRejected=${z2ProtonModeD.zeroCopyClaimRejected} reportedAggregateCopiedBytes=${z2ProtonModeD.reportedAggregateCopiedBytes ?? "n/a"}`);
}
if (z2TraceOnQuarantine) {
	console.log(`GUESTVA_Z2_TRACE_ON_QUARANTINE status=${z2TraceOnQuarantine.qpcTiming.status} speedupAllowed=false artifact=${z2TraceOnQuarantine.artifactId} reason=${JSON.stringify(z2TraceOnQuarantine.qpcTiming.reason)}`);
}
if (h3MultisizeCeiling) {
	console.log(`GUESTVA_H3_GROUP_F_CEILING liveLinuxIntegration=false classification=${h3MultisizeCeiling.classification} evidenceLabel=${h3MultisizeCeiling.evidenceLabel} exports=${h3MultisizeCeiling.exportCount} sizes=${h3MultisizeCeiling.shape.sizes.length} arms=${h3MultisizeCeiling.shape.armCount} operations=${h3MultisizeCeiling.shape.operationCount} artifact=${h3MultisizeCeiling.artifactId} zipSha256=${h3MultisizeCeiling.zipSha256}`);
	console.log(`GUESTVA_H3_GROUP_F_HIGHLIGHT size=${h3MultisizeCeiling.ceilingHighlight.size} op=${h3MultisizeCeiling.ceilingHighlight.operation} arm=${h3MultisizeCeiling.ceilingHighlight.arm} medianUs=${h3MultisizeCeiling.ceilingHighlight.medianUs} F_SCALAR=${h3MultisizeCeiling.ceilingHighlight.fScalarMedianUs} ratio=${h3MultisizeCeiling.ceilingHighlight.fasterThanFScalar}x`);
	for (const row of h3MultisizeCeiling.d0VsMru) {
		console.log(`GUESTVA_H3_D0_VS_MRU size=${row.size} operations=${row.operationsCompared} comparisons=${JSON.stringify(row.comparisons)}`);
	}
}
console.log(`GUESTVA_H3_CENTURY_UI liveLinuxIntegration=${h3CenturyUiEvidence.liveLinuxIntegration} classification=${h3CenturyUiEvidence.classification} exports=${h3CenturyUiEvidence.exports.up64}/${h3CenturyUiEvidence.exports.up32} checks=${h3CenturyUiEvidence.exports.checksUp64}/${h3CenturyUiEvidence.exports.checksUp32} hudSha256Prefix=${h3CenturyUiEvidence.hudFrame.sha256Prefix} hudMs=${h3CenturyUiEvidence.hudFrame.up64Ms}/${h3CenturyUiEvidence.hudFrame.up32Ms} misses=${h3CenturyUiEvidence.hudFrame.misses} dispatchManifestSha256=${h3CenturyUiEvidence.dispatchManifestSha256}`);
console.log(`GUESTVA_H3_DIBDRV_PARITY liveLinuxIntegration=false upstreamChecks=${h3CenturyUiEvidence.upstreamDibdrvDiff.checksUp64}/${h3CenturyUiEvidence.upstreamDibdrvDiff.checksUp32} upstreamMisses=${h3CenturyUiEvidence.upstreamDibdrvDiff.misses} upstreamBytesMutated=${h3CenturyUiEvidence.upstreamDibdrvDiff.bytesMutated} protonChecks=${h3CenturyUiEvidence.protonDibdrvDiff.checks} protonImports=${h3CenturyUiEvidence.protonDibdrvDiff.imports}`);
console.log(`GUESTVA_H3_STRESS_COW_RESUME liveLinuxIntegration=${h3CenturyUiEvidence.liveLinuxIntegration} classification=${h3CenturyUiEvidence.classification} frames=${h3CenturyUiEvidence.stressCowResume.frames} ops=${h3CenturyUiEvidence.stressCowResume.ops} up64P50Ms=${h3CenturyUiEvidence.stressCowResume.up64P50Ms} up64P99Ms=${h3CenturyUiEvidence.stressCowResume.up64P99Ms} up32P50Ms=${h3CenturyUiEvidence.stressCowResume.up32P50Ms} up32P99Ms=${h3CenturyUiEvidence.stressCowResume.up32P99Ms} cowResumeExact=${h3CenturyUiEvidence.stressCowResume.cowResumeExact} parentIntact=${h3CenturyUiEvidence.stressCowResume.parentIntact} codeFlagRc=${h3CenturyUiEvidence.stressCowResume.codeFlagRc} misses=${h3CenturyUiEvidence.stressCowResume.misses} bytesMutated=${h3CenturyUiEvidence.stressCowResume.bytesMutated}`);
console.log(`GUESTVA_H3_SIMD_WAT_AUDIT liveLinuxIntegration=false sha256=${h3MultisizeCeiling.simdInstructionAudit.sha256} v128_any=${h3MultisizeCeiling.simdInstructionAudit.ops.v128_any} v128_load=${h3MultisizeCeiling.simdInstructionAudit.ops.v128_load} v128_store=${h3MultisizeCeiling.simdInstructionAudit.ops.v128_store} i16x8_mul=${h3MultisizeCeiling.simdInstructionAudit.ops.i16x8_mul} u8x16_narrow=${h3MultisizeCeiling.simdInstructionAudit.ops.u8x16_narrow} i8x16_shuffle=${h3MultisizeCeiling.simdInstructionAudit.ops.i8x16_shuffle} memory_copy=${h3MultisizeCeiling.simdInstructionAudit.ops.memory_copy} memory_fill=${h3MultisizeCeiling.simdInstructionAudit.ops.memory_fill} extract_lane=${h3MultisizeCeiling.simdInstructionAudit.ops.extract_lane} replace_lane=${h3MultisizeCeiling.simdInstructionAudit.ops.replace_lane}`);
if (c2TraceImport) {
	console.log(`GUESTVA_C2_SCOPE liveC2KernelInlineD=${c2TraceImport.liveC2KernelInlineD} liveWineModeD=${c2TraceImport.liveWineModeD} priorIncomparableRunsQuarantined=${JSON.stringify(c2TraceImport.priorIncomparableRunsQuarantined)} cleanHalts=${c2TraceImport.cleanHaltEvidence.count}/8 artifact=${c2TraceImport.provenance.artifactId} sha256=${c2TraceImport.provenance.zipSha256}`);
	for (const profile of c2TraceImport.profiles) {
		const c = profile.counters.checked;
		const d = profile.counters.inline;
		for (const timing of profile.timingComparison.opPairs) {
			console.log(`GUESTVA_C2_TIMING profile=${profile.profile} op=${timing.op} C=${timing.checkedTimedDispatches}/64 D=${timing.inlineTimedDispatches}/64 C_total_ns=${timing.checkedElapsedNs} D_total_ns=${timing.inlineElapsedNs} C_ns_per_call=${timing.checkedNsPerCall} D_ns_per_call=${timing.inlineNsPerCall} C_over_D=${timing.checkedOverInlineRatio}x outputBytes=${timing.checkedOutputBytes}/${timing.inlineOutputBytes} outputParity=${timing.outputParity}`);
		}
		console.log(`GUESTVA_C2_COUNTERS profile=${profile.profile} dispatchAttempts=${c.dispatchAttempts}/${d.dispatchAttempts} dispatchCompleted=${c.dispatchCompleted}/${d.dispatchCompleted} operationGuestAccessImports=${c.operationGuestAccessImports}->${d.operationGuestAccessImports} bindingModel=${c.bindingModel}/${d.bindingModel} bindingImports=${c.bindingImports ?? "n/a"}->${d.bindingImports ?? "n/a"} bindingCallbacks=${c.tlbBindingCallbacks ?? "n/a"}->${d.tlbBindingCallbacks ?? "n/a"} baseQueries=${c.tlbBaseQueries ?? "n/a"}->${d.tlbBaseQueries ?? "n/a"} prebinds=${c.tlbPrebinds ?? "n/a"}->${d.tlbPrebinds ?? "n/a"} readHits=${d.readHits} writeHits=${d.writeHits} codeFlagDirectWriteViolations=${c.codeFlagDirectWriteViolations}/${d.codeFlagDirectWriteViolations} cleanHalts=2/2 outputBytes=${c.outputBytes}/${d.outputBytes}`);
	}
	for (const instance of ["freshInstance", "residentInstance"]) {
		for (const phases of c2TraceImport.hostPhaseAttribution[instance]) {
			const wasmRatio = phases.d.wasmExecNs > 0 ? phases.c.wasmExecNs / phases.d.wasmExecNs : null;
			console.log(`GUESTVA_C2_HOST_PHASE profile=${phases.profile} instance=${instance} C_wall_ns=${phases.c.dispatchWallNs} C_wasm_ns=${phases.c.wasmExecNs} C_setup_ns=${phases.c.instanceSetupNs} C_diagnostic_ns=${phases.c.diagnosticOverheadNs} C_other_ns=${phases.c.otherHostNs} D_wall_ns=${phases.d.dispatchWallNs} D_wasm_ns=${phases.d.wasmExecNs} D_setup_ns=${phases.d.instanceSetupNs} D_diagnostic_ns=${phases.d.diagnosticOverheadNs} D_other_ns=${phases.d.otherHostNs} C_over_D_wasm=${wasmRatio}x phaseAccounting=exact`);
		}
	}
}
if (c2QuietResidentTiming) {
	console.log(`GUESTVA_C2_QUIET_RESIDENT status=${c2QuietResidentTiming.status} measurementObserved=${c2QuietResidentTiming.measurementObserved} liveLinuxIntegration=${c2QuietResidentTiming.liveLinuxIntegration} artifact=${c2QuietResidentTiming.artifactId ?? C2_PINNED_TRACE.artifactId}`);
	for (const row of c2QuietResidentTiming.rows) {
		console.log(`GUESTVA_C2_QUIET_RESIDENT_ROW profile=${row.profile} op=${row.op} iterations=${row.iterations} C_elapsed_ns=${row.cElapsedNs} D_elapsed_ns=${row.dElapsedNs} C_over_D=${row.cOverDRatio}x C_dispatch_wall_ns=${row.cDispatchWallNs} D_dispatch_wall_ns=${row.dDispatchWallNs} Wasm_C_over_D=${row.wasmExecCOverDRatio}x outputBytes=${row.outputBytes} outputSha256=${row.outputSha256} scope=quiet_resident_single_op`);
	}
	for (const reset of c2QuietResidentTiming.resetMetadata) {
		console.log(`GUESTVA_C2_QUIET_RESET profile=${reset.profile} op=${reset.op} iterations=${reset.iterations} strategy=${reset.resetStrategy} quietDirtyPagesMeasured=${reset.quietDirtyPagesMeasured}`);
	}
}
console.log(`GUESTVA_Z3_PREFLIGHT_LOG_EVIDENCE liveLinuxIntegration=${Z3_PREFLIGHT_LOG_EVIDENCE.liveLinuxIntegration} classification=${Z3_PREFLIGHT_LOG_EVIDENCE.classification} run=${Z3_PREFLIGHT_LOG_EVIDENCE.runId} artifact=${Z3_PREFLIGHT_LOG_EVIDENCE.artifactId}`);
console.log(Z3_PREFLIGHT_LOG_EVIDENCE.rect2d);
console.log(Z3_PREFLIGHT_LOG_EVIDENCE.atomicRect2d);
console.log(`GUESTVA_Z3_LATEST_STRUCTURAL_EVIDENCE liveLinuxIntegration=${Z3_LATEST_STRUCTURAL_EVIDENCE.liveLinuxIntegration} classification=${Z3_LATEST_STRUCTURAL_EVIDENCE.classification} run=${Z3_LATEST_STRUCTURAL_EVIDENCE.runId} artifact=${Z3_LATEST_STRUCTURAL_EVIDENCE.artifactId} maxSpanPages=${Z3_LATEST_STRUCTURAL_EVIDENCE.maxSpanPages} guestVaAtomicOps=${Z3_LATEST_STRUCTURAL_EVIDENCE.guestVaAtomicOps} guestVaAtomicChecks=${Z3_LATEST_STRUCTURAL_EVIDENCE.guestVaAtomicChecks} guestVaAtomicConsumerChecks=${Z3_LATEST_STRUCTURAL_EVIDENCE.guestVaAtomicConsumerChecks} guestVaAtomicStatus=${Z3_LATEST_STRUCTURAL_EVIDENCE.guestVaAtomicStatus} multiLibLtoStatus=${Z3_LATEST_STRUCTURAL_EVIDENCE.multiLibLtoStatus} clipRects2dPreflightStatus=${Z3_LATEST_STRUCTURAL_EVIDENCE.clipRects2dPreflightStatus} c1PreflightSpanContractStatus=${Z3_LATEST_STRUCTURAL_EVIDENCE.c1PreflightSpanContractStatus} imports=${Z3_LATEST_STRUCTURAL_EVIDENCE.imports} codeFlagDirectWriteViolations=${Z3_LATEST_STRUCTURAL_EVIDENCE.codeFlagDirectWriteViolations}`);
console.log(`GUESTVA_Z3_REAL_LIBS_SUITE liveLinuxIntegration=${z3RealLibsSuite.liveLinuxIntegration} evidenceLabel=${z3RealLibsSuite.evidenceLabel} run=${z3RealLibsSuite.runId} job=${z3RealLibsSuite.jobId} artifact=${z3RealLibsSuite.artifactId} schema=${z3RealLibsSuite.producerSchema} producerSummaryPackaged=${z3RealLibsSuite.producerSummaryPackaged} workloads=${z3RealLibsSuite.workloads} checks=${z3RealLibsSuite.checks} imports=${z3RealLibsSuite.imports} dummyWrites=${z3RealLibsSuite.dummyWrites} codeFlagDirectWriteViolations=${z3RealLibsSuite.codeFlagDirectWriteViolations}`);
console.log(z3RealLibsSuite.marker);
console.log(`GUESTVA_Z3_CROSSPAGE_WRITE_ATOMICITY liveLinuxIntegration=${z3CrosspageWriteAtomicity.liveLinuxIntegration} classification=${z3CrosspageWriteAtomicity.classification} run=${z3CrosspageWriteAtomicity.runId} job=${z3CrosspageWriteAtomicity.jobId} artifact=${z3CrosspageWriteAtomicity.artifactId} checks=${z3CrosspageWriteAtomicity.checks} bytesMutated=${z3CrosspageWriteAtomicity.bytesMutated} kRange=${z3CrosspageWriteAtomicity.kRange} faults=${z3CrosspageWriteAtomicity.faults.join(",")} profiles=${z3CrosspageWriteAtomicity.profiles.join(",")} modes=${z3CrosspageWriteAtomicity.modes.join(",")}`);
console.log(z3CrosspageWriteAtomicity.marker);
