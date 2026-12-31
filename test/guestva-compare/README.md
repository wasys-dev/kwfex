# Live GuestVA artifact comparison

This directory contains a CI-only verifier for pinned live Linux traces and later C/D trace artifacts. It does not build a kernel or start a guest. The workflow downloads immutable run artifacts, checks their published digests, parses text/JSON evidence, and emits a report with the original evidence classes preserved.

## Evidence classes

* **B** is explicitly staged/transport calls and bytes.
* **C** is an explicitly instrumented count of checked page crossings. A staging chunk boundary is not a C crossing.
* **D** is counted only for a live record whose `directViewAvailable` is true, whose proof is `direct-inline-paged`, and which is neither a probe nor a whole-surface grant. A staged hit, a successful probe, a copied byte, or a large surface grant is never D.
* `UP32` and `UP64` are independent memory-width profiles. The verifier never treats them as stock-versus-external arms.
* `structuralOnly` records remain separate from live Linux evidence and cannot satisfy live D.

## Calibrated nine-arm matrix

New candidate traces use labels `A`, `B`, `C`, `D0`, `D1`, `D2`, `D4`, `E`, and `F`. `A` is the byte-exact baseline; the older `stock` label is accepted as an alias for `A`. `B` is staged GuestVA traffic, `C` is checked per-access crossings, and `D0`/`D1`/`D2`/`D4` are inline-paged variants with respectively 0/1/2/4 MRU read slots. `E` is hoisted page-chunked execution. `F` is the pure private-Wasm ceiling. The legacy generic `D` label remains accepted for older traces but does not satisfy nine-arm completeness.

The D variants require matching `armDetails.mode: "inline-paged"` and the exact `mruReadSlots` for their label. Their hits count as D only when the live record also proves a direct inline-paged view, with `probeOnly=false` and `wholeSurfaceGrant=false`. E records require `armDetails.mode: "hoisted-page-chunked"` and explicit `memory.pageChunked.chunks`/`bytes`; those figures remain in E's category. F records require `armDetails.mode: "private-wasm-ceiling"` and zero staged calls/bytes and zero inline-paged hits. The verifier records incomplete matrix groups and never infers a speedup.

Every candidate trace must have `liveLinuxIntegration: true`. A mock-TLB record marked false is rejected even if its output and counters look complete; structural-only references remain in the separate `structuralOnly` report section. The pinned C2 artifact supplies live kernel C/D evidence through a separate importer. Z2's pinned artifact separately establishes live Wine Mode D using five-call PE smoke parity; its two-call fork-COW probe remains separate. Neither artifact completes a generic nine-arm candidate group. C1's marked frontend artifact remains structural-only.

## Frozen live inputs

The workflow pins same-repository `wasys-dev/kwfex` artifacts by run, artifact ID, name, and ZIP digest:

| Evidence | Commit | Run / job | Artifact | Classification |
| --- | --- | --- | --- | --- |
| PR #96 A/B/C GuestVA baseline | `68c381dad47320701a1bb7d0bb6f439f4e0dc3b0` | `52845864349` / `163590893259` | `18280791247`, `fastmem-fex-mm-c37115ba5e157d4e27be8b53678d4a52a2740a6d`, `sha256:3ff98b0d5944671b45de7732cd199d580ee69fc0550f55688f67c1a9e17fd924` | live UP32 and UP64; stock/mixed/rewritten byte parity |
| PR #112 Wine 11 diagnostic control | `4eef34f922d7fb99e064cb055da6c283bef3079a` | `52882072724` / `163713492126` | `18296491824`, `wine-win32u-abi10-up64-b28a81f74a2928da9c2d589c2feeea62e80489ac`, `sha256:39d1951f6584da1d4a335e2c88eb805316e57dff65526ab8eaa9d7c045de86c8` | live UP64; six result markers (five successful dispatches plus one expected overlap rejection); 5 staged calls, 0 direct inline hits |
| PR #112 current post-fault-restart trace | `0bb32f53c0c9ca4dae86ac1ae181df8b6aedbc29` | `52895116776` / `163756988811` | `18301139242`, `wine-win32u-abi10-up64-2cc4182091a08919691439b5ba65281d94d8fa7a`, `sha256:2f853abe800c23ce84f32cdfe01f1db243e672c0298d8f07615f365c27fe29d8` | live UP64; 5 successful dispatches, explicit 0 x86 fallback calls, 0 direct inline hits |
| C2 #118 live kernel C/D + quiet resident + Group E | `4d7e752d8a89b0ef3ea027ca6ba8a2d712586fe2` | `52995921912` / `164089862253` | `18342752429`, `kwemu-inline-c-d-4d7e752d8a89b0ef3ea027ca6ba8a2d712586fe2`, `16,292,843` bytes, `sha256:7e721751b2896d2cbae467877007d718f7d72c25de99aced4807a59617054534` | live ABI 10 UP64/UP32 C/D, fresh/resident phases, quiet resident timing, 64 KiB × 64 Group E; Group E is not a stock kwemu or Wine comparison |
| C1 marked frontend structural evidence | `5e58a38b734b963b7a48d91630b51afc5a1d8cef` | `52995542532` / `164088594409` | `18342458170`, `guestva-marked-frontend-3bb2c9469f318d0291e9879521dc3d2a1ea16b7a`, `382,184` bytes, `sha256:0f0bac1d08829069dcde9ab531b231dbe803dd480471781d002fbc9c6790619d` | structural-only marked Wasm/provenance, 16-page span, seven-function WAT audit, and 18 C11 atomic operations; not live Linux evidence |
| Z2 fair TRACE=0 ABI 10 Wine PE and repeated probe | `7c0e3a7edc10ecd9bd92107e159819a41e51cf65` | `52993679775` / `164083007407` | `18343271295`, `wine-win32u-live-inline-d-f97268bde212191d1e509e1b985bfc519c0f96d1`, `67,189` bytes, `sha256:5e32ebd847ef6e896d95241a4d91d0c5751a1e1df2ac428c6ca1be15a334e59e` | live ABI 10 UP64, eight-arm bit-exact parity, TRACE=0 per-size guest QPC, eight clean halts |
| Z2 live multi-op Wine GDI | `a83230f039b4944b77cc381633171065cab2a728` | `52977219839` / `164027703065` | `18333849385`, `wine-win32u-live-multiop-a1a90981271728083ac92572b86b9c57abc10e4b`, `11,139` bytes, `sha256:e5b78032ab5005114aec0ac6d28a0fb7db7e2370a9026ccb4bcb2b3c94e61d3b` | live UP64 Wine GDI, 14 byte-exact cases across seven ops and two sizes, separate COW proof and two clean halts |
| Z2 GE-Proton11-20 Mode D | `7c0e3a7edc10ecd9bd92107e159819a41e51cf65` | `52993679775` / `164082589223` | `18342002253`, `wine-win32u-ge-proton11-20-mode-d-f97268bde212191d1e509e1b985bfc519c0f96d1`, `15,535` bytes, `sha256:f272e3995898f59637eeef35305ce8a0ef2d721afb42d561b6090d4720be24db` | live `PROTON-COUNTERS-1231-2037`; split observed pixel staging and metadata-copy counters |
| Z2 TRACE=1 timing quarantine | `5ea4a89b25cddbc7883ca3e2d15605b8ad2c2f3e` | `52948545854` / `163932757991` | `18325125439`, `wine-win32u-live-inline-d-d3e23f923ba54dcb1baa31cce1421b3a3a1537e3`, `45,142` bytes, `sha256:a9005c63832fda828467ee6afd7d189f8fa87fcf8dc3debeee5b7be540766637` | correctness retained; asymmetric trace logging makes QPC comparisons inadmissible |
| H3 Group F multisize ceiling and SIMD audit | `f874b30ad803f69b8951825b593b3e96b9086874` | `52987559446` / `164061728794` | `18339711677`, `wine-win32u-inline-cd-3bbd9a53ce0e8c970b4a5d00bb2cb31987b574dc`, `583,613` bytes, `sha256:91f8aa13d633705c470df9fd3f4bfe08e08462e6040f82788480abaaf272319a` | structural-only 64-export, 11-arm × 3-size × 18-op ceiling; 2,745 SIMD128 ops and `extract_lane=0`, `replace_lane=0` |
| Z3 Group E consumer, LTO, atomics, real-library and cross-page evidence | `7afaf469327c4c9e97ca3364744e0b6eebdcb807` | `53001520803` / `164108649300` | `18344942623`, `thunk-fastmem-inline-5e85b0a523d20df7bb3240f5a205f03ae6725224`, `231,428` bytes, `sha256:a659be3361c9e28b253157ef7a4f4a508f48cc0fbcd7df8f5f3f28b2b4528cb3` | structural-only Group E consumer, multi-library LTO, 18 GuestVA atomic operations, 2D preflight, 8-workload real-library suite, and 1,848 cross-page write-atomicity checks; not live Linux |

The older #112 artifacts remain separate diagnostic controls. Their `stageChunkCrossings` and reported probe hits are not treated as C or D. The later pinned Z2 real-Wine artifact is independently validated below and is the source of the root report's `liveWineModeD: true` value.

## Pinned C2 #118 kernel C/D import

The workflow downloads and verifies C2 run `52995921912`, artifact `18342752429`, source commit `4d7e752d8a89b0ef3ea027ca6ba8a2d712586fe2`, and ZIP SHA-256 `7e721751b2896d2cbae467877007d718f7d72c25de99aced4807a59617054534`. It validates eight clean ABI 10 Linux halts across UP64/UP32 × C/D × fresh/resident. The importer checks 146 cases per arm, exact dispatch-event totals, 64 timed Wasm dispatches per operation and arm, output parity, zero code-flag direct-write violations, exact per-event phase sums, and equality between emitted attribution and raw counters. Phase values accept either safe JSON integers or canonical decimal strings; sums are checked as BigInt before safe numeric conversion. C/D operation GuestVA imports remain `4,218 -> 28`; fresh/resident attribution, binding callbacks, base queries, and prebinds remain separate. The quiet resident phase covers `vkCmdCopyBuffer` and `vkUpdateDescriptorSets` at 64 iterations each on both UP64 and UP32. All four rows check byte parity and report guest elapsed and dispatcher/Wasm phase counters; ratios are parsed from each run and checked against its raw elapsed counters rather than pinned to timing constants. Reset metadata is separately validated as `full-native-copy`; `quiet_dirty_pages_measured=false` is retained as unavailable dirty-page telemetry, not treated as a measurement. This is live kernel C/D evidence, not Wine evidence.

The C1 pin is run `52995542532`, artifact `18342458170`, source commit `5e58a38b734b963b7a48d91630b51afc5a1d8cef`, ZIP SHA-256 `0f0bac1d08829069dcde9ab531b231dbe803dd480471781d002fbc9c6790619d`. Its `liveLinuxIntegration: false` classification stays structural-only. The report verifies the `GUESTVA_MULTI_PAGE_SPAN=PASS` marker (`max_span_pages=16`, `hits_le_8=1`, exact SHA-256 parity), the 64-page coalescing marker, and the seven-function WAT audit. The C11 atomic contract is anchored to the artifact's `guestva-atomics-provenance.json` SHA-256 `c1b9dffac6c31aca092fbd5b653d0cdb01f21d81f18537a19b94cbd10e3b94c3` and the pinned run's exact markers: 18 operations across `up64`, `up64_shared`, `up32`, and `up32_shared`; 12 imports; misaligned/COW-RO/code-flag/unmapped traps; zero mutated bytes; one shared and zero unshared `0xfe` opcodes. This remains V8 mock-TLB structural evidence.

## Frontend and backend capability matrix

The generated `frontendBackendCapabilityMatrix` is an evidence inventory with separate C1 LLVM frontend and Z3 Wasm backend structural columns (`v8_mock_tlb_only`) and a live ABI 10 Linux column. It distinguishes unproven capabilities explicitly. C1 C11 atomic evidence and Z3's `Z3_GUESTVA_ATOMICS_CHECK` / `Z3_C1_ATOMICS_CONTRACT` are asserted as structural contracts; they do not imply that C2 or Z2 exercised C11 atomics in a live Linux workload. Manual SIMD (`z3e_v128`) and LLVM-auto SIMD (`e_auto_simd`) remain distinct live Wine arms.

## Pinned C2 live Group E import

The comparison scope is `64 KiB contiguous fill vs per-u64 checked Mode C imports`; this is not a stock kwemu or Wine speedup.

`c2-group-e-live-trace.schema.json` follows C2's `kwfex-group-e-live-c-d-v1` producer shape. The pinned `--c2-group-e-dir` importer reads one trace and four UP64/UP32 checked/inline guest logs from artifact `18342752429`. It requires clean `halt (code 0)` in each, exact output SHA-256 parity, and zero inline operation GuestVA imports, TLB binding callbacks, and TLB base queries. The positive fixture's raw guest and host timing counters match its 2x C/D ratios; it also includes checked-mode `pageSliceHitsPerRound=0` and inline-mode `pageSliceHitsPerRound=1`. Rejection fixtures cover nonzero inline counters, mismatched output, unclean halt, and a ratio that differs from raw timing. The live report preserves the measured ratios instead of freezing wall-time values: UP64 checked/D wall `14.661x` and Wasm `252.724x`; UP32 wall `27.404x` and Wasm `343.579x`. Both profiles report 64 inline page-slice hits, one hit per round, zero misses, and zero GuestVA imports, TLB callbacks, or base queries. This is live ABI 10 Linux evidence, separate from C1/Z3 structural evidence.

The CI summary reports raw C/D elapsed nanoseconds, nanoseconds per call, and the C-over-D elapsed ratio per operation. This ratio is operation-specific; values below 1 mean D took longer for that row. The C2 importer preserves `liveC2KernelInlineD=true` and `liveWineModeD=false`; the root report's Wine flag is supplied only by the separately verified Z2 artifact. Prior incomparable runs `52918799441` and `52921351640` remain quarantined. The `23/11` versus `151/139` mismatch self-test still requires `incomparable_wasm_dispatch_count` with delta `128`.

## Z2 fair live Wine probe and retained timing quarantine

The fair pinned Z2 artifact is run `52993679775`, artifact `18343271295`, source commit `7c0e3a7edc10ecd9bd92107e159819a41e51cf65`, ZIP SHA-256 `5e32ebd847ef6e896d95241a4d91d0c5751a1e1df2ac428c6ca1be15a334e59e`. It validates eight exact VM halt tuples and byte-identical repeated output at both `64x64` and `256x256` across `a_stock`, `c`, `d0`, `e_auto`, `e_auto_simd`, `z3e`, `z3e_wp`, and `z3e_v128`. Its repeat run has trace disabled for all arms and the verifier requires zero `Z2_WINE_BLEND_CALL` records. Guest QPC is compared only against stock at the same image size; the result describes a 64-iteration probe, not full-game FPS. Host dispatch and Wasm phase counters remain separate and are never divided by stock guest QPC.

The report derives QPC values and ratios from the pinned run instead of freezing timing floats. Each arm's guest QPC is compared only with stock at the same size. The report keeps manual SIMD `z3e_v128`, LLVM-auto scalar `e_auto`, and unmodified-Wine LLVM-auto SIMD `e_auto_simd` as separate rows; results are for this probe only.

| Arm | 64x64 | 256x256 |
| --- | ---: | ---: |
| a_stock | Derived from pinned artifact | Derived from pinned artifact |
| c | Derived from pinned artifact | Derived from pinned artifact |
| d0 | Derived from pinned artifact | Derived from pinned artifact |
| e_auto (LLVM-auto scalar) | Derived from pinned artifact | 1.09x |
| e_auto_simd (LLVM-auto SIMD) | 1.08x | 2.50x |
| z3e | Derived from pinned artifact | Derived from pinned artifact |
| z3e_wp | Derived from pinned artifact | Derived from pinned artifact |
| z3e_v128 (manual SIMD) | 1.46x | 4.28x |

Warm-TLB preflight fields are surfaced per arm when present, independently of QPC timing; page-slice counters remain separate. `e_auto` and `e_auto_simd` PE smoke (5 calls each) and fork-COW probes (2 calls each) use checked Wasm Mode C fallbacks and receive no auto-hoist credit; each separate 136-call repeat enters its own auto-hoisted primary module. For `e_auto_simd`, the 136-call repeat uses its primary auto-SIMD module (2.50x at 256x256 and 1.08x at 64x64 versus stock kwemu); its PE phase has 0 primary / 5 checked-fallback commits, and its fork-COW phase has 0 primary / 2 checked-fallback commits. Automatic-SIMD primary COW proof is pending; the checked fallback COW result is not credited to automatic SIMD. Manual SIMD `z3e_v128`, LLVM-auto scalar `e_auto`, and LLVM-auto SIMD `e_auto_simd` remain separate classifications. The older artifact `18325125439` (`TRACE=1`) remains correctness-only and its QPC values stay quarantined for asymmetric trace logging.

Resident-instance create/reuse counters are checked separately for each phase and arm, including both LLVM-auto arms. The parser accepts the v6 summary and retains primary-module and checked-Mode-C fallback attribution fields when present.

## Z2 multi-op Wine GDI probe

The pinned Z2 multi-op artifact is run `52977219839`, artifact `18333849385`, source commit `a83230f039b4944b77cc381633171065cab2a728`. The importer matches the two archived stdout streams, validates all 14 full SHA-256 output pairs across seven operations and two sizes, and checks the producer's derived timing rows against those source records. It validates measured `pixelStagingBytes=0`, `metadataCopyBytes>0`, no x86 fallback on both PE and COW statistics, one resident instance with reported reuse, at least two page-fault unwinds and same-RIP COW restarts, and exact clean halt JSON for both VMs. All operation/size rows, including slower cases, are emitted to the report. These are guest QPC results for the multi-op probe, not full-game FPS.

## H3 Group F ceiling (structural-only)

The H3 multisize artifact `18339711677` is imported with `liveLinuxIntegration: false` and evidence class `v8_mock_tlb_and_private_wasm_ceiling_only`. The importer verifies the full 11-arm × 3-size × 18-operation inventory and the 13-operation parity-digest set, while accepting the distinct reference-only SIMD arm inventory. Timing values are validated as finite positive measurements and emitted from the pinned artifact, not compared with stale hardcoded medians. The unified SIMD audit reports 2,745 v128 operations and requires `extract_lane=0` and `replace_lane=0`. The run reports 64 exports plus ROP3/HALFTONE/arbitrary-tile and 2D preflight checks. These mock-TLB/private-Wasm values are not live Linux D evidence.

The latest Z3 artifact is `18344942623`, from run `53001520803`, with 16-page span configuration, 18 GuestVA atomic operations (60 checks, including 20 consumer checks), multi-library LTO, 2D clip preflight, and the C1 span-contract check. Its `Z3_CROSSPAGE_WRITE_ATOMICITY_CHECK` marker verifies 1,848 cases over `k=1..15`, COW/code/unmapped faults, UP64/UP32, and default/write-probe modes with `bytes_mutated=0`. These are structural V8 mock-TLB checks, not live Linux results.

The Z3 real-library suite is reported separately under `v8_mock_tlb_only` (`liveLinuxIntegration: false`): eight workloads and 116 checks with 12 imports, zero dummy writes, and zero code-flag violations. The producer names `out/z3-real-libs-summary.json` with schema `kwfex-z3-real-libs-summary/v2`, but that file is not included in the pinned ZIP. The comparison report parses the exact pinned Actions job marker, including zlib, libpng, pixman, UTF-8, DXT1, PCM mix, IDCT8x8, SHA-256, and queue samples; it explicitly records `producerSummaryPackaged: false` and does not claim to have ingested the missing JSON file.

Structural-only references are included in the generated report but never merged into `liveLinuxBaselines`: C1 #116 artifact `18342458170`, Z3 #115 artifacts `18299622906` and `18344942623`, and H3 #111 artifacts `18299083664` and `18339711677`.

## Supplying future C2/Z2 live traces

Use `workflow_dispatch` and pass `candidate_artifacts_json`, an array of artifact descriptors. Each descriptor is:

```json
{
  "repository": "wasys-dev/kwfex",
  "runId": "52800000000",
  "artifactId": "18200000000",
  "artifactName": "guestva-live-trace-run-label",
  "digest": "sha256:<64 lowercase hex digits>",
  "label": "C2 live trace"
}
```

The workflow checks the artifact's run, ID, name, expiration state, and API digest before downloading it. Candidate ZIPs must contain one or more `guestva-live-trace.json` files matching [the v1 schema](guestva-live-trace.schema.json). A file can hold one trace record or `{ "records": [...] }`.

Each record represents one arm of the nine-arm matrix (or a legacy `stock`/`D` record). Arms are paired only when `comparisonId`, profile, source commit, workload ID, binary SHA-256, and access-mix SHA-256 match. Each arm must report byte length and output SHA-256, explicit zero x86 fallback, and the exact clean exit tuple `{ "code": 0, "kind": "halt", "reason": "halt" }`. The comparison requires exact byte length and digest parity with arm A. An unmatched arm is reported as non-comparable; no speedup is inferred.

For optional normalized Z2 Wine records, [the Z2 Wine schema hook](z2-wine-live-candidate.schema.json) narrows the candidate contract to UP64 Wine `A/B/C/D0/E` records. The pinned raw summary is parsed as its own live Wine evidence class and is not converted into generic candidate rows. The report marks `liveWineModeD: true` only after digest verification, eight clean halt tuples, five-call PE output parity, per-size repeat output parity, zero x86 fallback and code-flag violations, and separate fork-COW safety checks. The PE smoke and two-call fork-COW phases remain separate from the 64-iteration QPC probe. TRACE=1 repeat QPC values remain explicitly quarantined.

For C, the record must include a `checkedCrossings` integer with `proof: "checked-boundary-count"`. For D0/D1/D2/D4, the record must identify its exact MRU slot count and report D proof fields. E must include page-chunked counts; F must identify its private-Wasm ceiling and report zero GuestVA staging/inline hits. See the schema and verifier for the fail-closed details. Missing generic candidate input is reported with `missingGenericCandidateLiveDEvidence: true`; the independently pinned Z2 PE evidence is still reported in its own class.

Candidate records may additionally include a `timing` object from the [candidate schema](guestva-live-trace.schema.json): actual dispatch attempts/completions, per-op Wasm dispatch counts, and separate binding-import and translation-import counts. A group with missing or mismatched dispatch evidence keeps its functional byte-parity result but reports `timingComparable: false`, a reason, and `speedupAllowed: false`. The C2 trace is imported by the workflow from the exact pinned artifact; its shape is documented in the [C2 trace schema](c2-c-vs-d-live-trace.schema.json) and stays separate from Wine and generic candidate counts. Its two 64-iteration phases must match by operation and byte counts, the event trace must prove 64 completed Wasm calls per operation in both arms, and aggregate C/D dispatch attempts/completions, import totals, and output bytes must match. The iteration count is not used as a substitute for measured per-operation dispatch events. An input with the `23/11` C versus `151/139` D counts is quarantined with `incomparable_wasm_dispatch_count` and delta `128`; balanced event and counter evidence passes the timing gate. C/D case evidence remains present independently of timing quarantine. This kernel C/D import does not establish Wine Mode D.

Example trace record shape:

```json
{
  "schema": "wasys-guestva-live-trace/v1",
  "liveLinuxIntegration": true,
  "comparisonId": "wine11-primitives-up64-cd-01",
  "profile": "UP64",
  "arm": "D0",
  "armDetails": { "mode": "inline-paged", "mruReadSlots": 0 },
  "source": {
    "commit": "0123456789abcdef0123456789abcdef01234567",
    "workloadId": "wine11-primitives",
    "binarySha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    "accessMixSha256": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
  },
  "output": { "bytes": 4096, "sha256": "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc" },
  "exit": { "code": 0, "kind": "halt", "reason": "halt" },
  "x86Fallback": { "reported": true, "count": 0 },
  "memory": {
    "staged": { "calls": 0, "bytes": 0 },
    "checkedCrossings": { "count": 12, "proof": "checked-boundary-count" },
    "inlinePaged": {
      "reportedHits": 12,
      "directViewAvailable": true,
      "proof": "direct-inline-paged",
      "probeOnly": false,
      "wholeSurfaceGrant": false
    }
  }
}
```

The sample values are schema illustrations only, not measured evidence.
