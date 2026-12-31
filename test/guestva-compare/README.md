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
| C2 #118 live kernel C/D + quiet resident probe | `b785c9b36d502980e5b80ab6730d7419ee437849` | `52974287296` / `164017571741` | `18333459588`, `kwemu-inline-c-d-b785c9b36d502980e5b80ab6730d7419ee437849`, `16,223,251` bytes, `sha256:e78ed3c41494309bb320c5b7e52a33ef1cb4bc0155f976fb6ae3613b514c5f5a` | live ABI 10 UP64/UP32 C/D, fresh/resident phase attribution, quiet UP64 single-op summary; not Wine |
| C1 marked frontend structural evidence | `f0bff28794987fd308aeca95433bb16d410e1635` | `52971549466` / `164008506000` | `18331974844`, `guestva-marked-frontend-71eb5216f97ecb5f309e08e5cb4c1e581d668d01`, `294,171` bytes, `sha256:ded25a65ec12ba65170315fff4b3c3ed785c758f2ed5da1d3856927819ca0995` | structural-only marked Wasm/provenance; all four Wine kernels audit `extract_lane=0`, `replace_lane=0`; not live Linux evidence |
| Z2 fair TRACE=0 ABI 10 Wine PE and repeated probe | `59e50274ebd1df15a316aad423dd63076b68cac8` | `52972877007` / `164013554302` | `18334462233`, `wine-win32u-live-inline-d-d7df5dd440207ddb7e2428682c4512c52ec1395f`, `66,637` bytes, `sha256:95d9db9091bafae042e681fb7bd34ab6042e63309bc71b572630db0b4009c8e9` | live ABI 10 UP64, eight-arm bit-exact parity, TRACE=0 per-size guest QPC, eight clean halts |
| Z2 GE-Proton11-20 Mode D | `59e50274ebd1df15a316aad423dd63076b68cac8` | `52972877007` / `164013133739` | `18332504089`, `wine-win32u-ge-proton11-20-mode-d-d7df5dd440207ddb7e2428682c4512c52ec1395f`, `15,469` bytes, `sha256:90b93062868760bb1509de3d762db303fae627268a65732080ad8abbfd67fdf4` | live `PROTON-COUNTERS-1231-2037`; measured pixel staging `0`, metadata copy `20,672` bytes |
| Z2 TRACE=1 timing quarantine | `5ea4a89b25cddbc7883ca3e2d15605b8ad2c2f3e` | `52948545854` / `163932757991` | `18325125439`, `wine-win32u-live-inline-d-d3e23f923ba54dcb1baa31cce1421b3a3a1537e3`, `45,142` bytes, `sha256:a9005c63832fda828467ee6afd7d189f8fa87fcf8dc3debeee5b7be540766637` | correctness retained; asymmetric trace logging makes QPC comparisons inadmissible |
| H3 Group F multisize ceiling and SIMD audit | `5e554d73375de54534080638fefde688260120d6` | `52977285452` / `164027577295` | `18334192839`, `wine-win32u-inline-cd-03a30d6f277343794cba7f9ccf62d3fe34331876`, `520,290` bytes, `sha256:84f6d0639c35dc52b68dc33c40df6fcf152228fb9fb31c77fb358088f68c872b` | structural-only 11-arm × 3-size × 18-op ceiling and unified Wasm SIMD audit, never live Linux D |
| Z3 Group E consumer and 2D preflight logs | `56215960ffe91e02b7ebdfa43dfcd795b3bed1a3` | `52977570192` / `164028543800` | `18334901941`, `thunk-fastmem-inline-93b8203e5400af8fcfd7ec7addfa4bc665ef1535`, `217,688` bytes, `sha256:fc2f238f0d857778db6eae413f97e01cb83e2b38d8558efe3fdf3a399365f966` | structural-only Group E consumer and Wasm-internal 2D preflight/COW evidence; not live Linux |

The older #112 artifacts remain separate diagnostic controls. Their `stageChunkCrossings` and reported probe hits are not treated as C or D. The later pinned Z2 real-Wine artifact is independently validated below and is the source of the root report's `liveWineModeD: true` value.

## Pinned C2 #118 kernel C/D import

The workflow downloads and verifies C2 run `52974287296`, artifact `18333459588`, source commit `b785c9b36d502980e5b80ab6730d7419ee437849`, and ZIP SHA-256 `e78ed3c41494309bb320c5b7e52a33ef1cb4bc0155f976fb6ae3613b514c5f5a`. It validates eight clean ABI 10 Linux halts across UP64/UP32 × C/D × fresh/resident. The importer checks 146 cases per arm, exact dispatch-event totals, 64 timed Wasm dispatches per operation and arm, output parity, zero code-flag direct-write violations, exact per-event phase sums, and equality between emitted attribution and raw counters. Phase values accept either safe JSON integers or canonical decimal strings; sums are checked as BigInt before safe numeric conversion. C/D operation GuestVA imports remain `4,218 -> 28`; fresh/resident attribution, binding callbacks, base queries, and prebinds remain separate. The artifact also has a quiet UP64 resident single-op phase: `vkCmdCopyBuffer` and `vkUpdateDescriptorSets`, 64 iterations each, with independent guest elapsed and dispatcher/Wasm phase counters. This is live kernel C/D evidence, not Wine evidence.

The C1 pin is run `52971549466`, artifact `18331974844`, source commit `f0bff28794987fd308aeca95433bb16d410e1635`, ZIP SHA-256 `ded25a65ec12ba65170315fff4b3c3ed785c758f2ed5da1d3856927819ca0995`. Its `liveLinuxIntegration: false` classification stays structural-only. The WAT audit covers four Wine kernels with `extract_lane=0` and `replace_lane=0`; the provenance and auto-SIMD checks remain separate from live Linux timing evidence.

The CI summary reports raw C/D elapsed nanoseconds, nanoseconds per call, and the C-over-D elapsed ratio per operation. This ratio is operation-specific; values below 1 mean D took longer for that row. The C2 importer preserves `liveC2KernelInlineD=true` and `liveWineModeD=false`; the root report's Wine flag is supplied only by the separately verified Z2 artifact. Prior incomparable runs `52918799441` and `52921351640` remain quarantined. The `23/11` versus `151/139` mismatch self-test still requires `incomparable_wasm_dispatch_count` with delta `128`.

## Z2 fair live Wine probe and retained timing quarantine

The fair pinned Z2 artifact is run `52972877007`, artifact `18334462233`, source commit `59e50274ebd1df15a316aad423dd63076b68cac8`, ZIP SHA-256 `95d9db9091bafae042e681fb7bd34ab6042e63309bc71b572630db0b4009c8e9`. It validates eight exact VM halt tuples and byte-identical repeated output at both `64x64` and `256x256` across `a_stock`, `c`, `d0`, `e_auto`, `e_auto_simd`, `z3e`, `z3e_wp`, and `z3e_v128`. Its repeat run has trace disabled for all arms and the verifier requires zero `Z2_WINE_BLEND_CALL` records. Guest QPC is compared only against stock at the same image size; the result describes a 64-iteration probe, not full-game FPS. Host dispatch and Wasm phase counters remain separate and are never divided by stock guest QPC.

The report derives QPC values and ratios from the pinned run instead of freezing timing floats. Selected same-scope results are `z3e_v128` `1.27x` at 64x64 and `4.43x` at 256x256, LLVM-auto scalar `e_auto` `1.09x` at 256x256, and LLVM-auto SIMD `e_auto_simd` `1.01x` at 64x64 and `1.89x` at 256x256. These are matched-size guest QPC ratios for this probe only.

| Arm | 64x64 | 256x256 |
| --- | ---: | ---: |
| a_stock | Derived from pinned artifact | Derived from pinned artifact |
| c | Derived from pinned artifact | Derived from pinned artifact |
| d0 | Derived from pinned artifact | Derived from pinned artifact |
| e_auto (LLVM-auto scalar) | Derived from pinned artifact | 1.09x |
| e_auto_simd (LLVM-auto SIMD) | 1.01x | 1.89x |
| z3e | Derived from pinned artifact | Derived from pinned artifact |
| z3e_wp | Derived from pinned artifact | Derived from pinned artifact |
| z3e_v128 (manual SIMD) | 1.27x | 4.43x |

Warm-TLB preflight fields are surfaced when emitted. This run reports `pf_fast_tlb=9052` and `pf_slow_gva=196` for `e_auto` and `e_auto_simd` (97.9% fast-path share of these two counters); their page-slice counters remain separately reported. `e_auto` and `e_auto_simd` PE smoke (5 calls each) and fork-COW probes (2 calls each) use checked Wasm Mode C fallbacks and receive no auto-hoist credit; each separate 136-call repeat enters its own auto-hoisted primary module. Manual SIMD `z3e_v128`, LLVM-auto scalar `e_auto`, and LLVM-auto SIMD `e_auto_simd` are separate classifications. The older artifact `18325125439` (`TRACE=1`) remains correctness-only and its QPC values stay quarantined for asymmetric trace logging.

Resident-instance create/reuse counters are checked separately for each phase and arm, including both LLVM-auto arms. The parser accepts the v6 summary and retains primary-module and checked-Mode-C fallback attribution fields when present.

## H3 Group F ceiling (structural-only)

The H3 multisize artifact `18334192839` is imported with `liveLinuxIntegration: false` and evidence class `v8_mock_tlb_and_private_wasm_ceiling_only`. The importer verifies the full 11-arm × 3-size × 18-operation inventory and the 13-operation parity-digest set, while accepting the distinct reference-only SIMD arm inventory. Timing values are validated as finite positive measurements and emitted from the pinned artifact, not compared with stale hardcoded medians. The unified SIMD audit requires exact current operation counts, including `extract_lane=0` and `replace_lane=0`. These mock-TLB/private-Wasm values are not live Linux D evidence.

The pinned Z3 Group E artifact also carries log evidence for `Z3_PREFLIGHT_RECT_2D` and `Z3_ATOMIC_2D_PREFLIGHT_PROOF`. Both are reported with `liveLinuxIntegration: false`: they describe Wasm-internal structural preflight and COW proof, not measured live Linux results.

Structural-only references are included in the generated report but never merged into `liveLinuxBaselines`: C1 #116 artifact `18331974844`, Z3 #115 artifacts `18299622906` and `18334901941`, and H3 #111 artifacts `18299083664` and `18334192839`.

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
