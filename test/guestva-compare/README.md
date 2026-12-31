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
| C2 #118 live kernel C/D | `117a2ddbf1e29a6f5f81f691f0004964a3c48916` | `52950703847` / `163939371584` | `18324682250`, `kwemu-inline-c-d-117a2ddbf1e29a6f5f81f691f0004964a3c48916`, `16,168,331` bytes, `sha256:4161aaa668881cc9464f4e273ddd13fb6c94a60967292561bec0cb64756043f6` | live ABI 10 kernel C/D on UP64 and UP32; fresh/resident pair and balanced host-phase accounting, not Wine |
| C1 marked frontend structural evidence | `4ca3415d07daf16b980c9475767fc5942e69fdd9` | `52946282350` / `163924558015` | `18322366371`, `guestva-marked-frontend-5eb37d9dab31423f991b242fc09dff010dc5370c`, `177,342` bytes, `sha256:357f87a164b660e415c0d5a9fead36b11ee5acb799c5505ad6ea19c7e3fadb4a` | structural-only marked Wasm/provenance; 3 hoisted loops, not live Linux evidence |
| Z2 ABI 10 Wine PE smoke, repeated parity, and separate fork-COW probe | `5ea4a89b25cddbc7883ca3e2d15605b8ad2c2f3e` | `52948545854` / `163932757991` | `18325125439`, `wine-win32u-live-inline-d-d3e23f923ba54dcb1baa31cce1421b3a3a1537e3`, `45,142` bytes, `sha256:a9005c63832fda828467ee6afd7d189f8fa87fcf8dc3debeee5b7be540766637` | live ABI 10 UP64, six-arm repeated output parity, five-call PE records, separate fork-COW; repeated guest QPC timing quarantined |
| H3 Group F multisize ceiling | `3e6b8abe0101188424f1a4ac7b8c81c59240fbaa` | `52951819777` / `163943080845` | `18324612325`, `wine-win32u-inline-cd-c22d4ee2da70194a609e8507bd64af1828b5ae45`, `346,995` bytes, `sha256:fd90634a1725104f8dce5a3072257b6578ac6cc9e74412b7619918fc04c9816c` | structural-only `v8_mock_tlb_and_private_wasm_ceiling_only`, never live Linux D |

The older #112 artifacts remain separate diagnostic controls. Their `stageChunkCrossings` and reported probe hits are not treated as C or D. The later pinned Z2 real-Wine artifact is independently validated below and is the source of the root report's `liveWineModeD: true` value.

## Pinned C2 #118 kernel C/D import

The workflow downloads and verifies C2 run `52950703847`, job `163939371584`, artifact `18324682250`, source commit `117a2ddbf1e29a6f5f81f691f0004964a3c48916`, and ZIP SHA-256 `4161aaa668881cc9464f4e273ddd13fb6c94a60967292561bec0cb64756043f6`. It validates eight clean ABI 10 Linux halts across UP64/UP32 × C/D × fresh/resident. The importer checks 146 cases per arm, the ABI 10 upstream pin, exact dispatch-event totals, 64 timed Wasm dispatches per operation and arm, output parity, zero code-flag direct-write violations, per-event/per-arm host phase sums, and equality between the emitted host-phase attribution and raw counters. C/D operation GuestVA imports are `4,218 -> 28`; D binding totals are split as `51` callbacks (`21` operation + `30` post-operation), `68` base queries (`28` operation + `40` post-operation), and `151` prebinds. Fresh/resident attribution is emitted separately for both UP64 and UP32, with resident instance counts `creates=1`, `reuses=150`, `evictions=0`, and `reentrancyRejects=0`. The report also prints dispatch wall, Wasm execution, instance setup, diagnostic overhead, and other host time separately; the C/D Wasm-phase ratio is not an end-to-end dispatch speedup. This live kernel C/D result is not Wine evidence.

The C1 pin is run `52946282350`, job `163924558015`, artifact `18322366371`, source commit `4ca3415d07daf16b980c9475767fc5942e69fdd9`, ZIP SHA-256 `357f87a164b660e415c0d5a9fead36b11ee5acb799c5505ad6ea19c7e3fadb4a`. Its `liveLinuxIntegration: false` classification stays structural-only; the report retains the three hoisted loops (`blend_8888` `1.978x`, `blend_32` `1.786x`, plus the C2 non-shared Wasm result) without treating them as live Linux D.

The CI summary reports raw C/D elapsed nanoseconds, nanoseconds per call, and the C-over-D elapsed ratio per operation. This ratio is operation-specific; values below 1 mean D took longer for that row. The C2 importer preserves `liveC2KernelInlineD=true` and `liveWineModeD=false`; the root report's Wine flag is supplied only by the separately verified Z2 artifact. Prior incomparable runs `52918799441` and `52921351640` remain quarantined. The `23/11` versus `151/139` mismatch self-test still requires `incomparable_wasm_dispatch_count` with delta `128`.

## Z2 six-arm live Wine evidence and timing quarantine

The pinned Z2 artifact validates six exact VM halt tuples and byte-identical repeated output across `a_stock`, `c`, `d0`, `z3e`, `z3e_wp`, and `e_auto`; the five non-stock arms also retain separate fork-COW restart checks. The five-call PE smoke, the 64-iteration repeated guest results, host dispatch counters, and fork-COW evidence are separate report sections. The repeated guest `qpc_ms` values are retained but marked `quarantined_asymmetric_trace_logging`: `KWFEX_WINE_DIB_BLEND_TRACE=1` is set for non-stock repeated arms and absent for `a_stock`. The verifier checks 64 `Z2_WINE_BLEND_CALL` trace records for each instrumented repeated arm and zero for stock, then denies QPC speedup claims. The `e_auto` five-call PE smoke reports its actual C fallback path separately; its repeated 68 calls are checked for 68 auto-hoisted Wasm calls from the pinned C1 artifact. Host dispatch time remains a distinct measurement (for example, the pinned `z3e_wp` repeated host dispatch total is `5.4335 ms`). Stock repeated parity is included in the six-arm table with host-dispatch fields marked not instrumented.

## H3 Group F ceiling (structural-only)

The H3 multisize artifact is imported with `liveLinuxIntegration: false` and evidence class `v8_mock_tlb_and_private_wasm_ceiling_only`. The importer verifies the complete 11-arm × 3-size × 13-operation inventory and retains its full results and parity hashes in `h3MultisizeCeiling`. The pinned `256x256 blend_8888_v128` row reports `Z3E_UP64_C2=85.35 us`, `F_SCALAR=391.46 us`, or `4.59x` relative to that private-Wasm scalar ceiling. Per-size D0-versus-D1/D2/D4 median comparisons are reported without adding these mock-TLB values to live D evidence.

Structural-only references are included in the generated report but never merged into `liveLinuxBaselines`: C1 #116 artifact `18298883939`, Z3 #115 artifact `18299622906`, and H3 #111 artifact `18299083664`.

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

For optional normalized Z2 Wine records, [the Z2 Wine schema hook](z2-wine-live-candidate.schema.json) narrows the candidate contract to UP64 Wine `A/B/C/D0/E` records. The pinned raw summary is parsed as its own `real_live_wine_pe_smoke_parity` evidence class and is not converted into generic candidate rows. The report marks `liveWineModeD: true` only after digest verification, five clean halt tuples, PE output parity, zero instrumented x86 fallback, and separate COW safety checks. The PE timings cover five fresh-instance calls, not full-game FPS or a repeated-rectangle steady-state benchmark.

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
