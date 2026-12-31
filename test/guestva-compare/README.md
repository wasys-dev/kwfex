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
| C2 #118 live kernel C/D | `538336dde9e3cb1f842c441878a018373066affe` | `52953389716` / `163948265232` | `18324949622`, `kwemu-inline-c-d-538336dde9e3cb1f842c441878a018373066affe`, `16,165,156` bytes, `sha256:b39d8ce8620c767aa67581b905805328d536e0b9cf97d7cac58bc654c3614fea` | live ABI 10 kernel C/D on UP64 and UP32; fresh/resident pair and decimal-string host-phase accounting, not Wine |
| C1 marked frontend structural evidence | `4ca3415d07daf16b980c9475767fc5942e69fdd9` | `52946282350` / `163924558015` | `18322366371`, `guestva-marked-frontend-5eb37d9dab31423f991b242fc09dff010dc5370c`, `177,342` bytes, `sha256:357f87a164b660e415c0d5a9fead36b11ee5acb799c5505ad6ea19c7e3fadb4a` | structural-only marked Wasm/provenance; 3 hoisted loops, not live Linux evidence |
| Z2 fair TRACE=0 ABI 10 Wine PE and repeated probe | `3675f55fbd8e14c18d060876bd8e1aa5a8f5a9fc` | `52952935084` / `163947924627` | `18325604974`, `wine-win32u-live-inline-d-602fad37323c642cab855c889228a3452575ef1e`, `51,124` bytes, `sha256:6f6c6d9b8880d85307bb2f5d78da169c1d0e3c7fe8ecc7b1bfe04151299493b6` | live ABI 10 UP64, seven-arm output parity, per-size fair guest QPC, six-call-arm PE and fork-COW evidence |
| Z2 TRACE=1 timing quarantine | `5ea4a89b25cddbc7883ca3e2d15605b8ad2c2f3e` | `52948545854` / `163932757991` | `18325125439`, `wine-win32u-live-inline-d-d3e23f923ba54dcb1baa31cce1421b3a3a1537e3`, `45,142` bytes, `sha256:a9005c63832fda828467ee6afd7d189f8fa87fcf8dc3debeee5b7be540766637` | correctness retained; asymmetric trace logging makes QPC comparisons inadmissible |
| H3 Group F multisize ceiling | `3e6b8abe0101188424f1a4ac7b8c81c59240fbaa` | `52951819777` / `163943080845` | `18324612325`, `wine-win32u-inline-cd-c22d4ee2da70194a609e8507bd64af1828b5ae45`, `346,995` bytes, `sha256:fd90634a1725104f8dce5a3072257b6578ac6cc9e74412b7619918fc04c9816c` | structural-only `v8_mock_tlb_and_private_wasm_ceiling_only`, never live Linux D |

The older #112 artifacts remain separate diagnostic controls. Their `stageChunkCrossings` and reported probe hits are not treated as C or D. The later pinned Z2 real-Wine artifact is independently validated below and is the source of the root report's `liveWineModeD: true` value.

## Pinned C2 #118 kernel C/D import

The workflow downloads and verifies C2 run `52953389716`, job `163948265232`, artifact `18324949622`, source commit `538336dde9e3cb1f842c441878a018373066affe`, and ZIP SHA-256 `b39d8ce8620c767aa67581b905805328d536e0b9cf97d7cac58bc654c3614fea`. It validates eight clean ABI 10 Linux halts across UP64/UP32 × C/D × fresh/resident. The importer checks 146 cases per arm, exact dispatch-event totals, 64 timed Wasm dispatches per operation and arm, output parity, zero code-flag direct-write violations, exact per-event phase sums, and equality between emitted attribution and raw counters. Phase values accept either safe JSON integers or canonical decimal strings; sums are checked as BigInt before safe numeric conversion. C/D operation GuestVA imports remain `4,218 -> 28`; D binding totals are `51` callbacks (`21` operation + `30` post-operation), `68` base queries (`28` operation + `40` post-operation), and `151` prebinds. Fresh/resident attribution is reported separately for both UP64 and UP32. This is live kernel C/D evidence, not Wine evidence.

The C1 pin is run `52946282350`, job `163924558015`, artifact `18322366371`, source commit `4ca3415d07daf16b980c9475767fc5942e69fdd9`, ZIP SHA-256 `357f87a164b660e415c0d5a9fead36b11ee5acb799c5505ad6ea19c7e3fadb4a`. Its `liveLinuxIntegration: false` classification stays structural-only; the report retains the three hoisted loops (`blend_8888` `1.978x`, `blend_32` `1.786x`, plus the C2 non-shared Wasm result) without treating them as live Linux D.

The CI summary reports raw C/D elapsed nanoseconds, nanoseconds per call, and the C-over-D elapsed ratio per operation. This ratio is operation-specific; values below 1 mean D took longer for that row. The C2 importer preserves `liveC2KernelInlineD=true` and `liveWineModeD=false`; the root report's Wine flag is supplied only by the separately verified Z2 artifact. Prior incomparable runs `52918799441` and `52921351640` remain quarantined. The `23/11` versus `151/139` mismatch self-test still requires `incomparable_wasm_dispatch_count` with delta `128`.

## Z2 fair live Wine probe and retained timing quarantine

The fair pinned Z2 artifact validates seven exact VM halt tuples and byte-identical repeated output at both `64x64` and `256x256` across `a_stock`, `c`, `d0`, `e_auto`, `z3e`, `z3e_wp`, and `z3e_v128`. Its repeat run has trace disabled for all arms and the verifier requires zero `Z2_WINE_BLEND_CALL` records. Guest QPC is compared only against stock at the same image size; the result describes a 64-iteration probe, not full-game FPS. Host dispatch and Wasm phase counters remain in separate columns and are never divided by stock guest QPC.

Fair guest QPC rows (milliseconds; ratio is stock QPC / arm QPC at the same size):

| Arm | 64x64 | 256x256 |
| --- | ---: | ---: |
| a_stock | 5.7508 ms / 1.00x | 27.9283 ms / 1.00x |
| c | 30.2567 ms / 0.19x | 372.1187 ms / 0.08x |
| d0 | 7.8780 ms / 0.73x | 46.1595 ms / 0.61x |
| e_auto | 8.6533 ms / 0.66x | 31.4703 ms / 0.89x |
| z3e | 4.6756 ms / 1.23x | 19.9831 ms / 1.40x |
| z3e_wp | 4.7216 ms / 1.22x | 20.1656 ms / 1.38x |
| z3e_v128 | 4.6002 ms / 1.25x | 5.7749 ms / 4.84x |

Separate host dispatch / Wasm phase milliseconds: C `420.8017 / 410.7566`, D0 `53.0741 / 44.1201`, e_auto `35.5054 / 21.8944`, Z3E `22.2998 / 19.7920`, Z3E_WP `22.0009 / 19.7635`, and Z3E_V128 `6.2361 / 3.5739`. `e_auto` PE smoke (5 calls) and fork-COW probe (2 calls) are checked Wasm Mode C fallbacks and receive no auto-hoist credit; the separate 136-call repeat enters `wine-auto-hoist-mode-d-up64-c2.wasm`. The older artifact `18325125439` (`TRACE=1`) remains correctness-only and its QPC values stay quarantined for asymmetric trace logging.

Resident-instance create/reuse counters are checked separately for each phase. Exact pinned counts are PE / repeat / fork-COW: C `1/4`, `0/136`, `0/2`; D0 `1/4`, `0/136`, `0/2`; Z3E `1/8`, `0/137`, `0/16`; Z3E_WP `1/4`, `0/136`, `0/12`; Z3E_V128 `1/4`, `0/136`, `0/12`; e_auto `0/0`, `1/135`, `0/0`. For e_auto, PE (5 calls) and COW (2 calls) are marked as checked-C fallbacks; the repeat phase has 136 auto-hoisted calls. The parser accepts additive v4 summary records and retains optional `primaryModule` and `checkedModeCFallback` attribution fields when present.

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

For optional normalized Z2 Wine records, [the Z2 Wine schema hook](z2-wine-live-candidate.schema.json) narrows the candidate contract to UP64 Wine `A/B/C/D0/E` records. The pinned raw summary is parsed as its own live Wine evidence class and is not converted into generic candidate rows. The report marks `liveWineModeD: true` only after digest verification, seven clean halt tuples, five-call PE output parity, per-size repeat output parity, zero x86 fallback and code-flag violations, and separate fork-COW safety checks. The PE smoke and two-call fork-COW phases remain separate from the 64-iteration QPC probe. TRACE=1 repeat QPC values remain explicitly quarantined.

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
