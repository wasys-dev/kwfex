# Live GuestVA artifact comparison

This directory contains a CI-only verifier for pinned live Linux traces and later C/D trace artifacts. It does not build a kernel or start a guest. The workflow downloads immutable run artifacts, checks their published digests, parses text/JSON evidence, and emits a report with the original evidence classes preserved.

## GE-Proton11-20 M1 vtable

The separate GE import pins run 53106812753, successful job 164451883593, and artifact 18387769250 (ZIP SHA-256 2a09c512a55ca4da280e84adfaa85e94173dfea474b70d0b80a6723f36cc1d8d). The run's other jobs are not required to succeed for this import. The verifier checks the three arms' 14 full output hashes against the raw guest results, QPC rows, module provenance, zero fallback, ordered COW restart, intact parent, and three clean VM halts.

The manual SIMD arm and H3 mem1 bridge arithmetic arm remain separate. H3 uses Wine vtable dispatch with dibdrv_zc.o bridge arithmetic; the compiled upstream Wine arithmetic arm from C1 remains pending. GE stock provides the same-run timing reference only. Per-case QPC measurements cover 64 timed calls after four warmups and do not establish whole-game FPS or a stock arithmetic FastMem result.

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
| C2 #118 live kernel C/D + quiet resident + Group E + C11 atomics + real MIT library LTO | `649efd44d8b16d01bc47c98b3bc077574671b28a` | `53039056673` / `164233734492` | `18360538357`, `kwemu-inline-c-d-649efd44d8b16d01bc47c98b3bc077574671b28a`, `16,332,650` bytes, `sha256:f62c20571a618d6f575d385b2b60b496c244e31e6bf4dde23645419dc1c677fb` | live ABI 10 UP64/UP32 C/D, quiet phases, Group E, C11 atomics and real MIT C-library LTO vs stock kwemu |
| C1 marked frontend structural evidence | `f6ac91e3573f0a993d366b8085c012bc1a03a3b5` | `53037290213` / `164227966682` | `18358149315`, `guestva-marked-frontend-616258ab70e414c0a48c55a4c000926a2d64cdec`, `757,056` bytes, `sha256:990ac93e45f69bcc25bafbc326daf23deec96d41ee5d3c68dc86b009b736146b` | structural-only Wine preflight, 16-page span carry, C11 atomics and generic MIT library auto-hoist (`u8,u16,f32`, auto-SIMD v128); not live Linux evidence |
| Z2 fair TRACE=0 ABI 10 Wine PE and repeated probe | `fbf6b0cf15082f7d71309bac9346d7afd923b02f` | `53039058003` / `164234404565` | `18361553540`, `wine-win32u-live-inline-d-7d09eb6c917c75784a2b88899985f4d621c36572`, `71,532` bytes, `sha256:941e325eda45ece6a4087b7aa5ba5eff8402eaca0362bcbd3cacac2d3bf21c2f` | live ABI 10 UP64, eight-arm bit-exact parity, TRACE=0 per-size guest QPC, eight clean halts, separate LLVM-auto primary COW evidence |
| Z2 live multi-op Wine GDI | `46738e9a8b2aeced5d974d241b91beeb61d5f141` | `53067084917` / `164325974780` | `18372567123`, `wine-win32u-live-multiop-5e1a212a474bd4a4e1d27cb41d520b2346a8dd35`, `20,191` bytes, `sha256:d65d80585dfa3cdcde61eb95057c3d39c88a4f25320251ae98c0ed78c39b46df` | live UP64 Wine GDI, v5 three-phase attribution, 50 byte-exact cases across 25 operations, COW proof, two clean halts |
| Z2 historical small-rect comparison snapshot | `ca4f329e321656d90f75a47bb0f2b58c4fcde1cb` | `53063609572` / `164314435247` | `18370169450`, `wine-win32u-live-multiop-96d7bbb04d14a67c666fbfef616cf9502482e332`, `18,628` bytes, `sha256:9aee3f4d5284b595f0f7f421b8c2df2cc99184bf9bb310a1b7bd6764398d447e` | separate 21-op live UP64 snapshot used for per-run 64x64 regression tracking; not pooled with current producer |
| Z2 GE-Proton11-20 Mode D | `fbf6b0cf15082f7d71309bac9346d7afd923b02f` | `53039058003` / `164234021702` | `18360682914`, `wine-win32u-ge-proton11-20-mode-d-7d09eb6c917c75784a2b88899985f4d621c36572`, `15,565` bytes, `sha256:3f7e886ec8452dad5ddafb5fec607240261611e65f3f1139a178c616fa54545d` | live `PROTON-COUNTERS-1231-2037`; pixel staging and metadata-copy counters are independently measured |
| Z2 TRACE=1 timing quarantine | `5ea4a89b25cddbc7883ca3e2d15605b8ad2c2f3e` | `52948545854` / `163932757991` | `18325125439`, `wine-win32u-live-inline-d-d3e23f923ba54dcb1baa31cce1421b3a3a1537e3`, `45,142` bytes, `sha256:a9005c63832fda828467ee6afd7d189f8fa87fcf8dc3debeee5b7be540766637` | correctness retained; asymmetric trace logging makes QPC comparisons inadmissible |
| H3 Group F multisize ceiling, 101-export inventory, HUD and COW-resume stress | `6af3ed2b42ce0e84bdfe12c877623365078505a1` | `53068113515` / `164328961398` | `18371778332`, `wine-win32u-inline-cd-6a02296caf78ca24bd8a0bde230938892d1dc514`, `1,131,833` bytes, `sha256:25543717d2f83c9427300ffd0725d7740112dce281195aadf1268cebb226e46b` | structural-only Group F ceiling, 101 exports, 2605/2605 upstream and 625 Proton DIBDRV parity, HUD and 60-frame/840-op COW-resume stress; `extract_lane=0`, `replace_lane=0` |
| Z3 Group E consumer, LTO, atomics, real-library and cross-page evidence | `18d2d8c619c83917ea29fe7dc2f5b2808f36c119` | `53067337247` / `164326442091` | `18371957063`, `thunk-fastmem-inline-789dac370ea2e5dee19d7d620560fee47c1f6efb`, `459,190` bytes, `sha256:3634f813b6cb37c12aaa7a32248f249d0770fc42a68e50c3d3f26761b0b26332` | structural-only Group E consumer, LTO, atomics, real-library and cross-page evidence; not live Linux |

The older #112 artifacts remain separate diagnostic controls. Their `stageChunkCrossings` and reported probe hits are not treated as C or D. The later pinned Z2 real-Wine artifact is independently validated below and is the source of the root report's `liveWineModeD: true` value.

## Pinned C2 #118 kernel C/D import

The workflow downloads and verifies C2 run `53039056673`, artifact `18360538357`, source commit `649efd44d8b16d01bc47c98b3bc077574671b28a`, and ZIP SHA-256 `f62c20571a618d6f575d385b2b60b496c244e31e6bf4dde23645419dc1c677fb`. It validates eight clean ABI 10 Linux halts across UP64/UP32 × C/D × fresh/resident. The importer checks 146 cases per arm, exact dispatch-event totals, 64 timed Wasm dispatches per operation and arm, output parity, zero code-flag direct-write violations, exact per-event phase sums, and equality between emitted attribution and raw counters. Phase values accept either safe JSON integers or canonical decimal strings; sums are checked as BigInt before safe numeric conversion. C/D operation GuestVA imports, fresh/resident attribution, binding callbacks, base queries, and prebinds remain separate. The quiet resident phase covers `vkCmdCopyBuffer` and `vkUpdateDescriptorSets` at 64 iterations each on both UP64 and UP32. All four rows check byte parity and report guest elapsed and dispatcher/Wasm phase counters; ratios are parsed from each run and checked against raw elapsed counters rather than pinned to timing constants. Reset metadata is separately validated as `full-native-copy`; `quiet_dirty_pages_measured=false` remains unavailable telemetry, not a measurement. This is live kernel C/D evidence, not Wine evidence.

The current C1 pin is run `53037290213`, artifact `18358149315`, source commit `f6ac91e3573f0a993d366b8085c012bc1a03a3b5`, ZIP SHA-256 `990ac93e45f69bcc25bafbc326daf23deec96d41ee5d3c68dc86b009b736146b`. Its `liveLinuxIntegration: false` classification stays structural-only. The report verifies the unmodified Wine loops, source-alpha parity with zero pixel-math changes, the 16-page span marker, the C11 atomic provenance and 18-operation contract, the fused Wine atomic preflight, and the generic MIT library auto-hoist marker (`kernels=3`, `types=u8,u16,f32`, `auto_simd_v128=1`, UP32/UP64, 12 imports, exact COW code alias). This remains V8 mock-TLB structural evidence.

## Frontend and backend capability matrix

The generated `frontendBackendCapabilityMatrix` is an evidence inventory with separate C1 LLVM frontend and Z3 Wasm backend structural columns (`v8_mock_tlb_only`) and a live ABI 10 Linux column. C1 C11 atomics and Z3's `Z3_GUESTVA_ATOMICS_CHECK` / `Z3_C1_ATOMICS_CONTRACT` remain structural contracts. The pinned C2 artifact `18360538357` includes the `kwfex.live-abi10-c11-atomics.v1` report; the importer requires UP64 and UP32, 18 operations each, zero warm GuestVA imports/TLB callbacks/base queries, zero RO/code-flag mutations, unmapped and misaligned traps, and clean halt markers. Consequently the C11 capability row is marked live ABI 10 Linux proven for both widths. Manual SIMD (`z3e_v128`) and LLVM-auto SIMD (`e_auto_simd`) remain distinct live Wine arms.

## Pinned C2 live Group E import

The comparison scope is `64 KiB contiguous fill vs per-u64 checked Mode C imports`; this is not a stock kwemu or Wine speedup.

`c2-group-e-live-trace.schema.json` follows C2's `kwfex-group-e-live-c-d-v1` producer shape. The pinned `--c2-group-e-dir` importer reads one trace and four UP64/UP32 checked/inline guest logs from artifact `18360538357`. It requires clean `halt (code 0)` in each, exact output SHA-256 parity, and zero inline operation GuestVA imports, TLB binding callbacks, and TLB base queries. The positive fixture's raw guest and host timing counters match its synthetic ratios; rejection fixtures cover nonzero inline counters, mismatched output, unclean halt, and a ratio that differs from raw timing. The scope is explicitly **64 KiB contiguous fill vs per-u64 checked Mode C imports**; it is not a stock kwemu or Wine speedup. Both profiles validate the 64-round page-slice evidence and zero inline GuestVA imports, callbacks, and base queries. This is live ABI 10 Linux evidence, separate from C1/Z3 structural evidence.

## C2 live real-library LTO vs stock kwemu

The pinned `real-lib-lto-live.json` follows `kwfex-live-real-lib-lto-compare-v1` and is imported separately from C11 atomics, quiet-resident timing, and Group E. It requires live ABI 10, trace disabled, zero-copy mode, MIT source provenance, UP64 and UP32 profile pairs, exact 64 KiB input/output and 64 rounds, byte digest evidence, raw elapsed-nanosecond ratio agreement, zero warm operation GuestVA imports/TLB callbacks/base queries, page-slice hits with no misses, zero read-only/code-flag mutations, one resident instance with three reuses, and two clean halts per width.

The observed ratio is `stock_kwemu / inline D` for this shared MIT C CRC32 plus Adler-32 workload. It is not a Wine or whole-application result and is distinct from Group E's **64 KiB contiguous fill vs per-u64 checked Mode C imports** scope. The pinned C2 run reports UP64 `3.506x` and UP32 `4.304x`; the comparison report retains raw stock/inline times and Wasm execution time beside each measured ratio.

The CI summary reports raw C/D elapsed nanoseconds, nanoseconds per call, and the C-over-D elapsed ratio per operation. This ratio is operation-specific; values below 1 mean D took longer for that row. The C2 importer preserves `liveC2KernelInlineD=true` and `liveWineModeD=false`; the root report's Wine flag is supplied only by the separately verified Z2 artifact. Prior incomparable runs `52918799441` and `52921351640` remain quarantined. The `23/11` versus `151/139` mismatch self-test still requires `incomparable_wasm_dispatch_count` with delta `128`.

## Z2 fair live Wine probe and retained timing quarantine

The fair pinned Z2 artifact is run `53039058003`, artifact `18361553540`, source commit `fbf6b0cf15082f7d71309bac9346d7afd923b02f`, ZIP SHA-256 `941e325eda45ece6a4087b7aa5ba5eff8402eaca0362bcbd3cacac2d3bf21c2f`. It validates eight exact VM halt tuples and byte-identical repeated output at both `64x64` and `256x256` across `a_stock`, `c`, `d0`, `e_auto`, `e_auto_simd`, `z3e`, `z3e_wp`, and `z3e_v128`. Its repeat run has trace disabled for all arms and the verifier requires zero `Z2_WINE_BLEND_CALL` records. Guest QPC is compared only against stock at the same image size; the result describes a 64-iteration probe, not full-game FPS. Host dispatch and Wasm phase counters remain separate and are never divided by stock guest QPC.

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

Warm-TLB preflight fields are surfaced per arm when present, independently of QPC timing; page-slice counters remain separate. `e_auto` and `e_auto_simd` PE smoke (5 calls each) and general fork-COW probes (2 calls each) use checked Wasm Mode C fallbacks and receive no auto-hoist credit; each separate 136-call repeat enters its own auto-hoisted primary module. For `e_auto_simd`, the repeat has 136 primary commits; its PE phase has 0 primary / 5 checked-fallback commits, and its general fork-COW phase has 0 primary / 2 checked-fallback commits. A separate primary-module COW probe now passes for both `e_auto` and `e_auto_simd`; the SIMD proof records 1 primary commit, 0 fallback commits, 5 page-fault unwinds, 1 same-RIP restart, intact parent memory, exact pixels, zero x86 fallback, and zero code-flag violations. This proof is separate from the two-call checked-C fallback probe. Manual SIMD `z3e_v128`, LLVM-auto scalar `e_auto`, and LLVM-auto SIMD `e_auto_simd` remain separate classifications. The older artifact `18325125439` (`TRACE=1`) remains correctness-only and its QPC values stay quarantined for asymmetric trace logging.

Resident-instance create/reuse counters are checked separately for each phase and arm, including both LLVM-auto arms. The parser accepts the pinned v7 summary and retains primary-module and checked-Mode-C fallback attribution fields. PE smoke and fork-COW fallback counts are kept distinct from each arm's repeat-phase primary-module evidence.

## Z2 multi-op Wine GDI probe

The current pinned Z2 multi-op artifact is run `53067084917`, artifact `18372567123`, source commit `46738e9a8b2aeced5d974d241b91beeb61d5f141`, ZIP SHA-256 `d65d80585dfa3cdcde61eb95057c3d39c88a4f25320251ae98c0ed78c39b46df`. Its v5 banner has 56 lines: 50 operation/size rows, five independently parsed phase attribution records, and one PASS line. The importer validates 50 full SHA-256 output pairs and the exact 25-operation inventory. The pinned historical small-rect reference is artifact `18370169450` (run `53063609572`, 21 operations). At 64x64, 21 operations are shared and their output digests match across both snapshots; the historical snapshot is slower than stock on 7/21, while the current snapshot is slower on 3/21 shared operations and on all four newly added operations. Each snapshot provides one paired observation per operation. These are separate producer runs, not pooled repeated samples, and the inputs are not proven identical across runs. The report retains every shared operation's reference/current QPC values, ratios, and digest-match result, plus all four current-only operations.

The phase importer keeps v4 compatibility and supports v5 contracts for 11, 21, and 25 operations (22, 42, and 50 rows respectively). The schema and CI self-test enforce each matching operation/case count and exact `probePerOp` key inventory, while retaining the separate `startupPerOp`, `processInitPerOp`, and `probePerOp` maps. A 32x32 key is rejected from probe attribution. The importer reconciles per-phase resident reuses with the producer banner and pinned stats, and keeps COW evidence separate from probe timing.

## Matched repeated-stage and small-rectangle evidence

The report compares stock, manual SIMD (`z3e_v128`), and unmodified-Wine LLVM-auto SIMD (`e_auto_simd`) only inside the same pinned Z2 run and per-size guest QPC window. Each row is one aggregate over 64 timed iterations after four warmups for that size; startup/tiering is not included in the timed interval. Output SHA-256 parity is checked for all three arms at each size. The producer does not emit an input digest, so the report states that limit. It does not infer whole-game FPS.

PE smoke dispatch is a separate phase: manual SIMD and LLVM-auto SIMD have five PE calls each, with primary/fallback commit attribution preserved. Stock PE dispatch timing is unavailable and is shown as not emitted. The Z2 repeat phase's page hits/misses and resident create/reuse counters aggregate two sizes, eight warmups, and 128 timed calls. `pixelStagingBytes` and `metadataCopyBytes` come from the separate multi-op probe aggregate. None of those phase-level counters is presented as a per-size QPC counter join.

C1 row coalescing is separately tagged structural-only (`v8_mock_tlb_only`) and covers its verified packed positive-stride flattening case; negative-stride behavior is not claimed. C1 LLVM-auto packed-channel SIMD and H3 manual SIMD are also structural-only and retain their own parity/fault guards. Their medians are not joined into a cross-artifact timing comparison with live Z2. The CI contract tests keep stock PE dispatch timing absent, ensure same-run output parity and separated warmups, and reject any claimed per-size counter join that the producer did not emit.

## H3 Group F ceiling (structural-only)

The current H3 artifact is `18371778332` (run `53068113515`, commit `6af3ed2b42ce0e84bdfe12c877623365078505a1`, ZIP SHA-256 `25543717d2f83c9427300ffd0725d7740112dce281195aadf1268cebb226e46b`). It is imported as `liveLinuxIntegration: false`, `v8_mock_tlb_and_private_wasm_ceiling_only`. The importer verifies the 11-arm × 3-size × 18-operation scalar inventory and the separate SIMD reference-arm inventory; timing values are checked as finite-positive and emitted from the pinned artifact, not asserted against stale timing constants. Its unified SIMD audit is pinned to WAT SHA-256 `1ce34a70851a4cba22bd363c6d206996644c9c1316ecdf0bb46e64c556942433`: `v128_any=7465`, `v128_load=637`, `v128_store=670`, `i16x8_mul=290`, `u8x16_narrow=120`, `i8x16_shuffle=294`, `extract_lane=0`, and `replace_lane=0` (plus the remaining exact audit counters enforced by the importer). The separate H3 marker log verifies 101 exports, 2605/2605 upstream Wine DIBDRV checks, 625 Proton checks with zero imports, the structural HUD frame, and 60-frame/840-operation COW-resume stress with exact resume, intact parent state, no misses, and zero mutated bytes. These mock-TLB/private-Wasm values are not live Linux D evidence.

The latest Z3 artifact is `18371957063`, from run `53067337247`, commit `18d2d8c619c83917ea29fe7dc2f5b2808f36c119`, ZIP SHA-256 `3634f813b6cb37c12aaa7a32248f249d0770fc42a68e50c3d3f26761b0b26332`. It carries the Group E consumer, GuestVA atomic contract, multi-library LTO, 2D preflight, real-library suite, and the selected additional structural marker set validated by the workflow. This evidence stays tagged `v8_mock_tlb_only` and `liveLinuxIntegration: false`; it is not live Linux D evidence.

The Z3 real-library suite is reported separately under `v8_mock_tlb_only` (`liveLinuxIntegration: false`): ten workloads and 140 checks with 12 imports, zero dummy writes, and zero code-flag violations. The producer names `out/z3-real-libs-summary.json` with schema `kwfex-z3-real-libs-summary/v3`, but that file is not included in the pinned ZIP. The comparison report parses the exact pinned Actions job marker, including zlib, libpng, pixman, UTF-8, DXT1, BC3/DXT5, PCM mix, IDCT8x8, LZ77, SHA-256, and queue samples; it explicitly records `producerSummaryPackaged: false` and does not claim to have ingested the missing JSON file. The parser self-test retains producer schema v2 compatibility (8 workloads / 116 checks) alongside v3 (10 / 140).

Structural-only references are included in the generated report but never merged into `liveLinuxBaselines`: current C1 #116 artifact `18358149315`, current Z3 #115 artifact `18371957063`, and current H3 #111 artifact `18371778332`. The current structural C1/H3 artifacts are not the module-artifact IDs embedded in the live Z2 run; the report exposes those provenance mismatches and does not join their structural medians to live Wine QPC timing.

## Supplying future C2/Z2 live traces

Use `workflow_dispatch` and pass `candidate_artifacts_json`, an array of artifact descriptors. Each descriptor is:

The standard comparison job also looks for optional `c11-atomics-live.json` in the pinned C2 artifact and a v4 or v5 `live-wine-multiop-summary.json` in the pinned Z2 multi-op artifact. If either is present, its importer runs and the report records the exact pin; if absent, the corresponding evidence stays pending. The CLI accepts explicit `--c2-c11-atomics-json` and `--z2-multiop-phase-json` paths (plus the legacy `--z2-multiop-v4-json` alias) for CI fixtures and later pinned artifacts. The C2 matrix row only becomes live-proven when the report was found in the C2 pinned artifact and passes both UP64/UP32 checks.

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
