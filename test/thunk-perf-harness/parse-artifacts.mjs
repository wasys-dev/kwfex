// SPDX-License-Identifier: MIT
// Read-only parsers for frozen CI evidence artifacts (#96, #98, #94) to separate
// browser-backed GPU/WebGPU cost from real candidate x86 CPU-side library work.

export function parsePr96CompareText(text, cpuWidth) {
  const wireMatches = [];
  const countersByArm = {};
  for (const line of String(text || "").split(/\r?\n/)) {
    const wm = line.match(/^KWFEX_FT_WIRE_MATCH\s+arm=(\S+)\s+case=(\S+)\s+bytes=(\d+)\s+sha256=([0-9a-f]{64})/);
    if (wm) {
      wireMatches.push({ arm: wm[1], caseName: wm[2], bytes: Number(wm[3]), sha256: wm[4] });
      continue;
    }
    const cm = line.match(/^KWFEX_FT_COUNTERS\s+(.+)$/);
    if (cm) {
      const kv = {};
      for (const pair of cm[1].trim().split(/\s+/)) {
        const eq = pair.indexOf("=");
        if (eq < 0) continue;
        const k = pair.slice(0, eq);
        const v = pair.slice(eq + 1);
        kv[k] = /^-?\d+$/.test(v) ? Number(v) : v;
      }
      if (kv.arm) countersByArm[kv.arm] = kv;
    }
  }

  // Verify wire-output parity across arms for every shared case.
  const byCase = new Map();
  for (const w of wireMatches) {
    if (!byCase.has(w.caseName)) byCase.set(w.caseName, {});
    byCase.get(w.caseName)[w.arm] = w.sha256;
  }
  const parityMismatches = [];
  for (const [caseName, armHashes] of byCase.entries()) {
    const uniq = new Set(Object.values(armHashes));
    if (uniq.size > 1) parityMismatches.push({ caseName, armHashes });
  }

  const mixed = countersByArm.mixed || null;
  const rewritten = countersByArm.rewritten || null;
  const stock = countersByArm.stock || null;

  return {
    sourcePr: "wasys-dev/kwfex#96",
    sourceRunId: 52845864349,
    sourceArtifactId: 18280791247,
    cpuWidth,
    evidenceClass: "mm_and_guestva_transport_only",
    displaced_x86_work_class: "transport_only",
    perfClaimAllowed: false,
    wireMatchLines: wireMatches.length,
    uniqueCases: byCase.size,
    parityMismatches,
    allWireParityMatched: parityMismatches.length === 0 && byCase.size > 0,
    arms: {
      stock,
      B_mixed: mixed,
      C_rewritten: rewritten,
    },
    readCountComparison: {
      mixedGuestVaReads: mixed?.guestva_reads ?? null,
      rewrittenGuestVaReads: rewritten?.guestva_reads ?? null,
      mixedReadBytes: mixed?.guestva_read_bytes ?? null,
      rewrittenReadBytes: rewritten?.guestva_read_bytes ?? null,
      mixedFaults: mixed?.guestva_faults ?? null,
      rewrittenFaults: rewritten?.guestva_faults ?? null,
      mixedFallback: mixed?.fallback ?? null,
      rewrittenFallback: rewritten?.fallback ?? null,
    },
    interpretation:
      "Proves Mixed (B) and Checked GuestVA (C) wire-output parity, COW retry, and clean fallback; marshals commands only and does NOT displace real x86 compute.",
  };
}

export function parseKwvkStatsLines(text) {
  const samples = [];
  for (const line of String(text || "").split(/\r?\n/)) {
    const m = line.match(
      /kwvk stats:\s*(\d+)\s*presents\/s,\s*(\d+)\s*submits\/s;.*?flush\s*([\d.]+)\s*ms\s*\(scanned\s*(\d+)\s*KiB,\s*wrote\s*(\d+)\s*KiB.*?submit\s*([\d.]+)\s*ms.*?fence waits\s*([\d.]+)\s*ms,\s*readback\s*([\d.]+)\s*ms\s*\((\d+)\s*KiB\),\s*present\s*([\d.]+)\s*ms\s*\((\d+)\s*KiB\)/,
    );
    if (!m) continue;
    samples.push({
      presentsPerSec: Number(m[1]),
      submitsPerSec: Number(m[2]),
      flushMs: Number(m[3]),
      scannedKiB: Number(m[4]),
      wroteKiB: Number(m[5]),
      submitMs: Number(m[6]),
      fenceWaitMs: Number(m[7]),
      readbackMs: Number(m[8]),
      readbackKiB: Number(m[9]),
      presentMs: Number(m[10]),
      presentKiB: Number(m[11]),
    });
  }
  return samples;
}

export function parsePr98Artifact({ summary, run1Result, run2Result, run1Output = "", run2Output = "" }) {
  const kwvk1 = parseKwvkStatsLines(run1Output);
  const kwvk2 = parseKwvkStatsLines(run2Output);
  const activePresentMs = [...kwvk1, ...kwvk2].filter((s) => s.presentMs > 0).map((s) => s.presentMs);
  const avgPresentMs = activePresentMs.length
    ? Number((activePresentMs.reduce((a, b) => a + b, 0) / activePresentMs.length).toFixed(2))
    : null;
  const maxScannedKiB = Math.max(0, ...[...kwvk1, ...kwvk2].map((s) => s.scannedKiB));

  const runs = (summary?.runs || []).map((r, idx) => {
    const resObj = idx === 0 ? run1Result : run2Result;
    const rs = r.rendererStats || resObj?.vk?.renderer || {};
    return {
      run: r.run,
      adapter: resObj?.vkStatus?.adapter || "unknown",
      draws: rs.draws ?? 0,
      presents: rs.presents ?? 0,
      pipelines: rs.pipelines ?? 0,
      translations: rs.translations ?? 0,
      translateMs: rs.translateMs ?? 0,
      encodeMs: rs.encodeMs ?? 0,
      parseMs: rs.parseMs ?? 0,
      bytesRead: rs.bytesRead ?? 0,
      bytesWritten: rs.bytesWritten ?? 0,
      errors: rs.errors ?? 0,
      lost: rs.lost ?? 0,
      machineCloseExit: r.machineClose?.exit || resObj?.machineClose?.exit || null,
      framesDistinct: r.engineFrames?.distinct === true,
    };
  });

  return {
    sourcePr: "wasys-dev/kwfex#98",
    sourceRunId: 52838932928,
    sourceArtifactId: 18277621947,
    workloadKind: "gpu_browser_backed",
    displaced_x86_work_class: "gpu_browser_backed",
    rendererClass: summary?.rendererClass || "swiftshader_functional_only",
    perfClaimAllowed: false,
    excludedFromGpuWrapperBenchmark: true,
    runs,
    kwvkSampleCount: kwvk1.length + kwvk2.length,
    kwvkAvgPresentMs: avgPresentMs,
    kwvkMaxScannedKiB: maxScannedKiB,
    dominantWallTimeBucket: "browser_backed_webgpu_swiftshader_present_and_command_encode",
    observedCandidateCpuSideWork: [
      {
        target: "zlib::uncompress",
        status: "selected_joint_h3_c2_target",
        rationale: "Genuinely x86-CPU-bound DEFLATE inflate (KWFEX_FT_OP_ZLIB_UNCOMPRESS = 3); exercises multi-page GuestVA read+write+in/out len+fault/fallback outside GPU path.",
      },
      {
        target: "libpng decode",
        status: "deferred_secondary_candidate",
        rationale: "Existing kwfex#76 work shows CPU-bound decode for >=256x256 PNGs; hold until zlib::uncompress live parity lands.",
      },
      {
        target: "winealsa / mixer audio",
        status: "diagnostic_check_on_official_page",
        rationale: "C1 verifies stock official page Wine/dmix once before any audio patch promotion.",
      },
    ],
  };
}

export function parsePr94Artifact(remapSummary) {
  const runs = remapSummary?.runs || [];
  const remappedPids = Array.from(new Set(runs.flatMap((r) => (r.remapped || []).map((x) => x.pid))));
  return {
    sourcePr: "wasys-dev/kwfex#94",
    sourceRunId: 52832030519,
    sourceArtifactId: 18274891404,
    role: "optional_device_workaround_control",
    deviceWorkaroundFlags: {
      d3d9VattrRemapOverlay: true,
      maxVertexAttributes: remapSummary?.deviceMaxVertexAttributes ?? 16,
      maxLiveVertexAttributes: remapSummary?.maxLiveVertexAttributes ?? 11,
      remappedPids,
    },
    rendererClass: remapSummary?.rendererClass || "swiftshader_functional_only",
    perfClaimAllowed: false,
    runCount: runs.length,
    allCleanHalts: runs.length > 0 && runs.every((r) => r.machineClose?.exit?.code === 0 && r.machineClose?.exit?.kind === "halt"),
    interpretation: "Optional device-only workaround (D3D9FixedFunctionVS 18 attrs -> 11 live [0..10]); must match identically across any comparison arms.",
  };
}
