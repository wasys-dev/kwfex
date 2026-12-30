// SPDX-License-Identifier: MIT
// Shared matched performance & CPU-side x86-displacement comparison schema + guards.
// Enforces 2026-12-31 06:57 CST (architecture guard) and 06:59 CST (CPU-side only,
// NO GPU/Vulkan-wrapper benchmark claims) rules from GAME-THUNKS-20261230.md.

export const ARMS = Object.freeze(["A", "A0", "B", "C", "D"]);

export const DISPLACED_WORK_CLASSES = Object.freeze([
  "real_x86_compute",
  "transport_only",
  "gpu_browser_backed",
  "none",
]);

export const WORKLOAD_KINDS = Object.freeze([
  "cpu_library",
  "gpu_browser_backed",
  "app_reference",
]);

export const RENDERER_CLASSES = Object.freeze([
  "swiftshader_functional_only",
  "hardware_webgpu",
  "headless_no_gpu",
]);

export const ERR = Object.freeze({
  MISSING_FIELD: "ERR_MISSING_FIELD",
  INVALID_ENUM: "ERR_INVALID_ENUM",
  NEGATIVE_COUNTER: "ERR_NEGATIVE_COUNTER",
  CROSS_ARCH_MIX: "ERR_CROSS_ARCH_MIX",
  MISMATCHED_CONTROL: "ERR_MISMATCHED_CONTROL",
  NOSOUND_AUDIO_CLAIM: "ERR_NOSOUND_AUDIO_CLAIM",
  SWIFTSHADER_PERF_CLAIM: "ERR_SWIFTSHADER_PERF_CLAIM",
  GPU_WRAPPER_SCOPE: "ERR_GPU_WRAPPER_SCOPE",
  MARSHALLING_ONLY_CLAIM: "ERR_MARSHALLING_ONLY_CLAIM",
  GROUP_D_UNGATED: "ERR_GROUP_D_UNGATED",
});

export const REQUIRED_TRANSACTION_COUNTERS = Object.freeze([
  "replacement_hits",
  "calls_still_delegated_to_x86",
  "guest_host_copies",
  "bridge_crossings",
  "bytes_read",
  "bytes_written",
  "round_trips",
  "fault_count",
  "fallback_count",
  "rejected_invalid",
]);

const ARM64_FEX_MARKERS = ["proton-arm64", "arm64", "aarch64", "fex"];
const X86_KWEMU_MARKERS = ["wow64", "proton-x86_64", "x86_64", "x86-64", "i686", "x86", "kwemu"];

export function classifyExecutionFamily(record) {
  const tokens = [record?.wineFlavour, record?.unixElfArch, record?.icdArch, record?.cpuPath]
    .filter((v) => typeof v === "string")
    .map((v) => v.toLowerCase());
  const joined = tokens.join(" ");
  const hasArm = ARM64_FEX_MARKERS.some((m) => joined.includes(m));
  const hasX86 = X86_KWEMU_MARKERS.some((m) => joined.includes(m));
  // Explicit proton-arm64 / aarch64 wins over substring collisions; mixing both in one record is suspicious.
  if (tokens.some((t) => t === "proton-arm64" || t === "aarch64" || t === "arm64" || t === "fex" || t === "arm64_fex_ge_proton")) {
    if (tokens.some((t) => t === "wow64" || t === "proton-x86_64" || t === "kwemu_x86")) {
      return "mixed_ambiguous";
    }
    return "arm64_fex";
  }
  if (hasX86 && !hasArm) return "x86_kwemu";
  if (hasArm && !hasX86) return "arm64_fex";
  return "unknown";
}

function sortedStringify(obj) {
  if (obj === null || typeof obj !== "object") return JSON.stringify(obj);
  if (Array.isArray(obj)) return "[" + obj.map(sortedStringify).join(",") + "]";
  return "{" + Object.keys(obj).sort().map((k) => JSON.stringify(k) + ":" + sortedStringify(obj[k])).join(",") + "}";
}

export function validateRunRecord(rec) {
  const errors = [];
  const push = (code, msg) => errors.push({ code, message: msg });

  if (!rec || typeof rec !== "object") {
    return { ok: false, errors: [{ code: ERR.MISSING_FIELD, message: "run record must be an object" }] };
  }

  for (const field of [
    "arm",
    "workloadKind",
    "workloadId",
    "wineFlavour",
    "unixElfArch",
    "icdPath",
    "icdArch",
    "cpuWidth",
    "rendererClass",
    "perfClaimAllowed",
    "deviceWorkaroundFlags",
    "displaced_x86_work_class",
  ]) {
    if (rec[field] === undefined || rec[field] === null || rec[field] === "") {
      if (field === "deviceWorkaroundFlags" && rec[field] && typeof rec[field] === "object") continue;
      if (field === "perfClaimAllowed" && typeof rec[field] === "boolean") continue;
      push(ERR.MISSING_FIELD, `missing required field: ${field}`);
    }
  }

  if (rec.arm !== undefined && !ARMS.includes(rec.arm)) {
    push(ERR.INVALID_ENUM, `invalid arm: ${rec.arm}`);
  }
  if (rec.workloadKind !== undefined && !WORKLOAD_KINDS.includes(rec.workloadKind)) {
    push(ERR.INVALID_ENUM, `invalid workloadKind: ${rec.workloadKind}`);
  }
  if (rec.rendererClass !== undefined && !RENDERER_CLASSES.includes(rec.rendererClass)) {
    push(ERR.INVALID_ENUM, `invalid rendererClass: ${rec.rendererClass}`);
  }
  if (rec.displaced_x86_work_class !== undefined && !DISPLACED_WORK_CLASSES.includes(rec.displaced_x86_work_class)) {
    push(ERR.INVALID_ENUM, `invalid displaced_x86_work_class: ${rec.displaced_x86_work_class}`);
  }

  // Group D is gated/disabled until live parity PASS + measured resolver cost threshold met.
  if (rec.arm === "D" && rec.groupDGateApproved !== true) {
    push(ERR.GROUP_D_UNGATED, "arm D (bounded translation reuse) is disabled until live parity and resolver cost gate pass");
  }

  // SwiftShader functional-only runs may NEVER claim performance gains.
  if (rec.rendererClass === "swiftshader_functional_only" && (rec.perfClaimAllowed === true || rec.claimsPerfGain === true)) {
    push(ERR.SWIFTSHADER_PERF_CLAIM, "swiftshader_functional_only cannot set perfClaimAllowed=true or claim performance gains");
  }

  // 06:59 CST user override: NO GPU/Vulkan-wrapper benchmark or x86-displacement claims.
  if (rec.workloadKind === "gpu_browser_backed" && (rec.claimsX86PerfGain === true || rec.claimsPerfGain === true)) {
    push(ERR.GPU_WRAPPER_SCOPE, "gpu_browser_backed/Vulkan wrapper workload cannot be claimed as an x86-replacement benchmark (06:59 CST override)");
  }

  // Marshalling/transport-only wrappers may NEVER be labeled as displaced x86 compute speedup.
  if (rec.displaced_x86_work_class === "transport_only" && rec.claimsX86PerfGain === true) {
    push(ERR.MARSHALLING_ONLY_CLAIM, "transport_only / marshalling wrapper does not displace x86 compute and cannot claim speedup");
  }

  // -nosound timedemos may NEVER count as audio evidence.
  const cmdStr = String(rec.commandLine || "");
  const hasNoSoundFlag = /(^|\s)-nosound(\s|$)/i.test(cmdStr);
  if (rec.audioClaim === true && (rec.audioEnabled === false || hasNoSoundFlag)) {
    push(ERR.NOSOUND_AUDIO_CLAIM, "run with audioEnabled=false or -nosound cannot be counted as audio evidence");
  }

  // Validate numeric transaction counters if provided.
  if (rec.counters && typeof rec.counters === "object") {
    for (const k of REQUIRED_TRANSACTION_COUNTERS) {
      const v = rec.counters[k];
      if (v === undefined) continue;
      if (typeof v !== "number" || !Number.isFinite(v) || v < 0) {
        push(ERR.NEGATIVE_COUNTER, `counter ${k} must be a non-negative finite number, got ${v}`);
      }
    }
  }

  return { ok: errors.length === 0, errors };
}

export function validateComparisonPair(control, candidate) {
  const errors = [];
  const push = (code, msg) => errors.push({ code, message: msg });

  const vc = validateRunRecord(control);
  const vk = validateRunRecord(candidate);
  for (const e of vc.errors) errors.push({ ...e, side: "control" });
  for (const e of vk.errors) errors.push({ ...e, side: "candidate" });

  if (!control || !candidate || typeof control !== "object" || typeof candidate !== "object") {
    return { ok: false, errors };
  }

  // Mandatory 06:57 CST architecture guard: NEVER compare ARM64/FEX vs x86/kwemu.
  const famCtrl = classifyExecutionFamily(control);
  const famCand = classifyExecutionFamily(candidate);
  if (famCtrl === "mixed_ambiguous" || famCand === "mixed_ambiguous") {
    push(ERR.CROSS_ARCH_MIX, `ambiguous mixed execution family: control=${famCtrl} candidate=${famCand}`);
  } else if (famCtrl !== famCand) {
    push(ERR.CROSS_ARCH_MIX, `cannot compare across execution families: control=${famCtrl} vs candidate=${famCand}`);
  }

  // Matched controls: CPU width, Wine flavour, ELF arch, ICD arch, workload, scene, assets, DXVK, WSI, #94 flags.
  const exactFields = [
    "workloadKind",
    "workloadId",
    "sceneId",
    "assetDigest",
    "wineFlavour",
    "unixElfArch",
    "icdArch",
    "cpuWidth",
    "dxvkVersion",
    "wsiBackend",
    "rendererClass",
  ];
  for (const f of exactFields) {
    if (control[f] !== undefined || candidate[f] !== undefined) {
      if (control[f] !== candidate[f]) {
        push(ERR.MISMATCHED_CONTROL, `mismatched ${f}: control=${JSON.stringify(control[f])} vs candidate=${JSON.stringify(candidate[f])}`);
      }
    }
  }

  // Device workaround flags (e.g. #94 D3D9 vertex-attr remap) MUST match identically across A/B/C!
  const dwCtrl = sortedStringify(control.deviceWorkaroundFlags ?? {});
  const dwCand = sortedStringify(candidate.deviceWorkaroundFlags ?? {});
  if (dwCtrl !== dwCand) {
    push(ERR.MISMATCHED_CONTROL, `mismatched deviceWorkaroundFlags: control=${dwCtrl} vs candidate=${dwCand}`);
  }

  return { ok: errors.length === 0, errors };
}
