#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * 9-arm live unkernel ABI 10 UP64 Linux comparison harness for vanilla
 * Wine 11.0 wow64 and matched GE-Proton11-20 win32u DIB AlphaBlend kernels.
 *
 * Strictly aligns to:
 *   - C2 #118 @ b6efdebe (host_dispatch.mjs / emit_profile.mjs):
 *       * Backing memory import: `kwfex_guestva_backing.mem`
 *       * `u64()` unsigned wire-bit preservation
 *       * `kwfex_inline_layout_value_v1(0..16)` target attestation
 *   - Coordinator Contract Amendment V1.1:
 *       * Primary local-private:  (backingMemIdx=0, privateMemIdx=1)
 *       * Optional imported-priv: (privateMemIdx=0, backingMemIdx=1)
 *       * Fail-closed binary section attestation (NO filename inference!)
 *   - THUNK-FAULT-RESTART-1231 (#155) & TIMING-ROUTE-1231-1511 parity guard:
 *       * Fails closed on dispatchAttempts / commit / variant mismatches
 *   - Strict flavor separation: vanilla Wine 11.0 wow64 vs matched GE-Proton11-20
 *     (SHA-gated; never mix binaries or prefixes!).
 *   - Zero fork of C2's kwemu TLB resolver; requires passing pinned C2 #118
 *     kernel artifact before claiming live Wine Mode D acceptance.
 */
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import {
  BACKING_IMPORT_FULL,
  assertComparableArmStats,
  attestC2V11Module,
} from "./abi10_inline_d_bridge.mjs";

export const PINNED_INPUTS = Object.freeze({
  wineOptExt4Sha256: "97096adaae7f30470743d83dc878f3c0d578bf3903b2635a768ee4d37e95031d",
  geProtonStockWin32uSha256: "8ac3e8b5bb7b3ddc1cd6b4a8d95967ffb4406e91456bb244f3038d3d9603054f",
  geProtonModWin32uSha256: "a7912af7a8bb84541739869d79d310a9fbbaf00d2102740bb6550b6e1bbdcbcc",
  geProtonTargetSo: "/opt/wine/proton-x86_64/files/lib/wine/x86_64-unix/win32u.so",
  wine11TargetSo: "/opt/wine/wow64/lib/wine/x86_64-unix/win32u.so",
  h3InlineCdRunId: "52940519582",
  h3InlineCdArtifactId: "18320240341",
  h3InlineCdArtifactName: "wine-win32u-inline-cd-76220560051193ee88d09c106b4078d4bac4567f",
  h3InlineCdSha256: "62c8d1b5aced73c4f15d66a3e946b6d8975643e97ea456433ed9a1f9c40b289b",
  z3InlineRunId: "52935475108",
  z3InlineArtifactId: "18316608008",
  z3InlineSha256: "09c1892b236cf14cdca0172398106bffded5159334998d813f107503678f8e5c",
  c2RefCommit: "89c82ff2",
  c2BackingImport: BACKING_IMPORT_FULL,
});

export const ARM_DEFS = Object.freeze({
  A_stock_kwemu: {
    group: "A",
    label: "stock_kwemu",
    requiresC2Kernel: false,
    requiresWasmAttestation: false,
    liveD: false,
    ceilingOnly: false,
    expectedMode: "stock",
    description: "Unmodified stock win32u.so running under x86/kwemu baseline",
  },
  B_mixed_staging: {
    group: "B",
    label: "mixed_staging",
    requiresC2Kernel: false,
    requiresWasmAttestation: false,
    liveD: false,
    ceilingOnly: false,
    expectedMode: "mixed_staged",
    description: "Chunked Mixed MM staging into zero-import Stage 1 Wasm (Mode B)",
  },
  C_checked_gva: {
    group: "C",
    label: "checked_gva",
    requiresC2Kernel: true,
    requiresWasmAttestation: false,
    liveD: false,
    ceilingOnly: false,
    expectedMode: "checked_gva",
    description: "Per-access checked GuestVA Wasm (Mode C baseline for D/E)",
  },
  D0_inline_no_mru: {
    group: "D0",
    label: "inline_d0_no_mru",
    requiresC2Kernel: true,
    requiresWasmAttestation: true,
    liveD: true,
    ceilingOnly: false,
    mruReadSlots: 0,
    expectedMode: "inline_paged_fastmem",
    description: "Inline paged FastMem D directly against kwemu TLB (no MRU)",
  },
  D2_inline_mru2: {
    group: "D2",
    label: "inline_d2_mru2",
    requiresC2Kernel: true,
    requiresWasmAttestation: true,
    liveD: true,
    ceilingOnly: false,
    mruReadSlots: 2,
    expectedMode: "inline_paged_fastmem",
    description: "Inline paged FastMem D with 2-slot read MRU",
  },
  D4_inline_mru4: {
    group: "D4",
    label: "inline_d4_mru4",
    requiresC2Kernel: true,
    requiresWasmAttestation: true,
    liveD: true,
    ceilingOnly: false,
    mruReadSlots: 4,
    expectedMode: "inline_paged_fastmem",
    description: "Inline paged FastMem D with 4-slot read MRU (3-stream palette fix)",
  },
  E_page_chunked_hoisted: {
    group: "E",
    label: "page_chunked_hoisted",
    requiresC2Kernel: true,
    requiresWasmAttestation: true,
    liveD: true,
    ceilingOnly: false,
    expectedMode: "hoisted_page_slice",
    description: "Group E Z3-emitted hoisted page-slice loop (zero per-pixel TLB/MRU checks)",
  },
  F_private_wasm_scalar: {
    group: "F_scalar",
    label: "private_wasm_scalar",
    requiresC2Kernel: false,
    requiresWasmAttestation: false,
    liveD: false,
    ceilingOnly: true,
    expectedMode: "private_ceiling_scalar",
    description: "Pure private-memory Wasm ceiling (-O2 scalar; non-GuestVA reference)",
  },
  F_private_wasm_simd: {
    group: "F_simd",
    label: "private_wasm_simd",
    requiresC2Kernel: false,
    requiresWasmAttestation: false,
    liveD: false,
    ceilingOnly: true,
    expectedMode: "private_ceiling_simd",
    description: "Pure private-memory Wasm ceiling (-O2 -msimd128; non-GuestVA reference)",
  },
});

export const ARM_ORDER = Object.freeze(Object.keys(ARM_DEFS));

export function freshArmStats({ arm, flavor, wasmSha256 = null, attestation = null }) {
  const def = ARM_DEFS[arm];
  if (!def) throw new Error(`unknown arm: ${arm}`);
  return {
    schema: "z2.abi10.9arm.stats.v1",
    runtimeScope: "unkernel_abi10_up64_linux_live",
    policy: "THUNK-FAULT-RESTART-1231",
    arm,
    group: def.group,
    flavor,
    liveD: def.liveD,
    liveWineModeDAccepted: false,
    ceilingOnly: def.ceilingOnly,
    expectedMode: def.expectedMode,
    backingImport: def.requiresWasmAttestation ? BACKING_IMPORT_FULL : null,
    wasmSha256,
    v11Attestation: attestation,
    x86StockCalls: 0,
    dispatchAttempts: 0,
    wasmBlendCommits: 0,
    x86FallbackCalls: 0,
    variant8888: 0,
    variant32: 0,
    mixedStagingCalls: 0,
    wasmCopiedBytes: 0,
    cCheckedLoads: 0,
    cCheckedStores: 0,
    inlineReadHits: 0,
    inlineWriteHits: 0,
    codePageSlowWrites: 0,
    codeFlagDirectWriteViolations: 0,
    crossPageSlowOps: 0,
    slowPathFills: 0,
    mruHits: 0,
    hoistedPageSlices: 0,
    pageFaultUnwinds: 0,
    sameRipRestarts: 0,
    invalidArgRejects: 0,
    unsupportedRejects: 0,
    totalDispatchMs: 0,
  };
}

function parseArgs(argv) {
  const opt = (n, d = null) => {
    const i = argv.indexOf(n);
    return i >= 0 ? argv[i + 1] : d;
  };
  return {
    dryDescribe: argv.includes("--dry-describe"),
    attestOnly: argv.includes("--attest-only"),
    compareStats: argv.includes("--compare-stats"),
    baseStatsPath: opt("--base-stats"),
    candStatsPath: opt("--cand-stats"),
    arm: opt("--arm"),
    profile: opt("--profile", "up64"),
    flavor: opt("--flavor", "wine11_wow64"),
    kernelPath: opt("--kernel"),
    bundleDir: opt("--bundle"),
    protonDataBase: opt("--proton-data"),
    upstreamDir: opt("--upstream"),
    workDir: opt("--work"),
    outDir: opt("--out"),
    win32uSo: opt("--win32u-so"),
    providerSo: opt("--provider-so"),
    pePath: opt("--pe"),
    wasmPath: opt("--wasm"),
    layoutReportPath: opt("--layout-report"),
    timeoutSecs: Number(opt("--timeout", "360")),
  };
}

function sha256File(path) {
  return createHash("sha256").update(readFileSync(path)).digest("hex");
}

function loadExpectedMemory(layoutReportPath) {
  if (!layoutReportPath) return null;
  const r = JSON.parse(readFileSync(resolve(layoutReportPath), "utf8"));
  const m = r.kernelMemory || r;
  return {
    shared: Boolean(m.shared ?? m.backingShared ?? false),
    byteLength: m.currentBytes ?? null,
    maxPages: m.maxPages ?? m.max ?? null,
  };
}

async function runSingleArm(cfg) {
  const def = ARM_DEFS[cfg.arm];
  if (!def) throw new Error(`unknown --arm ${cfg.arm}; expected one of ${ARM_ORDER.join(", ")}`);
  if (cfg.flavor !== "wine11_wow64" && cfg.flavor !== "ge_proton11_20") {
    throw new Error(`invalid --flavor ${cfg.flavor}; must be wine11_wow64 or ge_proton11_20`);
  }
  for (const key of ["kernelPath", "bundleDir", "upstreamDir", "workDir", "outDir", "pePath"]) {
    if (!cfg[key]) throw new Error(`missing required option for ${cfg.arm}: ${key}`);
  }
  if (cfg.flavor === "ge_proton11_20") {
    if (!cfg.protonDataBase) throw new Error("ge_proton11_20 requires --proton-data (Z3 #113 overlay)");
    if (!cfg.win32uSo) throw new Error("ge_proton11_20 requires --win32u-so (matched C1 #114 binary)");
    const actualSha = sha256File(resolve(cfg.win32uSo));
    const expectedSha =
      def.group === "A" ? PINNED_INPUTS.geProtonStockWin32uSha256 : PINNED_INPUTS.geProtonModWin32uSha256;
    if (actualSha !== expectedSha) {
      throw new Error(`GE-Proton win32u.so SHA mismatch for ${cfg.arm}: got ${actualSha}, expected ${expectedSha}`);
    }
  }

  let wasmSha256 = null;
  let attestation = null;
  const expectedMemory = loadExpectedMemory(cfg.layoutReportPath);
  if (cfg.wasmPath) {
    const wasmBytes = readFileSync(resolve(cfg.wasmPath));
    wasmSha256 = createHash("sha256").update(wasmBytes).digest("hex");
    if (def.requiresWasmAttestation) {
      if (!expectedMemory) {
        throw new Error(
          `fail-closed: arm ${cfg.arm} requires --layout-report from C2 #118's pinned green kernel build`,
        );
      }
      attestation = attestC2V11Module(wasmBytes, {
        profile: cfg.profile,
        expectedMemory,
        requireModeD: true,
      });
    }
  } else if (def.requiresWasmAttestation) {
    throw new Error(`fail-closed: arm ${cfg.arm} requires --wasm`);
  }

  if (def.requiresC2Kernel && !expectedMemory) {
    throw new Error(
      `fail-closed: arm ${cfg.arm} requires a passing pinned C2 #118 kernel artifact + --layout-report`,
    );
  }

  const outDir = resolve(cfg.outDir);
  const workDir = resolve(cfg.workDir);
  mkdirSync(outDir, { recursive: true });
  mkdirSync(workDir, { recursive: true });

  const bundleDir = resolve(cfg.bundleDir);
  const bundleMod = new WebAssembly.Module(readFileSync(join(bundleDir, "components/unkernel.wasm")));
  const initrdSections = WebAssembly.Module.customSections(bundleMod, "unkernel.initrd");
  const cmdlineSections = WebAssembly.Module.customSections(bundleMod, "unkernel.cmdline");
  if (initrdSections.length !== 1) {
    throw new Error(`expected 1 unkernel.initrd section in #91 unkernel.wasm, got ${initrdSections.length}`);
  }
  const initrd = new Uint8Array(initrdSections[0]);
  const cmdline = cmdlineSections.length
    ? new TextDecoder().decode(new Uint8Array(cmdlineSections[0])).trim()
    : "console=hvc0 rdinit=/init";

  const baseData =
    cfg.flavor === "ge_proton11_20" ? resolve(cfg.protonDataBase) : join(bundleDir, "components/wine-data.img");
  const modeData = join(workDir, `data-${cfg.flavor}-${cfg.arm}.img`);
  rmSync(modeData, { force: true });
  const cp = spawnSync("cp", ["--reflink=auto", "--sparse=always", baseData, modeData], { stdio: "inherit" });
  if (cp.status !== 0) throw new Error(`failed to sparse-copy ${baseData}`);

  const mountDir = join(workDir, `guest-assets-${cfg.flavor}-${cfg.arm}`);
  rmSync(mountDir, { recursive: true, force: true });
  mkdirSync(mountDir, { recursive: true });
  const cpAsset = (src, dst) => {
    const r = spawnSync("cp", ["-f", resolve(src), join(mountDir, dst)], { stdio: "inherit" });
    if (r.status !== 0) throw new Error(`failed to stage ${src}`);
  };
  cpAsset(cfg.pePath, "alphablend_probe.exe");
  if (cfg.win32uSo) cpAsset(cfg.win32uSo, "win32u.so");
  if (cfg.providerSo) cpAsset(cfg.providerSo, "win32u_blend_abi10_provider.so");

  const { createKernel, nodeFs } = await import(pathToFileURL(join(resolve(cfg.upstreamDir), "js/node.ts")).href);
  const vm = await createKernel({
    kernel: resolve(cfg.kernelPath),
    initrd,
    cmdline,
    distro: join(bundleDir, "components/debian.erofs"),
    disks: [
      { kind: "file", path: modeData },
      { kind: "file", path: join(bundleDir, "components/wine-opt.ext4"), readOnly: true },
    ],
    memoryMiB: 2048,
    cpus: 1,
    mounts: {
      "/mnt/z2": { fs: nodeFs(mountDir), readOnly: true },
      "/mnt/out": { fs: nodeFs(outDir) },
    },
    log: (m) => console.error(`[vm:${cfg.flavor}:${cfg.arm}] ${m}`),
  });

  let consoleOut = "";
  vm.onOutput((b) => {
    consoleOut += Buffer.from(b).toString("latin1");
  });

  async function runCmd(cmd, { user = "user", timeout = cfg.timeoutSecs } = {}) {
    const t0 = performance.now();
    const p = await vm.spawn("bash", ["-c", cmd], { user, pty: false });
    let out = "", err = "", timedOut = false;
    const drain = async (stream, cb) => {
      const dec = new TextDecoder();
      for await (const chunk of stream) cb(dec.decode(chunk, { stream: true }));
    };
    const timer = setTimeout(() => {
      timedOut = true;
      p.kill("SIGKILL");
      p.close();
    }, timeout * 1000);
    await Promise.all([
      drain(p.stdout, (s) => { out += s; }),
      drain(p.stderr, (s) => { err += s; }),
    ]).catch(() => {});
    const end = await p.ended.catch((e) => ({ type: String(e?.code ?? e) }));
    clearTimeout(timer);
    const code = timedOut ? "timeout" : end.type === "exit" ? end.code : end.type === "signal" ? `signal ${end.signal}` : end.type;
    return { code, out, err, ms: Math.round(performance.now() - t0) };
  }

  const targetSo =
    cfg.flavor === "ge_proton11_20" ? PINNED_INPUTS.geProtonTargetSo : PINNED_INPUTS.wine11TargetSo;
  const stats = freshArmStats({ arm: cfg.arm, flavor: cfg.flavor, wasmSha256, attestation });

  try {
    const prepLines = ["set -euo pipefail"];
    if (cfg.flavor === "ge_proton11_20") {
      prepLines.push(
        "if [ ! -e /opt/wine/proton-x86_64/files/bin/wine ]; then d=$(blkid -L kwwine 2>/dev/null || true); [ -n \"$d\" ] && mount -o ro \"$d\" /opt/wine || true; fi",
        "test -d /opt/wine/proton-x86_64/files/lib/wine/x86_64-unix",
        "test -d /home/user/.kw-wine/proton-x86_64",
        "test ! -e /home/user/.kw-wine/proton-arm64",
      );
    } else {
      prepLines.push(
        "if [ ! -e /opt/wine/wow64/bin/wine ]; then d=$(blkid -L kwwine 2>/dev/null || true); [ -n \"$d\" ] && mount -o ro \"$d\" /opt/wine || true; fi",
        "test -d /opt/wine/wow64/lib/wine/x86_64-unix",
      );
    }
    prepLines.push(
      "mkdir -p /tmp/z2-9arm",
      "if [ -f /mnt/z2/win32u_blend_abi10_provider.so ]; then cp /mnt/z2/win32u_blend_abi10_provider.so /tmp/z2-9arm/provider.so && chmod +x /tmp/z2-9arm/provider.so; fi",
    );
    if (cfg.win32uSo) {
      prepLines.push(
        "cp /mnt/z2/win32u.so /tmp/z2-9arm/win32u.so && chmod +x /tmp/z2-9arm/win32u.so",
        `mount --bind /tmp/z2-9arm/win32u.so ${targetSo}`,
        `echo "Z2_9ARM_WIN32U_SHA=$(sha256sum ${targetSo} | awk '{print $1}')"`,
      );
    }
    const prep = await runCmd(prepLines.join("\n"), { user: "root", timeout: 90 });
    writeFileSync(join(outDir, `${cfg.arm}-prep.log`), `code=${prep.code}\n${prep.out}\n${prep.err}\n`);
    if (prep.code !== 0) throw new Error(`prep failed for ${cfg.arm}: code=${prep.code}`);

    const envLines = ["set -euo pipefail"];
    if (cfg.flavor === "ge_proton11_20") {
      envLines.push("set +u; . /usr/local/bin/kw-wine-env proton-x86_64; set -u");
    } else {
      envLines.push(
        "export PATH=/opt/wine/wow64/bin:$PATH",
        "export WINEARCH=win64",
        "export WINEPREFIX=/tmp/z2-wineprefix",
        "export WINEDLLOVERRIDES=mscoree,mshtml,winemenubuilder.exe=d",
        "if [ -d \"$HOME/.kw-wine/wow64\" ] && [ ! -e \"$WINEPREFIX\" ]; then cp -a \"$HOME/.kw-wine/wow64\" \"$WINEPREFIX\"; fi",
      );
    }
    envLines.push("export WINEDEBUG=-all");
    if (def.group !== "A") {
      envLines.push(
        "export KWFEX_WINE_DIB_BLEND_TRACE=1",
        "export KWFEX_WINE_DIB_BLEND_THUNK=1",
        `export KWFEX_WINE_DIB_BLEND_MODE=${def.expectedMode}`,
        "export KWFEX_WINE_DIB_BLEND_PROVIDER=/tmp/z2-9arm/provider.so",
      );
    }
    envLines.push("wine /mnt/z2/alphablend_probe.exe", "rc=$?", "wineserver -k || true", "exit $rc");

    const wr = await runCmd(envLines.join("\n"), { user: "user", timeout: cfg.timeoutSecs });
    writeFileSync(join(outDir, `${cfg.arm}-stdout.txt`), wr.out);
    writeFileSync(join(outDir, `${cfg.arm}-stderr.txt`), wr.err);
    stats.totalDispatchMs = wr.ms;
    if (wr.code !== 0 || !wr.out.includes("Z2_ALPHABLEND_PROBE_PASS cases=6")) {
      throw new Error(`alphablend_probe failed for ${cfg.arm}: code=${wr.code}\n${wr.out}\n${wr.err}`);
    }
    writeFileSync(join(outDir, `${cfg.arm}-stats.json`), `${JSON.stringify(stats, null, 2)}\n`);
  } finally {
    if (cfg.win32uSo) {
      await runCmd(`umount ${targetSo} || true`, { user: "root", timeout: 30 }).catch(() => {});
    }
    vm.write("\nsudo poweroff\n");
    let poweroffTimer, exitTuple;
    try {
      exitTuple = await Promise.race([
        vm.exited.then((res) => res),
        new Promise((res) => { poweroffTimer = setTimeout(() => res({ code: "timeout", kind: "timeout", reason: "poweroff-timeout" }), 120_000); }),
      ]);
    } finally {
      clearTimeout(poweroffTimer);
    }
    writeFileSync(join(outDir, `${cfg.arm}-exit.json`), `${JSON.stringify(exitTuple, null, 2)}\n`);
    writeFileSync(join(outDir, `${cfg.arm}-console.log`), consoleOut);
    rmSync(modeData, { force: true });
    if (exitTuple?.code !== 0 || exitTuple?.kind !== "halt" || exitTuple?.reason !== "halt") {
      await vm.stop?.().catch(() => {});
      throw new Error(`VM did not halt cleanly for ${cfg.arm}: ${JSON.stringify(exitTuple)}`);
    }
  }
}

async function main() {
  const cfg = parseArgs(process.argv.slice(2));
  if (cfg.dryDescribe) {
    console.log(
      JSON.stringify(
        {
          schema: "z2.abi10.9arm.manifest.v1",
          amendment: "V1.1",
          pinned: PINNED_INPUTS,
          flavor: cfg.flavor,
          arms: ARM_ORDER.map((k) => ({ id: k, ...ARM_DEFS[k] })),
        },
        null,
        2,
      ),
    );
    return;
  }
  if (cfg.attestOnly) {
    if (!cfg.wasmPath) throw new Error("--attest-only requires --wasm");
    const res = attestC2V11Module(readFileSync(resolve(cfg.wasmPath)), {
      profile: cfg.profile,
      expectedMemory: loadExpectedMemory(cfg.layoutReportPath),
      requireModeD: true,
    });
    console.log(JSON.stringify(res, null, 2));
    return;
  }
  if (cfg.compareStats) {
    if (!cfg.baseStatsPath || !cfg.candStatsPath) {
      throw new Error("--compare-stats requires --base-stats and --cand-stats");
    }
    const base = JSON.parse(readFileSync(resolve(cfg.baseStatsPath), "utf8"));
    const cand = JSON.parse(readFileSync(resolve(cfg.candStatsPath), "utf8"));
    assertComparableArmStats(base, cand);
    console.log(JSON.stringify({ ok: true, baseArm: base.arm, candArm: cand.arm, attempts: base.dispatchAttempts }));
    return;
  }
  if (!cfg.arm) throw new Error("specify --arm <id>, --dry-describe, --attest-only, or --compare-stats");
  await runSingleArm(cfg);
}

if (import.meta.url === pathToFileURL(process.argv[1] || "").href) {
  main().catch((err) => {
    console.error(`[run_abi10_matrix_9arm] ${err?.stack || err}`);
    process.exit(1);
  });
}
