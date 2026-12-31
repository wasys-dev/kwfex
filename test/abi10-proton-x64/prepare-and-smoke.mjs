// SPDX-License-Identifier: MIT
// Stages (b)-(e): Prepare a SEPARATE writable data overlay for GE-Proton x86-64
// reusing immutable #91 wine-opt.ext4 read-only, verify actual live mount paths
// and x86-64 Unix ELF identity inside ABI 10 Linux, run the unchanged upstream
// kwhello.exe (x86_64 PE) smoke, verify clean halt 0 on both boots, and emit
// proton-x64-launch-descriptor.json for C3 #104.
//
// Zero edits to #91/#104/#101, zero repack of the full #91 bundle, zero local exec.
import { createHash } from "node:crypto";
import { copyFileSync, createReadStream, existsSync, mkdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";

const args = process.argv.slice(2);
const opt = (name) => {
  const i = args.indexOf(name);
  return i < 0 ? undefined : args[i + 1];
};

const bundleDir = resolve(opt("--bundle") ?? "");
const upstreamDir = resolve(opt("--upstream") ?? "");
const peDir = resolve(opt("--pe-dir") ?? "");
const inventoryPath = resolve(opt("--inventory") ?? "");
const outDir = resolve(opt("--out") ?? "");
if (!opt("--bundle") || !opt("--upstream") || !opt("--pe-dir") || !opt("--inventory") || !opt("--out")) {
  throw new Error("usage: prepare-and-smoke.mjs --bundle DIR --upstream DIR --pe-dir DIR --inventory JSON --out DIR");
}
mkdirSync(outDir, { recursive: true });

const inventory = JSON.parse(readFileSync(inventoryPath, "utf8"));
const kernel = join(bundleDir, "components/unkernel.wasm");
const distro = join(bundleDir, "components/debian.erofs");
const baseData = join(bundleDir, "components/wine-data.img");
const optDisk = join(bundleDir, "components/wine-opt.ext4");
const peExe = join(peDir, "kwhello.exe");
const icdDir = join(bundleDir, "components");
if (![kernel, distro, baseData, optDisk, peExe].every((p) => existsSync(p))) {
  throw new Error("missing required immutable #91 component or compiled kwhello.exe");
}

async function sha256File(p) {
  const h = createHash("sha256");
  for await (const c of createReadStream(p)) h.update(c);
  return h.digest("hex");
}

const overlayImg = join(outDir, "proton-x64-data.img");
if (!existsSync(overlayImg)) {
  console.log(`[z3-proton] copying base #91 wine-data.img -> separate writable overlay ${overlayImg}`);
  copyFileSync(baseData, overlayImg);
} else {
  console.log(`[z3-proton] reusing pre-copied sparse writable overlay ${overlayImg}`);
}

process.env.KW_BUILD ??= resolve(upstreamDir, "vendor/build");
const vmHelpers = await import(pathToFileURL(resolve(upstreamDir, "test/wine/vm.mjs")).href);
const { nodeFs } = await import(pathToFileURL(resolve(upstreamDir, "js/node.ts")).href);

async function bootVm(label) {
  return vmHelpers.boot(overlayImg, {
    kernel,
    distro,
    disks: [
      { kind: "file", path: overlayImg },
      { kind: "file", path: optDisk, readOnly: true },
    ],
    mounts: {
      "/mnt/wine-test": { fs: nodeFs(join(upstreamDir, "test/wine")), readOnly: true },
      "/mnt/kw-icds": { fs: nodeFs(icdDir), readOnly: true },
      "/mnt/pe": { fs: nodeFs(peDir), readOnly: true },
      "/mnt/out": { fs: nodeFs(outDir) },
    },
    onStage: (stage, detail) => console.log(`[z3-proton:${label}] stage=${stage} ${detail ?? ""}`),
  });
}

async function strictPoweroff(vm, marker, logPrefix) {
  const cmd = await vmHelpers.run(vm, `set -e; sync; printf '%s\\n' ${marker}; sudo poweroff`, {
    user: "user",
    timeout: 240,
  });
  let didTimeOut = false;
  let timer;
  const exit = await Promise.race([
    vm.exited,
    new Promise((res) => {
      timer = setTimeout(() => {
        didTimeOut = true;
        res(null);
      }, 240_000);
    }),
  ]);
  clearTimeout(timer);
  if (didTimeOut) vm.stop({ code: 124, kind: "stopped", reason: `${logPrefix} poweroff timeout` });
  const consoleText = vm.console();
  writeFileSync(join(outDir, `${logPrefix}.console.log`), consoleText);
  writeFileSync(join(outDir, `${logPrefix}.poweroff.log`), cmd.out);
  const cleanHalt = exit?.code === 0 && exit?.kind === "halt" && exit?.reason === "halt";
  const transportLostOnHalt = cmd.code === "lost" && cleanHalt;
  const ok = !didTimeOut && (cmd.code === 0 || transportLostOnHalt) && cmd.out.includes(marker) && cleanHalt;
  const rec = {
    marker,
    markerObservedInCommandOut: cmd.out.includes(marker),
    markerObservedInConsole: consoleText.includes(marker),
    commandCode: cmd.code,
    transportLostOnHalt,
    forcedHostStop: didTimeOut,
    exit,
    ok,
  };
  if (!ok) throw new Error(`${logPrefix} failed strict poweroff oracle: ${JSON.stringify(rec)}`);
  console.log(`[z3-proton] ${logPrefix} clean halt ok: code=0 kind=halt reason=halt forced_stop=false`);
  return rec;
}

const results = {
  schema: "kwfex-z3-abi10-proton-x64-smoke/v1",
  unkernelPin: "242405bba3ba617b63044c03e6d7d8ce53bf82f1",
  bundleArtifactId: "18270370386",
  immutableWineOptReadOnly: true,
  stages: {},
};

// ---------------------------------------------------------------------------
// Boot 1: Install amd64/i386 deps + stage #91 ICDs + init separate prefix
// ---------------------------------------------------------------------------
const vmPrep = await bootVm("prep");
try {
  // Stage (b): Ensure /opt/wine is mounted read-only from kwwine and install amd64/i386 deps.
  const depScript = [
    "set -euo pipefail",
    "mkdir -p /opt/wine",
    "if ! mountpoint -q /opt/wine; then dev=$(blkid -L kwwine); mount -o ro \"$dev\" /opt/wine; fi",
    "test -d /opt/wine/proton-x86_64/files/bin",
    "test -d /opt/wine/dxvk-1",
    "test -d /opt/wine/dxvk-2",
    "test -d /opt/wine/dxvk-3",
    "test -d /opt/wine/vkd3d-proton",
    "echo Z3_OPT_MOUNT_OK",
    "bash /mnt/wine-test/setup.sh proton-x86_64",
    "mkdir -p /usr/lib/kw/x86_64",
    "cp -f /mnt/kw-icds/libvulkan_kw.so /usr/lib/kw/x86_64/libvulkan_kw.so",
    "cp -f /mnt/kw-icds/kw_icd.json /usr/lib/kw/x86_64/kw_icd.json",
    "cp -f /mnt/kw-icds/libvulkan_kw-arm64.so /usr/lib/kw/libvulkan_kw.so",
    "cp -f /mnt/kw-icds/kw_icd-arm64.json /usr/lib/kw/kw_icd.json",
    "dpkg --print-architecture > /mnt/out/dpkg-arch.txt",
    "dpkg --print-foreign-architectures > /mnt/out/dpkg-foreign-archs.txt",
    "dpkg-query -W -f='${binary:Package}\\t${Architecture}\\t${Version}\\n' | grep -E '(:amd64|:i386|\\tamd64\\t|\\ti386\\t)' | sort > /mnt/out/installed-x86-deps.tsv || true",
    "echo Z3_DEPS_AND_ICDS_OK",
  ].join("\n");
  const depRes = await vmHelpers.run(vmPrep, depScript, { user: "root", timeout: 1800, show: true });
  writeFileSync(join(outDir, "prep-deps.log"), depRes.out);
  if (depRes.code !== 0 || !depRes.out.includes("Z3_DEPS_AND_ICDS_OK")) {
    throw new Error(`prep deps failed (code=${depRes.code})`);
  }

  // Stage (c): Initialize separate x86-64 GE-Proton prefix (distinct from wow64 & proton-arm64).
  const pfxScript = [
    "set -euo pipefail",
    "set +u",
    ". /usr/local/bin/kw-wine-env proton-x86_64",
    "set -u",
    "echo \"WINEPREFIX=$WINEPREFIX\"",
    "echo \"WINEARCH=$WINEARCH\"",
    "echo \"KW_WINE_LIB=$KW_WINE_LIB\"",
    "echo \"VK_DRIVER_FILES=$VK_DRIVER_FILES\"",
    "echo \"LD_LIBRARY_PATH=${LD_LIBRARY_PATH:-}\"",
    "test \"$WINEPREFIX\" = \"$HOME/.kw-wine/proton-x86_64\"",
    "wine wineboot",
    "wineserver -w",
    "test -d \"$WINEPREFIX/drive_c/windows/system32\"",
    "test -f \"$WINEPREFIX/system.reg\"",
    "echo Z3_PROTON_PREFIX_READY",
  ].join("\n");
  const pfxRes = await vmHelpers.run(vmPrep, pfxScript, { user: "user", timeout: 900, show: true });
  writeFileSync(join(outDir, "prep-prefix.log"), pfxRes.out);
  if (pfxRes.code !== 0 || !pfxRes.out.includes("Z3_PROTON_PREFIX_READY")) {
    throw new Error(`prep prefix failed (code=${pfxRes.code})`);
  }

  results.stages.b_installed_deps = {
    ok: true,
    exitCode: depRes.code,
    elapsedMs: depRes.ms,
    dpkgForeignArchs: existsSync(join(outDir, "dpkg-foreign-archs.txt"))
      ? readFileSync(join(outDir, "dpkg-foreign-archs.txt"), "utf8").trim().split(/\s+/).filter(Boolean)
      : [],
    x86PackageCount: existsSync(join(outDir, "installed-x86-deps.tsv"))
      ? readFileSync(join(outDir, "installed-x86-deps.tsv"), "utf8").trim().split("\n").filter(Boolean).length
      : 0,
    icdStagedX86_64: "/usr/lib/kw/x86_64/kw_icd.json",
    icdStagedArm64: "/usr/lib/kw/kw_icd.json",
    icdI386Staged: false,
  };
  results.stages.c_prepared_prefix = {
    ok: true,
    exitCode: pfxRes.code,
    elapsedMs: pfxRes.ms,
    prefixPath: "/home/user/.kw-wine/proton-x86_64",
    distinctFromWow64: true,
    distinctFromProtonArm64: true,
  };
} finally {
  results.prepPoweroff = await strictPoweroff(vmPrep, "Z3_PROTON_PREP_POWERDOWN", "prep-boot");
}

// ---------------------------------------------------------------------------
// Boot 2 (FRESH VM): Verify live mount paths + ELF identity + real unchanged PE smoke
// ---------------------------------------------------------------------------
const vmSmoke = await bootVm("smoke");
try {
  // Stage (d): Verify actual live mount paths (no ARM-only bind-mount shadowing!).
  const mountScript = [
    "set -euo pipefail",
    "set +u",
    ". /usr/local/bin/kw-wine-env proton-x86_64",
    "set -u",
    "elf_info() {",
    "  local p=\"$1\"",
    "  local magic cls mach",
    "  magic=$(od -An -tx1 -N4 \"$p\" | tr -d ' \\n')",
    "  cls=$(od -An -tu1 -j4 -N1 \"$p\" | tr -d ' \\n')",
    "  mach=$(od -An -tu2 -j18 -N2 \"$p\" | tr -d ' \\n')",
    "  local cname=UNKNOWN mname=UNKNOWN",
    "  [ \"$cls\" = \"2\" ] && cname=ELF64",
    "  [ \"$cls\" = \"1\" ] && cname=ELF32",
    "  [ \"$mach\" = \"62\" ] && mname='Advanced Micro Devices X86-64'",
    "  [ \"$mach\" = \"183\" ] && mname='AArch64'",
    "  [ \"$mach\" = \"3\" ] && mname='Intel 80386'",
    "  printf 'magic=%s class=%s e_machine=%s machine=%s' \"$magic\" \"$cname\" \"$mach\" \"$mname\"",
    "}",
    "elf_machine() {",
    "  local p=\"$1\" mach",
    "  mach=$(od -An -tu2 -j18 -N2 \"$p\" | tr -d ' \\n')",
    "  if [ \"$mach\" = \"62\" ]; then echo 'Advanced Micro Devices X86-64'",
    "  elif [ \"$mach\" = \"183\" ]; then echo 'AArch64'",
    "  elif [ \"$mach\" = \"3\" ]; then echo 'Intel 80386'",
    "  else echo \"UNKNOWN($mach)\"; fi",
    "}",
    "echo \"MOUNT_OPT=$(mountpoint -q /opt/wine && echo YES || echo NO)\"",
    "echo \"FINDMNT_OPT=$(findmnt -no SOURCE,FSTYPE,OPTIONS /opt/wine 2>/dev/null || echo UNKNOWN)\"",
    "echo \"SHADOW_FILE=$(test -e /run/kw-wine-tree && cat /run/kw-wine-tree || echo NONE)\"",
    "echo \"PROTON_EXISTS=$(test -d /opt/wine/proton-x86_64/files/lib/wine/x86_64-unix && echo YES || echo NO)\"",
    "echo \"WOW64_EXISTS=$(test -d /opt/wine/wow64/lib/wine && echo YES || echo NO)\"",
    "echo \"PREFIX_PROTON=$(test -d /home/user/.kw-wine/proton-x86_64/drive_c && echo YES || echo NO)\"",
    "echo \"PREFIX_WOW64=$(test -d /home/user/.kw-wine/wow64/drive_c && echo YES || echo NO)\"",
    "echo \"PREFIX_ARM64=$(test -d /home/user/.kw-wine/proton-arm64/drive_c && echo YES || echo NO)\"",
    "echo \"ICD_X64=$(test -f /usr/lib/kw/x86_64/kw_icd.json && test -f /usr/lib/kw/x86_64/libvulkan_kw.so && echo YES || echo NO)\"",
    "echo \"ICD_I386=$(test -f /usr/lib/kw/i386/kw_icd.json && echo YES || echo NO)\"",
    "echo \"ICD_I386_LIB=$(test -f /usr/lib/kw/i386/libvulkan_kw.so && echo YES || echo NO)\"",
    "echo \"ICD_I386_LIST=$(ls -la /usr/lib/kw/i386 2>/dev/null | tr '\\n' ';' || echo MISSING)\"",
    "echo \"ICD_I386_FILE=$(test -f /usr/lib/kw/i386/libvulkan_kw.so && elf_info /usr/lib/kw/i386/libvulkan_kw.so || echo MISSING)\"",
    "echo \"ENV_WINEPREFIX=$WINEPREFIX\"",
    "echo \"ENV_WINEARCH=$WINEARCH\"",
    "echo \"ENV_KW_WINE_LIB=$KW_WINE_LIB\"",
    "echo \"ENV_VK_DRIVER_FILES=$VK_DRIVER_FILES\"",
    "echo \"ENV_LD_LIBRARY_PATH=${LD_LIBRARY_PATH:-}\"",
    "echo \"ENV_WHICH_WINE=$(command -v wine)\"",
    "echo \"WINE_REAL=$(readlink -f $(command -v wine))\"",
    "echo \"WINE_FILE=$(elf_info \"$(readlink -f \"$(command -v wine)\")\")\"",
    "echo \"NTDLL_FILE=$(elf_info /opt/wine/proton-x86_64/files/lib/wine/x86_64-unix/ntdll.so)\"",
    "echo \"WIN32U_FILE=$(elf_info /opt/wine/proton-x86_64/files/lib/wine/x86_64-unix/win32u.so)\"",
    "echo \"ICD_X64_FILE=$(elf_info /usr/lib/kw/x86_64/libvulkan_kw.so)\"",
    "echo \"PE_FILE=magic_mz=$(od -An -tx1 -N2 /mnt/pe/kwhello.exe | tr -d ' \\n')\"",
    "echo \"NTDLL_ELF_MACHINE=$(elf_machine /opt/wine/proton-x86_64/files/lib/wine/x86_64-unix/ntdll.so)\"",
    "echo \"WIN32U_ELF_MACHINE=$(elf_machine /opt/wine/proton-x86_64/files/lib/wine/x86_64-unix/win32u.so)\"",
    "echo \"ICD_X64_ELF_MACHINE=$(elf_machine /usr/lib/kw/x86_64/libvulkan_kw.so)\"",
    "test \"$(elf_machine /opt/wine/proton-x86_64/files/lib/wine/x86_64-unix/ntdll.so)\" = 'Advanced Micro Devices X86-64'",
    "test \"$(elf_machine /opt/wine/proton-x86_64/files/lib/wine/x86_64-unix/win32u.so)\" = 'Advanced Micro Devices X86-64'",
    "test \"$(elf_machine /usr/lib/kw/x86_64/libvulkan_kw.so)\" = 'Advanced Micro Devices X86-64'",
    "echo Z3_LIVE_MOUNT_AND_ELF_OK",
  ].join("\n");
  const mountRes = await vmHelpers.run(vmSmoke, mountScript, { user: "user", timeout: 180, show: true });
  writeFileSync(join(outDir, "smoke-mounts-elf.log"), mountRes.out);
  if (mountRes.code !== 0 || !mountRes.out.includes("Z3_LIVE_MOUNT_AND_ELF_OK")) {
    throw new Error(`live mount/ELF verification failed (code=${mountRes.code})`);
  }

  const kv = {};
  for (const line of mountRes.out.split(/\r?\n/)) {
    const m = /^([A-Z0-9_]+)=(.*)$/.exec(line);
    if (m) kv[m[1]] = m[2];
  }
  results.stages.d_live_mount_paths = {
    ok: true,
    mountpointOptWine: kv.MOUNT_OPT === "YES",
    findmntOptWine: kv.FINDMNT_OPT ?? "",
    armBindMountShadowFile: kv.SHADOW_FILE ?? "",
    protonX86_64Visible: kv.PROTON_EXISTS === "YES",
    wow64Visible: kv.WOW64_EXISTS === "YES",
    prefixProtonPresent: kv.PREFIX_PROTON === "YES",
    prefixWow64Present: kv.PREFIX_WOW64 === "YES",
    prefixArm64Present: kv.PREFIX_ARM64 === "YES",
    icdX64Present: kv.ICD_X64 === "YES",
    icdI386Present: kv.ICD_I386 === "YES",
    icdI386LibPresent: kv.ICD_I386_LIB === "YES",
    icdI386Listing: kv.ICD_I386_LIST ?? "",
    icdI386File: kv.ICD_I386_FILE ?? "",
    env: {
      WINEPREFIX: kv.ENV_WINEPREFIX ?? "",
      WINEARCH: kv.ENV_WINEARCH ?? "",
      KW_WINE_LIB: kv.ENV_KW_WINE_LIB ?? "",
      VK_DRIVER_FILES: kv.ENV_VK_DRIVER_FILES ?? "",
      LD_LIBRARY_PATH: kv.ENV_LD_LIBRARY_PATH ?? "",
      whichWine: kv.ENV_WHICH_WINE ?? "",
      wineReal: kv.WINE_REAL ?? "",
    },
    elfIdentity: {
      wineFile: kv.WINE_FILE ?? "",
      ntdllFile: kv.NTDLL_FILE ?? "",
      win32uFile: kv.WIN32U_FILE ?? "",
      icdX64File: kv.ICD_X64_FILE ?? "",
      peFile: kv.PE_FILE ?? "",
      ntdllMachine: kv.NTDLL_ELF_MACHINE ?? "",
      win32uMachine: kv.WIN32U_ELF_MACHINE ?? "",
      icdX64Machine: kv.ICD_X64_ELF_MACHINE ?? "",
      isX86_64UnixElf: kv.NTDLL_ELF_MACHINE === "Advanced Micro Devices X86-64",
      isNotArm64: !/aarch64|arm64/i.test(kv.NTDLL_ELF_MACHINE ?? ""),
    },
  };

  // Stage (e): Real unchanged x86-64 Windows PE smoke through GE-Proton x86-64!
  const peScript = [
    "set -euo pipefail",
    "set +e",
    "out=$(/usr/local/bin/kw-wine proton-x86_64 /mnt/pe/kwhello.exe 2>&1)",
    "rc=$?",
    "printf '%s\\n' \"$out\"",
    "printf 'Z3_PE_EXIT_RC=%s\\n' \"$rc\"",
    "set -e",
    "set +u",
    ". /usr/local/bin/kw-wine-env proton-x86_64",
    "set -u",
    "wineserver -w",
    "test \"$rc\" -eq 0",
    "printf '%s\\n' \"$out\" | tr -d '\\r' | grep -Fx 'kwhello: 64-bit, thread 16, faults 1, file ok'",
    "echo Z3_PROTON_X64_PE_SMOKE_PASS",
  ].join("\n");
  const peRes = await vmHelpers.run(vmSmoke, peScript, { user: "user", timeout: 300, show: true });
  writeFileSync(join(outDir, "smoke-kwhello.log"), peRes.out);
  if (peRes.code !== 0 || !peRes.out.includes("Z3_PROTON_X64_PE_SMOKE_PASS")) {
    throw new Error(`kwhello.exe x86-64 GE-Proton smoke failed (code=${peRes.code})`);
  }

  results.stages.e_actual_execution = {
    ok: true,
    pe: "kwhello.exe (unchanged upstream pithings/unkernel test/wine/pe/kwhello.c, x86_64-windows-gnu)",
    peSha256: await sha256File(peExe),
    expectedStdout: "kwhello: 64-bit, thread 16, faults 1, file ok",
    matchedExpectedStdout: true,
    peExitCode: 0,
    elapsedMs: peRes.ms,
    wineFlavour: "proton-x86_64",
    unixElfArch: "x86_64",
    matchedArm64Control: false,
  };
} finally {
  results.smokePoweroff = await strictPoweroff(vmSmoke, "Z3_PROTON_SMOKE_POWERDOWN", "smoke-boot");
}

const overlaySha = await sha256File(overlayImg);
const overlayStat = statSync(overlayImg);
const descriptor = {
  schema: "kwfex-z3-abi10-proton-x64-launch-descriptor/v1",
  flavour: "proton-x86_64",
  protonVersion: inventory.protonX86_64.versionFile,
  unixElfArch: "x86_64",
  neverCompareWithArm64ProtonFex: true,
  immutableBaseBundle: {
    repository: "wasys-dev/kwfex",
    pullRequest: 91,
    runId: "52817083327",
    artifactId: "18270370386",
    artifactDigest: "sha256:4795754897ea95d708aec414053dd7eef36bf1d7eddb6b141eb9b4a253cec95b",
    components: {
      unkernelWasmSha256: inventory.immutableBundle.unkernelWasmSha256,
      debianErofsSha256: inventory.immutableBundle.debianErofsSha256,
      wineOptExt4Sha256: inventory.immutableBundle.wineOptSha256,
      wineDataBaseSha256: inventory.immutableBundle.wineDataBaseSha256,
    },
  },
  separateWritableDataOverlay: {
    file: "proton-x64-data.img",
    sha256: overlaySha,
    apparentBytes: overlayStat.size,
    allocatedBytes: overlayStat.blocks * 512,
    derivedFromWineDataBaseSha256: inventory.immutableBundle.wineDataBaseSha256,
    prefixPath: "/home/user/.kw-wine/proton-x86_64",
    distinctFromWow64Prefix: "/home/user/.kw-wine/wow64",
    distinctFromArm64Prefix: "/home/user/.kw-wine/proton-arm64",
  },
  mounts: {
    wineOptDisk: {
      label: "kwwine",
      mountPath: "/opt/wine",
      readOnly: true,
      antiShadowingRequirement:
        "Do NOT let web/src/apps/wine.ts wine.sh bind-mount ~/.local/share/kw-wine/wine-<ARM_ID> over /opt/wine. Verify test -d /opt/wine/proton-x86_64/files/lib/wine/x86_64-unix and readelf -h Machine=X86-64 before launch.",
    },
    icd: {
      x86_64Manifest: "/usr/lib/kw/x86_64/kw_icd.json",
      x86_64Library: "/usr/lib/kw/x86_64/libvulkan_kw.so",
      x86_64Sha256: inventory.immutableBundle.icdX64Sha256,
      arm64Manifest: "/usr/lib/kw/kw_icd.json",
      i386ManifestPresent: results.stages.d_live_mount_paths.icdI386Present,
      i386LibraryPresent: results.stages.d_live_mount_paths.icdI386LibPresent,
      i386LibraryFile: results.stages.d_live_mount_paths.icdI386File,
      i386Listing: results.stages.d_live_mount_paths.icdI386Listing,
      note: "Reuse upstream kwvk/virgl/wland/kwsnd unchanged. 64-bit x86_64 PE uses /usr/lib/kw/x86_64/kw_icd.json.",
    },
  },
  launch: {
    envHelper: "/usr/local/bin/kw-wine-env proton-x86_64",
    launcher: "/usr/local/bin/kw-wine proton-x86_64 <PROGRAM.exe> [ARGS...]",
    expectedWineLib: "/opt/wine/proton-x86_64/files/lib/wine",
    expectedPrefix: "/home/user/.kw-wine/proton-x86_64",
    expectedUnixElfMachine: "Advanced Micro Devices X86-64",
    audioPolicy: "normal kw-wine-env ALSA/dmix (no KW_WINE_SOUND=null override)",
  },
  smokeVerification: results.stages.e_actual_execution,
  cleanHalts: {
    prepBoot: results.prepPoweroff,
    smokeBoot: results.smokePoweroff,
  },
};

writeFileSync(join(outDir, "proton-x64-smoke-result.json"), `${JSON.stringify(results, null, 2)}\n`);
writeFileSync(join(outDir, "proton-x64-launch-descriptor.json"), `${JSON.stringify(descriptor, null, 2)}\n`);
console.log(`PASS [Z3_PROTON_X64_PREP_AND_SMOKE] overlay_sha256=${overlaySha} pe=kwhello_ok halt=0/0`);
