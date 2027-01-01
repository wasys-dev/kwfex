#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Staged (not yet pushed) live unkernel ABI 10 UP64 Linux runner for
 * MATCHED GE-Proton11-20 (strictly separate from vanilla Wine 11.0 wow64!).
 *
 * Reuses ONLY verified pinned artifacts (ZERO rebuilds, ZERO mixing!):
 *   - #91 (18270370386): immutable wine-opt.ext4 (readOnly: true), debian.erofs,
 *     unkernel.wasm (extracts initrd + cmdline custom sections).
 *   - Z3 #113 (18294957493): separate writable proton-x64-data.img overlay
 *     (amd64/i386 deps + initialized /home/user/.kw-wine/proton-x86_64 prefix).
 *   - C1 #114 (18296263967): matched GE-Proton11-20 win32u.so pair built from
 *     ValveSoftware/wine @ 1d4d61c6 + protonprep-valve-staging.sh:
 *       * stock:    sha256:8ac3e8b5bb7b3ddc1cd6b4a8d95967ffb4406e91456bb244f3038d3d9603054f
 *       * modified: sha256:a7912af7a8bb84541739869d79d310a9fbbaf00d2102740bb6550b6e1bbdcbcc
 *   - H3 #111: matching GE-Proton11-20 Wasm component (18297451807 / upcoming C/D).
 *
 * Supports matched modes:
 *   - proton_stock: matched CI-built GE-Proton11-20 stock win32u.so + #86 stock kernel64.wasm
 *   - proton_mixed: matched CI-built GE-Proton11-20 Z2-modified win32u.so + ABI 10 op=4 kernel64.wasm
 */
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";

const EXPECTED_GE_STOCK_SHA = "8ac3e8b5bb7b3ddc1cd6b4a8d95967ffb4406e91456bb244f3038d3d9603054f";
const EXPECTED_GE_MOD_SHA = "a7912af7a8bb84541739869d79d310a9fbbaf00d2102740bb6550b6e1bbdcbcc";
const EXPECTED_OPT_SHA = "97096adaae7f30470743d83dc878f3c0d578bf3903b2635a768ee4d37e95031d";

const args = process.argv.slice(2);
const opt = (n, d) => {
  const i = args.indexOf(n);
  return i >= 0 ? args[i + 1] : d;
};

const mode = opt("--mode"); // "proton_stock" | "proton_mixed"
const kernelPath = resolve(opt("--kernel"));
const bundleDir = resolve(opt("--bundle"));
const protonDataBase = resolve(opt("--proton-data"));
const upstreamDir = resolve(opt("--upstream"));
const workDir = resolve(opt("--work"));
const outDir = resolve(opt("--out"));
const win32uSo = resolve(opt("--win32u-so"));
const providerSo = opt("--provider-so") ? resolve(opt("--provider-so")) : null;
const pePath = resolve(opt("--pe"));
const timeoutSecs = Number(opt("--timeout", "360"));

if (mode !== "proton_stock" && mode !== "proton_mixed") {
  throw new Error(`unsupported GE-Proton mode: ${mode}`);
}

mkdirSync(outDir, { recursive: true });
mkdirSync(workDir, { recursive: true });

// Strictly enforce C1 #114 matched binary identity (never allow vanilla Wine 11.0!).
const win32uSha = createHash("sha256").update(readFileSync(win32uSo)).digest("hex");
const expectedSha = mode === "proton_stock" ? EXPECTED_GE_STOCK_SHA : EXPECTED_GE_MOD_SHA;
if (win32uSha !== expectedSha) {
  throw new Error(`GE-Proton win32u.so SHA mismatch for ${mode}: got ${win32uSha}, expected ${expectedSha}`);
}

// Extract initrd + cmdline from #91's pinned unkernel.wasm custom sections.
const bundleMod = new WebAssembly.Module(readFileSync(join(bundleDir, "components/unkernel.wasm")));
const initrdSections = WebAssembly.Module.customSections(bundleMod, "unkernel.initrd");
const cmdlineSections = WebAssembly.Module.customSections(bundleMod, "unkernel.cmdline");
if (initrdSections.length !== 1) {
  throw new Error(`expected 1 unkernel.initrd section, got ${initrdSections.length}`);
}
const initrd = new Uint8Array(initrdSections[0]);
const cmdline = cmdlineSections.length
  ? new TextDecoder().decode(new Uint8Array(cmdlineSections[0])).trim()
  : "console=hvc0 rdinit=/init";

// Sparse copy of Z3 #113's writable proton-x64-data.img overlay per VM mode.
const modeData = join(workDir, `proton-data-${mode}.img`);
rmSync(modeData, { force: true });
const cp = spawnSync("cp", ["--reflink=auto", "--sparse=always", protonDataBase, modeData], { stdio: "inherit" });
if (cp.status !== 0) throw new Error(`failed to copy ${protonDataBase}`);

const mountDir = join(workDir, `guest-assets-${mode}`);
rmSync(mountDir, { recursive: true, force: true });
mkdirSync(mountDir, { recursive: true });
const cpAsset = (src, dst) => {
  const r = spawnSync("cp", ["-f", src, join(mountDir, dst)], { stdio: "inherit" });
  if (r.status !== 0) throw new Error(`failed to stage ${src}`);
};
cpAsset(pePath, "alphablend_probe.exe");
cpAsset(win32uSo, "ge_proton_win32u.so");
if (providerSo) cpAsset(providerSo, "win32u_blend_abi10_provider.so");

const { createKernel, nodeFs } = await import(pathToFileURL(join(upstreamDir, "js/node.ts")).href);

const vm = await createKernel({
  kernel: kernelPath,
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
  log: (m) => console.error(`[vm:${mode}] ${m}`),
});

let consoleOut = "";
vm.onOutput((b) => { consoleOut += Buffer.from(b).toString("latin1"); });

async function runCmd(cmd, { user = "user", timeout = timeoutSecs } = {}) {
  const t0 = performance.now();
  const p = await vm.spawn("bash", ["-c", cmd], { user, pty: false });
  let out = "", err = "", timedOut = false;
  const drain = async (stream, cb) => {
    const dec = new TextDecoder();
    for await (const chunk of stream) cb(dec.decode(chunk, { stream: true }));
  };
  const timer = setTimeout(() => { timedOut = true; p.kill("SIGKILL"); p.close(); }, timeout * 1000);
  await Promise.all([drain(p.stdout, (s) => { out += s; }), drain(p.stderr, (s) => { err += s; })]).catch(() => {});
  const end = await p.ended.catch((e) => ({ type: String(e?.code ?? e) }));
  clearTimeout(timer);
  const code = timedOut ? "timeout" : end.type === "exit" ? end.code : end.type === "signal" ? `signal ${end.signal}` : end.type;
  return { code, out, err, ms: Math.round(performance.now() - t0) };
}

const TARGET_SO = "/opt/wine/proton-x86_64/files/lib/wine/x86_64-unix/win32u.so";

try {
  // Verify unshadowed mount, x86-64 ELF identity, GE-Proton prefix (never arm64!),
  // and bind-mount ONLY the matched C1 #114 GE-Proton11-20 win32u.so.
  const prep = await runCmd([
    "set -euo pipefail",
    "if [ ! -e /opt/wine/proton-x86_64/files/bin/wine ]; then",
    "  d=$(blkid -L kwwine 2>/dev/null || true)",
    "  [ -n \"$d\" ] && mount -o ro \"$d\" /opt/wine || true",
    "fi",
    "test -d /opt/wine/proton-x86_64/files/lib/wine/x86_64-unix",
    "test -d /home/user/.kw-wine/proton-x86_64",
    "test ! -e /home/user/.kw-wine/proton-arm64",
    "echo \"Z2_PROTON_VER=$(cat /opt/wine/proton-x86_64/version)\"",
    "echo \"Z2_PROTON_OPT_SHA_PIN=" + EXPECTED_OPT_SHA + "\"",
    "mkdir -p /tmp/z2-ge",
    "cp /mnt/z2/ge_proton_win32u.so /tmp/z2-ge/win32u.so && chmod +x /tmp/z2-ge/win32u.so",
    "if [ -f /mnt/z2/win32u_blend_abi10_provider.so ]; then cp /mnt/z2/win32u_blend_abi10_provider.so /tmp/z2-ge/provider.so && chmod +x /tmp/z2-ge/provider.so; fi",
    `mount --bind /tmp/z2-ge/win32u.so ${TARGET_SO}`,
    `echo "Z2_GE_MOUNTED_WIN32U_SHA=$(sha256sum ${TARGET_SO} | awk '{print $1}')"`,
    `od -An -tx1 -j0 -N4 ${TARGET_SO}`,
    `od -An -tu2 -j18 -N2 ${TARGET_SO}`, // must be 62 (EM_X86_64)
  ].join("\n"), { user: "root", timeout: 90 });
  writeFileSync(join(outDir, `${mode}-prep.log`), `code=${prep.code}\n---stdout---\n${prep.out}\n---stderr---\n${prep.err}\n`);
  if (prep.code !== 0 || !prep.out.includes(expectedSha)) {
    throw new Error(`GE-Proton prep failed for ${mode}: code=${prep.code}\n${prep.out}\n${prep.err}`);
  }

  // Safely source kw-wine-env (unguarded $GALLIUM_DRIVER requires set +u).
  const envLines = [
    "set -euo pipefail",
    "set +u; . /usr/local/bin/kw-wine-env proton-x86_64; set -u",
    "export WINEDEBUG=-all",
  ];
  if (mode === "proton_mixed") {
    envLines.push(
      "export KWFEX_WINE_DIB_BLEND_TRACE=1",
      "export KWFEX_WINE_DIB_BLEND_THUNK=1",
      "export KWFEX_WINE_DIB_BLEND_FASTMEM=0",
      "export KWFEX_WINE_DIB_BLEND_PROVIDER=/tmp/z2-ge/provider.so",
    );
  }
  envLines.push(
    "wine /mnt/z2/alphablend_probe.exe",
    "rc=$?",
    "wineserver -k || true",
    "exit $rc",
  );

  const wr = await runCmd(envLines.join("\n"), { user: "user", timeout: timeoutSecs });
  writeFileSync(join(outDir, `${mode}-stdout.txt`), wr.out);
  writeFileSync(join(outDir, `${mode}-stderr.txt`), wr.err);
  if (wr.code !== 0 || !wr.out.includes("Z2_ALPHABLEND_PROBE_PASS cases=6")) {
    throw new Error(`GE-Proton alphablend_probe failed for ${mode}: code=${wr.code}\n${wr.out}\n${wr.err}`);
  }
  console.log(`Z2_GE_PROTON_RUN=PASS mode=${mode} ms=${wr.ms}`);
} finally {
  await runCmd(`umount ${TARGET_SO} || true`, { user: "root", timeout: 30 }).catch(() => {});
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
  writeFileSync(join(outDir, `${mode}-exit.json`), `${JSON.stringify(exitTuple, null, 2)}\n`);
  writeFileSync(join(outDir, `${mode}-console.log`), consoleOut);
  rmSync(modeData, { force: true });
  if (exitTuple?.code !== 0 || exitTuple?.kind !== "halt" || exitTuple?.reason !== "halt") {
    await vm.stop?.().catch(() => {});
    throw new Error(`GE-Proton VM did not halt cleanly for ${mode}: ${JSON.stringify(exitTuple)}`);
  }
  console.log(`Z2_GE_PROTON_VM_CLOSE=PASS mode=${mode} code=0 kind=halt reason=halt`);
}
