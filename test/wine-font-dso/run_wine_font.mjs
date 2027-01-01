#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/* Run an unmodified Wine 11 PE against one selected FreeType DSO in UP64. */
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  copyFileSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync,
} from "node:fs";
import { basename, dirname, join, resolve } from "node:path";
import { pathToFileURL } from "node:url";

const args = process.argv.slice(2);
const required = ["kernel", "bundle", "upstream", "work", "out", "arm", "pe", "font", "dso"];
const options = new Map();
for (let i = 0; i < args.length; i += 2) {
  const key = args[i]?.replace(/^--/, "");
  const value = args[i + 1];
  if (!args[i]?.startsWith("--") || ![...required, "timeout", "variant"].includes(key) ||
      options.has(key) || !value || value.startsWith("--"))
    throw new Error("usage: run_wine_font.mjs --kernel FILE --bundle DIR --upstream DIR " +
      "--work DIR --out DIR --arm stock|thunk --pe FILE --font FILE --dso FILE [--timeout SECONDS]");
  options.set(key, value);
}
for (const key of required) if (!options.has(key)) throw new Error("missing --" + key);
const arm = options.get("arm");
if (arm !== "stock" && arm !== "thunk") throw new Error("--arm must be stock or thunk");
const timingOption = process.env.KWFEX_WINE_GDI_TIMING ?? "";
if (!["", "0", "1"].includes(timingOption)) throw new Error("KWFEX_WINE_GDI_TIMING must be 0 or 1");
const timing = timingOption === "1";
const compositeOption = process.env.KWFEX_FONT_COMPOSITE ?? "";
if (!["", "0", "1"].includes(compositeOption)) throw new Error("KWFEX_FONT_COMPOSITE must be 0 or 1");
const indicesOption = process.env.KWFEX_FONT_INDICES ?? "";
if (!["", "0", "1"].includes(indicesOption)) throw new Error("KWFEX_FONT_INDICES must be 0 or 1");
const indices = indicesOption === "1";
const cleartypeOption = process.env.KWFEX_FONT_CLEARTYPE ?? "";
if (!["", "0", "1"].includes(cleartypeOption)) throw new Error("KWFEX_FONT_CLEARTYPE must be 0 or 1");
const cleartype = cleartypeOption === "1";
if (cleartype && (timing || indices))
  throw new Error("KWFEX_FONT_CLEARTYPE cannot be combined with timing or indices");
if (indices && (timing || compositeOption === "1"))
  throw new Error("KWFEX_FONT_INDICES cannot be combined with timing or composite mode");
const variant = options.get("variant");
if (indices && !["stock", "paged", "memo", "probe", "catalog"].includes(variant))
  throw new Error("indices mode requires a known --variant");
if (indices && ((variant === "stock") !== (arm === "stock")))
  throw new Error("indices variant does not match arm");
const composite = compositeOption === "1" && !timing;
const requireSameLoader = composite && arm === "thunk";
let compositeDir;
if (composite) {
  if (!process.env.KWFEX_COMPOSITE_DIR) throw new Error("KWFEX_COMPOSITE_DIR is required for composite mode");
  compositeDir = resolve(process.env.KWFEX_COMPOSITE_DIR);
  for (const name of arm === "thunk" ? ["direct.so", "provider.so"] : ["direct.so"]) {
    const st = statSync(join(compositeDir, name));
    if (!st.isFile() || !st.size) throw new Error("invalid composite input: " + name);
  }
}
const timeout = Number(options.get("timeout") ?? 360);
if (!Number.isSafeInteger(timeout) || timeout < 1 || timeout > 3600) throw new Error("invalid --timeout");
const path = (key) => resolve(options.get(key));
for (const key of ["kernel", "pe", "font", "dso"]) {
  const st = statSync(path(key));
  if (!st.isFile() || !st.size) throw new Error("--" + key + " must be a nonempty file");
}
const work = path("work"), out = path("out"), bundle = path("bundle");
mkdirSync(work, { recursive: true });
mkdirSync(out, { recursive: true });
const runDir = mkdtempSync(join(work, "wine-font-" + arm + "-"));
const assets = join(runDir, "assets"), data = join(runDir, "wine-data.img");
mkdirSync(assets);
copyFileSync(path("pe"), join(assets, "font_probe.exe"));
copyFileSync(path("font"), join(assets, "DejaVuSans.ttf"));
copyFileSync(path("dso"), join(assets, "libfreetype.so.6"));
if (composite) {
  copyFileSync(join(compositeDir, "direct.so"), join(assets, "direct.so"));
  if (arm === "thunk") copyFileSync(join(compositeDir, "provider.so"), join(assets, "provider.so"));
}
const dsoBytes = readFileSync(path("dso"));
const dsoHash = createHash("sha256").update(dsoBytes).digest("hex");
if (indices) {
  if (basename(path("dso")) !== "libfreetype.so.6" || basename(dirname(path("dso"))) !== variant)
    throw new Error("indices DSO path does not match variant: " + variant);
  if (dsoBytes.length < 64 || dsoBytes.readUInt32BE(0) !== 0x7f454c46 ||
      dsoBytes[4] !== 2 || dsoBytes[5] !== 1 || dsoBytes[6] !== 1 ||
      dsoBytes.readUInt16LE(16) !== 3 || dsoBytes.readUInt16LE(18) !== 62)
    throw new Error("indices DSO must be an x86-64 ELF shared object");
}
const cp = spawnSync("cp", ["--reflink=auto", "--sparse=always",
  join(bundle, "components/wine-data.img"), data], { encoding: "utf8" });
if (cp.error || cp.status !== 0) {
  rmSync(runDir, { recursive: true, force: true });
  throw new Error("cannot copy Wine data: " + (cp.error ?? cp.stderr));
}

const bundleMod = new WebAssembly.Module(readFileSync(join(bundle, "components/unkernel.wasm")));
const initrd = WebAssembly.Module.customSections(bundleMod, "unkernel.initrd");
const cmdline = WebAssembly.Module.customSections(bundleMod, "unkernel.cmdline");
if (initrd.length !== 1 || cmdline.length > 1) throw new Error("invalid unkernel boot sections");
const { createKernel, nodeFs } = await import(pathToFileURL(join(path("upstream"), "js/node.ts")).href);
const vm = await createKernel({
  kernel: path("kernel"),
  initrd: new Uint8Array(initrd[0]),
  cmdline: cmdline.length ? new TextDecoder().decode(cmdline[0]).trim() : "console=hvc0 rdinit=/init",
  distro: join(bundle, "components/debian.erofs"),
  disks: [
    { kind: "file", path: data },
    { kind: "file", path: join(bundle, "components/wine-opt.ext4"), readOnly: true },
  ],
  memoryMiB: 2048,
  cpus: 1,
  mounts: { "/mnt/ft": { fs: nodeFs(assets), readOnly: true } },
  log: (m) => console.error("[wine-font:" + arm + "] " + m),
});

/* Bound diagnostic storage while scanning complete lines for the PE markers.
 * Keep the end of each stream, where Wine reports failures and loader proof. */
function capture() {
  const limit = 1024 * 1024, markers = [], timings = [], stages = [], fontErrors = [];
  let head = "", tail = "", size = 0, pending = "", dropping = false, dsoError = false;
  function record(line) {
    line = line.replace(/\r$/, "");
    const dest = line.startsWith("KWFEX_WINE_FONT_PE") ? markers :
      timing && line.startsWith("KWFEX_WINE_GDI_TIMING") ? timings : null;
    // Two entries suffice to detect duplicates without unbounded storage.
    if (dest && dest.length < 2) dest.push(line);
    const diagnostic = line.replace(/[\x00-\x08\x0b-\x1f\x7f]/g, "?").slice(0, 512);
    const remember = (list) => { list.push(diagnostic); if (list.length > 8) list.shift(); };
    if (/KWFEX_M2_FREETYPE_(?:SCOPE_ERROR|UNLOAD_ERROR|TRANSFORM_ERROR|FAIL)/.test(line)) {
      dsoError = true;
      remember(stages);
    } else if (/KWFEX_WINE_(?:FONT_PE_ERROR|GDI_TIMING_ERROR|CLEARTYPE_ERROR)/.test(diagnostic)) remember(stages);
    else if (/(?:^|:)err:font:|warn:font:.*(?:fail|cannot|could not|not found|missing|invalid)|wine:.*(?:font|freetype)|Wine cannot find.*FreeType|KWFEX_WINE_FONT_DSO_NOT_LOADED|KWFEX_M2_FREETYPE_(?:FAIL|\w*ERROR)/i.test(diagnostic))
      remember(fontErrors);
  }
  function add(s) {
    size += s.length;
    if (head.length < limit) head += s.slice(0, limit - head.length);
    tail = (tail + s).slice(-limit);
    const parts = s.split("\n");
    for (let i = 0; i < parts.length; ++i) {
      if (!dropping) {
        pending += parts[i];
        if (pending.length > 65536) {
          record(pending.slice(0, 65536) + " [line too long]");
          pending = ""; dropping = true;
        }
      }
      if (i !== parts.length - 1) {
        if (!dropping) record(pending);
        pending = ""; dropping = false;
      }
    }
  }
  function finish() {
    if (!dropping) record(pending);
    pending = "";
  }
  function log() {
    return size <= limit ? head : head + "\n[... output truncated; total characters=" + size + " ...]\n" + tail;
  }
  return { add, finish, log, markers, timings, stages, fontErrors, tail: () => tail,
    get dsoError() { return dsoError; } };
}
const consoleLog = capture();
vm.onOutput((b) => consoleLog.add(Buffer.from(b).toString("latin1")));

async function runCmd(cmd, user, seconds) {
  const p = await vm.spawn("bash", ["-c", cmd], { user, pty: false });
  const stdout = capture(), stderr = capture();
  async function drain(stream, dest) {
    const decoder = new TextDecoder();
    for await (const chunk of stream) dest.add(decoder.decode(chunk, { stream: true }));
    dest.add(decoder.decode());
    dest.finish();
  }
  let timer;
  try {
    const complete = Promise.all([drain(p.stdout, stdout), drain(p.stderr, stderr), p.ended])
      .then(([, , end]) => end.type === "exit" ? end.code : "process-" + end.type);
    const timed = new Promise((done) => {
      timer = setTimeout(() => {
        try { p.kill("SIGKILL"); p.close(); } catch {}
        done("timeout");
      }, seconds * 1000);
    });
    const code = await Promise.race([complete, timed]);
    return { code, stdout, stderr };
  } finally {
    clearTimeout(timer);
  }
}
function saveCmd(name, result) {
  writeFileSync(join(out, arm + "-" + name + "-stdout.log"), result.stdout.log());
  writeFileSync(join(out, arm + "-" + name + "-stderr.log"), result.stderr.log());
}

let boundWin32u = false, indexWallNs = 0n;
try {
  const prep = await runCmd([
    "set -euo pipefail",
    "if [ ! -x /opt/wine/wow64/bin/wine ]; then",
    "  d=$(blkid -L kwwine 2>/dev/null || true)",
    "  [ -n \"$d\" ] && mount -o ro \"$d\" /opt/wine",
    "fi",
    "test -x /opt/wine/wow64/bin/wine",
    "test -f /opt/wine/wow64/lib/wine/x86_64-unix/win32u.so",
    ...(composite ? [
      "mkdir -p /tmp/kwfex-wine-font-composite",
      "cp /mnt/ft/direct.so /tmp/kwfex-wine-font-composite/win32u.so",
      "chmod +x /tmp/kwfex-wine-font-composite/win32u.so",
      ...(arm === "thunk" ? [
        "cp /mnt/ft/provider.so /tmp/kwfex-wine-font-composite/provider.so",
        "chmod +x /tmp/kwfex-wine-font-composite/provider.so",
      ] : []),
      "mount --bind /tmp/kwfex-wine-font-composite/win32u.so /opt/wine/wow64/lib/wine/x86_64-unix/win32u.so",
    ] : []),
  ].join("\n"), "root", 90);
  saveCmd("prep", prep);
  if (prep.code !== 0) throw new Error("Wine preparation failed: " + prep.code + "\n" + prep.stderr.tail().slice(-8192));
  boundWin32u = composite;

  const wineCommand = [
    "set -euo pipefail",
    "export PATH=/opt/wine/wow64/bin:$PATH WINEARCH=win64 WINEPREFIX=/tmp/kwfex-wine-font-prefix",
    "export WINEDLLOVERRIDES=mscoree,mshtml,winemenubuilder.exe=d",
    ...(composite ? ["unset KWFEX_WINE_DIB_VTABLE_THUNK KWFEX_WINE_DIB_BLEND_PROVIDER KWFEX_WINE_KPF1_TWO_STRIDES"] : []),
    "d=/tmp/kwfex-wine-font-dso",
    "mkdir -p \"$d\"",
    "cp /mnt/ft/libfreetype.so.6 \"$d/libfreetype.so.6\"",
    "test \"$(sha256sum \"$d/libfreetype.so.6\" | cut -d' ' -f1)\" = " + dsoHash,
    "if [ -d \"$HOME/.kw-wine/wow64\" ] && [ ! -e \"$WINEPREFIX\" ]; then cp -a \"$HOME/.kw-wine/wow64\" \"$WINEPREFIX\"; fi",
    // Wine defaults to grayscale even with CLEARTYPE_QUALITY when the
    // prefix has no display orientation. Set RGB on each disposable copy,
    // before starting the application with the selected FreeType provider.
    ...(cleartype ? [
      "WINEDEBUG=-all wine reg add 'HKCU\\Control Panel\\Desktop' /v FontSmoothingOrientation /t REG_DWORD /d 1 /f",
      "wineserver -k >/dev/null 2>&1 || true",
      "wineserver -w",
    ] : []),
    /* Scope the loader settings to Wine. The loader trace proves the chosen
     * DSO was actually loaded, rather than silently using a system copy. */
    "if env KWFEX_FT_SCOPED=1 LD_LIBRARY_PATH=\"$d\" LD_DEBUG=files LD_DEBUG_OUTPUT=\"$d/loader\" WINEDEBUG=" +
      (timing || composite || indices || cleartype ? "-all" : "+font") +
      (composite && arm === "thunk" ? " KWFEX_WINE_DIB_VTABLE_THUNK=1 KWFEX_WINE_DIB_BLEND_PROVIDER=/tmp/kwfex-wine-font-composite/provider.so KWFEX_WINE_KPF1_TWO_STRIDES=1" : "") +
      " wine /mnt/ft/font_probe.exe" + (timing ? " --bench" : composite && cleartype ? " --cleartype-composite" :
        composite ? " --composite" : indices ? " --indices" : cleartype ? " --cleartype" : "") +
      "; then rc=0; else rc=$?; fi",
    "wineserver -k >/dev/null 2>&1 || true",
    "shopt -s nullglob",
    "found=0",
    "for f in \"$d\"/loader.*; do",
    "  if grep -Fq \"calling init: $d/libfreetype.so.6\" \"$f\"; then found=1; break; fi",
    "done",
    "if [ \"$found\" != 1 ]; then echo 'KWFEX_WINE_FONT_DSO_NOT_LOADED' >&2; exit 90; fi",
    ...(requireSameLoader ? [
      "same_loader=0",
      "for f in \"$d\"/loader.*; do",
      "  [[ ${f##*/} =~ ^loader\\.[0-9]+$ ]] || continue",
      /* Match complete paths at the end of each loader line, in the same
       * PID's trace. The two libraries may be initialized in either order. */
      "  if awk -v ft=\"calling init: $d/libfreetype.so.6\" -v provider='calling init: /tmp/kwfex-wine-font-composite/provider.so' '",
      "    substr($0, length($0) - length(ft) + 1) == ft { f = 1 }",
      "    substr($0, length($0) - length(provider) + 1) == provider { p = 1 }",
      "    END { exit !(f && p) }' \"$f\"; then same_loader=1; break; fi",
      "done",
      "if [ \"$same_loader\" != 1 ]; then",
      "  echo 'KWFEX_WINE_SAME_LOADER_MISSING' >&2",
      "  for f in \"$d\"/loader.*; do",
      "    [[ ${f##*/} =~ ^loader\\.[0-9]+$ ]] || continue",
      "    echo \"loader trace: $f\" >&2",
      "    grep -F \"calling init: $d/libfreetype.so.6\" \"$f\" >&2 || true",
      "    grep -F 'calling init: /tmp/kwfex-wine-font-composite/provider.so' \"$f\" >&2 || true",
      "  done",
      "  exit 91",
      "fi",
      "echo 'KWFEX_WINE_SAME_LOADER_PROVED' >&2",
    ] : []),
    "echo 'KWFEX_WINE_FONT_DSO_LOADED' >&2",
    "exit \"$rc\"",
  ].join("\n");
  // This is the complete guest command, including setup, wineserver shutdown
  // and loader proof. VM creation, preparation and poweroff are outside it.
  const wineStarted = indices ? process.hrtime.bigint() : 0n;
  const result = await runCmd(wineCommand, "user", timeout);
  if (indices) indexWallNs = process.hrtime.bigint() - wineStarted;
  saveCmd("wine", result);
  if (timing) writeFileSync(join(out, arm + "-wine-stderr-tail.log"), result.stderr.tail());
  function fail(message) {
    const diagnostic = [
      message,
      "GDI failure stages: " + (result.stderr.stages.join("\n") || "(none reported)"),
      "Recent Wine font errors: " + (result.stderr.fontErrors.join("\n") || "(none reported)"),
    ].join("\n");
    writeFileSync(join(out, arm + "-wine-failure.log"), diagnostic + "\n");
    throw new Error(diagnostic);
  }
  if (result.stderr.dsoError) fail("Wine FreeType DSO reported a runtime error");
  if (result.code !== 0 || !result.stderr.tail().includes("KWFEX_WINE_FONT_DSO_LOADED"))
    fail("Wine font probe failed: code=" + result.code);
  if (result.stdout.markers.length !== 1 || result.stderr.markers.length)
    fail("expected one stdout PE marker; got stdout=" + result.stdout.markers.length +
      " stderr=" + result.stderr.markers.length);
  const line = result.stdout.markers[0];
  const match = /^KWFEX_WINE_FONT_PE\s+(\{.*\})\s*$/.exec(line);
  if (!match) fail("malformed PE marker: " + line.slice(0, 512));
  let json;
  try { json = JSON.parse(match[1]); } catch { fail("invalid PE JSON"); }
  if (!json || typeof json !== "object" || Array.isArray(json) || !Object.keys(json).length)
    fail("empty or invalid PE result");
  if (composite && (!/^[a-f0-9]{16}$/.test(json.blendHash ?? "") ||
      !Number.isSafeInteger(json.blendInk) || json.blendInk <= 0))
    fail("missing or invalid composite blend result");
  if (cleartype && (!/^[a-f0-9]{16}$/.test(json.ctHash ?? "") ||
      !Number.isSafeInteger(json.ctInk) || json.ctInk <= 0 ||
      !Number.isSafeInteger(json.ctColor) || json.ctColor <= 0))
    fail("missing or invalid ClearType result");
  if (indices && (!/^[a-f0-9]{16}$/.test(json.indexHash ?? "") ||
      !/^[a-f0-9]{16}$/.test(json.mixedHash ?? "") || !/^[a-f0-9]{16}$/.test(json.layoutHash ?? "") ||
      !Number.isSafeInteger(json.missing) || json.missing < 0 ||
      !Array.isArray(json.indexNs) || json.indexNs.length !== 5 ||
      !json.indexNs.every(n => Number.isSafeInteger(n) && n > 0) ||
      !Array.isArray(json.mixedNs) || json.mixedNs.length !== 5 ||
      !json.mixedNs.every(n => Number.isSafeInteger(n) && n > 0) ||
      !Array.isArray(json.layoutNs) || json.layoutNs.length !== 5 ||
      !json.layoutNs.every(n => Number.isSafeInteger(n) && n > 0) ||
      !/^[a-f0-9]{16}$/.test(json.dibHash ?? "") || !Number.isSafeInteger(json.dibInk) || json.dibInk <= 0 ||
      indexWallNs <= 0n))
    fail("missing or invalid index result");
  if (requireSameLoader && !result.stderr.tail().includes("KWFEX_WINE_SAME_LOADER_PROVED"))
    fail("missing same-process FreeType and provider loader proof");
  let timingLine;
  if (timing) {
    if (result.stdout.timings.length !== 1 || result.stderr.timings.length)
      fail("expected one stdout GDI timing marker; got stdout=" + result.stdout.timings.length +
        " stderr=" + result.stderr.timings.length);
    timingLine = result.stdout.timings[0];
    const timingMatch = /^KWFEX_WINE_GDI_TIMING\s+(\{.*\})\s*$/.exec(timingLine);
    if (!timingMatch) fail("malformed GDI timing marker: " + timingLine.slice(0, 512));
    let timingJson;
    try { timingJson = JSON.parse(timingMatch[1]); } catch { fail("invalid GDI timing JSON"); }
    if (!timingJson || typeof timingJson !== "object" || Array.isArray(timingJson) || !Object.keys(timingJson).length)
      fail("empty or invalid GDI timing result");
  }
  console.log(line);
  if (requireSameLoader) console.log("KWFEX_WINE_SAME_LOADER=1");
  if (timingLine) console.log(timingLine);
} finally {
  let unmountFailed = false;
  if (boundWin32u) {
    try {
      const unmount = await runCmd("umount /opt/wine/wow64/lib/wine/x86_64-unix/win32u.so", "root", 30);
      saveCmd("unmount", unmount);
      unmountFailed = unmount.code !== 0;
    } catch { unmountFailed = true; }
  }
  let timer, exit;
  try {
    vm.write("\nsudo poweroff\n");
    exit = await Promise.race([
      vm.exited,
      new Promise((done) => { timer = setTimeout(() =>
        done({ code: "timeout", kind: "timeout", reason: "poweroff-timeout" }), 120000); }),
    ]);
  } catch (e) {
    exit = { code: "error", kind: "error", reason: String(e) };
  } finally {
    clearTimeout(timer);
  }
  writeFileSync(join(out, arm + "-exit.json"), JSON.stringify(exit, null, 2) + "\n");
  writeFileSync(join(out, arm + "-console.log"), consoleLog.log());
  if (exit?.code !== 0 || exit?.kind !== "halt" || exit?.reason !== "halt") {
    await vm.stop?.().catch(() => {});
    rmSync(runDir, { recursive: true, force: true });
    throw new Error("VM did not halt cleanly: " + JSON.stringify(exit));
  }
  rmSync(runDir, { recursive: true, force: true });
  if (unmountFailed) throw new Error("failed to unmount composite win32u");
}
if (indices) {
  // The guest already checked this digest after copying the ELF and proved
  // that Wine loaded the copied DSO. Emit identity only after a clean halt.
  console.log("KWFEX_WINE_INDEX_PROVIDER " + JSON.stringify({
    arm, variant, elfSha256: dsoHash, elfMachine: "x86_64", elfType: "DYN",
  }));
  console.log("KWFEX_WINE_INDEX_WALL_NS=" + indexWallNs.toString());
  console.log("KWFEX_WINE_INDEX_WALL_SCOPE=guest-command-including-setup-stop-loader-proof-excluding-vm-lifecycle");
}
console.log("KWFEX_WINE_FONT_HALT arm=" + arm + " code=0");
