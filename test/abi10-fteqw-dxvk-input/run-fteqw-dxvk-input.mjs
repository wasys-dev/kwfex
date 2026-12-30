// SPDX-License-Identifier: MIT
// ABI 10 real browser-input verification for FTEQW (c781d13) + LibreQuake (lq_e0m1)
// on Wine + DXVK 1.10.3 (D3D11) -> kwvk -> WebGPU -> SwiftShader.
//
// Route exercised:
//   Playwright page.keyboard.down/up -> DOM keydown/keyup -> domCodeToLinux ->
//   vm.evdev.key -> kwinput (/dev/input/event0) -> evdev_to_xtest (X11 XTEST on :9) ->
//   Xvfb :9 -> Wine -> focused FTEQW window.
//
// ZERO scripted game movement. Runs matched IDLE control + REAL INPUT arm across
// 2 consecutive cycles (idle-1, input-1, idle-2, input-2), proving causal change in
// player pose (origin/angles) and ammo vs idle control + zero stuck keys after keyup
// + unobstructed 3D viewport + same-page browser VM halt 0.
import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { createReadStream, existsSync, mkdirSync, readdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { join, normalize, relative, resolve } from "node:path";
import { stripTypeScriptTypes } from "node:module";
import { pathToFileURL } from "node:url";

const args = process.argv.slice(2);
if (args.includes("--dump-page-js")) {
  process.stdout.write(makeBrowserPageJs());
  process.exit(0);
}
const opt = (n) => { const i = args.indexOf(n); return i < 0 ? undefined : args[i + 1]; };
const bundle = resolve(opt("--bundle"));
const upstream = resolve(opt("--upstream"));
const overlay = resolve(opt("--overlay"));
const z2Contract = resolve(opt("--z2-contract"));
const gameFiles = resolve(opt("--files"));
const outRoot = resolve(opt("--out"));
const pairsCount = Number(opt("--pairs") || "2");
const holdMs = Number(opt("--hold-ms") || "4000");
const INPUT_KEYS = ["KeyW", "KeyD", "Space", "KeyT"]; // stock LibreQuake: +forward, +moveright, +jump; KeyT=diag echo only (zero movement)
mkdirSync(outRoot, { recursive: true });

const oracle = await import(pathToFileURL(join(z2Contract, "abi10-dxvk-oracle.mjs")).href);
const xwdMod = await import(pathToFileURL(join(upstream, "test/wine/xwd.mjs")).href);
const chromeMod = await import(pathToFileURL(join(upstream, "test/chromium.ts")).href);
const { chromium } = await import(pathToFileURL(join(upstream, "node_modules/playwright-core/index.mjs")).href);
const manifest = JSON.parse(readFileSync(join(bundle, "abi10-bundle-manifest.json"), "utf8"));

const sha256Buf = (buf) => createHash("sha256").update(buf).digest("hex");

function makeBrowserPageJs() {
  // Isolated browser page with display+kwinput enabled and real DOM keydown/keyup forwarding.
  return `// SPDX-License-Identifier: MIT
// Isolated Z3 browser-input page for ABI 10 FTEQW + DXVK D3D11.
const post = (path, body) => fetch(path, { method: "POST", body }).catch(() => {});
const t0 = performance.now();
const log = (s) => post("/log", "[" + ((performance.now() - t0) / 1000).toFixed(1) + "] " + s);
addEventListener("error", (e) => log("error: " + e.message));
addEventListener("unhandledrejection", (e) => log("error: " + (e.reason?.stack || e.reason)));
let consoleBuf = "";
setInterval(() => {
  if (consoleBuf) { post("/console", consoleBuf); consoleBuf = ""; }
}, 500);

const inputTele = {
  keyboardOpenSeen: false,
  keyDowns: [],
  keyUps: [],
  droppedEvents: 0,
  heldCodes: [],
};
const heldSet = new Set();

try {
  const cfg = await (await fetch("/config.json")).json();
  if (cfg.capture) {
    const seen = new Set();
    globalThis.KWVK_CAPTURE = (c) => {
      const key = c.moduleId + " " + c.opts.stage + " " + c.error;
      if (seen.has(key)) return;
      seen.add(key);
      const name = "shader-fail-" + seen.size;
      post("/file/" + name + ".spv", c.spirv);
      post("/file/" + name + ".json", JSON.stringify({ opts: c.opts, error: c.error }));
      if (c.wgsl) post("/file/" + name + ".wgsl", c.wgsl);
    };
  }
  const { createKernel, domCodeToLinux } = await import("/js/web.ts");
  const adapter = await navigator.gpu?.requestAdapter();
  log("WebGPU adapter: " + (adapter ? (adapter.info?.vendor + " " + adapter.info?.architecture + " " + adapter.info?.description) : "(none)"));
  const tree = {};
  for (const f of cfg.files) {
    const parts = f.split("/");
    let d = tree;
    for (const p of parts.slice(0, -1)) d = d[p] ??= {};
    d[parts.at(-1)] = new Uint8Array(await (await fetch("/files/" + f)).arrayBuffer());
  }
  const vm = await createKernel({
    kernel: "/img/unkernel.wasm",
    distro: "/img/debian.erofs",
    disks: [{ kind: "http", url: "/img/wine-data.img" }, { kind: "http", url: "/img/wine-opt.ext4" }],
    display: { width: 1024, height: 768 },
    onInput: (st) => {
      if (st.keyboard) inputTele.keyboardOpenSeen = true;
      log("Z3_INPUT_STATE " + JSON.stringify(st));
    },
    gl: true, gpu: true, vk: true, sound: cfg.sound,
    memoryMiB: cfg.mem, cpus: cfg.cpus,
    mounts: { "/mnt/wine-test": { fs: tree, readOnly: true } },
    log,
  });
  vm.onOutput((b) => (consoleBuf += new TextDecoder().decode(b)));
  globalThis.kwvm = vm;

  const handleKey = (e) => {
    const code = domCodeToLinux(e.code);
    const down = e.type === "keydown";
    if (e.repeat && down) return;
    if (code === undefined) return;
    if (vm.evdev?.keyboardOpen) inputTele.keyboardOpenSeen = true;
    const sent = vm.evdev?.key(code, down) ?? false;
    const rec = { code: e.code, linuxCode: code, sent, kbOpen: Boolean(vm.evdev?.keyboardOpen), tsMs: Math.round(performance.now() - t0) };
    if (down) {
      inputTele.keyDowns.push(rec);
      if (sent) heldSet.add(e.code); else inputTele.droppedEvents++;
    } else {
      inputTele.keyUps.push(rec);
      heldSet.delete(e.code);
    }
    inputTele.heldCodes = [...heldSet];
    log("Z3_DOM_KEY " + e.type + " " + JSON.stringify(rec));
  };
  window.addEventListener("keydown", handleKey);
  window.addEventListener("keyup", handleKey);

  const sh = (cmd, user) => vm.exec("bash", ["-c", cmd], { user, encoding: "buffer", maxBuffer: 256 << 20 });
  const text = (b) => new TextDecoder().decode(b);
  const setup = await sh(cfg.setup, "root");
  log("booted; setup exit " + setup.exitCode + " " + text(setup.stdout) + text(setup.stderr));

  const inputWatcher = (async () => {
    const w = await sh("for i in $(seq 1 900); do [ -f /tmp/z3_ready ] && { echo READY; exit 0; }; [ -f /tmp/z3_done ] && { echo DONE; exit 0; }; sleep 0.2; done; echo TIMEOUT", "user");
    const state = text(w.stdout).trim();
    log("Z3_INPUT_WATCHER state=" + state + " kbOpen=" + Boolean(vm.evdev?.keyboardOpen));
    if (state === "READY") {
      try {
        const f = await sh("if [ -s /tmp/evdev-bridge.pid ]; then kill -USR1 $(cat /tmp/evdev-bridge.pid) && sleep 0.3 && grep -E 'FOCUS_' /tmp/evdev-bridge.log | tail -n 20; else echo NO_PID; fi", "root");
        log("Z3_FOCUS_STEP " + text(f.stdout).trim());
        const res = await fetch("/trigger-input", { method: "POST", body: JSON.stringify({ kbOpen: Boolean(vm.evdev?.keyboardOpen), evdevStats: vm.evdev?.stats ?? null }) });
        log("Z3_TRIGGER_INPUT_RES " + (await res.text()));
      } catch (err) {
        log("Z3_TRIGGER_INPUT_ERR " + String(err));
      }
      // Positive release ack written strictly AFTER Playwright keyup + held-key drain!
      await sh("printf 'TS_INPUT_DONE=%s HELD=%s\\n' \\\"$(date +%s%3N)\\\" 0 > /tmp/z3_input_done", "user");
    }
  })();

  for (const s of cfg.steps) {
    const t = performance.now();
    const r = await sh(s.cmd, s.user || "user");
    const ms = Math.round(performance.now() - t);
    if (s.as) {
      await post(s.as === "shot" ? "/step/" + s.name : "/file/" + s.as, r.stdout);
      continue;
    }
    await post("/step/" + s.name + "?code=" + (r.exitCode ?? "signal" + r.signal) + "&ms=" + ms, text(r.stdout) + text(r.stderr));
    log(s.name + ": exit " + r.exitCode + ", " + ms + " ms; vk " + JSON.stringify(vm.vk?.stats?.renderer ?? vm.vk?.status) + "; evdev " + JSON.stringify(vm.evdev?.stats ?? null));
  }
  await Promise.race([inputWatcher, new Promise((res) => setTimeout(res, 5000))]);

  const vkStatsSnap = vm.vk?.stats ? structuredClone(vm.vk.stats) : undefined;
  const vkStatusSnap = vm.vk?.status ? structuredClone(vm.vk.status) : undefined;
  const glStatusSnap = vm.gl?.status ? structuredClone(vm.gl.status) : undefined;
  const evdevStatsSnap = vm.evdev?.stats ? structuredClone(vm.evdev.stats) : null;
  const evdevStateSnap = vm.evdev?.state ? structuredClone(vm.evdev.state) : null;
  inputTele.heldCodes = [...heldSet];
  const dmesgSnap = text((await sh("dmesg | tail -n 60", "root")).stdout);

  let machineClose = null;
  {
    const syncCmd = await sh("sync; printf '%s\\n' Z3_BROWSER_VM_POWERDOWN", "root");
    let poweroffErr = null;
    const pwrPromise = sh("poweroff", "root").catch((e) => { poweroffErr = String(e?.message || e); return null; });
    let closeTimedOut = false;
    let closeTimer;
    const exit = await Promise.race([
      vm.exited,
      new Promise((res) => { closeTimer = setTimeout(() => { closeTimedOut = true; res(null); }, 120000); }),
    ]);
    clearTimeout(closeTimer);
    const pwr = await Promise.race([pwrPromise, new Promise((res) => setTimeout(() => res(null), 500))]);
    if (consoleBuf) { await post("/console", consoleBuf); consoleBuf = ""; }
    machineClose = {
      syncExitCode: syncCmd.exitCode,
      poweroffExitCode: pwr?.exitCode ?? null,
      poweroffTransportError: poweroffErr,
      poweroffMarker: text(syncCmd.stdout).includes("Z3_BROWSER_VM_POWERDOWN") || text(syncCmd.stderr).includes("Z3_BROWSER_VM_POWERDOWN"),
      timedOut: closeTimedOut,
      exit,
    };
    log("Z3_SAME_PAGE_VM_CLOSE " + JSON.stringify(machineClose));
  }
  await post("/result", JSON.stringify({
    vk: vkStatsSnap,
    vkStatus: vkStatusSnap,
    gl: glStatusSnap,
    evdevStats: evdevStatsSnap,
    evdevState: evdevStateSnap,
    inputTelemetry: inputTele,
    dmesg: dmesgSnap,
    machineClose,
  }));
} catch (e) {
  post("/result", JSON.stringify({ error: String(e?.stack || e) }));
}
`;
}

function makeGameCmd(pairNo, mode) {
  const lbl = `Z3_FTEQW_INP_P${pairNo}_${mode.toUpperCase()}`;
  // ZERO scripted movement commands (no +forward/+right/+attack/ci_move)!
  // Offline update-source dialog suppressed via installed.lst + `-updatesrc ""` (m_download.c:1007).
  const cfgLines = [
    "vid_renderer d3d11",
    "vid_fullscreen 0",
    "vid_width 480",
    "vid_height 360",
    "vid_conautoscale 1",
    "maxplayers 1",
    "sv_savefmt 0",
    "volume 0.5",
    "alias ci_w5 \"wait; wait; wait; wait; wait\"",
    "alias ci_w10 \"ci_w5; ci_w5\"",
    "alias ci_w20 \"ci_w10; ci_w10\"",
    "alias ci_w40 \"ci_w20; ci_w20\"",
    "alias ci_try_b \"exec z3_go_b.cfg\"",
    "alias ci_p5 \"ci_w20; ci_try_b; ci_w20; ci_try_b; ci_w20; ci_try_b; ci_w20; ci_try_b; ci_w20; ci_try_b\"",
    "bind t \"echo Z3_DIAG_KEY_T_HIT\"",
    "alias ci_start \"ci_w40; ci_w40; ci_w40; ci_w40; ci_w40; ci_w40; bind w; bind d; bind SPACE; bind t; save ci_a; condump ci_phase_a.log; ci_p5; ci_p5; ci_p5; ci_p5; ci_p5; ci_p5; ci_p5; ci_p5\"",
    "map lq_e0m1",
    "ci_start",
  ].join("\\n");

  return [
    "set +e",
    `printf '%s\\n' '${lbl}_BEGIN'`,
    "rm -rf /tmp/fteqw /tmp/dxvk-log /tmp/fta.xwd /tmp/ftb.xwd /tmp/ftc.xwd /tmp/ci_a.sav /tmp/ci_b.sav /tmp/ci_c.sav /tmp/fteqw-dxvk.log /tmp/fteqw-con.log /tmp/fteqw-wine.log /tmp/fteqw-key.log /tmp/z3_ready /tmp/z3_input_done /tmp/z3_done /tmp/z3_go_b.tmp",
    "mkdir -p /tmp/fteqw/id1 /tmp/dxvk-log",
    "cp /mnt/wine-test/files/fteqw64.exe /tmp/fteqw/fteqw64.exe",
    "pak0_src=$(find /mnt/wine-test/files -type f -name pak0.pak | head -n 1); pak1_src=$(find /mnt/wine-test/files -type f -name pak1.pak | head -n 1); echo \"PAK0_SRC=$pak0_src PAK1_SRC=$pak1_src\"",
    "[ -n \"$pak0_src\" ] && ln -sfn \"$pak0_src\" /tmp/fteqw/id1/pak0.pak",
    "[ -n \"$pak1_src\" ] && ln -sfn \"$pak1_src\" /tmp/fteqw/id1/pak1.pak",
    "printf 'version 2\\nset updatemode \"0\"\\n' > /tmp/fteqw/installed.lst",
    ": > /tmp/fteqw/id1/z3_go_b.cfg",
    `printf '${cfgLines}\\n' > /tmp/fteqw/id1/ci_dxvk.cfg`,
    "kw-dxvk wow64 dxvk-1",
    "echo \"DXVK_SETUP_RC=$?\"",
    "export DXVK_LOG_LEVEL=info DXVK_LOG_PATH=/tmp/dxvk-log",
    "cd /tmp/fteqw",
    "WINEDEBUG=+key wine /tmp/fteqw/fteqw64.exe -basedir 'Z:\\tmp\\fteqw' -window -width 480 -height 360 -nosplash -updatesrc '' +set vid_renderer d3d11 +set con_logname ci_fteqw.log +exec ci_dxvk.cfg > >(grep -iE '^(info|warn|err):|err:|send_keyboard_input|X11DRV_KeyEvent' > /tmp/fteqw-wine.log) 2>&1 & fpid=$!",
    // Wait for Phase A (spawn settled, ci_a.sav & ci_phase_a.log written).
    "got_a=0; for i in $(seq 1 900); do if [ -s /tmp/fteqw/fte/ci_phase_a.log ] || [ -s /tmp/fteqw/id1/ci_phase_a.log ]; then got_a=1; break; fi; kill -0 $fpid 2>/dev/null || break; sleep 0.2; done",
    "ts_a=$(date +%s%3N); echo \"GOT_PHASE_A=$got_a\"; echo \"TS_PHASE_A=$ts_a\"",
    "kill -0 $fpid 2>/dev/null && echo \"ALIVE_A=1\" || echo \"ALIVE_A=0\"",
    "DISPLAY=:9 xwd -root -silent -out /tmp/fta.xwd",
    // Signal browser page that live 3D gameplay window is ready for focus + real input (or matched idle hold).
    "[ \"$got_a\" -eq 1 ] && touch /tmp/z3_ready",
    // STRICTLY OBSERVE positive key-release ack (/tmp/z3_input_done) BEFORE releasing Phase B / C!
    "got_inp=0; for i in $(seq 1 900); do if [ -s /tmp/z3_input_done ]; then got_inp=1; break; fi; kill -0 $fpid 2>/dev/null || break; sleep 0.2; done",
    "ts_inp=$(date +%s%3N); echo \"GOT_INPUT_DONE=$got_inp\"; echo \"TS_INPUT_DONE=$ts_inp\"; cat /tmp/z3_input_done 2>/dev/null || true",
    "if [ \"$got_inp\" -eq 1 ]; then printf 'alias ci_try_b \"\"\\nsave ci_b\\ncondump ci_phase_b.log\\nci_w40\\nci_w40\\nsave ci_c\\ncondump ci_phase_c.log\\nstatus\\ncondump ci_final.log\\nci_w40\\nquit\\n' > /tmp/z3_go_b.tmp && mv /tmp/z3_go_b.tmp /tmp/fteqw/id1/z3_go_b.cfg; fi",
    // Wait for Phase B (strictly triggered after z3_input_done!).
    "got_b=0; for i in $(seq 1 900); do if [ -s /tmp/fteqw/fte/ci_phase_b.log ] || [ -s /tmp/fteqw/id1/ci_phase_b.log ]; then got_b=1; break; fi; kill -0 $fpid 2>/dev/null || break; sleep 0.2; done",
    "ts_b=$(date +%s%3N); echo \"GOT_PHASE_B=$got_b\"; echo \"TS_PHASE_B=$ts_b\"",
    "kill -0 $fpid 2>/dev/null && echo \"ALIVE_B=1\" || echo \"ALIVE_B=0\"",
    "DISPLAY=:9 xwd -root -silent -out /tmp/ftb.xwd",
    // Wait for Phase C (after 80 post-release idle frames verifying zero stuck keys).
    "got_c=0; for i in $(seq 1 600); do if [ -s /tmp/fteqw/fte/ci_phase_c.log ] || [ -s /tmp/fteqw/id1/ci_phase_c.log ]; then got_c=1; break; fi; kill -0 $fpid 2>/dev/null || break; sleep 0.2; done",
    "ts_c=$(date +%s%3N); echo \"GOT_PHASE_C=$got_c\"; echo \"TS_PHASE_C=$ts_c\"",
    "kill -0 $fpid 2>/dev/null && echo \"ALIVE_C=1\" || echo \"ALIVE_C=0\"",
    "DISPLAY=:9 xwd -root -silent -out /tmp/ftc.xwd",
    "exited_clean=0; for i in $(seq 1 90); do kill -0 $fpid 2>/dev/null || { exited_clean=1; break; }; sleep 1; done",
    "if [ \"$exited_clean\" -eq 1 ]; then wait $fpid; frc=$?; else echo \"FTEQW_EXIT_TIMEOUT=1\"; kill $fpid 2>/dev/null || true; sleep 2; kill -9 $fpid 2>/dev/null || true; frc=124; fi",
    "touch /tmp/z3_done",
    "echo \"FTEQW_RC=$frc\"",
    "for k in a b c; do sf=$(find /tmp/fteqw -maxdepth 4 -type f -iname \"ci_${k}.sav\" | head -n 1); [ -n \"$sf\" ] && cp \"$sf\" \"/tmp/ci_${k}.sav\"; echo \"SAV_${k^^}=${sf:-MISSING}\"; done",
    "sleep 0.3",
    "grep -iE 'send_keyboard_input|X11DRV_KeyEvent|WM_KEY|WM_SYSKEY|WM_CHAR|WM_SETFOCUS|WM_KILLFOCUS|WM_ACTIVATE|WM_INPUT' /tmp/fteqw-wine.log > /tmp/fteqw-key.log || true",
    "ls -la /tmp/fta.xwd /tmp/ftb.xwd /tmp/ftc.xwd /tmp/ci_*.sav /tmp/evdev-bridge.log /tmp/fteqw-key.log /tmp/dxvk-log/ /tmp/fteqw/fte/ /tmp/fteqw/id1/ 2>&1 || true",
    "{ echo '=== wine stdout/stderr ==='; grep -viE 'send_keyboard_input|X11DRV_KeyEvent|WM_KEY|WM_SYSKEY|WM_CHAR|WM_SETFOCUS|WM_KILLFOCUS|WM_ACTIVATE|WM_INPUT' /tmp/fteqw-wine.log 2>/dev/null | tail -n 120 || true; echo '=== wine key/msg ==='; cat /tmp/fteqw-key.log 2>/dev/null || true; for f in /tmp/fteqw/fte/ci_*.log /tmp/fteqw/id1/ci_*.log; do [ -f \"$f\" ] && { echo \"=== $f ===\"; cat \"$f\"; }; done; } > /tmp/fteqw-con.log",
    "{ for f in /tmp/dxvk-log/*.log; do [ -f \"$f\" ] && { echo \"=== $f ===\"; cat \"$f\"; }; done; } > /tmp/fteqw-dxvk.log",
    "rc=0; [ \"$frc\" -eq 0 ] && [ \"$got_a\" -eq 1 ] && [ \"$got_inp\" -eq 1 ] && [ \"$got_b\" -eq 1 ] && [ \"$got_c\" -eq 1 ] || rc=1",
    `printf '%s rc=%s\\n' '${lbl}_END' "$rc"`,
    'exit "$rc"',
  ].join("; ");
}

function parseSavePose(path) {
  if (!existsSync(path)) return null;
  const txt = readFileSync(path, "utf8");
  // Find player entity block (classname "player") in plain-text Quake/FTEQW legacy .sav.
  const blocks = txt.match(/\{[^{}]*"classname"\s+"player"[^{}]*\}/g);
  const block = blocks?.[0] ?? null;
  if (!block) return { found: false, bytes: txt.length, sample: txt.slice(0, 600) };
  const vec = (key) => {
    const m = new RegExp(`"${key}"\\s+"([^"]+)"`).exec(block);
    if (!m) return null;
    return m[1].trim().split(/\s+/).map(Number);
  };
  const num = (key) => {
    const m = new RegExp(`"${key}"\\s+"([^"]+)"`).exec(block);
    return m ? Number(m[1]) : null;
  };
  return {
    found: true,
    origin: vec("origin"),
    angles: vec("angles"),
    vAngle: vec("v_angle"),
    ammoShells: num("ammo_shells"),
    health: num("health"),
    weapon: num("weapon"),
    bytes: txt.length,
  };
}

function validPose(p) {
  return Boolean(
    p?.found === true &&
    Array.isArray(p.origin) && p.origin.length === 3 && p.origin.every(Number.isFinite) &&
    Array.isArray(p.angles) && p.angles.length === 3 && p.angles.every(Number.isFinite) &&
    Number.isFinite(p.ammoShells),
  );
}

function poseDelta(a, b) {
  if (!validPose(a) || !validPose(b)) return null;
  const dxy = Math.hypot(b.origin[0] - a.origin[0], b.origin[1] - a.origin[1]);
  const dz = Math.abs(b.origin[2] - a.origin[2]);
  const dist = Math.hypot(dxy, dz);
  const dyaw = Math.abs(b.angles[1] - a.angles[1]);
  const dAmmo = a.ammoShells - b.ammoShells;
  return { dxy, dz, dist, dyaw, dAmmo };
}

function decodeAndSaveFrame(dir, stem, tag) {
  const xwdPath = join(dir, `${stem}.${tag}.xwd`);
  if (!existsSync(xwdPath)) return { ok: false, error: `missing_${tag}` };
  const buf = readFileSync(xwdPath);
  if (buf.length < 100) return { ok: false, error: `short_${tag}` };
  const img = xwdMod.decodeXwd(buf);
  const png = xwdMod.encodePng(img);
  const outPng = join(dir, `${stem}-${tag}.png`);
  writeFileSync(outPng, png);
  const cols = new Set();
  let nonBlack = 0;
  for (let i = 0; i < img.data.length; i += 4) {
    const r = img.data[i], g = img.data[i + 1], b = img.data[i + 2];
    cols.add((r << 16) | (g << 8) | b);
    if (r + g + b > 24) nonBlack++;
  }
  return { ok: cols.size >= 16 && nonBlack > 5000, img, bytes: png.length, colours: cols.size, nonBlack, sha256: sha256Buf(png) };
}

function pixelDiff(a, b) {
  if (!a?.img || !b?.img || a.img.width !== b.img.width || a.img.height !== b.img.height) return -1;
  let changed = 0;
  for (let i = 0; i < a.img.data.length; i += 4) {
    if (a.img.data[i] !== b.img.data[i] || a.img.data[i + 1] !== b.img.data[i + 1] || a.img.data[i + 2] !== b.img.data[i + 2]) changed++;
  }
  return changed;
}

function classifyRendererEvidence(conText, dxvkText) {
  const hasGlFallback = /OpenGL renderer initialized/i.test(conText);
  const hasDxvkBanner = /D3D11CoreCreateDevice|DXVK:|Effective configuration|Device name:|kwvk/i.test(dxvkText);
  const apiInit = /Direct3D ?11|D3D11 renderer initialized|Setting windowed mode.*D3D ?11/i.test(conText);
  return { hasGlFallback, hasDxvkBanner, apiInit, confirmedDxvk: !hasGlFallback && hasDxvkBanner && apiInit };
}

function parseBridgeLog(text) {
  const ready = /XTEST_READY[^\n]*/.exec(text)?.[0] ?? null;
  const summaryM = /BRIDGE_SUMMARY presses=(\d+) releases=(\d+) ignored=(\d+) held_end=(\d+)/.exec(text);
  const evLines = text.split(/\r?\n/).filter((l) => l.startsWith("EV_KEY "));
  const lastHeldM = evLines.length ? /held=(\d+)/.exec(evLines.at(-1)) : null;
  return {
    readyLine: ready,
    hasReady: Boolean(ready),
    presses: summaryM ? Number(summaryM[1]) : evLines.filter((l) => l.includes("down=1")).length,
    releases: summaryM ? Number(summaryM[2]) : evLines.filter((l) => l.includes("down=0")).length,
    heldEnd: summaryM ? Number(summaryM[4]) : (lastHeldM ? Number(lastHeldM[1]) : 0),
    eventCount: evLines.length,
    sampleEvents: evLines.slice(0, 12),
  };
}

async function runOne(pairNo, mode) {
  const stem = `pair-${pairNo}-${mode}`;
  const dir = join(outRoot, stem);
  mkdirSync(dir, { recursive: true });
  const build = join(upstream, "vendor/build");
  const files = {};
  const add = (as, path) => {
    if (statSync(path).isDirectory()) for (const f of readdirSync(path)) add(`${as}/${f}`, join(path, f));
    else files[as] = path;
  };
  for (const f of ["kw-wine", "kw-wine-env", "kw-dxvk"]) add(f, join(upstream, "test/wine", f));
  add("pe", join(upstream, "vendor/build/wine/pe/x86_64"));
  add("files", gameFiles);
  for (const [a, d] of [["arm64", ""], ["x86_64", "x86_64/"], ["i386", "i386/"]]) {
    for (const f of ["libvulkan_kw.so", "kw_icd.json"]) {
      if (existsSync(join(build, "vk", d, f))) add(`icd/${a}/${f}`, join(build, "vk", d, f));
    }
  }

  const setup = `set -e
install -m 755 /mnt/wine-test/kw-* /usr/local/bin/
install -m 755 /mnt/wine-test/files/evdev_to_xtest /usr/local/bin/evdev_to_xtest
cd /mnt/wine-test/icd
cp arm64/libvulkan_kw.so /usr/lib/kw/libvulkan_kw.so
for a in x86_64 i386; do [ ! -d $a ] || { mkdir -p /usr/lib/kw/$a; cp $a/* /usr/lib/kw/$a/; }; done
mkdir -p /opt/wine; mountpoint -q /opt/wine || mount -o ro "$(blkid -L kwwine)" /opt/wine
mkdir -p /tmp/.X11-unix; chmod 1777 /tmp/.X11-unix
setsid runuser -u user -- Xvfb :9 -noreset -screen 0 1024x768x24 -nolisten tcp </dev/null >/tmp/xvfb.log 2>&1 &
for i in $(seq 100); do [ -S /tmp/.X11-unix/X9 ] && break; sleep 0.1; done
ls -la /dev/input/ 2>&1 || true
: > /tmp/evdev-bridge.log; chmod 644 /tmp/evdev-bridge.log
setsid /usr/local/bin/evdev_to_xtest /dev/input/event0 /tmp/.X11-unix/X9 /tmp/evdev-bridge.log </dev/null >/tmp/evdev-bridge.err 2>&1 &
echo $! > /tmp/evdev-bridge.pid
for i in $(seq 100); do grep -q XTEST_READY /tmp/evdev-bridge.log && break; sleep 0.1; done
cat /tmp/evdev-bridge.log
cat /tmp/evdev-bridge.err 2>&1 || true
ls /dev/dri; ls /tmp/.virgl_test 2>&1 || :`;

  const env = `. /etc/profile; export DISPLAY=:9 GALLIUM_DRIVER=virpipe LIBGL_ALWAYS_SOFTWARE=1 'KWVK_STATS=1'; . kw-wine-env wow64`;
  const stepCmd = `${env}\n{ ${makeGameCmd(pairNo, mode)}\n} & p=$!\ni=0; while kill -0 $p 2>/dev/null && [ $i -lt 2250 ]; do sleep 0.2; i=$((i+1)); done\nif kill -0 $p 2>/dev/null; then echo "TIMEOUT after 450 s"; wineserver -k; kill -9 $p; r=124; else wait $p; r=$?; fi\nexit $r`;
  const getFiles = [
    "/tmp/fta.xwd", "/tmp/ftb.xwd", "/tmp/ftc.xwd",
    "/tmp/ci_a.sav", "/tmp/ci_b.sav", "/tmp/ci_c.sav",
    "/tmp/evdev-bridge.log", "/tmp/fteqw-key.log", "/tmp/fteqw-con.log", "/tmp/fteqw-dxvk.log",
  ];
  const config = {
    files: Object.keys(files),
    setup,
    steps: [
      { name: stem, cmd: stepCmd, user: "user" },
      ...getFiles.map((f) => ({ name: `${stem}-get`, as: `${stem}.${f.split("/").at(-1)}`, cmd: `cat '${f}' 2>/dev/null || true`, user: "user" })),
    ],
    mem: 3072,
    cpus: 1,
    capture: true,
    sound: true,
  };
  const images = {
    "unkernel.wasm": join(bundle, manifest.assets.kernel.path),
    "debian.erofs": join(build, "distro/debian.erofs"),
    "wine-data.img": join(bundle, manifest.assets.wineData.path),
    "wine-opt.ext4": join(build, "wine/wine-opt.ext4"),
  };
  const pageJs = makeBrowserPageJs();
  const pageHtml = `<!doctype html><meta charset="utf-8"><title>Z3 ABI10 FTEQW Input</title><body tabindex="0" style="margin:0;background:#111;color:#eee"><div id="status">Z3</div><script type="module" src="./browser-page.js"></script></body>`;

  const isolated = { "cross-origin-opener-policy": "same-origin", "cross-origin-embedder-policy": "require-corp" };
  const pageLog = join(dir, "page.log");
  const consoleLog = join(dir, "console.log");
  writeFileSync(pageLog, "");
  writeFileSync(consoleLog, "");

  let resolveResult;
  const resultPromise = new Promise((r) => (resolveResult = r));
  let activePage = null;
  const actionLog = { mode, keys: mode === "input" ? INPUT_KEYS : [], holdMs, triggered: false, downCalls: 0, upCalls: 0, kbOpenAtTrigger: null, error: null };

  const sendFile = (req, res, file, type) => {
    const st = statSync(file);
    const h = { "content-type": type, "accept-ranges": "bytes", "cache-control": "no-cache", ...isolated };
    const m = /^bytes=(\d+)-(\d*)$/.exec(req.headers.range || "");
    let start = 0, end = st.size - 1, status = 200;
    if (m) {
      start = Number(m[1]);
      if (m[2]) end = Math.min(Number(m[2]), st.size - 1);
      status = 206;
      h["content-range"] = `bytes ${start}-${end}/${st.size}`;
    }
    h["content-length"] = String(end - start + 1);
    res.writeHead(status, h);
    if (req.method === "HEAD" || !st.size) res.end();
    else createReadStream(file, { start, end }).pipe(res);
  };

  const server = createServer(async (req, res) => {
    const url = new URL(req.url, "http://x"), p = decodeURIComponent(url.pathname);
    if (req.method === "POST") {
      const chunks = [];
      for await (const c of req) chunks.push(c);
      const body = Buffer.concat(chunks);
      if (p === "/trigger-input") {
        actionLog.triggered = true;
        try {
          const info = JSON.parse(body.toString("utf8") || "{}");
          actionLog.kbOpenAtTrigger = Boolean(info.kbOpen);
          if (mode === "input") {
            if (!activePage) throw new Error("playwright_page_missing");
            await activePage.click("body").catch(() => {});
            for (const k of INPUT_KEYS) {
              await activePage.keyboard.down(k);
              actionLog.downCalls++;
            }
            await new Promise((r) => setTimeout(r, holdMs));
            for (const k of [...INPUT_KEYS].reverse()) {
              await activePage.keyboard.up(k);
              actionLog.upCalls++;
            }
            // Diagnostic-only Enter after releasing keys: reveals if console/prompt captured w/d/ /t.
            await activePage.keyboard.press("Enter");
            await new Promise((r) => setTimeout(r, 500));
          } else {
            await new Promise((r) => setTimeout(r, holdMs + 500));
          }
        } catch (err) {
          actionLog.error = String(err?.stack || err);
        }
        res.writeHead(200, { "content-type": "application/json", ...isolated });
        res.end(JSON.stringify(actionLog));
        return;
      }
      res.end("ok");
      if (p === "/log") writeFileSync(pageLog, readFileSync(pageLog, "utf8") + `${body}\n`);
      else if (p === "/console") writeFileSync(consoleLog, readFileSync(consoleLog, "utf8") + body.toString("utf8"));
      else if (p.startsWith("/file/") && /^[\w.-]+$/.test(p.slice(6))) writeFileSync(join(dir, p.slice(6)), body);
      else if (p.startsWith("/step/") && /^[\w.@+:-]+$/.test(p.slice(6))) writeFileSync(join(dir, `${p.slice(6)}.log`), body);
      else if (p === "/result") resolveResult(body.toString("utf8"));
      return;
    }
    if (p === "/config.json") return res.writeHead(200, isolated), res.end(JSON.stringify(config));
    if (p === "/browser.html") return res.writeHead(200, { "content-type": "text/html", ...isolated }), res.end(pageHtml);
    if (p === "/browser-page.js") return res.writeHead(200, { "content-type": "text/javascript", ...isolated }), res.end(pageJs);
    if (p.startsWith("/files/") && files[p.slice(7)]) return sendFile(req, res, files[p.slice(7)], "application/octet-stream");
    if (p.startsWith("/img/") && images[p.slice(5)]) return sendFile(req, res, images[p.slice(5)], p.endsWith(".wasm") ? "application/wasm" : "application/octet-stream");
    if (p === "/js/kwvk-naga.wasm") return sendFile(req, res, join(build, "vk/kwvk-naga.wasm"), "application/wasm");
    const rel = normalize(p.slice(1)), file = join(overlay, rel);
    if (rel.startsWith("js/") && !relative(overlay, file).startsWith("..") && existsSync(file) && statSync(file).isFile()) {
      if (!file.endsWith(".ts")) return sendFile(req, res, file, file.endsWith(".wasm") ? "application/wasm" : "text/javascript");
      res.writeHead(200, { "content-type": "text/javascript", "cache-control": "no-store", ...isolated });
      return res.end(stripTypeScriptTypes(readFileSync(file, "utf8"), { mode: "strip", sourceUrl: rel }));
    }
    res.writeHead(404);
    res.end();
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const port = server.address().port;
  const cdpPort = 9220 + pairNo * 2 + (mode === "input" ? 1 : 0);
  const userData = join(dir, "chromium-profile");
  const chrome = spawn(
    chromeMod.playwrightChromium(),
    [...chromeMod.webgpuFlags(false), `--remote-debugging-port=${cdpPort}`, "--no-first-run", `--user-data-dir=${userData}`, "about:blank"],
    { stdio: ["ignore", "ignore", "pipe"] },
  );
  let chromeErr = "";
  chrome.stderr.on("data", (d) => (chromeErr += d));
  let browser = null;
  let body = null;
  try {
    for (let i = 0; i < 60; i++) {
      try { browser = await chromium.connectOverCDP(`http://127.0.0.1:${cdpPort}`); break; } catch { await new Promise((r) => setTimeout(r, 250)); }
    }
    if (!browser) throw new Error("failed_to_connect_cdp");
    const ctx = browser.contexts()[0];
    activePage = ctx.pages()[0] || await ctx.newPage();
    activePage.on("pageerror", (err) => {
      console.error(`PAGEERROR(${stem}): ${String(err?.stack || err)}`);
      writeFileSync(pageLog, readFileSync(pageLog, "utf8") + `[pageerror] ${String(err?.stack || err)}\n`);
    });
    await activePage.goto(`http://127.0.0.1:${port}/browser.html`, { waitUntil: "domcontentloaded" });
    body = await Promise.race([
      resultPromise,
      new Promise((r) => setTimeout(() => r(JSON.stringify({ error: "timeout_waiting_for_result" })), 5 * 60 * 1000)),
    ]);
  } finally {
    try { await browser?.close(); } catch {}
    chrome.kill("SIGKILL");
    server.close();
  }
  writeFileSync(join(dir, "chromium.log"), chromeErr);
  writeFileSync(join(dir, "result.json"), body || "{}");
  const vmReport = JSON.parse(body || "{}");
  const stepLog = existsSync(join(dir, `${stem}.log`)) ? readFileSync(join(dir, `${stem}.log`), "utf8") : "";
  const fteCon = existsSync(join(dir, `${stem}.fteqw-con.log`)) ? readFileSync(join(dir, `${stem}.fteqw-con.log`), "utf8") : "";
  const fteDxvk = existsSync(join(dir, `${stem}.fteqw-dxvk.log`)) ? readFileSync(join(dir, `${stem}.fteqw-dxvk.log`), "utf8") : "";
  const bridgeTxt = existsSync(join(dir, `${stem}.evdev-bridge.log`)) ? readFileSync(join(dir, `${stem}.evdev-bridge.log`), "utf8") : "";
  const pageTxt = existsSync(pageLog) ? readFileSync(pageLog, "utf8") : "";
  const combined = `${pageTxt}\n${stepLog}\n${fteCon}\n${fteDxvk}\n${bridgeTxt}`;

  const fA = decodeAndSaveFrame(dir, stem, "fta");
  const fB = decodeAndSaveFrame(dir, stem, "ftb");
  const fC = decodeAndSaveFrame(dir, stem, "ftc");
  const diffAB = pixelDiff(fA, fB);
  const diffBC = pixelDiff(fB, fC);

  const poseA = parseSavePose(join(dir, `${stem}.ci_a.sav`));
  const poseB = parseSavePose(join(dir, `${stem}.ci_b.sav`));
  const poseC = parseSavePose(join(dir, `${stem}.ci_c.sav`));
  const deltaAB = poseDelta(poseA, poseB);
  const deltaBC = poseDelta(poseB, poseC);

  const renEv = classifyRendererEvidence(fteCon, fteDxvk);
  const bridge = parseBridgeLog(bridgeTxt);
  const refusals = oracle.countCaptureShaderRefusals(dir);
  const unsupported = oracle.findUnsupportedPipelineLines(combined);
  const fteRcMatch = /FTEQW_RC=(\d+)/.exec(stepLog);
  const fteRc = fteRcMatch ? Number(fteRcMatch[1]) : null;
  const grabNum = (re) => { const m = re.exec(stepLog); return m ? Number(m[1]) : null; };
  const ordering = {
    aliveA: grabNum(/ALIVE_A=(\d+)/) === 1,
    aliveB: grabNum(/ALIVE_B=(\d+)/) === 1,
    aliveC: grabNum(/ALIVE_C=(\d+)/) === 1,
    gotInputDone: grabNum(/GOT_INPUT_DONE=(\d+)/) === 1,
    tsPhaseA: grabNum(/TS_PHASE_A=(\d+)/),
    tsInputDone: grabNum(/TS_INPUT_DONE=(\d+)/),
    tsPhaseB: grabNum(/TS_PHASE_B=(\d+)/),
    tsPhaseC: grabNum(/TS_PHASE_C=(\d+)/),
  };
  ordering.strictOrderOk = Boolean(
    ordering.gotInputDone &&
    ordering.tsPhaseA !== null && ordering.tsInputDone !== null &&
    ordering.tsPhaseB !== null && ordering.tsPhaseC !== null &&
    ordering.tsPhaseA <= ordering.tsInputDone &&
    ordering.tsInputDone <= ordering.tsPhaseB &&
    ordering.tsPhaseB <= ordering.tsPhaseC,
  );
  const focusReadyM = /FOCUS_READY[^\n]*after=0x([0-9a-fA-F]+)/.exec(bridgeTxt);
  const focusAfter = focusReadyM ? parseInt(focusReadyM[1], 16) : 0;
  const rendererStats = vmReport.vk?.renderer ?? null;
  const rec = {
    pair: pairNo,
    mode,
    error: vmReport.error ?? null,
    rendererClass: oracle.classifyRenderer(vmReport.vkStatus?.adapter || "swiftshader"),
    rendererAdapter: vmReport.vkStatus?.adapter ?? "",
    perfClaimAllowed: false,
    rendererStats,
    rendererEvidence: renEv,
    fteqwRc: fteRc,
    ordering,
    focusAfterHex: `0x${focusAfter.toString(16)}`,
    focusValid: focusAfter !== 0 && focusAfter !== 1,
    shaderRefusals: refusals,
    unsupportedPipelineLines: unsupported,
    machineClose: vmReport.machineClose ?? null,
    evdevStats: vmReport.evdevStats ?? null,
    evdevState: vmReport.evdevState ?? null,
    inputTelemetry: vmReport.inputTelemetry ?? null,
    actionLog,
    bridge,
    poses: { a: poseA, b: poseB, c: poseC, deltaAB, deltaBC },
    frames: {
      a: fA.ok ? { bytes: fA.bytes, colours: fA.colours, nonBlack: fA.nonBlack, sha256: fA.sha256 } : { ok: false, error: fA.error },
      b: fB.ok ? { bytes: fB.bytes, colours: fB.colours, nonBlack: fB.nonBlack, sha256: fB.sha256 } : { ok: false, error: fB.error },
      c: fC.ok ? { bytes: fC.bytes, colours: fC.colours, nonBlack: fC.nonBlack, sha256: fC.sha256 } : { ok: false, error: fC.error },
      framesOk: Boolean(fA.ok && fB.ok && fC.ok),
      diffAB,
      diffBC,
    },
  };
  writeFileSync(join(dir, "run-summary.json"), JSON.stringify(rec, null, 2) + "\n");
  console.log(
    `Z3_INP_RUN pair=${pairNo} mode=${mode} fte_rc=${fteRc} dxvk=${renEv.confirmedDxvk} glFb=${renEv.hasGlFallback} ` +
    `alive=${ordering.aliveA}/${ordering.aliveB}/${ordering.aliveC} ord=${ordering.strictOrderOk} focus=${rec.focusAfterHex} ` +
    `kbOpen=${rec.inputTelemetry?.keyboardOpenSeen} bridgeReady=${bridge.hasReady} ` +
    `bridgeP/R/H=${bridge.presses}/${bridge.releases}/${bridge.heldEnd} ` +
    `domD/U/H=${rec.inputTelemetry?.keyDowns?.length ?? 0}/${rec.inputTelemetry?.keyUps?.length ?? 0}/${rec.inputTelemetry?.heldCodes?.length ?? -1} ` +
    `dAB=${deltaAB ? `dxy=${deltaAB.dxy.toFixed(1)},dz=${deltaAB.dz.toFixed(1)},dyaw=${deltaAB.dyaw.toFixed(1)},dammo=${deltaAB.dAmmo}` : "null"} ` +
    `dBC=${deltaBC ? `dxy=${deltaBC.dxy.toFixed(1)},dz=${deltaBC.dz.toFixed(1)},dyaw=${deltaBC.dyaw.toFixed(1)},dammo=${deltaBC.dAmmo}` : "null"} ` +
    `diffAB=${diffAB} diffBC=${diffBC} draws=${rendererStats?.draws ?? 0} presents=${rendererStats?.presents ?? 0} ` +
    `err=${rendererStats?.errors ?? -1} lost=${rendererStats?.lost ?? -1} ref=${refusals.refusals} ` +
    `halt=${rec.machineClose?.exit?.kind}/${rec.machineClose?.exit?.code}`,
  );
  return rec;
}

const pairs = [];
const failures = [];
for (let p = 1; p <= pairsCount; p++) {
  const idle = await runOne(p, "idle");
  const input = await runOne(p, "input");
  pairs.push({ pair: p, idle, input });

  for (const r of [idle, input]) {
    const tag = `p${p}_${r.mode}`;
    if (r.error) failures.push(`${tag}:page_error=${r.error}`);
    if (!r.rendererEvidence.confirmedDxvk) failures.push(`${tag}:dxvk_not_confirmed`);
    if (r.fteqwRc !== 0) failures.push(`${tag}:fteqw_rc=${r.fteqwRc}`);
    if (!r.frames.framesOk) failures.push(`${tag}:frames_not_ok`);
    if (r.shaderRefusals.refusals !== 0) failures.push(`${tag}:shader_refusals=${r.shaderRefusals.refusals}`);
    if (r.unsupportedPipelineLines.length > 0) failures.push(`${tag}:unsupported_pipelines`);
    if (!r.bridge.hasReady) failures.push(`${tag}:evdev_xtest_not_ready`);
    if (!r.focusValid) failures.push(`${tag}:invalid_focus=${r.focusAfterHex}`);
    if (!r.ordering.aliveA || !r.ordering.aliveB || !r.ordering.aliveC) failures.push(`${tag}:not_alive_abc=${JSON.stringify(r.ordering)}`);
    if (!r.ordering.strictOrderOk) failures.push(`${tag}:bad_release_ordering=${JSON.stringify(r.ordering)}`);
    if (!validPose(r.poses.a) || !validPose(r.poses.b) || !validPose(r.poses.c)) failures.push(`${tag}:missing_or_nonfinite_save_pose_abc`);
    const st = r.rendererStats;
    if (!st || (st.draws ?? 0) <= 0 || (st.presents ?? 0) <= 0 || (st.errors ?? 0) !== 0 || (st.lost ?? 0) !== 0) {
      failures.push(`${tag}:bad_renderer_stats=${JSON.stringify(st)}`);
    }
    const mc = r.machineClose;
    if (!mc || mc.timedOut || mc.syncExitCode !== 0 || mc.poweroffMarker !== true || mc.exit?.code !== 0 || mc.exit?.kind !== "halt" || mc.exit?.reason !== "halt") {
      failures.push(`${tag}:bad_vm_close=${JSON.stringify(mc)}`);
    }
  }
  // Idle control must have ZERO injected input and ZERO XY/Z/yaw/ammo change.
  if (idle.bridge.presses !== 0 || idle.bridge.releases !== 0) failures.push(`p${p}_idle:unexpected_keys`);
  const idAB = idle.poses.deltaAB;
  const idBC = idle.poses.deltaBC;
  if (!idAB || !idBC || idAB.dxy > 1.0 || idAB.dz > 1.0 || idAB.dyaw > 0.5 || idAB.dAmmo !== 0 || idBC.dxy > 1.0 || idBC.dz > 1.0 || idBC.dyaw > 0.5 || idBC.dAmmo !== 0) {
    failures.push(`p${p}_idle:unexpected_motion_or_ammo=${JSON.stringify({ idAB, idBC })}`);
  }
  // Input arm must prove real browser key down + up + release + causal pose/ammo delta + no stuck keys (NO bypass!).
  if (input.actionLog.error) failures.push(`p${p}_input:action_err=${input.actionLog.error}`);
  if (input.actionLog.downCalls !== INPUT_KEYS.length || input.actionLog.upCalls !== INPUT_KEYS.length) {
    failures.push(`p${p}_input:bad_playwright_calls=${input.actionLog.downCalls}/${input.actionLog.upCalls}`);
  }
  if (!input.inputTelemetry?.keyboardOpenSeen) failures.push(`p${p}_input:keyboard_never_open`);
  if ((input.inputTelemetry?.heldCodes?.length ?? 1) !== 0) failures.push(`p${p}_input:dom_stuck_keys=${JSON.stringify(input.inputTelemetry?.heldCodes)}`);
  if (input.bridge.presses < INPUT_KEYS.length || input.bridge.releases < INPUT_KEYS.length || input.bridge.heldEnd !== 0) {
    failures.push(`p${p}_input:bridge_mismatch=${JSON.stringify(input.bridge)}`);
  }
  const inAB = input.poses.deltaAB;
  const inBC = input.poses.deltaBC;
  const vsIdle = poseDelta(idle.poses.b, input.poses.b);
  input.deltaVsIdleB = vsIdle;
  if (!inAB || !inBC || !vsIdle) {
    failures.push(`p${p}_input:missing_pose_delta_abc_or_idle=${JSON.stringify({ inAB, inBC, vsIdle })}`);
  } else {
    const causalPose = inAB.dxy > 5.0 || inAB.dyaw > 2.0;
    const causalAmmo = inAB.dAmmo > 0;
    const distinctFromIdle = vsIdle.dxy > 5.0 || vsIdle.dyaw > 2.0 || vsIdle.dAmmo > 0;
    if (!causalPose && !causalAmmo) failures.push(`p${p}_input:no_causal_xy_yaw_or_ammo_change=${JSON.stringify(inAB)}`);
    if (!distinctFromIdle) failures.push(`p${p}_input:not_distinct_from_idle=${JSON.stringify(vsIdle)}`);
    if (inBC.dAmmo > 0) failures.push(`p${p}_input:stuck_attack_after_release=${JSON.stringify(inBC)}`);
    if (inBC.dxy > 15.0 || inBC.dyaw > 5.0) failures.push(`p${p}_input:stuck_movement_after_release=${JSON.stringify(inBC)}`);
  }
}

const summary = {
  schema: "kwfex-z3-abi10-fteqw-dxvk-input-summary/v1",
  unkernelPin: "242405bba3ba617b63044c03e6d7d8ce53bf82f1",
  unkernelUntouched: true,
  diagnosticOverlay: "kwfex#94@e76bcdbefa0d921ab34c9320242e0febcdeed6f7",
  sourceBundleArtifactId: 18263729044,
  sourceBundleRunId: 52806943942,
  game: "FTEQW 2025-09-27 (c781d13, GPL-2.0) + LibreQuake v0.09-beta lite (BSD-3-Clause)",
  map: "lq_e0m1",
  api: "d3d11",
  inputRoute: "Playwright page.keyboard -> DOM keydown/keyup -> domCodeToLinux -> vm.evdev.key -> kwinput(/dev/input/event0) -> evdev_to_xtest(X11 XTEST :9) -> Xvfb -> Wine -> fteqw64.exe",
  inputKeys: INPUT_KEYS,
  holdMs,
  scriptedMovement: false,
  rendererClass: "swiftshader_functional_only",
  perfClaimAllowed: false,
  status: failures.length === 0 ? "PASS" : "BLOCKED",
  failures,
  pairs,
};
writeFileSync(join(outRoot, "fteqw-dxvk-input-summary.json"), JSON.stringify(summary, null, 2) + "\n");
console.log(`Z3_FTEQW_DXVK_INPUT_SUMMARY status=${summary.status} pairs=${pairs.length} failures=${failures.length}`);
if (failures.length > 0) {
  console.error("FAILURES:", JSON.stringify(failures, null, 2));
  process.exit(1);
}
console.log(`Z3_FTEQW_DXVK_INPUT_DUAL_PASS pairs=${pairsCount} same_page_vm_halt=PASS refusals=0`);
