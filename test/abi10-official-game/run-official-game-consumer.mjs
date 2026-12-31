// SPDX-License-Identifier: MIT
// Executable FTEQW + LibreQuake (lq_e0m1, DXVK 1.10.3 D3D11) in-session consumer
// module conforming to OFFICIAL-PAGE-CONSUMER-CONTRACT-V1.md.
//
// Invoked by C3's official-page runner (#104) INSIDE an active browser session
// (wland/Xwayland + normal kw-wine-env + official browser input path).
// Zero Xvfb/XTEST bridge, zero scripted movement, zero bundle rebuilds,
// zero separate-boot shutdown substitutes.

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import {
  PINNED_C3_INTERFACE,
  PINNED_GAME,
  buildFteqwArgs,
  buildOfficialGameCfg,
  buildOfflineInstalledLst,
  buildReleaseGateCfg,
  parseSavePose,
  poseDelta,
  validateEnvIdentity,
  validateInteractiveVmExit,
} from "./official-game-contract.mjs";

export const CONSUMER_CONTRACT_VERSION = "official-page-consumer-v1";
export const CONSUMER_SCENARIO_ID = "z3-fteqw-dxvk-official-game";

const DEFAULT_GUEST_DIR = "/tmp/fteqw";
const DEFAULT_GUEST_BASEDIR = "Z:\\tmp\\fteqw";
const DEFAULT_HOLD_MS = 3000;
const DEFAULT_POLL_MS = 250;
const DEFAULT_PHASE_TIMEOUT_MS = 120_000;
const DEFAULT_QUIT_TIMEOUT_MS = 30_000;
const DEFAULT_SHUTDOWN_TIMEOUT_MS = 60_000;

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
const sha256Hex = (buf) => crypto.createHash("sha256").update(buf).digest("hex");
const shQuote = (s) => `'${String(s).replaceAll("'", "'\\''")}'`;

function decodeText(bytes) {
  if (!bytes) return "";
  if (typeof bytes === "string") return bytes;
  return Buffer.from(bytes).toString("utf8");
}

function detectRendererEvidence(conLog, dxvkLog, rendererSnap) {
  const combined = `${conLog}\n${dxvkLog}`;
  const hasDxvkBanner =
    /DXVK\s+v?1\.10\.3/i.test(combined) ||
    /D3D11\s+Adaptor:\s*kwvk/i.test(combined) ||
    /Direct3D11\s+renderer\s+initialized/i.test(combined) ||
    /DXVK/i.test(dxvkLog);
  const apiInit =
    /Direct3D11\s+renderer\s+initialized/i.test(conLog) ||
    /Setting windowed mode .* Direct3D11/i.test(conLog);
  const explicitGlFallback =
    /llvmpipe|OpenGL renderer initialized|GLX|libGL\.so|WGL/i.test(conLog) ||
    rendererSnap?.glFallback === true;
  const rendererAdapter = String(rendererSnap?.adapter ?? rendererSnap?.rendererAdapter ?? "");
  const rendererClass = /swiftshader/i.test(rendererAdapter)
    ? "swiftshader_functional_only"
    : rendererSnap?.rendererClass ?? "swiftshader_functional_only";
  const draws = Number(rendererSnap?.draws ?? rendererSnap?.stats?.draws ?? 0);
  const presents = Number(rendererSnap?.presents ?? rendererSnap?.stats?.presents ?? 0);
  const errors = Number(rendererSnap?.errors ?? rendererSnap?.stats?.errors ?? 0);
  const lost = Number(rendererSnap?.lost ?? rendererSnap?.stats?.lost ?? 0);
  const shaderRefusals = Number(rendererSnap?.shaderRefusals ?? rendererSnap?.refusals ?? 0);
  const hasGlFallback = Boolean(explicitGlFallback || (!hasDxvkBanner && !apiInit));
  const confirmedDxvk = Boolean(hasDxvkBanner && apiInit && !explicitGlFallback);
  return {
    rendererClass,
    rendererAdapter,
    hasDxvkBanner,
    apiInit,
    hasGlFallback,
    confirmedDxvk,
    stats: { draws, presents, errors, lost, shaderRefusals },
  };
}

function countWineWmKeys(keyLog) {
  if (!keyLog) return null;
  const matches = keyLog.match(/\bWM_(?:SYS)?KEY(?:DOWN|UP)\b/g);
  return matches ? matches.length : 0;
}

async function safeReadGuestFile(relay, guestPath) {
  try {
    const data = await relay.readFile(guestPath);
    return data && data.length > 0 ? data : null;
  } catch {
    return null;
  }
}

async function waitForGuestMarker(relay, checkCmd, timeoutMs, pollMs) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const res = await relay.exec(checkCmd, { timeoutMs: 15_000 });
    if (res.exitCode === 0 && res.stdout.includes("READY")) {
      return true;
    }
    await sleep(pollMs);
  }
  return false;
}

async function isGuestPidAlive(relay, pidFile) {
  const res = await relay.exec(
    `test -s ${shQuote(pidFile)} && kill -0 "$(cat ${shQuote(pidFile)})" 2>/dev/null && echo ALIVE || echo DEAD`,
    { timeoutMs: 10_000 },
  );
  return res.exitCode === 0 && res.stdout.includes("ALIVE");
}

async function captureViewportPng(page, filePath, relName, artifacts) {
  await page.screenshot({ path: filePath });
  const buf = fs.readFileSync(filePath);
  artifacts.push(relName);
  return {
    file: relName,
    bytes: buf.length,
    sha256: sha256Hex(buf),
    ok: buf.length > 24 && buf.subarray(0, 8).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a])),
  };
}

async function focusOfficialCanvas(page) {
  const canvas = page.locator("canvas").first();
  try {
    const box = await canvas.boundingBox();
    if (box && box.width > 0 && box.height > 0) {
      const cx = Math.round(box.x + box.width / 2);
      const cy = Math.round(box.y + box.height / 2);
      await page.mouse.click(cx, cy);
      return { focused: true, target: "canvas", x: cx, y: cy, width: box.width, height: box.height };
    }
  } catch {
    // Fall through to viewport center click only if canvas locator fails.
  }
  const vp = page.viewportSize?.() ?? { width: 1024, height: 768 };
  const cx = Math.round(vp.width / 2);
  const cy = Math.round(vp.height / 2);
  await page.mouse.click(cx, cy);
  return { focused: true, target: "viewport_center", x: cx, y: cy, width: vp.width, height: vp.height };
}

function normalizeRuntimeMeta(meta, contract) {
  const matched = contract?.matchedX86DesktopRelay ?? {};
  const stock = contract?.officialStockPage ?? {};
  const wineFlavour = String(meta?.wineFlavour ?? "");
  const isArm = wineFlavour === "proton-arm64";
  const icdPath = String(meta?.icdPath ?? "");
  const icdArch = String(
    meta?.icdArch ??
      (isArm ? "aarch64" : icdPath.includes("x86_64") ? "x86_64" : ""),
  );
  return {
    wineFlavour,
    unixElfArch: String(meta?.unixElfArch ?? ""),
    icdPath,
    icdArch,
    wsi: String(meta?.displayBackend ?? meta?.wsi ?? "xwayland"),
    dxvkVersion: String(
      matched.dxvkVersion ?? stock.dxvkVersion ?? PINNED_GAME.dxvkVersion,
    ),
    displayBackend: String(meta?.displayBackend ?? ""),
    audioBackend: String(meta?.audioBackend ?? ""),
    noSoundFlag: /nosound|null/i.test(String(meta?.audioBackend ?? "")),
  };
}

function loadOptionalIdlePoseB(scenarioOptions, outDir) {
  if (scenarioOptions?.idlePoseB) return scenarioOptions.idlePoseB;
  const candidate = scenarioOptions?.idleResultPath
    ? String(scenarioOptions.idleResultPath)
    : path.join(outDir, "idle-result.json");
  if (!fs.existsSync(candidate)) return null;
  try {
    const parsed = JSON.parse(fs.readFileSync(candidate, "utf8"));
    return parsed?.metrics?.poses?.b ?? null;
  } catch {
    return null;
  }
}

/**
 * Executed by C3's in-session official-page runner INSIDE the active browser session
 * BEFORE page/VM teardown.
 *
 * Each invocation executes one live game arm on the session's own KW.vm:
 *   - runIndex === 1 (default): "idle" control (zero browser key events)
 *   - runIndex === 2 (default): "input" arm (real Playwright keyboard.down/up)
 * Explicit ctx.scenarioOptions.mode ("idle" | "input") overrides the default.
 * Always calls ctx.shutdownSamePageVm() before returning, even on failure.
 */
export async function runOfficialPageScenario(ctx) {
  const failures = [];
  const artifacts = [];
  let firstBrokenHop = null;
  const fail = (hop, msg) => {
    if (!firstBrokenHop) firstBrokenHop = hop;
    failures.push(msg);
  };

  if (!ctx || typeof ctx !== "object" || !ctx.outDir) {
    throw new Error("official-page consumer requires ctx with writable outDir");
  }
  fs.mkdirSync(ctx.outDir, { recursive: true });

  const opts = ctx.scenarioOptions ?? {};
  const runIndex = Number(ctx.runIndex ?? 1);
  const mode = String(opts.mode ?? (runIndex === 1 ? "idle" : "input"));
  if (!["idle", "input"].includes(mode)) {
    throw new Error(`unsupported scenario mode: ${mode}`);
  }

  const guestDir = String(opts.guestDir ?? DEFAULT_GUEST_DIR);
  const guestBasedir = String(opts.guestBasedir ?? DEFAULT_GUEST_BASEDIR);
  const guestExe = `${guestDir}/fteqw64.exe`;
  const pidFile = `${guestDir}/fteqw.pid`;
  const rcFile = `${guestDir}/fteqw.rc`;
  const conLogPath = `${guestDir}/fte/ci_phase_c.log`;
  const conLogFallbackA = `${guestDir}/fte/ci_phase_a.log`;
  const dxvkLogPath = `${guestDir}/fteqw64_d3d11.log`;
  const wineLogPath = `${guestDir}/fteqw-stdout.log`;
  const holdMs = Number(opts.holdMs ?? DEFAULT_HOLD_MS);
  const pollMs = Number(opts.pollMs ?? DEFAULT_POLL_MS);
  const phaseTimeoutMs = Number(opts.phaseTimeoutMs ?? DEFAULT_PHASE_TIMEOUT_MS);
  const quitTimeoutMs = Number(opts.quitTimeoutMs ?? DEFAULT_QUIT_TIMEOUT_MS);
  const shutdownTimeoutMs = Number(opts.shutdownTimeoutMs ?? DEFAULT_SHUTDOWN_TIMEOUT_MS);
  const inputKeys = Array.isArray(opts.inputKeys) && opts.inputKeys.length > 0
    ? opts.inputKeys.map(String)
    : [...PINNED_GAME.stockInputKeys];
  const api = String(opts.api ?? "d3d11");

  let runtimeMeta = {
    wineFlavour: "",
    unixElfArch: "",
    icdPath: "",
    icdArch: "",
    displayBackend: "",
    audioBackend: "",
  };
  let machineClose = null;
  let rendererClass = "swiftshader_functional_only";
  const metrics = {
    mode,
    map: PINNED_GAME.map,
    api,
    dxvkVersion: PINNED_GAME.dxvkVersion,
    scriptedMovement: false,
    inputRoute: "official_page_playwright_keyboard_to_wland_xwayland_wine_fteqw",
    focus: null,
    input: { keys: mode === "input" ? inputKeys : [], keyDowns: [], keyUps: [], heldAfterRelease: 0 },
    ordering: {
      aliveA: false,
      aliveB: false,
      aliveC: false,
      gotInputDone: false,
      tsPhaseA: null,
      tsInputDone: null,
      tsPhaseB: null,
      tsPhaseC: null,
      strictOrderOk: false,
    },
    frames: {},
    poses: {},
    deltaAB: null,
    deltaBC: null,
    deltaVsIdleB: null,
    rendererEvidence: null,
    audioSnapshot: null,
    updateDialogVisible: false,
    wineWmKeyCount: null,
    gameRc: null,
    firstBrokenHop: null,
  };

  try {
    // 1. Validate consumer contract version & pinned C3 #104 bundle artifact.
    if (ctx.contractVersion !== CONSUMER_CONTRACT_VERSION) {
      fail("official_page_boot", `bad_contract_version=${ctx.contractVersion}`);
    }
    const bundleArtifactId = String(ctx.contract?.frozenBundle?.bundleArtifact?.artifactId ?? "");
    if (bundleArtifactId === PINNED_C3_INTERFACE.supersededBundleArtifactId) {
      fail("official_page_boot", "superseded_bundle_18263729044_forbidden");
    } else if (bundleArtifactId && bundleArtifactId !== PINNED_C3_INTERFACE.frozenBundleArtifactId) {
      fail("official_page_boot", `unexpected_bundle_artifact=${bundleArtifactId}`);
    }

    // 2. Snapshot & validate runtime architecture identity (06:57 CST guard).
    const rawMeta = await ctx.telemetry.snapshotRuntimeMeta();
    const envNorm = normalizeRuntimeMeta(rawMeta, ctx.contract);
    runtimeMeta = {
      wineFlavour: envNorm.wineFlavour,
      unixElfArch: envNorm.unixElfArch,
      icdPath: envNorm.icdPath,
      icdArch: envNorm.icdArch,
      displayBackend: envNorm.displayBackend,
      audioBackend: envNorm.audioBackend,
    };
    const compareAgainst = opts.expectedFlavour
      ? {
          wineFlavour: String(opts.expectedFlavour),
          unixElfArch: String(opts.expectedUnixElfArch ?? (opts.expectedFlavour === "proton-arm64" ? "aarch64" : "x86_64")),
          wsi: envNorm.wsi,
          dxvkVersion: envNorm.dxvkVersion,
        }
      : undefined;
    const envChk = validateEnvIdentity(envNorm, { compareAgainst });
    if (!envChk.ok) {
      fail("architecture_guard", envChk.errors.join(";"));
    }
    if (envNorm.wineFlavour === "proton-x86_64" && ctx.contract?.matchedX86DesktopRelay?.frozenBundleHasFlavour !== "proton-x86_64") {
      fail("architecture_guard", "proton_x86_64_absent_in_frozen_91_bundle");
    }

    // 3. Stage offline FTEQW configs (suppress update-source modal offline, ZERO scripted movement!).
    const preflight = await ctx.relay.exec(
      `mkdir -p ${shQuote(`${guestDir}/fte`)} && test -s ${shQuote(guestExe)} && test -d ${shQuote(`${guestDir}/lq1`)} && echo GAME_READY`,
      { timeoutMs: 20_000 },
    );
    if (preflight.exitCode !== 0 || !preflight.stdout.includes("GAME_READY")) {
      fail("official_page_boot", `missing_game_assets_under_${guestDir}:rc=${preflight.exitCode}`);
    } else {
      await ctx.relay.writeFile(`${guestDir}/installed.lst`, buildOfflineInstalledLst());
      const cfg = buildOfficialGameCfg({ api });
      if (/\+(forward|moveright|jump|attack|right|left)/.test(cfg)) {
        fail("official_page_boot", "scripted_movement_detected_in_cfg");
      }
      await ctx.relay.writeFile(`${guestDir}/fte/ci_dxvk.cfg`, cfg);
      await ctx.relay.exec(
        `rm -f ${shQuote(`${guestDir}/fte/z3_go_b.cfg`)} ${shQuote(`${guestDir}/fte/ci_a.sav`)} ${shQuote(`${guestDir}/fte/ci_b.sav`)} ${shQuote(`${guestDir}/fte/ci_c.sav`)} ${shQuote(`${guestDir}/fte/ci_phase_a.log`)} ${shQuote(`${guestDir}/fte/ci_phase_b.log`)} ${shQuote(`${guestDir}/fte/ci_phase_c.log`)} ${shQuote(`${guestDir}/fte/ci_final.log`)} ${shQuote(dxvkLogPath)} ${shQuote(wineLogPath)} ${shQuote(pidFile)} ${shQuote(rcFile)}`,
        { timeoutMs: 15_000 },
      );

      // 4. Configure DXVK 1.10.3 once per prefix (matching C3 #104 relay-command.mjs) & launch FTEQW.
      if (opts.skipDxvkSetup !== true) {
        const dxvkCmd = ctx.relay.buildWineEnvCommand(
          `/opt/wine/bin/kw-dxvk ${shQuote(envNorm.wineFlavour)} ${shQuote(PINNED_GAME.dxvkAsset)}`,
          { flavour: envNorm.wineFlavour },
        );
        if (/KW_WINE_SOUND\s*=\s*null/i.test(dxvkCmd)) {
          throw new Error("null_sound_override_forbidden_in_dxvk_setup");
        }
        const dxvkRes = await ctx.relay.exec(dxvkCmd, { timeoutMs: 300_000 });
        if (dxvkRes.exitCode !== 0) {
          fail("renderer_dxvk", `kw_dxvk_failed_rc=${dxvkRes.exitCode}`);
          throw new Error(`kw_dxvk_failed_rc=${dxvkRes.exitCode}`);
        }
      }

      const fteArgs = buildFteqwArgs({ basedir: guestBasedir, api });
      const wineInner = `/opt/wine/bin/kw-wine ${shQuote(envNorm.wineFlavour)} ${[guestExe, ...fteArgs].map(shQuote).join(" ")}`;
      const wineEnvCmd = ctx.relay.buildWineEnvCommand(wineInner, {
        flavour: envNorm.wineFlavour,
        dxvk: PINNED_GAME.dxvkVersion,
      });
      if (/KW_WINE_SOUND\s*=\s*null/i.test(wineEnvCmd)) {
        throw new Error("null_sound_override_forbidden_in_wine_launch");
      }
      const launchScript = [
        "set -eu",
        `cd ${shQuote(guestDir)}`,
        `( DXVK_LOG_LEVEL=info DXVK_LOG_PATH=${shQuote(guestDir)} WINEDEBUG=+key,+message ${wineEnvCmd} > ${shQuote(wineLogPath)} 2>&1; echo $? > ${shQuote(rcFile)} ) &`,
        `echo $! > ${shQuote(pidFile)}`,
      ].join("\n");
      const launchRes = await ctx.relay.exec(launchScript, { timeoutMs: 30_000 });
      if (launchRes.exitCode !== 0) {
        throw new Error(`game_launch_failed_rc=${launchRes.exitCode}`);
      }

      // 5. Wait for Phase A (in-game map loaded & ci_a.sav written).
      const phaseAReady = await waitForGuestMarker(
        ctx.relay,
        `test -s ${shQuote(`${guestDir}/fte/ci_phase_a.log`)} && test -s ${shQuote(`${guestDir}/fte/ci_a.sav`)} && echo READY`,
        phaseTimeoutMs,
        pollMs,
      );
      metrics.ordering.aliveA = await isGuestPidAlive(ctx.relay, pidFile);
      metrics.ordering.tsPhaseA = Date.now();
      metrics.frames.a = await captureViewportPng(ctx.page, path.join(ctx.outDir, `${mode}-a.png`), `${mode}-a.png`, artifacts);
      if (!phaseAReady) fail("window_map", "timeout_waiting_for_phase_a");
      if (!metrics.frames.a.ok) fail("window_map", "frame_a_empty_or_invalid_png");

      // 6. Real official-page input (idle: 0 keys; input: Playwright keyboard.down/up into focused canvas).
      const heldSet = new Set();
      if (mode === "input") {
        metrics.focus = await focusOfficialCanvas(ctx.page);
        try {
          for (const key of inputKeys) {
            await ctx.page.keyboard.down(key);
            heldSet.add(key);
            metrics.input.keyDowns.push({ code: key, tsMs: Date.now() });
          }
          await sleep(holdMs);
        } finally {
          for (const key of [...heldSet].reverse()) {
            await ctx.page.keyboard.up(key);
            heldSet.delete(key);
            metrics.input.keyUps.push({ code: key, tsMs: Date.now() });
          }
        }
      } else {
        await sleep(holdMs);
      }
      metrics.input.heldAfterRelease = heldSet.size;
      metrics.ordering.gotInputDone = true;
      metrics.ordering.tsInputDone = Date.now();
      metrics.frames.b = await captureViewportPng(ctx.page, path.join(ctx.outDir, `${mode}-b.png`), `${mode}-b.png`, artifacts);

      // 7. Atomically release Phase B -> Phase C strictly AFTER observed key-up ack!
      metrics.ordering.aliveB = await isGuestPidAlive(ctx.relay, pidFile);
      await ctx.relay.writeFile(`${guestDir}/fte/z3_go_b.cfg`, buildReleaseGateCfg());

      const phaseBReady = await waitForGuestMarker(
        ctx.relay,
        `test -s ${shQuote(`${guestDir}/fte/ci_phase_b.log`)} && test -s ${shQuote(`${guestDir}/fte/ci_b.sav`)} && echo READY`,
        phaseTimeoutMs,
        pollMs,
      );
      metrics.ordering.tsPhaseB = Date.now();
      if (!phaseBReady) fail("browser_keyup", "timeout_waiting_for_phase_b");

      const phaseCReady = await waitForGuestMarker(
        ctx.relay,
        `test -s ${shQuote(`${guestDir}/fte/ci_phase_c.log`)} && test -s ${shQuote(`${guestDir}/fte/ci_c.sav`)} && echo READY`,
        phaseTimeoutMs,
        pollMs,
      );
      metrics.ordering.aliveC = await isGuestPidAlive(ctx.relay, pidFile);
      metrics.ordering.tsPhaseC = Date.now();
      metrics.frames.c = await captureViewportPng(ctx.page, path.join(ctx.outDir, `${mode}-c.png`), `${mode}-c.png`, artifacts);
      if (!phaseCReady) fail("game_state_delta", "timeout_waiting_for_phase_c");

      // Wait boundedly for FTEQW clean quit.
      const rcReady = await waitForGuestMarker(
        ctx.relay,
        `test -s ${shQuote(rcFile)} && echo READY`,
        quitTimeoutMs,
        pollMs,
      );
      if (rcReady) {
        const rcBytes = await safeReadGuestFile(ctx.relay, rcFile);
        const rcVal = Number(decodeText(rcBytes).trim());
        metrics.gameRc = Number.isFinite(rcVal) ? rcVal : null;
      }

      // 8. Harvest saves, console/DXVK/Wine logs & telemetry BEFORE VM shutdown.
      for (const phase of ["a", "b", "c"]) {
        const savBytes = await safeReadGuestFile(ctx.relay, `${guestDir}/fte/ci_${phase}.sav`);
        if (savBytes) {
          const rel = `${mode}.ci_${phase}.sav`;
          fs.writeFileSync(path.join(ctx.outDir, rel), savBytes);
          artifacts.push(rel);
          metrics.poses[phase] = parseSavePose(decodeText(savBytes));
        } else {
          metrics.poses[phase] = { found: false, reason: "missing_save_file" };
        }
      }

      const conBytes =
        (await safeReadGuestFile(ctx.relay, conLogPath)) ??
        (await safeReadGuestFile(ctx.relay, conLogFallbackA));
      const conText = decodeText(conBytes);
      if (conBytes) {
        const rel = `${mode}.fteqw-con.log`;
        fs.writeFileSync(path.join(ctx.outDir, rel), conBytes);
        artifacts.push(rel);
      }

      const dxvkBytes = await safeReadGuestFile(ctx.relay, dxvkLogPath);
      const dxvkText = decodeText(dxvkBytes);
      if (dxvkBytes) {
        const rel = `${mode}.fteqw-dxvk.log`;
        fs.writeFileSync(path.join(ctx.outDir, rel), dxvkBytes);
        artifacts.push(rel);
      }

      const wineBytes = await safeReadGuestFile(ctx.relay, wineLogPath);
      const wineText = decodeText(wineBytes);
      if (wineBytes) {
        const rel = `${mode}.fteqw-wine.log`;
        fs.writeFileSync(path.join(ctx.outDir, rel), wineBytes);
        artifacts.push(rel);
      }

      const rendererSnap = await ctx.telemetry.snapshotRenderer();
      metrics.audioSnapshot = await ctx.telemetry.snapshotAudio();
      const ev = detectRendererEvidence(conText, dxvkText, rendererSnap);
      rendererClass = ev.rendererClass;
      metrics.rendererEvidence = ev;
      metrics.wineWmKeyCount = countWineWmKeys(wineText);
      metrics.updateDialogVisible = /Enable update source|fte\.triptohell\.info/i.test(conText);

      // 9. Strict fail-closed evaluations (ZERO bypasses!).
      if (metrics.updateDialogVisible) fail("window_map", "update_dialog_obstructs_viewport");
      if (!metrics.frames.a?.ok || !metrics.frames.b?.ok || !metrics.frames.c?.ok) {
        fail("window_map", "incomplete_viewport_png_captures");
      }
      if (ev.hasGlFallback || !ev.confirmedDxvk) {
        fail("renderer_dxvk", `bad_dxvk_evidence:hasGlFallback=${ev.hasGlFallback},confirmedDxvk=${ev.confirmedDxvk}`);
      }
      if (ev.stats.draws <= 0 || ev.stats.presents <= 0 || ev.stats.errors !== 0 || ev.stats.lost !== 0 || ev.stats.shaderRefusals !== 0) {
        fail("renderer_dxvk", `bad_renderer_stats=${JSON.stringify(ev.stats)}`);
      }

      const o = metrics.ordering;
      o.strictOrderOk = Boolean(
        o.gotInputDone &&
        Number.isFinite(o.tsPhaseA) && Number.isFinite(o.tsInputDone) &&
        Number.isFinite(o.tsPhaseB) && Number.isFinite(o.tsPhaseC) &&
        o.tsPhaseA <= o.tsInputDone && o.tsInputDone <= o.tsPhaseB && o.tsPhaseB <= o.tsPhaseC,
      );
      if (!o.aliveA || !o.aliveB || !o.aliveC) {
        fail("clean_shutdown", `not_alive_abc=${JSON.stringify({ aliveA: o.aliveA, aliveB: o.aliveB, aliveC: o.aliveC })}`);
      }
      if (!o.strictOrderOk) fail("browser_keyup", `bad_release_ordering=${JSON.stringify(o)}`);

      const pA = metrics.poses.a;
      const pB = metrics.poses.b;
      const pC = metrics.poses.c;
      if (!pA?.found || !pB?.found || !pC?.found) {
        fail("game_state_delta", "missing_or_nonfinite_save_pose_abc");
      } else {
        metrics.deltaAB = poseDelta(pA, pB);
        metrics.deltaBC = poseDelta(pB, pC);
        if (mode === "idle") {
          if (metrics.input.keyDowns.length !== 0 || metrics.input.keyUps.length !== 0) {
            fail("browser_keydown", "idle_unexpected_keys");
          }
          if (metrics.deltaAB.dxy > 1.0 || metrics.deltaAB.dz > 1.0 || metrics.deltaAB.dyaw > 0.5 || metrics.deltaAB.dAmmo !== 0 ||
              metrics.deltaBC.dxy > 1.0 || metrics.deltaBC.dz > 1.0 || metrics.deltaBC.dyaw > 0.5 || metrics.deltaBC.dAmmo !== 0) {
            fail("game_state_delta", `idle_unexpected_motion=${JSON.stringify({ dAB: metrics.deltaAB, dBC: metrics.deltaBC })}`);
          }
        } else {
          if (metrics.input.keyDowns.length < inputKeys.length) fail("browser_keydown", "input_missing_keydowns");
          if (metrics.input.keyUps.length < inputKeys.length) fail("browser_keyup", "input_missing_keyups");
          if (metrics.input.heldAfterRelease !== 0) fail("post_release_stuck_key", `held_after_release=${metrics.input.heldAfterRelease}`);
          if (metrics.wineWmKeyCount !== null && metrics.wineWmKeyCount < inputKeys.length * 2) {
            fail("wine_wm_key", `wine_wm_key_short=${metrics.wineWmKeyCount}`);
          }
          const causalPose = metrics.deltaAB.dxy > 5.0 || metrics.deltaAB.dyaw > 2.0;
          const causalAmmo = metrics.deltaAB.dAmmo > 0;
          if (!causalPose && !causalAmmo) {
            fail("game_state_delta", `no_causal_xy_yaw_or_ammo_change=${JSON.stringify(metrics.deltaAB)}`);
          }
          if (metrics.deltaBC.dAmmo > 0) {
            fail("post_release_stuck_key", `stuck_attack_after_release=${JSON.stringify(metrics.deltaBC)}`);
          }
          if (metrics.deltaBC.dxy > 15.0 || metrics.deltaBC.dyaw > 5.0) {
            fail("post_release_stuck_key", `stuck_movement_after_release=${JSON.stringify(metrics.deltaBC)}`);
          }
          const idlePoseB = loadOptionalIdlePoseB(opts, ctx.outDir);
          if (idlePoseB) {
            metrics.deltaVsIdleB = poseDelta(idlePoseB, pB);
            const vs = metrics.deltaVsIdleB;
            if (!vs || (vs.dxy <= 5.0 && vs.dyaw <= 2.0 && vs.dAmmo <= 0)) {
              fail("game_state_delta", `input_not_distinct_from_idle=${JSON.stringify(vs)}`);
            }
          }
        }
      }

      if (metrics.gameRc !== 0) {
        fail("clean_shutdown", `game_rc=${metrics.gameRc}`);
      }
    }
  } catch (err) {
    fail(firstBrokenHop ?? "official_page_boot", `exception=${err?.message ?? String(err)}`);
  } finally {
    // 10. MANDATORY same-VM shutdown on THIS scenario's own KW.vm (07:38 / 08:08 CST rule).
    try {
      machineClose = await ctx.shutdownSamePageVm({ timeoutMs: shutdownTimeoutMs });
    } catch (err) {
      machineClose = {
        samePageVm: true,
        separateBootFallback: false,
        awaitedVmExited: false,
        forcedStop: false,
        timedOut: false,
        syncExitCode: null,
        poweroffMarker: false,
        exit: { code: null, kind: "error", reason: err?.message ?? String(err) },
        elapsedMs: 0,
      };
    }
    const closeChk = validateInteractiveVmExit(machineClose);
    if (!closeChk.ok) {
      fail("clean_shutdown", `bad_same_vm_exit=${closeChk.errors.join(";")}`);
    }
  }

  metrics.firstBrokenHop = firstBrokenHop;
  const result = {
    contractVersion: CONSUMER_CONTRACT_VERSION,
    scenarioId: CONSUMER_SCENARIO_ID,
    runIndex,
    status: failures.length === 0 ? "PASS" : "FAIL",
    rendererClass,
    perfClaimAllowed: false,
    runtimeMeta,
    metrics,
    machineClose,
    artifacts,
    failureReason: failures.length > 0 ? failures.join(" | ") : null,
  };

  const modeResultRel = `${mode}-result.json`;
  const resultRel = "result.json";
  result.artifacts.push(modeResultRel, resultRel);
  const json = `${JSON.stringify(result, null, 2)}\n`;
  fs.writeFileSync(path.join(ctx.outDir, modeResultRel), json, "utf8");
  fs.writeFileSync(path.join(ctx.outDir, resultRel), json, "utf8");
  return result;
}
