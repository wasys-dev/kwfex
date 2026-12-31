// SPDX-License-Identifier: MIT
// Self-contained behavioral mock-ctx CI suite for run-official-game-consumer.mjs.
// Exercises the REAL executable runOfficialPageScenario(ctx) end-to-end against
// an in-memory guest filesystem, Playwright-shaped page mock, telemetry snapshots,
// and same-VM shutdown oracle (zero local game boot, zero Xvfb bridge).
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import {
  CONSUMER_CONTRACT_VERSION,
  CONSUMER_SCENARIO_ID,
  runOfficialPageScenario,
} from "./run-official-game-consumer.mjs";
import { PINNED_C3_INTERFACE } from "./official-game-contract.mjs";

const args = process.argv.slice(2);
const opt = (name) => {
  const i = args.indexOf(name);
  return i < 0 ? undefined : args[i + 1];
};
const c3ContractPath = opt("--c3-contract");
const baseContract = c3ContractPath
  ? JSON.parse(fs.readFileSync(c3ContractPath, "utf8"))
  : {
      schemaVersion: 1,
      abi: 10,
      frozenBundle: {
        pullRequest: 91,
        bundleArtifact: { artifactId: PINNED_C3_INTERFACE.frozenBundleArtifactId },
      },
      matchedX86DesktopRelay: {
        selectedFlavour: "wow64",
        dxvkVersion: "1.10.3",
        frozenBundleHasFlavour: "wow64",
      },
    };

// Minimal valid 1x1 PNG bytes so PNG signature + size checks exercise real I/O.
const VALID_PNG = Buffer.from(
  "89504e470d0a1a0a0000000d4948445200000001000000010802000000907753de" +
    "0000000c4944415408d763f8ffff3f0005fe02fea73581840000000049454e44ae426082",
  "hex",
);

const sav = (x, y, z, yaw = 15.46875, ammo = 25) =>
  `5\n{\n"classname" "worldspawn"\n}\n{\n"classname" "player"\n"origin" "${x} ${y} ${z}"\n"angles" "0 ${yaw} 0"\n"v_angle" "0 ${yaw} 0"\n"ammo_shells" "${ammo}"\n"health" "100"\n"weapon" "1"\n}\n`;

const GOOD_CON_LOG = [
  "Setting windowed mode 480*360 Direct3D11",
  "D3D11 Adaptor: kwvk (WebGPU)",
  "D3D11 Feature level: 10_0",
  "Direct3D11 renderer initialized",
  "DXVK v1.10.3",
].join("\n");

const GOOD_WINE_KEYS = [
  "0024:trace:message:WINEDEBUG WM_KEYDOWN wp=0x57",
  "0024:trace:message:WINEDEBUG WM_KEYDOWN wp=0x44",
  "0024:trace:message:WINEDEBUG WM_KEYDOWN wp=0x20",
  "0024:trace:message:WINEDEBUG WM_KEYUP wp=0x20",
  "0024:trace:message:WINEDEBUG WM_KEYUP wp=0x44",
  "0024:trace:message:WINEDEBUG WM_KEYUP wp=0x57",
].join("\n");

function makeMockCtx(outDir, opts = {}) {
  const mode = opts.mode ?? "idle";
  const guestDir = "/tmp/fteqw";
  const guestFiles = new Map([
    [`${guestDir}/fteqw64.exe`, Buffer.from("MZ-mock")],
    [`${guestDir}/lq1/pak0.pak`, Buffer.from("PACK")],
  ]);
  const keyDowns = [];
  const keyUps = [];
  let clicks = 0;
  let shutdownCalls = 0;
  let wroteReleaseGate = false;

  const poses = opts.poses ?? (mode === "idle"
    ? { a: sav(556, 2056, -85), b: sav(556, 2056, -85), c: sav(556, 2056, -85) }
    : { a: sav(556, 2056, -85), b: sav(712, 2010, -85), c: sav(714, 2010, -85) });

  const conLog = opts.conLog ?? GOOD_CON_LOG;
  const wineLog = opts.wineLog ?? (mode === "input" ? GOOD_WINE_KEYS : "");
  const dxvkLog = opts.dxvkLog ?? "info:  DXVK: v1.10.3\n";
  const gameRc = opts.gameRc ?? "0\n";

  const populatePhaseA = () => {
    guestFiles.set(`${guestDir}/fte/ci_phase_a.log`, Buffer.from(conLog));
    if (poses.a !== null) guestFiles.set(`${guestDir}/fte/ci_a.sav`, Buffer.from(poses.a));
    guestFiles.set(`${guestDir}/fteqw64_d3d11.log`, Buffer.from(dxvkLog));
    guestFiles.set(`${guestDir}/fteqw-stdout.log`, Buffer.from(wineLog));
  };
  const populatePhaseBC = () => {
    guestFiles.set(`${guestDir}/fte/ci_phase_b.log`, Buffer.from(conLog));
    if (poses.b !== null) guestFiles.set(`${guestDir}/fte/ci_b.sav`, Buffer.from(poses.b));
    guestFiles.set(`${guestDir}/fte/ci_phase_c.log`, Buffer.from(conLog));
    if (poses.c !== null) guestFiles.set(`${guestDir}/fte/ci_c.sav`, Buffer.from(poses.c));
    guestFiles.set(`${guestDir}/fteqw.rc`, Buffer.from(gameRc));
  };

  const ctx = {
    contractVersion: opts.contractVersion ?? CONSUMER_CONTRACT_VERSION,
    contract: opts.contract ?? structuredClone(baseContract),
    outDir,
    runIndex: opts.runIndex ?? (mode === "idle" ? 1 : 2),
    totalRuns: 2,
    scenarioOptions: {
      mode,
      holdMs: 5,
      pollMs: 5,
      phaseTimeoutMs: 500,
      quitTimeoutMs: 500,
      shutdownTimeoutMs: 500,
      ...(opts.scenarioOptions ?? {}),
    },
    page: {
      locator: () => ({
        first: () => ({
          boundingBox: async () => ({ x: 100, y: 100, width: 480, height: 360 }),
        }),
      }),
      viewportSize: () => ({ width: 1024, height: 768 }),
      mouse: { click: async () => { clicks++; } },
      keyboard: {
        down: async (k) => { keyDowns.push(k); },
        up: async (k) => { keyUps.push(k); },
      },
      screenshot: async ({ path: p }) => { fs.writeFileSync(p, VALID_PNG); },
    },
    relay: {
      exec: async (cmd) => {
        if (opts.throwOnLaunch && cmd.includes("fteqw.pid")) throw new Error("mock_launch_boom");
        if (cmd.includes("GAME_READY")) {
          const ok = guestFiles.has(`${guestDir}/fteqw64.exe`) && guestFiles.has(`${guestDir}/lq1/pak0.pak`);
          return { exitCode: ok ? 0 : 1, stdout: ok ? "GAME_READY\n" : "", stderr: "", elapsedMs: 1 };
        }
        if (cmd.includes("rm -f")) {
          for (const k of [...guestFiles.keys()]) {
            if (k.includes("/fte/z3_go_b.cfg") || k.includes("ci_") || k.endsWith(".log") || k.endsWith(".pid") || k.endsWith(".rc")) {
              guestFiles.delete(k);
            }
          }
          return { exitCode: 0, stdout: "", stderr: "", elapsedMs: 1 };
        }
        if (cmd.includes("kw-dxvk")) {
          return { exitCode: 0, stdout: "dxvk ok\n", stderr: "", elapsedMs: 1 };
        }
        if (cmd.includes("echo $!")) {
          guestFiles.set(`${guestDir}/fteqw.pid`, Buffer.from("1234\n"));
          populatePhaseA();
          return { exitCode: 0, stdout: "", stderr: "", elapsedMs: 1 };
        }
        if (cmd.includes("kill -0")) {
          return { exitCode: 0, stdout: "ALIVE\n", stderr: "", elapsedMs: 1 };
        }
        if (cmd.includes("ci_phase_a.log") || cmd.includes("ci_phase_b.log") || cmd.includes("ci_phase_c.log") || cmd.includes("fteqw.rc")) {
          const match = /test -s '([^']+)'/.exec(cmd);
          const ready = match ? guestFiles.has(match[1]) : false;
          return { exitCode: ready ? 0 : 1, stdout: ready ? "READY\n" : "", stderr: "", elapsedMs: 1 };
        }
        return { exitCode: 0, stdout: "", stderr: "", elapsedMs: 1 };
      },
      writeFile: async (p, data) => {
        const buf = Buffer.isBuffer(data) ? data : Buffer.from(data);
        guestFiles.set(p, buf);
        if (p.endsWith("/z3_go_b.cfg")) {
          // Verify observed key-up ordering: ALL downs & ups MUST precede z3_go_b.cfg!
          if (mode === "input") {
            assert.equal(keyDowns.length, 3, "all keyDowns must precede release gate");
            assert.equal(keyUps.length, 3, "all keyUps must precede release gate");
          }
          wroteReleaseGate = true;
          populatePhaseBC();
        }
      },
      readFile: async (p) => {
        if (!guestFiles.has(p)) throw new Error(`ENOENT:${p}`);
        return guestFiles.get(p);
      },
      buildWineEnvCommand: (inner) => {
        if (opts.injectNullSound) return `KW_WINE_SOUND=null ${inner}`;
        return inner;
      },
    },
    telemetry: {
      snapshotRenderer: async () => ({
        adapter: "google swiftshader",
        draws: 10500,
        presents: 520,
        errors: 0,
        lost: 0,
        shaderRefusals: 0,
        ...(opts.rendererSnap ?? {}),
      }),
      snapshotAudio: async () => ({ backend: "alsa_dmix", active: true }),
      snapshotRuntimeMeta: async () => ({
        wineFlavour: "wow64",
        unixElfArch: "x86_64",
        icdPath: "/usr/lib/kw/x86_64/libvulkan_kw.so",
        icdArch: "x86_64",
        displayBackend: "xwayland",
        audioBackend: "alsa_dmix",
        ...(opts.runtimeMeta ?? {}),
      }),
    },
    shutdownSamePageVm: async () => {
      shutdownCalls++;
      return {
        samePageVm: true,
        separateBootFallback: false,
        awaitedVmExited: true,
        forcedStop: false,
        timedOut: false,
        syncExitCode: 0,
        poweroffMarker: true,
        exit: { code: 0, kind: "halt", reason: "halt" },
        elapsedMs: 12,
        ...(opts.machineClose ?? {}),
      };
    },
  };

  return {
    ctx,
    stats: () => ({ keyDowns, keyUps, clicks, shutdownCalls, wroteReleaseGate, guestFiles }),
  };
}

let checks = 0;
const ok = (cond, msg) => { assert.ok(cond, msg); checks++; };
const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), "z3-consumer-test-"));

try {
  // 1. Verify exact V1 module exports.
  ok(CONSUMER_CONTRACT_VERSION === "official-page-consumer-v1", "contract version constant");
  ok(CONSUMER_SCENARIO_ID === "z3-fteqw-dxvk-official-game", "scenario id constant");

  // 2. Positive 2-boot pair (idle control -> real Playwright keyboard input arm).
  const idleDir = path.join(tmpRoot, "idle");
  const idleMock = makeMockCtx(idleDir, { mode: "idle", runIndex: 1 });
  const idleRes = await runOfficialPageScenario(idleMock.ctx);
  ok(idleRes.status === "PASS", `idle expected PASS, got ${idleRes.failureReason}`);
  ok(idleRes.perfClaimAllowed === false && idleRes.rendererClass === "swiftshader_functional_only", "honest swiftshader label");
  ok(idleRes.machineClose.samePageVm === true && idleRes.machineClose.separateBootFallback === false, "idle same-VM close");
  ok(idleMock.stats().keyDowns.length === 0 && idleMock.stats().shutdownCalls === 1, "idle 0 keys + 1 shutdown");

  const inputDir = path.join(tmpRoot, "input");
  const inputMock = makeMockCtx(inputDir, {
    mode: "input",
    runIndex: 2,
    scenarioOptions: { idleResultPath: path.join(idleDir, "idle-result.json") },
  });
  const inputRes = await runOfficialPageScenario(inputMock.ctx);
  ok(inputRes.status === "PASS", `input expected PASS, got ${inputRes.failureReason}`);
  ok(inputMock.stats().clicks === 1 && inputMock.stats().keyDowns.length === 3 && inputMock.stats().keyUps.length === 3, "real Playwright focus + key down/up");
  ok(inputMock.stats().wroteReleaseGate && inputMock.stats().shutdownCalls === 1, "release gate + 1 shutdown");
  ok(inputRes.metrics.deltaAB.dxy > 100 && inputRes.metrics.deltaVsIdleB.dxy > 100, "causal delta vs idle");
  ok(inputRes.artifacts.includes("input-a.png") && inputRes.artifacts.includes("input.ci_c.sav") && inputRes.artifacts.includes("result.json"), "evidence artifacts listed");
  ok(fs.existsSync(path.join(inputDir, "input-a.png")) && fs.existsSync(path.join(inputDir, "result.json")), "evidence written to ctx.outDir");

  // 3. Negative behavioral cases (all MUST FAIL with exact firstBrokenHop & STILL call shutdownSamePageVm!).
  const badCases = [
    ["stuck_key_after_release", { mode: "input", poses: { a: sav(556, 2056, -85), b: sav(712, 2010, -85), c: sav(780, 2010, -85) } }, "post_release_stuck_key"],
    ["zero_pose_ammo_delta", { mode: "input", poses: { a: sav(556, 2056, -85), b: sav(556, 2056, -85), c: sav(556, 2056, -85) } }, "game_state_delta"],
    ["spawn_z_only_not_causal", { mode: "input", poses: { a: sav(556, 2056, -85), b: sav(556, 2056, -60), c: sav(556, 2056, -60) } }, "game_state_delta"],
    ["gl_fallback_detected", { mode: "input", conLog: "OpenGL renderer initialized\nllvmpipe" }, "renderer_dxvk"],
    ["separate_boot_shutdown_fallback", { mode: "input", machineClose: { samePageVm: false, separateBootFallback: true } }, "clean_shutdown"],
    ["forced_stop_shutdown", { mode: "input", machineClose: { forcedStop: true } }, "clean_shutdown"],
    ["timeout_shutdown", { mode: "input", machineClose: { timedOut: true } }, "clean_shutdown"],
    ["arm64_vs_x86_mismatch", { mode: "input", runtimeMeta: { wineFlavour: "proton-arm64", unixElfArch: "x86_64", icdArch: "x86_64" } }, "architecture_guard"],
    ["cross_flavour_mismatch", { mode: "input", scenarioOptions: { expectedFlavour: "proton-arm64" } }, "architecture_guard"],
    ["update_dialog_visible", { mode: "input", conLog: `${GOOD_CON_LOG}\nEnable update source fte.triptohell.info` }, "window_map"],
    ["missing_save_c_no_bypass", { mode: "input", poses: { a: sav(556, 2056, -85), b: sav(712, 2010, -85), c: null } }, "game_state_delta"],
    ["null_sound_override_forbidden", { mode: "input", injectNullSound: true }, "official_page_boot"],
    ["bad_contract_version", { mode: "input", contractVersion: "wrong-v0" }, "official_page_boot"],
    ["superseded_bundle_18263729044", { mode: "input", contract: { ...structuredClone(baseContract), frozenBundle: { pullRequest: 91, bundleArtifact: { artifactId: "18263729044" } } } }, "official_page_boot"],
    ["idle_unexpected_drift", { mode: "idle", poses: { a: sav(556, 2056, -85), b: sav(556, 2030, -85), c: sav(556, 2030, -85) } }, "game_state_delta"],
    ["shutdown_still_called_on_launch_throw", { mode: "input", throwOnLaunch: true }, "official_page_boot"],
  ];

  for (const [name, overrides, wantHop] of badCases) {
    const dir = path.join(tmpRoot, name);
    const mock = makeMockCtx(dir, overrides);
    const res = await runOfficialPageScenario(mock.ctx);
    ok(res.status === "FAIL", `${name}: expected FAIL, got ${res.status}`);
    ok(res.metrics.firstBrokenHop === wantHop, `${name}: expected hop=${wantHop}, got ${res.metrics.firstBrokenHop} (${res.failureReason})`);
    ok(mock.stats().shutdownCalls === 1, `${name}: shutdownSamePageVm must be called exactly once even on failure`);
  }

  console.log(`PASS [Z3_OFFICIAL_GAME_CONSUMER_MOCK] checks=${checks} negative_cases=${badCases.length}`);
} finally {
  fs.rmSync(tmpRoot, { recursive: true, force: true });
}
