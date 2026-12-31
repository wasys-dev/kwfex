// SPDX-License-Identifier: MIT
// Pure CI conformance test suite for test/abi10-official-game/official-game-contract.mjs.
// Verifies fail-closed behavior for architecture guard, -nosound guard, observed key-release
// ordering, non-finite/missing save C (no bypass), spawn-Z-only false positive, stuck keys,
// GL fallback, obstructed update dialog, and clean dual shutdowns.
import assert from "node:assert/strict";
import fs from "node:fs";
import {
  PINNED_C3_INTERFACE,
  buildFteqwArgs,
  buildOfficialGameCfg,
  buildOfflineInstalledLst,
  buildReleaseGateCfg,
  evaluateOfficialGamePairs,
  parseSavePose,
  poseDelta,
  validateC3ContractAndRelay,
  validateEnvIdentity,
  validateInteractiveVmExit,
} from "./official-game-contract.mjs";

const args = process.argv.slice(2);
const opt = (name) => {
  const i = args.indexOf(name);
  return i < 0 ? undefined : args[i + 1];
};
const c3ContractPath = opt("--c3-contract");
const relayJsonPath = opt("--relay-json");

const ENV_WOW64 = {
  wineFlavour: "wow64",
  unixElfArch: "x86_64",
  icdPath: "/usr/lib/kw/x86_64/libvulkan_kw.so",
  icdArch: "x86_64",
  wsi: "xwayland",
  dxvkVersion: "1.10.3",
  audioMode: "alsa_dmix",
  noSoundFlag: false,
};

const mkInteractiveVmExit = (overrides = {}) => ({
  samePageVm: true,
  separateBootFallback: false,
  awaitedVmExited: true,
  forcedStop: false,
  syncExitCode: 0,
  poweroffMarker: true,
  timedOut: false,
  exit: { code: 0, kind: "halt", reason: "halt" },
  ...overrides,
});

const mkPose = (x, y, z, yaw = 15.46875, ammo = 25) => ({
  found: true,
  origin: [x, y, z],
  angles: [0, yaw, 0],
  vAngle: [0, yaw, 0],
  ammoShells: ammo,
  health: 100,
  weapon: 1,
});

const mkRun = (overrides = {}) => ({
  c3Relay: {
    bundleArtifactId: PINNED_C3_INTERFACE.frozenBundleArtifactId,
    relayMode: "same-official-page-desktop-relay",
    reuseCurrentPageVm: true,
    noNullSoundOverride: true,
  },
  env: { ...ENV_WOW64 },
  pageError: null,
  windowMapped: true,
  updateDialogVisible: false,
  framesOk: true,
  rendererEvidence: { hasGlFallback: false, confirmedDxvk: true },
  rendererStats: { draws: 8500, presents: 420, errors: 0, lost: 0 },
  shaderRefusals: 0,
  xwaylandFocused: true,
  wineWmKeyCount: 0,
  input: { keyDownCount: 0, keyUpCount: 0, heldAfterRelease: 0 },
  ordering: {
    aliveA: true,
    aliveB: true,
    aliveC: true,
    gotInputDone: true,
    tsPhaseA: 1000,
    tsInputDone: 4500,
    tsPhaseB: 5000,
    tsPhaseC: 8000,
  },
  poses: {
    a: mkPose(556, 2056, -85),
    b: mkPose(556, 2056, -85),
    c: mkPose(556, 2056, -85),
  },
  gameRc: 0,
  interactiveVmExit: mkInteractiveVmExit(),
  ...overrides,
});

const mkGoodPair = (pairNo) => ({
  pair: pairNo,
  idle: mkRun(),
  input: mkRun({
    wineWmKeyCount: 6,
    input: { keyDownCount: 3, keyUpCount: 3, heldAfterRelease: 0 },
    poses: {
      a: mkPose(556, 2056, -85),
      b: mkPose(720, 2010, -85, 15.46875, 25),
      c: mkPose(722, 2010, -85, 15.46875, 25),
    },
  }),
});

let checks = 0;
const ok = (cond, msg) => { assert.ok(cond, msg); checks++; };

// 1. Offline cfg & launch argv checks (zero scripted movement, offline update suppression).
const cfg = buildOfficialGameCfg({ api: "d3d11" });
ok(!/\+(forward|moveright|jump|attack|right|left)/.test(cfg), "cfg must contain zero scripted movement");
ok(cfg.includes("exec z3_go_b.cfg") && cfg.includes("sv_savefmt 0") && cfg.includes("maxplayers 1"), "cfg gates phase B and sets legacy save");
ok(buildOfflineInstalledLst().includes('set updatemode "0"'), "installed.lst disables autoupdate");
ok(buildReleaseGateCfg().includes("save ci_b") && buildReleaseGateCfg().includes("save ci_c"), "release gate writes B and C");
const argv = buildFteqwArgs();
ok(argv.includes("-updatesrc") && argv[argv.indexOf("-updatesrc") + 1] === "", "argv suppresses manifest update URL offline");

// 2. Legacy Quake .sav parser & separate dxy/dz/dyaw/dAmmo calculation.
const sampleSav = `5\n{\n"classname" "worldspawn"\n}\n{\n"classname" "player"\n"origin" "556.0 2056.0 -85.0"\n"angles" "0 15.46875 0"\n"ammo_shells" "25"\n"health" "100"\n}\n`;
const parsed = parseSavePose(sampleSav);
ok(parsed.found && parsed.origin[0] === 556 && parsed.ammoShells === 25, "parseSavePose extracts player fields");
ok(!parseSavePose('{"classname":"worldspawn"}').found, "parseSavePose rejects save without player");
ok(!parseSavePose('{"classname":"player","origin":"nan 0 0","angles":"0 0 0","ammo_shells":"25"}').found, "parseSavePose rejects NaN");
const dZOnly = poseDelta(mkPose(556, 2056, -85), mkPose(556, 2056, -50));
ok(dZOnly.dxy === 0 && dZOnly.dz === 35, "poseDelta separates Z fall from XY displacement");

// 3. Valid 2x matched idle/input PASS.
const passRes = evaluateOfficialGamePairs([mkGoodPair(1), mkGoodPair(2)]);
ok(passRes.status === "PASS" && passRes.firstBrokenHop === null && passRes.perfClaimAllowed === false, `expected PASS, got ${JSON.stringify(passRes)}`);
ok(passRes.rendererClass === "swiftshader_functional_only", "swiftshader label preserved");

// 4. Architecture guard: reject proton-arm64 vs wow64 mix & -nosound audio claim.
const armEnv = { ...ENV_WOW64, wineFlavour: "proton-arm64", unixElfArch: "aarch64", icdArch: "aarch64" };
ok(validateEnvIdentity(armEnv).ok, "valid proton-arm64 accepted");
ok(!validateEnvIdentity(armEnv, { compareAgainst: ENV_WOW64 }).ok, "cross-arch arm64 vs wow64 rejected");
ok(!validateEnvIdentity({ ...ENV_WOW64, unixElfArch: "aarch64" }).ok, "mismatched unixElfArch rejected");
ok(!validateEnvIdentity({ ...ENV_WOW64, noSoundFlag: true }, { requireAudioEvidence: true }).ok, "-nosound audio claim rejected");

// 5. Negative fail-closed cases (ZERO bypasses!).
const badCases = [
  ["observed_order_violation", (p) => { p[0].input.ordering.tsPhaseB = 4000; }, "browser_keyup"],
  ["missing_save_c_no_bypass", (p) => { p[0].input.poses.c = { found: false }; }, "game_state_delta"],
  ["spawn_z_only_false_positive", (p) => { p[0].input.poses.b = mkPose(556, 2056, -60); p[0].input.poses.c = mkPose(556, 2056, -60); }, "game_state_delta"],
  ["idle_drift_rejected", (p) => { p[0].idle.poses.b = mkPose(556, 2030, -85); p[0].idle.poses.c = mkPose(556, 2030, -85); }, "game_state_delta"],
  ["stuck_key_after_release", (p) => { p[0].input.poses.c = mkPose(780, 2010, -85); }, "post_release_stuck_key"],
  ["stuck_attack_after_release", (p) => { p[0].input.poses.c = mkPose(720, 2010, -85, 15.46875, 24); }, "post_release_stuck_key"],
  ["dom_held_nonzero", (p) => { p[0].input.input.heldAfterRelease = 1; }, "post_release_stuck_key"],
  ["obstructed_update_dialog", (p) => { p[0].input.updateDialogVisible = true; }, "window_map"],
  ["gl_fallback_rejected", (p) => { p[0].input.rendererEvidence = { hasGlFallback: true, confirmedDxvk: false }; }, "renderer_dxvk"],
  ["wine_wm_key_missing", (p) => { p[0].input.wineWmKeyCount = 0; }, "wine_wm_key"],
  ["bad_vm_halt", (p) => { p[1].input.interactiveVmExit.exit = { code: 1, kind: "halt", reason: "error" }; }, "clean_shutdown"],
  ["separate_boot_close_rejected", (p) => { p[0].input.interactiveVmExit.samePageVm = false; p[0].input.interactiveVmExit.separateBootFallback = true; }, "clean_shutdown"],
  ["forced_vm_stop_rejected", (p) => { p[1].idle.interactiveVmExit.forcedStop = true; }, "clean_shutdown"],
  ["unawaited_vm_exited_rejected", (p) => { p[0].idle.interactiveVmExit.awaitedVmExited = false; }, "clean_shutdown"],
  ["superseded_bundle_rejected", (p) => { p[0].input.c3Relay.bundleArtifactId = PINNED_C3_INTERFACE.supersededBundleArtifactId; }, "official_page_boot"],
  ["null_sound_override_rejected", (p) => { p[0].input.c3Relay.noNullSoundOverride = false; }, "official_page_boot"],
];
for (const [name, mutate, wantHop] of badCases) {
  const pairs = [mkGoodPair(1), mkGoodPair(2)];
  mutate(pairs);
  const res = evaluateOfficialGamePairs(pairs);
  ok(res.status === "BLOCKED" && res.firstBrokenHop === wantHop, `${name}: expected BLOCKED/${wantHop}, got ${JSON.stringify(res)}`);
}

// 6. Single pair rejected (requires 2x clean runs).
ok(evaluateOfficialGamePairs([mkGoodPair(1)]).status === "BLOCKED", "single pair must not pass");
ok(!validateInteractiveVmExit(mkInteractiveVmExit({ separateBootFallback: true })).ok, "separate boot close rejected directly");

// 7. Live C3 #104 contract.json + relay-command.mjs wiring validation (when supplied by CI).
let c3Wired = false;
if (c3ContractPath && relayJsonPath) {
  const c3Contract = JSON.parse(fs.readFileSync(c3ContractPath, "utf8"));
  const relayPayload = JSON.parse(fs.readFileSync(relayJsonPath, "utf8"));
  const res = validateC3ContractAndRelay(c3Contract, relayPayload);
  ok(res.ok, `C3 #104 live wiring failed: ${res.errors.join("; ")}`);
  // Negative checks against real C3 #104 files:
  const badSuperseded = structuredClone(c3Contract);
  badSuperseded.frozenBundle.bundleArtifact.artifactId = PINNED_C3_INTERFACE.supersededBundleArtifactId;
  ok(!validateC3ContractAndRelay(badSuperseded, relayPayload).ok, "real C3 check rejects superseded 18263729044");
  const badProton = structuredClone(relayPayload);
  badProton.flavour = "proton-x86_64";
  ok(!validateC3ContractAndRelay(c3Contract, badProton).ok, "real C3 check rejects absent proton-x86_64");
  const badNullSound = structuredClone(relayPayload);
  badNullSound.vmExec.launchProgram = `KW_WINE_SOUND=null ${badNullSound.vmExec.launchProgram}`;
  ok(!validateC3ContractAndRelay(c3Contract, badNullSound).ok, "real C3 check rejects KW_WINE_SOUND=null");
  c3Wired = true;
}

console.log(`PASS [Z3_OFFICIAL_GAME_CONTRACT] checks=${checks} negative_cases=${badCases.length} c3_pr104_wired=${c3Wired}`);
