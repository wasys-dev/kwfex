// SPDX-License-Identifier: MIT
// Emits the C3 #104 matched x86 desktop-relay launch plan for FTEQW + LibreQuake (lq_e0m1)
// using C3's real contract.json and relay-command.mjs output (read-only consumer).
// Live launch stays gated on C3 #104's official-page entry run turning green.
import fs from "node:fs";
import {
  PINNED_C3_INTERFACE,
  PINNED_GAME,
  buildFteqwArgs,
  buildOfficialGameCfg,
  buildOfflineInstalledLst,
  buildReleaseGateCfg,
  validateC3ContractAndRelay,
} from "./official-game-contract.mjs";

const args = process.argv.slice(2);
const opt = (name) => {
  const i = args.indexOf(name);
  return i < 0 ? undefined : args[i + 1];
};

const contractPath = opt("--c3-contract");
const relayPath = opt("--relay-json");
const outPath = opt("--out");
if (!contractPath || !relayPath) {
  throw new Error("usage: official-game-plan.mjs --c3-contract CONTRACT_JSON --relay-json RELAY_JSON [--out PLAN_JSON]");
}

const c3Contract = JSON.parse(fs.readFileSync(contractPath, "utf8"));
const relayPayload = JSON.parse(fs.readFileSync(relayPath, "utf8"));
const check = validateC3ContractAndRelay(c3Contract, relayPayload);
if (!check.ok) {
  throw new Error(`C3 #104 interface validation failed: ${check.errors.join("; ")}`);
}

const plan = {
  schema: "kwfex-z3-abi10-official-game-plan/v1",
  liveLaunchStatus: "gated_on_c3_pr104_official_page_green",
  c3Interface: PINNED_C3_INTERFACE,
  bundleArtifact: c3Contract.frozenBundle.bundleArtifact,
  game: {
    engine: PINNED_GAME.engine,
    content: PINNED_GAME.content,
    map: PINNED_GAME.map,
    guestExe: PINNED_GAME.guestExe,
    guestBasedir: PINNED_GAME.guestBasedir,
    fteqwArgs: buildFteqwArgs({ basedir: PINNED_GAME.guestBasedir, api: "d3d11" }),
    stockInputKeys: PINNED_GAME.stockInputKeys,
    scriptedMovement: false,
    offlineUpdateSuppression: {
      installedLst: buildOfflineInstalledLst(),
      updatesrcFlag: "",
    },
    releaseGateCfgName: "z3_go_b.cfg",
    phaseCfgPreviewBytes: buildOfficialGameCfg({ api: "d3d11" }).length,
    releaseGateCfgBytes: buildReleaseGateCfg().length,
  },
  relay: {
    mode: relayPayload.mode,
    flavour: relayPayload.flavour,
    unixElfArchitecture: relayPayload.unixElfArchitecture,
    icd: relayPayload.icd,
    dxvk: relayPayload.dxvk,
    vmExec: relayPayload.vmExec,
    relayRequirements: relayPayload.relayRequirements,
  },
  envGuard: {
    wineFlavour: relayPayload.flavour,
    unixElfArch: relayPayload.unixElfArchitecture,
    icdArch: c3Contract.matchedX86DesktopRelay.icdArchitecture,
    icdPath: relayPayload.icd.libraryPath,
    wsi: "xwayland",
    dxvkVersion: relayPayload.dxvk.version,
    noNullSoundOverride: true,
    crossArchCompareWithStockProtonArm64: false,
  },
  interactiveVmShutdownContract: {
    samePageVm: true,
    separateBootFallback: false,
    awaitedVmExited: true,
    forcedStop: false,
    requiredRuns: 2,
    expectedExit: c3Contract.machineCloseOracle.expectedExit,
    requiredGuestMarker: c3Contract.machineCloseOracle.requiredGuestMarker,
    note: "07:38 CST rule: separate Node machine-close boots do NOT prove shutdown of the actual interactive game VM; await vm.exited on the game's own KW.vm for both runs.",
  },
  rendererClass: "swiftshader_functional_only",
  perfClaimAllowed: false,
};

const json = `${JSON.stringify(plan, null, 2)}\n`;
if (outPath) fs.writeFileSync(outPath, json, "utf8");
else process.stdout.write(json);
