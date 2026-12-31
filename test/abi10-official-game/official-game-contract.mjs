// SPDX-License-Identifier: MIT
// App-specific FTEQW + LibreQuake scenario config & contract verifier for C3's
// shared official ABI 10 web page (upstream wland/Xwayland + kw-wine-env + official
// browser input path). Zero Xvfb/evdev bridge, zero scripted movement, zero bundle rebuilds.

export const PINNED_C3_INTERFACE = Object.freeze({
  repository: "wasys-dev/kwfex",
  pullRequest: 104,
  branch: "codex/c3-abi10-official-page",
  commit: "b9a1e9ee6f19dd80e1f1a3faaf6fb4f19b87e72b",
  contractPath: "test/abi10-official-page/contract.json",
  relayHelperPath: "test/abi10-official-page/relay-command.mjs",
  frozenBundleArtifactId: "18270370386",
  supersededBundleArtifactId: "18263729044",
});

export const PINNED_GAME = Object.freeze({
  engine: "FTEQW 2025-09-27 (c781d13, GPL-2.0)",
  content: "LibreQuake v0.09-beta lite (BSD-3-Clause)",
  guestExe: "/tmp/fteqw/fteqw64.exe",
  guestBasedir: "Z:\\tmp\\fteqw",
  map: "lq_e0m1",
  dxvkVersion: "1.10.3",
  dxvkAsset: "dxvk-1",
  stockInputKeys: Object.freeze(["KeyW", "KeyD", "Space"]), // default.cfg: +forward, +moveright, +jump
  fteqwZipSha256: "7da75f5f6a64ee8f988507bccb0081d58e119947b3132d583273840c19cc3fa9",
  fteqwExeSha256: "549b71a70c450252b5ed83748c8ac41a7a8d01280c7810be840c13badc321840",
  libreQuakeZipSha256: "428e736b2f01d953e09a08c60bee975bdc4a0ac2219e97fa095c8af41754da83",
});

export const EXPECTED_ARCH_BY_FLAVOUR = Object.freeze({
  "proton-arm64": "aarch64",
  "proton-x86_64": "x86_64",
  "wow64": "x86_64",
  "amd64": "x86_64",
});

export const FIRST_BROKEN_HOPS = Object.freeze([
  "official_page_boot",
  "architecture_guard",
  "window_map",
  "renderer_dxvk",
  "browser_keydown",
  "browser_keyup",
  "xwayland_focus",
  "wine_wm_key",
  "game_state_delta",
  "post_release_stuck_key",
  "clean_shutdown",
]);

/**
 * Generates offline installed.lst content disabling FTEQW's update-source prompt
 * without network access (per engine/client/m_download.c:1007, paired with `-updatesrc ""`).
 */
export function buildOfflineInstalledLst() {
  return 'version 2\nset updatemode "0"\n';
}

/**
 * Generates the read-only FTEQW cfg for the matched idle/input scenario.
 * ZERO scripted movement commands (+forward/+moveright/+jump/+attack forbidden).
 * Phase B/C are strictly gated on z3_go_b.cfg written AFTER observed key-up ack.
 */
export function buildOfficialGameCfg({ api = "d3d11", settleBlocks = 6, pollBlocks = 8 } = {}) {
  if (!["d3d11", "d3d9"].includes(api)) {
    throw new Error(`unsupported renderer api: ${api}`);
  }
  const settle = Array.from({ length: settleBlocks }, () => "ci_w40").join("; ");
  const polls = Array.from({ length: pollBlocks }, () => "ci_p5").join("; ");
  return [
    `vid_renderer ${api}`,
    "vid_fullscreen 0",
    "vid_width 480",
    "vid_height 360",
    "vid_conautoscale 1",
    "maxplayers 1",
    "sv_savefmt 0",
    "volume 0.5",
    'alias ci_w5 "wait; wait; wait; wait; wait"',
    'alias ci_w10 "ci_w5; ci_w5"',
    'alias ci_w20 "ci_w10; ci_w10"',
    'alias ci_w40 "ci_w20; ci_w20"',
    'alias ci_try_b "exec z3_go_b.cfg"',
    'alias ci_p5 "ci_w20; ci_try_b; ci_w20; ci_try_b; ci_w20; ci_try_b; ci_w20; ci_try_b; ci_w20; ci_try_b"',
    `alias ci_start "${settle}; bind w; bind d; bind SPACE; save ci_a; condump ci_phase_a.log; ${polls}"`,
    `map ${PINNED_GAME.map}`,
    "ci_start",
    "",
  ].join("\n");
}

/** Payload written atomically into z3_go_b.cfg strictly AFTER observed key-up ack. */
export function buildReleaseGateCfg() {
  return [
    'alias ci_try_b ""',
    "save ci_b",
    "condump ci_phase_b.log",
    "ci_w40",
    "ci_w40",
    "save ci_c",
    "condump ci_phase_c.log",
    "status",
    "condump ci_final.log",
    "ci_w40",
    "quit",
    "",
  ].join("\n");
}

/** Builds launch argv for FTEQW on the official page (offline update suppression). */
export function buildFteqwArgs({ basedir = "Z:\\tmp\\fteqw", api = "d3d11", width = 480, height = 360 } = {}) {
  return [
    "-basedir", basedir,
    "-window",
    "-width", String(width),
    "-height", String(height),
    "-nosplash",
    "-updatesrc", "",
    "+set", "vid_renderer", api,
    "+set", "con_logname", "ci_fteqw.log",
    "+exec", "ci_dxvk.cfg",
  ];
}

export function validPose(p) {
  return Boolean(
    p &&
    p.found === true &&
    Array.isArray(p.origin) && p.origin.length === 3 && p.origin.every(Number.isFinite) &&
    Array.isArray(p.angles) && p.angles.length === 3 && p.angles.every(Number.isFinite) &&
    Number.isFinite(p.ammoShells),
  );
}

/** Parses player entity ("classname" "player") from plain-text Quake/FTEQW legacy .sav. */
export function parseSavePose(txt) {
  if (typeof txt !== "string" || txt.length === 0) return { found: false, reason: "empty_save" };
  const blocks = txt.match(/\{[^{}]*"classname"\s+"player"[^{}]*\}/g);
  const block = blocks?.[0] ?? null;
  if (!block) return { found: false, reason: "missing_player_entity" };
  const vec = (key) => {
    const m = new RegExp(`"${key}"\\s+"([^"]+)"`).exec(block);
    if (!m) return null;
    const nums = m[1].trim().split(/\s+/).map(Number);
    return nums.length === 3 && nums.every(Number.isFinite) ? nums : null;
  };
  const num = (key) => {
    const m = new RegExp(`"${key}"\\s+"([^"]+)"`).exec(block);
    if (!m) return null;
    const n = Number(m[1]);
    return Number.isFinite(n) ? n : null;
  };
  const pose = {
    found: true,
    origin: vec("origin"),
    angles: vec("angles"),
    vAngle: vec("v_angle"),
    ammoShells: num("ammo_shells"),
    health: num("health"),
    weapon: num("weapon"),
  };
  if (!validPose(pose)) return { found: false, reason: "nonfinite_or_missing_fields", raw: pose };
  return pose;
}

/** Separates horizontal XY, vertical Z, yaw, and ammo deltas (never lumps spawn Z fall into XY). */
export function poseDelta(a, b) {
  if (!validPose(a) || !validPose(b)) return null;
  const dxy = Math.hypot(b.origin[0] - a.origin[0], b.origin[1] - a.origin[1]);
  const dz = Math.abs(b.origin[2] - a.origin[2]);
  const dist = Math.hypot(dxy, dz);
  const dyaw = Math.abs(b.angles[1] - a.angles[1]);
  const dAmmo = a.ammoShells - b.ammoShells;
  return { dxy, dz, dist, dyaw, dAmmo };
}

/** Enforces the 06:57 CST architecture & audio-honesty guards. */
export function validateEnvIdentity(env, opts = {}) {
  const errors = [];
  if (!env || typeof env !== "object") return { ok: false, errors: ["missing_env_identity"] };
  const expectedArch = EXPECTED_ARCH_BY_FLAVOUR[env.wineFlavour];
  if (!expectedArch) errors.push(`unknown_wine_flavour:${env.wineFlavour}`);
  else if (env.unixElfArch !== expectedArch) {
    errors.push(`arch_mismatch:flavour=${env.wineFlavour},expected=${expectedArch},got=${env.unixElfArch}`);
  }
  if (!env.icdPath || !env.icdArch) errors.push("missing_icd_metadata");
  else if (expectedArch && env.icdArch !== expectedArch) {
    errors.push(`icd_arch_mismatch:expected=${expectedArch},got=${env.icdArch}`);
  }
  if (!env.wsi) errors.push("missing_wsi");
  if (env.dxvkVersion !== PINNED_GAME.dxvkVersion) {
    errors.push(`dxvk_mismatch:expected=${PINNED_GAME.dxvkVersion},got=${env.dxvkVersion}`);
  }
  if (opts.requireAudioEvidence && (env.noSoundFlag === true || env.audioMode === "nosound")) {
    errors.push("nosound_cannot_count_as_audio_evidence");
  }
  if (opts.compareAgainst) {
    const o = opts.compareAgainst;
    if (env.wineFlavour !== o.wineFlavour) errors.push(`cross_flavour_mix:${env.wineFlavour}_vs_${o.wineFlavour}`);
    if (env.unixElfArch !== o.unixElfArch) errors.push(`cross_arch_mix:${env.unixElfArch}_vs_${o.unixElfArch}`);
    if (env.wsi !== o.wsi) errors.push(`cross_wsi_mix:${env.wsi}_vs_${o.wsi}`);
    if (env.dxvkVersion !== o.dxvkVersion) errors.push(`cross_dxvk_mix:${env.dxvkVersion}_vs_${o.dxvkVersion}`);
  }
  return { ok: errors.length === 0, errors };
}

/**
 * Validates C3 #104's published contract.json + relay-command.mjs output against Z3's
 * matched x86 desktop-relay game scenario. Rejects superseded bundle 18263729044,
 * absent flavours (proton-x86_64 on frozen #91), mismatched ICD/arch, and null-sound overrides.
 */
export function validateC3ContractAndRelay(c3Contract, relayPayload) {
  const errors = [];
  if (!c3Contract || typeof c3Contract !== "object") {
    return { ok: false, errors: ["missing_c3_contract"] };
  }
  if (c3Contract.schemaVersion !== 1 || c3Contract.abi !== 10) {
    errors.push(`unexpected_c3_schema_or_abi:${c3Contract.schemaVersion}/${c3Contract.abi}`);
  }
  const bundle = c3Contract.frozenBundle;
  if (bundle?.pullRequest !== 91) errors.push(`unexpected_bundle_pr:${bundle?.pullRequest}`);
  const artifactId = String(bundle?.bundleArtifact?.artifactId ?? "");
  if (artifactId !== PINNED_C3_INTERFACE.frozenBundleArtifactId) {
    errors.push(`unexpected_bundle_artifact:${artifactId}`);
  }
  if (artifactId === PINNED_C3_INTERFACE.supersededBundleArtifactId) {
    errors.push("superseded_bundle_18263729044_forbidden");
  }
  if (c3Contract.officialStockPage?.swiftshader?.perfClaimAllowed !== false) {
    errors.push("swiftshader_perf_claim_must_be_false");
  }
  const matched = c3Contract.matchedX86DesktopRelay;
  if (!matched || matched.selectedFlavour !== "wow64" || matched.frozenBundleHasFlavour !== "wow64") {
    errors.push(`unexpected_matched_flavour:${matched?.selectedFlavour}/${matched?.frozenBundleHasFlavour}`);
  }
  if (matched?.dxvkVersion !== PINNED_GAME.dxvkVersion) {
    errors.push(`unexpected_contract_dxvk:${matched?.dxvkVersion}`);
  }
  if (!relayPayload || typeof relayPayload !== "object") {
    errors.push("missing_c3_relay_payload");
    return { ok: false, errors };
  }
  if (relayPayload.mode !== "same-official-page-desktop-relay") {
    errors.push(`unexpected_relay_mode:${relayPayload.mode}`);
  }
  if (relayPayload.flavour !== matched?.selectedFlavour) {
    errors.push(`relay_flavour_mismatch:expected=${matched?.selectedFlavour},got=${relayPayload.flavour}`);
  }
  if (relayPayload.flavour === "proton-x86_64" && matched?.frozenBundleHasFlavour !== "proton-x86_64") {
    errors.push("proton_x86_64_absent_in_frozen_91_bundle");
  }
  if (relayPayload.unixElfArchitecture !== matched?.unixElfArchitecture) {
    errors.push(`relay_arch_mismatch:expected=${matched?.unixElfArchitecture},got=${relayPayload.unixElfArchitecture}`);
  }
  if (relayPayload.icd?.environment !== matched?.icdEnvironment) {
    errors.push(`relay_icd_env_mismatch:expected=${matched?.icdEnvironment},got=${relayPayload.icd?.environment}`);
  }
  if (relayPayload.icd?.libraryPath !== matched?.icdLibraryPath) {
    errors.push(`relay_icd_lib_mismatch:expected=${matched?.icdLibraryPath},got=${relayPayload.icd?.libraryPath}`);
  }
  if (relayPayload.dxvk?.version !== PINNED_GAME.dxvkVersion || relayPayload.dxvk?.asset !== PINNED_GAME.dxvkAsset) {
    errors.push(`relay_dxvk_mismatch:${relayPayload.dxvk?.version}/${relayPayload.dxvk?.asset}`);
  }
  if (relayPayload.relayRequirements?.reuseCurrentPageVm !== true) {
    errors.push("relay_must_reuse_current_page_vm");
  }
  const cmds = [
    relayPayload.vmExec?.configureDxvk ?? "",
    relayPayload.vmExec?.launchProgram ?? "",
    relayPayload.vmExec?.guestCommand ?? "",
  ];
  if (!cmds[0] || !cmds[1] || !cmds[2]) {
    errors.push("missing_relay_vm_exec_commands");
  }
  if (cmds.some((c) => /KW_WINE_SOUND\s*=\s*null/i.test(c))) {
    errors.push("relay_must_not_set_null_sound");
  }
  if (!cmds[1].includes(PINNED_GAME.guestExe)) {
    errors.push(`relay_launch_missing_fteqw_exe:${PINNED_GAME.guestExe}`);
  }
  if (!cmds[1].includes("'-updatesrc' ''") && !cmds[1].includes("-updatesrc ''") && !cmds[1].includes('-updatesrc ""')) {
    errors.push("relay_launch_missing_offline_updatesrc_suppression");
  }
  return { ok: errors.length === 0, errors };
}

/**
 * Validates clean shutdown of the ACTUAL interactive game VM (07:38 CST rule).
 * Separate Node machine-close boots do NOT prove shutdown of the interactive game VM.
 */
export function validateInteractiveVmExit(vmExit) {
  const errors = [];
  if (!vmExit || typeof vmExit !== "object") return { ok: false, errors: ["missing_interactive_vm_exit"] };
  if (vmExit.samePageVm !== true) errors.push("not_same_interactive_game_vm");
  if (vmExit.separateBootFallback === true) errors.push("separate_boot_machine_close_cannot_prove_game_vm_exit");
  if (vmExit.awaitedVmExited !== true) errors.push("vm_exited_promise_not_awaited");
  if (vmExit.forcedStop === true) errors.push("forced_vm_stop_forbidden");
  if (vmExit.timedOut === true) errors.push("interactive_vm_exit_timed_out");
  if (vmExit.syncExitCode !== 0) errors.push(`bad_sync_exit_code:${vmExit.syncExitCode}`);
  if (vmExit.poweroffMarker !== true) errors.push("missing_poweroff_marker");
  if (vmExit.exit?.code !== 0 || vmExit.exit?.kind !== "halt" || vmExit.exit?.reason !== "halt") {
    errors.push(`bad_halt_exit:${JSON.stringify(vmExit.exit)}`);
  }
  return { ok: errors.length === 0, errors };
}

function checkCommonRun(run, tag) {
  const failures = [];
  let firstHop = null;
  const fail = (hop, msg) => {
    if (!firstHop) firstHop = hop;
    failures.push(`${tag}:${msg}`);
  };
  if (!run || typeof run !== "object") {
    fail("official_page_boot", "missing_run_record");
    return { failures, firstHop };
  }
  if (run.pageError) fail("official_page_boot", `page_error=${run.pageError}`);
  if (run.c3Relay) {
    if (run.c3Relay.bundleArtifactId !== PINNED_C3_INTERFACE.frozenBundleArtifactId) {
      fail("official_page_boot", `bad_c3_bundle_artifact=${run.c3Relay.bundleArtifactId}`);
    }
    if (run.c3Relay.relayMode !== "same-official-page-desktop-relay" || run.c3Relay.reuseCurrentPageVm !== true) {
      fail("official_page_boot", `bad_c3_relay_mode=${JSON.stringify(run.c3Relay)}`);
    }
    if (run.c3Relay.noNullSoundOverride !== true) {
      fail("official_page_boot", "c3_relay_null_sound_override_forbidden");
    }
  }
  const envChk = validateEnvIdentity(run.env);
  if (!envChk.ok) fail("architecture_guard", envChk.errors.join(";"));
  if (!run.windowMapped) fail("window_map", "game_window_not_mapped");
  if (run.updateDialogVisible === true) fail("window_map", "update_dialog_obstructs_viewport");
  if (run.rendererEvidence?.hasGlFallback === true || run.rendererEvidence?.confirmedDxvk !== true) {
    fail("renderer_dxvk", `bad_renderer=${JSON.stringify(run.rendererEvidence)}`);
  }
  const st = run.rendererStats;
  if (!st || (st.draws ?? 0) <= 0 || (st.presents ?? 0) <= 0 || (st.errors ?? 0) !== 0 || (st.lost ?? 0) !== 0) {
    fail("renderer_dxvk", `bad_stats=${JSON.stringify(st)}`);
  }
  if ((run.shaderRefusals ?? 0) !== 0) fail("renderer_dxvk", `shader_refusals=${run.shaderRefusals}`);
  if (!run.ordering?.aliveA || !run.ordering?.aliveB || !run.ordering?.aliveC) {
    fail("clean_shutdown", `not_alive_abc=${JSON.stringify(run.ordering)}`);
  }
  const o = run.ordering;
  const strictOrder = Boolean(
    o?.gotInputDone &&
    Number.isFinite(o.tsPhaseA) && Number.isFinite(o.tsInputDone) &&
    Number.isFinite(o.tsPhaseB) && Number.isFinite(o.tsPhaseC) &&
    o.tsPhaseA <= o.tsInputDone && o.tsInputDone <= o.tsPhaseB && o.tsPhaseB <= o.tsPhaseC,
  );
  if (!strictOrder) fail("browser_keyup", `bad_release_ordering=${JSON.stringify(o)}`);
  if (!validPose(run.poses?.a) || !validPose(run.poses?.b) || !validPose(run.poses?.c)) {
    fail("game_state_delta", "missing_or_nonfinite_save_pose_abc");
  }
  if (run.framesOk !== true) fail("window_map", "frames_not_ok");
  if (run.gameRc !== 0) fail("clean_shutdown", `game_rc=${run.gameRc}`);
  const vmExitChk = validateInteractiveVmExit(run.interactiveVmExit ?? run.machineClose);
  if (!vmExitChk.ok) fail("clean_shutdown", `bad_interactive_vm_exit=${vmExitChk.errors.join(";")}`);
  return { failures, firstHop };
}

/**
 * Evaluates matched idle + real-input pairs on C3's official page.
 * ZERO bypasses on missing saves/post-release checks; fails closed with exact first broken hop.
 */
export function evaluateOfficialGamePairs(pairs) {
  if (!Array.isArray(pairs) || pairs.length < 2) {
    return {
      status: "BLOCKED",
      firstBrokenHop: "official_page_boot",
      failures: [`expected_at_least_2_pairs_got_${pairs?.length ?? 0}`],
    };
  }
  const failures = [];
  let firstBrokenHop = null;
  const fail = (hop, msg) => {
    if (!firstBrokenHop) firstBrokenHop = hop;
    failures.push(msg);
  };

  for (const pair of pairs) {
    const p = pair.pair;
    const { idle, input } = pair;
    for (const [mode, run] of [["idle", idle], ["input", input]]) {
      const c = checkCommonRun(run, `p${p}_${mode}`);
      if (c.firstHop && !firstBrokenHop) firstBrokenHop = c.firstHop;
      failures.push(...c.failures);
    }
    if (idle?.env && input?.env) {
      const cmp = validateEnvIdentity(input.env, { compareAgainst: idle.env });
      if (!cmp.ok) fail("architecture_guard", `p${p}_pair_env_mismatch:${cmp.errors.join(";")}`);
    }
    if ((idle?.input?.keyDownCount ?? -1) !== 0 || (idle?.input?.keyUpCount ?? -1) !== 0) {
      fail("browser_keydown", `p${p}_idle_unexpected_keys`);
    }
    const idAB = poseDelta(idle?.poses?.a, idle?.poses?.b);
    const idBC = poseDelta(idle?.poses?.b, idle?.poses?.c);
    if (!idAB || !idBC) {
      fail("game_state_delta", `p${p}_idle_missing_pose_delta`);
    } else if (idAB.dxy > 1.0 || idAB.dz > 1.0 || idAB.dyaw > 0.5 || idAB.dAmmo !== 0 ||
               idBC.dxy > 1.0 || idBC.dz > 1.0 || idBC.dyaw > 0.5 || idBC.dAmmo !== 0) {
      fail("game_state_delta", `p${p}_idle_unexpected_motion=${JSON.stringify({ idAB, idBC })}`);
    }
    const minKeys = PINNED_GAME.stockInputKeys.length;
    if ((input?.input?.keyDownCount ?? 0) < minKeys) fail("browser_keydown", `p${p}_input_missing_keydowns`);
    if ((input?.input?.keyUpCount ?? 0) < minKeys) fail("browser_keyup", `p${p}_input_missing_keyups`);
    if ((input?.input?.heldAfterRelease ?? -1) !== 0) fail("post_release_stuck_key", `p${p}_input_held_after_release=${input?.input?.heldAfterRelease}`);
    if (input?.xwaylandFocused !== true) fail("xwayland_focus", `p${p}_input_not_focused`);
    if ((input?.wineWmKeyCount ?? 0) < minKeys * 2) fail("wine_wm_key", `p${p}_input_wine_wm_key_short=${input?.wineWmKeyCount ?? 0}`);

    const inAB = poseDelta(input?.poses?.a, input?.poses?.b);
    const inBC = poseDelta(input?.poses?.b, input?.poses?.c);
    const vsIdle = poseDelta(idle?.poses?.b, input?.poses?.b);
    if (!inAB || !inBC || !vsIdle) {
      fail("game_state_delta", `p${p}_input_missing_pose_delta_abc_or_idle`);
    } else {
      const causalPose = inAB.dxy > 5.0 || inAB.dyaw > 2.0;
      const causalAmmo = inAB.dAmmo > 0;
      const distinctFromIdle = vsIdle.dxy > 5.0 || vsIdle.dyaw > 2.0 || vsIdle.dAmmo > 0;
      if (!causalPose && !causalAmmo) {
        fail("game_state_delta", `p${p}_input_no_causal_xy_yaw_or_ammo_change=${JSON.stringify(inAB)}`);
      }
      if (!distinctFromIdle) {
        fail("game_state_delta", `p${p}_input_not_distinct_from_idle=${JSON.stringify(vsIdle)}`);
      }
      if (inBC.dAmmo > 0) fail("post_release_stuck_key", `p${p}_input_stuck_attack_after_release=${JSON.stringify(inBC)}`);
      if (inBC.dxy > 15.0 || inBC.dyaw > 5.0) fail("post_release_stuck_key", `p${p}_input_stuck_movement_after_release=${JSON.stringify(inBC)}`);
    }
  }

  return {
    status: failures.length === 0 ? "PASS" : "BLOCKED",
    firstBrokenHop,
    failures,
    rendererClass: "swiftshader_functional_only",
    perfClaimAllowed: false,
  };
}
