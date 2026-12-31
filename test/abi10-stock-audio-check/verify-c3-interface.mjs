// SPDX-License-Identifier: MIT
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import { dirname, join, resolve } from "node:path";

function option(name, fallback) {
	const index = process.argv.indexOf(name);
	return index < 0 ? fallback : process.argv[index + 1];
}

const c3Root = resolve(option("--c3-root", "vendor/c3"));
const outputPath = resolve(option("--out", "out/c1-stock-audio-relay-contract.json"));
const contractPath = join(c3Root, "test/abi10-official-page/contract.json");
const relayPath = join(c3Root, "test/abi10-official-page/relay-command.mjs");
const contract = JSON.parse(await readFile(contractPath, "utf8"));

assert.equal(contract.schemaVersion, 1);
assert.equal(contract.abi, 10);
assert.equal(contract.unkernelPin, "242405bba3ba617b63044c03e6d7d8ce53bf82f1");
assert.equal(contract.frozenBundle.pullRequest, 91);
assert.equal(contract.frozenBundle.commit, "5818e352938ab3672dcca3afe51a74030d5cd82c");
assert.equal(contract.officialStockPage.flavour, "proton-arm64");
assert.equal(contract.officialStockPage.translator, "FEX");
assert.equal(contract.officialStockPage.unixElfArchitecture, "aarch64");
assert.match(contract.officialStockPage.audio, /normal kw-wine-env ALSA configuration/);
assert.match(contract.officialStockPage.audio, /dmix/);
assert.doesNotMatch(contract.officialStockPage.audio, /KW_WINE_SOUND=null/);
assert.deepEqual(contract.machineCloseOracle.expectedExit, {
	code: 0,
	kind: "halt",
	reason: "halt",
});

const guestProgram = "/opt/kwfex/stock audio probe.exe";
const guestArg = "natural 'clip'";
const helper = spawnSync(
	process.execPath,
	[relayPath, "--flavour", "wow64", "--program", guestProgram, "--", guestArg],
	{ encoding: "utf8" },
);
assert.equal(helper.status, 0, helper.stderr);
const relay = JSON.parse(helper.stdout);

assert.equal(relay.mode, "same-official-page-desktop-relay");
assert.equal(relay.flavour, "wow64");
assert.equal(relay.unixElfArchitecture, "x86_64");
assert.equal(relay.icd.environment, "VK_DRIVER_FILES=/usr/lib/kw/x86_64/kw_icd.json");
assert.equal(relay.icd.libraryPath, "/usr/lib/kw/x86_64/libvulkan_kw.so");
assert.equal(relay.dxvk.version, "1.10.3");
assert.equal(relay.vmExec.setupCall, 'KW.vm.exec("sh", ["-lc", configureDxvk], { timeout: 300000 })');
assert.equal(relay.vmExec.launchCall, 'KW.vm.exec("sh", ["-lc", launchProgram], { timeout: 300000 })');
assert.equal(relay.relayRequirements.reuseCurrentPageVm, true);
assert.match(relay.relayRequirements.display, /preserve upstream DISPLAY=:1/);
assert.match(relay.relayRequirements.input, /keep the upstream page-to-wland input path/);
assert.match(relay.relayRequirements.audio, /same kw-wine-env ALSA\/dmix settings/);
assert.match(relay.relayRequirements.audio, /do not set KW_WINE_SOUND=null/);
assert.match(relay.vmExec.launchProgram, /kw-wine wow64/);
assert.match(relay.vmExec.launchProgram, /'\/opt\/kwfex\/stock audio probe\.exe'/);
assert.match(relay.vmExec.launchProgram, /'natural '\\''clip'\\'''/);
assert.doesNotMatch(relay.vmExec.launchProgram, /-nosound/);

const report = {
	result: "C1_STOCK_AUDIO_C3_INTERFACE=PASS",
	c3Source: {
		commit: "7b58f54c316aa85a021d67a67ee58b53987900b2",
		entryRunId: "52868882523",
		contractPath: "test/abi10-official-page/contract.json",
		relayPath: "test/abi10-official-page/relay-command.mjs",
	},
	stockRoute: {
		flavour: contract.officialStockPage.flavour,
		unixElfArchitecture: contract.officialStockPage.unixElfArchitecture,
		audio: contract.officialStockPage.audio,
	},
	relay: {
		flavour: relay.flavour,
		unixElfArchitecture: relay.unixElfArchitecture,
		configureDxvk: relay.vmExec.configureDxvk,
		launchProgram: relay.vmExec.launchProgram,
		mustReuseCurrentPageVm: relay.relayRequirements.reuseCurrentPageVm,
	},
	liveAudioScenarioRun: false,
	liveAudioScenarioReason: "C3 owns the page session; run 52868882523 verified its official-page entry but did not invoke the C1 audio consumer. This workflow runs mock contexts only and does not start a second page boot.",
	actualAudioVmExitRequired: { code: 0, kind: "halt", reason: "halt" },
};

await mkdir(dirname(outputPath), { recursive: true });
await writeFile(outputPath, `${JSON.stringify(report, null, 2)}\n`);
console.log("C1_STOCK_AUDIO_C3_CONTRACT=PASS");
console.log("C1_STOCK_AUDIO_RELAY_INTERFACE=PASS");
console.log("C1_STOCK_AUDIO_NO_NULL_OR_NOSOUND=PASS");
console.log("C1_STOCK_AUDIO_ACTUAL_VM_EXIT_REQUIRED=PASS");
