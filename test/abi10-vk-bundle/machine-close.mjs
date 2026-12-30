// SPDX-License-Identifier: MIT
// Independently verify two real guest power-offs using the exact ABI 10
// bundle, Debian image, and Wine data/opt disks used by the browser smoke.
import { mkdirSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { pathToFileURL } from "node:url";

const args = process.argv.slice(2);
const option = (name) => {
	const index = args.indexOf(name);
	return index < 0 ? undefined : args[index + 1];
};
const data = option("--data");
const kernel = option("--kernel");
const distro = option("--distro");
const wineOpt = option("--wine-opt");
const upstream = option("--upstream");
const outArg = option("--out");
if (!data || !kernel || !distro || !wineOpt || !upstream || !outArg) {
	throw new Error("usage: machine-close.mjs --kernel FILE --data FILE --distro FILE --wine-opt FILE --upstream DIR --out FILE");
}
const out = resolve(outArg);
mkdirSync(dirname(out), { recursive: true });
process.env.KW_BUILD ??= resolve(upstream, "vendor/build");
const vmHelpers = await import(pathToFileURL(resolve(upstream, "test/wine/vm.mjs")).href);
const events = [];
const runs = [];

for (const runNo of [1, 2]) {
	const vm = await vmHelpers.boot(resolve(data), {
		out: dirname(out),
		kernel: resolve(kernel),
		distro: resolve(distro),
		disks: [
			{ kind: "file", path: resolve(data) },
			{ kind: "file", path: resolve(wineOpt), readOnly: true },
		],
		onStage: (stage, detail) => events.push({ run: runNo, stage, detail: detail ?? null }),
	});
	const command = await vmHelpers.run(vm, "set -e; sync; printf '%s\\n' C3_GUEST_POWERDOWN; sudo poweroff", {
		user: "user",
		timeout: 240,
	});
	let didTimeOut = false;
	let timeoutHandle;
	const exit = await Promise.race([
		vm.exited,
		new Promise((resolveExit) => {
			timeoutHandle = setTimeout(() => {
				didTimeOut = true;
				resolveExit(null);
			}, 240_000);
		}),
	]);
	clearTimeout(timeoutHandle);
	if (didTimeOut) vm.stop({ code: 124, kind: "stopped", reason: "machine-close timeout" });
	const consoleText = vm.console();
	const exitIsCleanHalt = exit?.code === 0 && exit?.kind === "halt" && exit?.reason === "halt";
	const runRecord = {
		run: runNo,
		poweroffCommand: {
			code: command.code,
			ms: command.ms,
			timedOut: command.code === "timeout",
			transportLostOnObservedHalt: command.code === "lost" && exitIsCleanHalt,
		},
		guestConsoleContainsPowerdown: consoleText.includes("C3_GUEST_POWERDOWN"),
		commandOutputContainsPowerdown: command.out.includes("C3_GUEST_POWERDOWN"),
		exit,
		forcedHostStop: didTimeOut,
	};
	runs.push(runRecord);
	writeFileSync(resolve(dirname(out), `close-run-${runNo}.console.log`), consoleText);
	writeFileSync(resolve(dirname(out), `close-run-${runNo}.command.log`), command.out);
	if (didTimeOut || (command.code !== 0 && !runRecord.poweroffCommand.transportLostOnObservedHalt) ||
	    !runRecord.commandOutputContainsPowerdown || !exitIsCleanHalt) {
		writeFileSync(out, `${JSON.stringify({ runs, events }, null, 2)}\n`);
		throw new Error(`machine close run ${runNo} failed strict poweroff oracle: ${JSON.stringify(runRecord)}`);
	}
	console.log(`C3_MACHINE_CLOSE_PASS run=${runNo} poweroff_transport=${command.code} kind=halt reason=halt guest_marker=true forced_stop=false`);
}

const report = {
	abi: 10,
	unkernelPin: "242405bba3ba617b63044c03e6d7d8ce53bf82f1",
	profile: "up",
	guestArch: "x86_64",
	closeRuns: 2,
	allClosedCleanly: runs.length === 2 && runs.every((run) => run.exit?.code === 0 && run.exit?.kind === "halt" && run.exit?.reason === "halt" && run.commandOutputContainsPowerdown && !run.forcedHostStop),
	vmWasNotHostStopped: runs.every((run) => !run.forcedHostStop),
	runs,
	stageEvents: events,
};
writeFileSync(out, `${JSON.stringify(report, null, 2)}\n`);
if (!report.allClosedCleanly) throw new Error("one or more machine close runs failed");
console.log("C3_MACHINE_CLOSE_DUAL_PASS runs=2 code=0 kind=halt reason=halt host_stop=false");
