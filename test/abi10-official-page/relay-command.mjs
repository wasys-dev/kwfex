// SPDX-License-Identifier: MIT
// Produce the guest command to run through the existing official-page KW.vm.
const args = process.argv.slice(2);
const split = args.indexOf("--");
const flags = split < 0 ? args : args.slice(0, split);
const programArgs = split < 0 ? [] : args.slice(split + 1);
const option = (name) => {
	const i = flags.indexOf(name);
	return i < 0 ? undefined : flags[i + 1];
};
const flavour = option("--flavour") ?? "wow64";
const program = option("--program");
if (!program || !["wow64", "proton-x86_64"].includes(flavour)) {
	throw new Error("usage: relay-command.mjs --flavour wow64|proton-x86_64 --program GUEST_EXE [-- ARGS...]");
}
const quote = (s) => `'${String(s).replaceAll("'", "'\\''")}'`;
const guestCommand = [
	"set -eu",
	`/opt/wine/bin/kw-dxvk ${flavour} dxvk-1`,
	`exec /opt/wine/bin/kw-wine ${flavour} ${[program, ...programArgs].map(quote).join(" ")}`,
].join("; ");
const configureDxvk = `/opt/wine/bin/kw-dxvk ${flavour} dxvk-1`;
const launchProgram = `exec /opt/wine/bin/kw-wine ${flavour} ${[program, ...programArgs].map(quote).join(" ")}`;
const output = {
	mode: "same-official-page-desktop-relay",
	flavour,
	unixElfArchitecture: "x86_64",
	icd: flavour === "wow64"
		? { environment: "VK_DRIVER_FILES=/usr/lib/kw/x86_64/kw_icd.json", libraryPath: "/usr/lib/kw/x86_64/libvulkan_kw.so" }
		: { environment: "VK_DRIVER_FILES=/usr/lib/kw/x86_64/kw_icd.json:/usr/lib/kw/i386/kw_icd.json", libraryPath: "/usr/lib/kw/x86_64/libvulkan_kw.so" },
	dxvk: { version: "1.10.3", asset: "dxvk-1", setupOncePerPrefix: true },
	vmExec: {
		setupCall: "KW.vm.exec(\"sh\", [\"-lc\", configureDxvk], { timeout: 300000 })",
		launchCall: "KW.vm.exec(\"sh\", [\"-lc\", launchProgram], { timeout: 300000 })",
		configureDxvk,
		launchProgram,
		guestCommand,
	},
	relayRequirements: {
		reuseCurrentPageVm: true,
		display: "preserve upstream DISPLAY=:1 and Xwayland session",
		input: "keep the upstream page-to-wland input path",
		audio: "keep the same kw-wine-env ALSA/dmix settings; do not set KW_WINE_SOUND=null",
		comparison: "both x86 arms must use the same flavour, Wine/DXVK assets, ICD, and relay",
	},
	assetAvailability: flavour === "wow64"
		? "present in frozen #91 wine-opt.ext4"
		: "upstream selector exists; this flavour is absent from frozen #91 wine-opt.ext4 and needs a separately pinned matching asset",
};
console.log(JSON.stringify(output, null, 2));
