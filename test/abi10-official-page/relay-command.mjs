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
		wineTree: "select the immutable #91 wine-opt.ext4 view; ensure the official page's ARM64 app bind mount is not shadowing it",
		comparison: "both x86 arms must use the same flavour, Wine/DXVK assets, ICD, and relay",
	},
	frozenBundleInventory: {
		runId: "52817083327",
		jobId: "163493131111",
		artifactId: "18270370386",
		artifactName: "abi10-vk-bundle-947a11e4ca37c9818a50e21393c05f1c5c50c186",
		artifactSha256: "4795754897ea95d708aec414053dd7eef36bf1d7eddb6b141eb9b4a253cec95b",
		protonX8664: "present under immutable GE-Proton11-20 wine-opt.ext4 (1,581 MiB)",
		wow64: "present under immutable wine-opt.ext4 (530 MiB)",
		caveat: "a live page ARM64 bind mount can shadow these files; that runtime view is not the frozen bundle inventory",
	},
	protonX8664WritableDataOverlay: {
		optIn: true,
		producerCommit: "22b3de4b083ab3ec4434bc06fc7e095ee277da20",
		runId: "52880264292",
		descriptorArtifactId: "18295665170",
		dataArtifactId: "18294957493",
		dataFile: "proton-x64-data.img.zst",
		prefix: "/home/user/.kw-wine/proton-x86_64",
		mustRemainSeparateFromOfficialArm64PageBindMount: true,
	},
};
console.log(JSON.stringify(output, null, 2));
