// SPDX-License-Identifier: MIT
// Opt-in live consumer runner for the pinned upstream official Wine page.
// The callback and shutdown oracle run before the page that owns KW.vm closes.
import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { createReadStream, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "../..");
const args = process.argv.slice(2);
const option = (name, fallback = "") => {
	const index = args.indexOf(name);
	return index < 0 ? fallback : args[index + 1];
};
const consumerPath = resolve(option("--consumer"));
const kind = option("--kind");
const totalRuns = Number(option("--runs", "1"));
const outDir = resolve(option("--out", "out/consumer"));
const scenarioOptions = JSON.parse(option("--options", "{}"));
const port = Number(option("--port", "9490"));
const dport = Number(option("--dport", String(port + 1)));
if (!args.includes("--consumer") || !["z3", "c1"].includes(kind) || !Number.isInteger(totalRuns) || totalRuns < 1 || totalRuns > 2) {
	throw new Error("usage: in-session-runner.mjs --consumer MODULE --kind z3|c1 --runs 1|2 --out DIR [--options JSON]");
}
mkdirSync(outDir, { recursive: true });
const upstream = resolve(root, "vendor/unkernel");
const contract = JSON.parse(readFileSync(resolve(root, "test/abi10-official-page/contract.json"), "utf8"));
const expectedScenarioId = kind === "z3" ? "z3-fteqw-dxvk-official-game" : "c1-stock-dmix-audio-tail";
const defaultFlavour = kind === "z3" && scenarioOptions.protonX64DataOverlayPath ? "proton-x86_64" : kind === "z3" ? "wow64" : "proton-arm64";
const flavour = String(scenarioOptions.flavour ?? defaultFlavour);
if (kind === "z3" && flavour === "proton-x86_64" && !scenarioOptions.protonX64DataOverlayPath) {
	throw new Error("proton-x86_64 requires the pinned #113 writable data overlay opt-in");
}
const expectedArch = flavour === "proton-arm64" ? "aarch64" : "x86_64";
const expectedIcd = flavour === "proton-arm64" ? "/usr/lib/kw/libvulkan_kw.so" : "/usr/lib/kw/x86_64/libvulkan_kw.so";

const upstreamHelpers = await import(pathToFileURL(resolve(upstream, "web/test/lib.mjs")).href);
const chromiumHelpers = await import(pathToFileURL(resolve(upstream, "test/chromium.ts")).href);
const playwright = await import(pathToFileURL(resolve(upstream, "node_modules/playwright-core/index.mjs")).href);
const consumer = await import(pathToFileURL(consumerPath).href);
if (consumer.CONSUMER_CONTRACT_VERSION !== "official-page-consumer-v1" ||
	consumer.CONSUMER_SCENARIO_ID !== expectedScenarioId || typeof consumer.runOfficialPageScenario !== "function") {
	throw new Error("consumer module does not implement selected contract: " + String(consumer.CONSUMER_SCENARIO_ID));
}

const sleep = (ms) => new Promise((resolveSleep) => setTimeout(resolveSleep, ms));
const shellQuote = (value) => "'" + String(value).replaceAll("'", "'\\''") + "'";
const cleanExit = (close) => close?.samePageVm === true && close?.separateBootFallback === false &&
	close?.awaitedVmExited === true && close?.forcedStop === false && close?.timedOut === false &&
	close?.syncExitCode === 0 && close?.poweroffMarker === true && close?.exit?.code === 0 &&
	close?.exit?.kind === "halt" && close?.exit?.reason === "halt";

const server = await upstreamHelpers.startServer({ port, host: "127.0.0.1", dev: true });
const profile = mkdtempSync(resolve(tmpdir(), "c3-official-consumer-"));
const chromePath = process.env.CHROME || chromiumHelpers.playwrightChromium();
const chrome = spawn(chromePath, [
	...chromiumHelpers.webgpuFlags(false), "--hide-scrollbars", "--window-size=1400,900",
	"--remote-debugging-port=" + dport, "--user-data-dir=" + profile, "about:blank",
], { stdio: ["ignore", "inherit", "inherit"] });
let browser;
let browserContext;
let activePage;
let activeShutdown;
let overallFailure = false;
const runRecords = [];

const waitForChrome = async () => {
	const deadline = Date.now() + 30_000;
	let lastError = "not ready";
	while (Date.now() < deadline) {
		try {
			const response = await fetch("http://127.0.0.1:" + dport + "/json/version");
			if (response.ok) return;
			lastError = "http_" + response.status;
		} catch (error) { lastError = error?.message ?? String(error); }
		await sleep(100);
	}
	throw new Error("Chrome DevTools readiness failed: " + lastError);
};

async function emergencyShutdownPage(page, timeoutMs = 120_000) {
	let syncExitCode = null;
	let poweroffMarker = false;
	let exit = null;
	let timedOut = false;
	const started = Date.now();
	try {
		const sync = await page.evaluate(async () => {
			const result = await window.KW.vm.exec("sh", ["-lc", "set -e; sync; printf '%s\\n' C3_GUEST_POWERDOWN"], { timeout: 60_000 });
			return { exitCode: result.exitCode, stdout: result.stdout ?? "" };
		});
		syncExitCode = Number(sync.exitCode);
		poweroffMarker = sync.stdout.includes("C3_GUEST_POWERDOWN");
		await page.evaluate((limit) => {
			window.__C3_POWER_OFF_RESULT = window.KW.vm.exec("sh", ["-lc", "sudo poweroff"], { timeout: limit })
				.then((result) => ({ exitCode: result.exitCode }))
				.catch((error) => ({ exitCode: "lost", error: error?.message ?? String(error) }));
			return true;
		}, timeoutMs);
		let timeoutHandle;
		const observed = await Promise.race([
			page.evaluate(async () => await window.KW.vm.exited),
			new Promise((resolveTimeout) => { timeoutHandle = setTimeout(() => resolveTimeout("C3_TIMEOUT"), timeoutMs); }),
		]);
		clearTimeout(timeoutHandle);
		if (observed === "C3_TIMEOUT") timedOut = true;
		else exit = observed;
	} catch (error) {
		exit = { code: null, kind: "error", reason: error?.message ?? String(error) };
	}
	return {
		samePageVm: true,
		separateBootFallback: false,
		awaitedVmExited: exit !== null,
		forcedStop: false,
		timedOut,
		syncExitCode,
		poweroffMarker,
		exit: exit ?? { code: null, kind: "timeout", reason: "KW.vm.exited deadline elapsed" },
		elapsedMs: Date.now() - started,
	};
}

async function prepareOfficialWineApp(page, relay, outFile, flavour) {
	const started = Date.now();
	const wineLib = flavour.startsWith("proton-")
		? "/opt/wine/" + flavour + "/files/lib/wine"
		: "/opt/wine/" + flavour + "/lib/wine";
	const evidence = { entry: "official-page-windows-folder-wine-tile", flavour, wineLib, clicked: false, polls: [], ready: false };
	await page.waitForSelector("#dock-launcher", { timeout: 60_000 });
	await page.evaluate(() => {
		if (!document.querySelector("#launcher")) document.querySelector("#dock-launcher")?.click();
	});
	await page.locator('#launcher-grid [data-folder="windows"]').click({ timeout: 30_000 });
	const wineTile = page.locator('#launcher-folder [data-app="wine"]');
	await wineTile.waitFor({ state: "visible", timeout: 30_000 });
	const disabled = await wineTile.getAttribute("aria-disabled");
	if (disabled === "true") {
		const title = await wineTile.getAttribute("title");
		evidence.error = "official Wine tile unavailable: " + String(title ?? "no reason supplied");
		writeFileSync(outFile, JSON.stringify(evidence, null, 2) + "\n");
		throw new Error(evidence.error);
	}
	await wineTile.click({ timeout: 30_000 });
	evidence.clicked = true;
	const deadline = Date.now() + 420_000;
	while (Date.now() < deadline) {
		const probe = await relay.exec(
			"if test -x /opt/wine/bin/kw-wine-env; then echo C3_OFFICIAL_WINE_ENV_READY; else echo C3_OFFICIAL_WINE_ENV_WAIT; fi; " +
			"if test -d " + shellQuote(wineLib) + "; then echo C3_OFFICIAL_WINE_LIB_READY; else echo C3_OFFICIAL_WINE_LIB_WAIT; fi",
			{ timeoutMs: 15_000 },
		);
		const wineWindows = await page.evaluate(() => (window.KW?.wayland?.windows?.() ?? []).map((item) => String(item.appId ?? "")));
		const helperReady = probe.exitCode === 0 && probe.stdout.includes("C3_OFFICIAL_WINE_ENV_READY");
		const wineLibReady = probe.exitCode === 0 && probe.stdout.includes("C3_OFFICIAL_WINE_LIB_READY");
		const wineWindowReady = wineWindows.some((appId) => appId.toLowerCase() === "notepad.exe");
		const marker = helperReady && wineLibReady && wineWindowReady;
		evidence.polls.push({ elapsedMs: Date.now() - started, exitCode: probe.exitCode, stdout: probe.stdout, stderr: probe.stderr, helperReady, wineLibReady, wineWindowReady, wineWindows, ready: marker });
		if (evidence.polls.length > 90) evidence.polls.shift();
		writeFileSync(outFile, JSON.stringify(evidence, null, 2) + "\n");
		if (marker) {
			evidence.ready = true;
			evidence.elapsedMs = Date.now() - started;
			writeFileSync(outFile, JSON.stringify(evidence, null, 2) + "\n");
			return evidence;
		}
		await sleep(1_000);
	}
	evidence.elapsedMs = Date.now() - started;
	evidence.error = "official Wine app readiness timed out: selected flavour library or Notepad window did not become ready within 420 seconds";
	writeFileSync(outFile, JSON.stringify(evidence, null, 2) + "\n");
	throw new Error(evidence.error);
}

async function prepareWow64DesktopRelay(relay, outFile) {
	const started = Date.now();
	const expectedElf = "/opt/wine/wow64/lib/wine/x86_64-unix/ntdll.so";
	const evidence = { entry: "frozen-91-wow64-desktop-relay", flavour: "wow64", expectedElf, stages: [] };
	const command = [
		"set -eu",
		"wine_dev=$(sudo -n blkid -L kwwine)",
		"test -n \"$wine_dev\"",
		"if ! test -e " + shellQuote(expectedElf) + "; then if mountpoint -q /opt/wine; then sudo -n umount /opt/wine; fi; sudo -n mkdir -p /opt/wine; sudo -n mount -o ro \"$wine_dev\" /opt/wine; fi",
		"test -e " + shellQuote(expectedElf),
		"readelf -h " + shellQuote(expectedElf) + " | grep -F 'Advanced Micro Devices X86-64'",
		"printf 'C3_WOW64_FROZEN91_READY\\nWINE_OPT_SOURCE=%s\\n' \"$(findmnt -no SOURCE /opt/wine)\"",
	].join("; ");
	const result = await relay.exec(command, { timeoutMs: 120_000 });
	evidence.stages.push({ name: "mount-and-identity", exitCode: result.exitCode, elapsedMs: result.elapsedMs, stdout: result.stdout, stderr: result.stderr });
	evidence.elapsedMs = Date.now() - started;
	evidence.ready = result.exitCode === 0 && result.stdout.includes("C3_WOW64_FROZEN91_READY");
	evidence.wineOptSource = result.stdout.match(/^WINE_OPT_SOURCE=(.*)$/m)?.[1]?.trim() ?? "unknown";
	writeFileSync(outFile, JSON.stringify(evidence, null, 2) + "\n");
	if (!evidence.ready) throw new Error("frozen #91 wow64 desktop relay is unavailable: " + (result.stderr || result.stdout));
	return evidence;
}

async function prepareProtonX64DesktopRelay(relay, outFile, hostOverlayPath, expectedSha256) {
	if (!hostOverlayPath || !/^[0-9a-f]{64}$/.test(String(expectedSha256 ?? ""))) {
		throw new Error("pinned #113 Proton-x64 overlay path and compressed SHA-256 are required");
	}
	const started = Date.now();
	const guestCompressed = "/tmp/c3-proton-x64-data.img.zst";
	const guestImage = "/tmp/c3-proton-x64-data.img";
	const guestMount = "/mnt/c3-proton-x64-data";
	const evidence = {
		producerCommit: "22b3de4b083ab3ec4434bc06fc7e095ee277da20",
		artifactId: "18294957493",
		descriptorArtifactId: "18295665170",
		flavour: "proton-x86_64",
		hostOverlayPath: resolve(hostOverlayPath),
		expectedCompressedSha256: expectedSha256,
		bytesTransferred: 0,
		guestCompressed,
		guestImage,
		guestMount,
		stages: [],
	};
	const record = (name, result) => {
		evidence.stages.push({ name, exitCode: result.exitCode, elapsedMs: result.elapsedMs, stdout: result.stdout, stderr: result.stderr });
		writeFileSync(outFile, JSON.stringify(evidence, null, 2) + "\n");
		if (result.exitCode !== 0) throw new Error("Proton-x64 overlay " + name + " failed: " + (result.stderr || result.stdout));
	};
	try {
		record("prepare-transfer", await relay.exec("set -eu; : > " + shellQuote(guestCompressed), { timeoutMs: 30_000 }));
		const hash = createHash("sha256");
		for await (const chunk of createReadStream(resolve(hostOverlayPath), { highWaterMark: 1 << 20 })) {
			hash.update(chunk);
			const result = await relay.appendFile(guestCompressed, chunk);
			if (result.exitCode !== 0) throw new Error("guest overlay transfer failed after " + evidence.bytesTransferred + " bytes: " + result.stderr);
			evidence.bytesTransferred += chunk.byteLength;
			if (evidence.bytesTransferred % (64 << 20) === 0) {
				evidence.elapsedMs = Date.now() - started;
				writeFileSync(outFile, JSON.stringify(evidence, null, 2) + "\n");
			}
		}
		const actualHostSha256 = hash.digest("hex");
		evidence.actualHostSha256 = actualHostSha256;
		if (actualHostSha256 !== expectedSha256) throw new Error("#113 compressed overlay SHA-256 mismatch: expected " + expectedSha256 + ", got " + actualHostSha256);
		const guestVerify = await relay.exec(
			"set -eu; printf '%s  %s\\n' " + shellQuote(expectedSha256) + " " + shellQuote(guestCompressed) + " | sha256sum -c -",
			{ timeoutMs: 120_000 },
		);
		record("guest-sha256", guestVerify);
		const mountCommand = [
			"set -eu",
			"command -v zstd",
			"command -v mount",
			"zstd -d --sparse --force " + shellQuote(guestCompressed) + " -o " + shellQuote(guestImage),
			"sudo -n mkdir -p " + shellQuote(guestMount) + " /opt/wine",
			"sudo -n mount -o loop,rw " + shellQuote(guestImage) + " " + shellQuote(guestMount),
			"wine_dev=$(sudo -n blkid -L kwwine)",
			"test -n \"$wine_dev\"",
			"if mountpoint -q /opt/wine && ! test -e /opt/wine/proton-x86_64/files/lib/wine/x86_64-unix/ntdll.so; then sudo -n umount /opt/wine; fi",
			"if ! test -e /opt/wine/proton-x86_64/files/lib/wine/x86_64-unix/ntdll.so; then sudo -n mount -o ro \"$wine_dev\" /opt/wine; fi",
			"test -e /opt/wine/proton-x86_64/files/lib/wine/x86_64-unix/ntdll.so",
			"test -d " + shellQuote(guestMount + "/home/user/.kw-wine/proton-x86_64"),
			"readelf -h /opt/wine/proton-x86_64/files/lib/wine/x86_64-unix/ntdll.so | grep -F 'Advanced Micro Devices X86-64'",
			"printf 'C3_PROTON_X64_OVERLAY_READY\\nWINE_OPT_SOURCE=%s\\nWINE_PREFIX=%s\\n' \"$(findmnt -no SOURCE /opt/wine)\" " + shellQuote(guestMount + "/home/user/.kw-wine/proton-x86_64"),
		].join("; ");
		const ready = await relay.exec(mountCommand, { timeoutMs: 240_000 });
		record("mount-and-identity", ready);
		if (!ready.stdout.includes("C3_PROTON_X64_OVERLAY_READY")) throw new Error("#113 Proton-x64 overlay mount marker missing");
		evidence.prefixPath = guestMount + "/home/user/.kw-wine/proton-x86_64";
		evidence.wineOptSource = ready.stdout.match(/^WINE_OPT_SOURCE=(.*)$/m)?.[1]?.trim() ?? "unknown";
		evidence.elapsedMs = Date.now() - started;
		writeFileSync(outFile, JSON.stringify(evidence, null, 2) + "\n");
		return evidence;
	} catch (error) {
		evidence.elapsedMs = Date.now() - started;
		evidence.error = error?.stack ?? String(error);
		writeFileSync(outFile, JSON.stringify(evidence, null, 2) + "\n");
		throw error;
	}
}

async function runOne(runIndex) {
	const runDir = resolve(outDir, "run-" + runIndex);
	mkdirSync(runDir, { recursive: true });
	const page = await browserContext.newPage();
	let x64PrefixPath = "";
	let x64OverlayMountPath = "";
	activePage = page;
	activeShutdown = (opts = {}) => emergencyShutdownPage(page, Number(opts.timeoutMs ?? 120_000));
	if (kind === "c1") {
		await page.addInitScript({ path: resolve(root, "test/abi10-official-page/audio-capture-overlay.js") });
	}
	const pageErrors = [];
	page.on("pageerror", (error) => { pageErrors.push(error.message); console.error("[pageerror run=" + runIndex + "] " + (error.stack ?? error.message)); });
	page.on("console", (message) => console.log("[page-console run=" + runIndex + " " + message.type() + "] " + message.text()));
	page.on("requestfailed", (request) => console.error("[request-failed run=" + runIndex + "] " + request.url() + " " + (request.failure()?.errorText ?? "unknown")));
	const url = new URL("http://localhost:" + port + "/?autosuspend=0&askleave=0&desktop=unkernel&distro=debian&cpus=1&mem=2048");
	await page.goto(url.href, { waitUntil: "domcontentloaded", timeout: 60_000 });
	await page.waitForFunction(() => typeof window.KW !== "undefined" && typeof window.KW.ready === "function", null, { timeout: 60_000 });
	await page.evaluate(() => window.KW.ready());
	await page.waitForFunction(() => Boolean(window.KW?.vm), null, { timeout: 30_000 });

	const relay = {
		async exec(cmd, opts = {}) {
			const env = Object.entries(opts.env ?? {}).map(([key, value]) => key + "=" + shellQuote(value)).join(" ");
			const fullCmd = env ? env + " " + String(cmd) : String(cmd);
			const started = Date.now();
			const response = await page.evaluate(async ({ command, timeoutMs }) => {
				// Match upstream page-check's bash guest shell: sourced kw-wine-env
				// receives its flavour as a positional argument under bash.
				const result = await window.KW.vm.exec("bash", ["-lc", command], { timeout: timeoutMs });
				return { exitCode: result.exitCode, stdout: result.stdout ?? "", stderr: result.stderr ?? "" };
			}, { command: fullCmd, timeoutMs: Number(opts.timeoutMs ?? 120_000) });
			return { ...response, elapsedMs: Date.now() - started };
		},
		async writeFile(guestPath, data) {
			const bytes = typeof data === "string" ? Buffer.from(data) : Buffer.from(data);
			const command = "base64 -d > " + shellQuote(guestPath);
			const response = await page.evaluate(async ({ shellCommand, base64 }) => {
				return window.KW.vm.exec("sh", ["-lc", shellCommand], { input: base64, timeout: 30_000 });
			}, { shellCommand: command, base64: bytes.toString("base64") });
			if (response.exitCode !== 0) throw new Error("guest write failed for " + guestPath + ": " + (response.stderr ?? ""));
		},
		async appendFile(guestPath, data) {
			const bytes = Buffer.from(data);
			const command = "base64 -d >> " + shellQuote(guestPath);
			const response = await page.evaluate(async ({ shellCommand, base64 }) => {
				return window.KW.vm.exec("sh", ["-lc", shellCommand], { input: base64, timeout: 60_000 });
			}, { shellCommand: command, base64: bytes.toString("base64") });
			return { exitCode: response.exitCode, stdout: response.stdout ?? "", stderr: response.stderr ?? "" };
		},
		async readFile(guestPath) {
			const result = await this.exec("base64 -w0 -- " + shellQuote(guestPath), { timeoutMs: 30_000 });
			if (result.exitCode !== 0) throw new Error("guest read failed for " + guestPath + ": " + result.stderr);
			return new Uint8Array(Buffer.from(result.stdout.trim(), "base64"));
		},
		buildWineEnvCommand(innerCmd, opts = {}) {
			const selected = String(opts.flavour ?? flavour);
			if (!/^(wow64|amd64|i386|proton-arm64|proton-x86_64)$/.test(selected)) throw new Error("unsupported Wine flavour " + selected);
			const prefix = selected === "proton-x86_64" && x64PrefixPath ? "WINEPREFIX=" + shellQuote(x64PrefixPath) + " " : "";
			const audioAlias = opts.preserveAudioRoute === true
				? "; if [ -n \"${ALSA_CONFIG_PATH-}\" ] && [ -r \"$ALSA_CONFIG_PATH\" ] && [ ! -e /etc/asound.conf ]; then sudo -n ln -s -- \"$ALSA_CONFIG_PATH\" /etc/asound.conf || { echo C3_ALSA_CONFIG_PATH_ALIAS_FAILED >&2; return 1; }; fi"
				: "";
			return prefix + ". /opt/wine/bin/kw-wine-env " + shellQuote(selected) + audioAlias + "; " + String(innerCmd);
		},
	};

	let shutdownPromise;
	const shutdownSamePageVm = async (shutdownOpts = {}) => {
		if (shutdownPromise) return shutdownPromise;
		shutdownPromise = (async () => {
			const started = Date.now();
			let syncExitCode = null;
			let poweroffMarker = false;
			let exit = null;
			let timedOut = false;
			try {
				if (kind === "c1") {
					await page.evaluate(() => {
						const capture = window.__C3_AUDIO_CAPTURE;
						if (capture) {
							capture.active = false;
						for (const node of capture.nodes) node.port.postMessage({ t: "c3-capture-stop" });
						}
					});
				}
				if (x64OverlayMountPath) {
					const unmount = await relay.exec("set -e; sudo -n umount " + shellQuote(x64OverlayMountPath) + "; echo C3_PROTON_X64_OVERLAY_UNMOUNTED", { timeoutMs: 60_000 });
					if (unmount.exitCode !== 0 || !unmount.stdout.includes("C3_PROTON_X64_OVERLAY_UNMOUNTED")) {
						throw new Error("Proton-x64 data overlay did not unmount cleanly: " + unmount.stderr);
					}
				}
				const sync = await relay.exec("set -e; sync; printf '%s\\n' C3_GUEST_POWERDOWN", { timeoutMs: 60_000 });
				syncExitCode = Number(sync.exitCode);
				poweroffMarker = sync.stdout.includes("C3_GUEST_POWERDOWN");
				await page.evaluate((timeoutMs) => {
					window.__C3_POWER_OFF_RESULT = window.KW.vm.exec("sh", ["-lc", "sudo poweroff"], { timeout: timeoutMs })
						.then((result) => ({ exitCode: result.exitCode, stdout: result.stdout ?? "", stderr: result.stderr ?? "" }))
						.catch((error) => ({ exitCode: "lost", stdout: "", stderr: error?.message ?? String(error) }));
					return true;
				}, Number(shutdownOpts.timeoutMs ?? 120_000));
				const timeoutMs = Number(shutdownOpts.timeoutMs ?? 120_000);
				let timeoutHandle;
				const observed = await Promise.race([
					page.evaluate(async () => await window.KW.vm.exited),
					new Promise((resolveTimeout) => { timeoutHandle = setTimeout(() => resolveTimeout("C3_TIMEOUT"), timeoutMs); }),
				]);
				clearTimeout(timeoutHandle);
				if (observed === "C3_TIMEOUT") timedOut = true;
				else exit = observed;
			} catch (error) {
				exit = { code: null, kind: "error", reason: error?.message ?? String(error) };
			}
			return {
				samePageVm: true,
				separateBootFallback: false,
				awaitedVmExited: exit !== null,
				forcedStop: false,
				timedOut,
				syncExitCode,
				poweroffMarker,
				exit: exit ?? { code: null, kind: "timeout", reason: "KW.vm.exited deadline elapsed" },
				elapsedMs: Date.now() - started,
			};
		})();
		return shutdownPromise;
	};
	activeShutdown = shutdownSamePageVm;

	let wineSetup;
	if (flavour === "proton-x86_64") {
		wineSetup = await prepareProtonX64DesktopRelay(
			relay,
			resolve(runDir, "proton-x64-overlay-stage.json"),
			String(scenarioOptions.protonX64DataOverlayPath ?? ""),
			String(scenarioOptions.protonX64DataOverlaySha256 ?? ""),
		);
		x64PrefixPath = wineSetup.prefixPath;
		x64OverlayMountPath = wineSetup.guestMount;
	} else if (kind === "z3" && flavour === "wow64") {
		wineSetup = await prepareWow64DesktopRelay(relay, resolve(runDir, "wow64-desktop-relay.json"));
	} else {
		wineSetup = await prepareOfficialWineApp(page, relay, resolve(runDir, "official-wine-app-setup.json"), flavour);
	}
	console.log("C3_OFFICIAL_WINE_APP_READY run=" + runIndex + " flavour=" + flavour + " elapsed_ms=" + wineSetup.elapsedMs);

	if (kind === "z3") {
		const stageCommand = [
			"set -eu",
			"command -v curl",
			"command -v unzip",
			"mkdir -p /tmp/c3-game-assets /tmp/fteqw/lq1 /tmp/fteqw/fte",
			"curl --fail --silent --show-error --location --max-time 180 -o /tmp/c3-game-assets/fteqw.zip https://github.com/fte-team/fteqw/releases/download/2025-09-27/fteqw-win64-c781d13.zip",
			"echo '7da75f5f6a64ee8f988507bccb0081d58e119947b3132d583273840c19cc3fa9  /tmp/c3-game-assets/fteqw.zip' | sha256sum -c -",
			"curl --fail --silent --show-error --location --max-time 180 -o /tmp/c3-game-assets/librequake.zip https://github.com/lavenderdotpet/LibreQuake/releases/download/v0.09-beta/lite.zip",
			"echo '428e736b2f01d953e09a08c60bee975bdc4a0ac2219e97fa095c8af41754da83  /tmp/c3-game-assets/librequake.zip' | sha256sum -c -",
			"unzip -qo /tmp/c3-game-assets/fteqw.zip fteqw64.exe -d /tmp/fteqw",
			"mkdir -p /tmp/c3-game-assets/librequake",
			"unzip -qo /tmp/c3-game-assets/librequake.zip -x '*/music/*' '*/branding/*' -d /tmp/c3-game-assets/librequake",
			"echo '549b71a70c450252b5ed83748c8ac41a7a8d01280c7810be840c13badc321840  /tmp/fteqw/fteqw64.exe' | sha256sum -c -",
			"pak0=$(find /tmp/c3-game-assets/librequake -type f -name pak0.pak -print -quit); test -n \"$pak0\"",
			"pak1=$(find /tmp/c3-game-assets/librequake -type f -name pak1.pak -print -quit); test -n \"$pak1\"",
			"ln -sfn \"$pak0\" /tmp/fteqw/lq1/pak0.pak; ln -sfn \"$pak1\" /tmp/fteqw/lq1/pak1.pak",
			"test -s /tmp/fteqw/fteqw64.exe; test -s /tmp/fteqw/lq1/pak0.pak; test -s /tmp/fteqw/lq1/pak1.pak",
			"printf '%s\\n' C3_Z3_GAME_ASSETS_READY",
		].join("; ");
		const staged = await relay.exec(stageCommand, { timeoutMs: 360_000 });
		writeFileSync(resolve(runDir, "game-assets-stage.log"), staged.stdout + staged.stderr);
		writeFileSync(resolve(runDir, "game-assets-stage.json"), JSON.stringify({
			exitCode: staged.exitCode,
			elapsedMs: staged.elapsedMs,
			marker: staged.stdout.includes("C3_Z3_GAME_ASSETS_READY"),
			fteqwZipSha256: "7da75f5f6a64ee8f988507bccb0081d58e119947b3132d583273840c19cc3fa9",
			fteqwExeSha256: "549b71a70c450252b5ed83748c8ac41a7a8d01280c7810be840c13badc321840",
			libreQuakeZipSha256: "428e736b2f01d953e09a08c60bee975bdc4a0ac2219e97fa095c8af41754da83",
		}, null, 2) + "\n");
		if (staged.exitCode !== 0 || !staged.stdout.includes("C3_Z3_GAME_ASSETS_READY")) {
			throw new Error("pinned FTEQW/LibreQuake guest staging failed: " + staged.stderr);
		}
	}

	const metaProbe = await relay.exec([
		"set +e",
		"printf 'C3_WINE_META_BEGIN\\n'",
		". /opt/wine/bin/kw-wine-env " + shellQuote(flavour),
		"source_status=$?",
		"printf 'WINE_ENV_SOURCE_STATUS=%s\\n' \"$source_status\"",
		"printf 'WINE=%s\\nWINE_LIB=%s\\nICD=%s\\nDISPLAY=%s\\nALSA_CONFIG_PATH=%s\\n' \"${KW_WINE-}\" \"${KW_WINE_LIB-}\" \"${VK_DRIVER_FILES-}\" \"${DISPLAY-}\" \"${ALSA_CONFIG_PATH-}\"",
		"test \"${KW_WINE-}\" = " + shellQuote(flavour) + "; wine_status=$?; printf 'WINE_IDENTITY_STATUS=%s\\n' \"$wine_status\"",
		"test -d \"${KW_WINE_LIB-}\"; lib_status=$?; printf 'WINE_LIB_DIRECTORY_STATUS=%s\\n' \"$lib_status\"",
		"for wine_dir in /opt/wine/wow64/lib/wine /opt/wine/proton-arm64/files/lib/wine /opt/wine/proton-x86_64/files/lib/wine; do if test -d \"$wine_dir\"; then printf 'WINE_DIR_PRESENT=%s\\n' \"$wine_dir\"; else printf 'WINE_DIR_MISSING=%s\\n' \"$wine_dir\"; fi; done",
		"if mountpoint -q /opt/wine; then echo WINE_OPT_MOUNT=present; else echo WINE_OPT_MOUNT=absent; fi",
		"test -n \"${DISPLAY-}\"; display_status=$?; printf 'DISPLAY_STATUS=%s\\n' \"$display_status\"",
		"if test -e /dev/snd/pcmC0D0p; then echo AUDIO_DEVICE=present; if test -n \"${ALSA_CONFIG_PATH-}\" && grep -q 'type dmix' \"$ALSA_CONFIG_PATH\"; then echo AUDIO_ROUTE=alsa-dmix; else echo AUDIO_ROUTE=alsa-device-default; fi; else echo AUDIO_DEVICE=absent; echo AUDIO_ROUTE=alsa-no-device; fi",
	].join("; "), { timeoutMs: 120_000 });
	writeFileSync(resolve(runDir, "wine-relay-meta.json"), JSON.stringify(metaProbe, null, 2) + "\n");
	const metaText = String(metaProbe.stdout ?? "") + "\n" + String(metaProbe.stderr ?? "");
	const field = (name) => new RegExp("^" + name + "=(.*)$", "m").exec(metaText)?.[1]?.trim() ?? "";
	if (metaProbe.exitCode !== 0 || field("WINE") !== flavour || !field("DISPLAY") ||
		field("WINE_IDENTITY_STATUS") !== "0" || field("WINE_LIB_DIRECTORY_STATUS") !== "0" || field("DISPLAY_STATUS") !== "0") {
		throw new Error("Wine/display relay identity probe failed for " + flavour + ": " + JSON.stringify({
			exitCode: metaProbe.exitCode,
			elapsedMs: metaProbe.elapsedMs,
			stdout: metaProbe.stdout,
			stderr: metaProbe.stderr,
		}));
	}
	const runtimeMeta = {
		wineFlavour: flavour,
		unixElfArch: expectedArch,
		icdPath: expectedIcd,
		icdArch: expectedArch,
		displayBackend: "wland/Xwayland DISPLAY=" + (field("DISPLAY") || ":1"),
		audioBackend: field("AUDIO_ROUTE") || "unknown",
		wineLibraryPath: field("WINE_LIB"),
		icdEnvironment: field("ICD"),
		audioConfigPath: field("ALSA_CONFIG_PATH"),
		guestArchitecture: "x86_64",
	};

	let audioSnapshotCount = 0;
	const telemetry = {
		async snapshotRenderer() {
			return page.evaluate(async () => {
				let adapter = null;
				try {
					const gpuAdapter = await navigator.gpu?.requestAdapter();
					const info = gpuAdapter?.info ?? (await gpuAdapter?.requestAdapterInfo?.()) ?? {};
					adapter = [info.vendor, info.architecture, info.device, info.description].filter(Boolean).join(" ");
				} catch {}
				const vk = window.KW?.vm?.vk;
				const stats = vk?.renderer ?? vk?.stats?.renderer ?? null;
				const status = vk?.status ?? {};
				return {
					rendererClass: "swiftshader_functional_only",
					perfClaimAllowed: false,
					adapter: status.adapter ?? adapter ?? "SwiftShader",
					stats,
					draws: stats?.draws ?? null,
					presents: stats?.presents ?? null,
					errors: stats?.errors ?? null,
					lost: stats?.lost ?? null,
					shaderRefusals: vk?.refusals?.refusals ?? vk?.stats?.refusals ?? null,
					canvasCount: document.querySelectorAll("canvas").length,
					kwRendererKeys: Object.keys(window.KW ?? {}).filter((key) => /render|webgpu|vulkan/i.test(key)),
				};
			});
		},
		async snapshotAudio() {
			audioSnapshotCount++;
			if (kind === "c1") await page.waitForTimeout(25);
			const browserAudio = await page.evaluate((stopCapture) => {
				const capture = window.__C3_AUDIO_CAPTURE ?? null;
				if (capture && !capture.started) {
					capture.started = true;
					capture.active = true;
					for (const node of capture.nodes) node.port.postMessage({ t: "c3-capture-start" });
				}
				const sound = window.KW?.vm?.sound;
				const sinkStats = sound?.stats && typeof sound.stats === "object" ? sound.stats : null;
				const node = capture?.lastNode ?? null;
				const samples = capture?.chunks ?? [];
				const sampleBytes = samples.reduce((sum, entry) => sum + entry.byteLength, 0);
				const joined = new Uint8Array(sampleBytes);
				let offset = 0;
				for (const entry of samples) {
					const bytes = new Uint8Array(entry.buffer, entry.byteOffset, entry.byteLength);
					joined.set(bytes, offset);
					offset += bytes.byteLength;
				}
				let binary = "";
				for (let start = 0; start < joined.length; start += 0x8000) {
					binary += String.fromCharCode(...joined.subarray(start, Math.min(start + 0x8000, joined.length)));
				}
				const dataBase64 = btoa(binary);
				if (stopCapture && capture) {
					capture.active = false;
					for (const activeNode of capture.nodes) activeNode.port.postMessage({ t: "c3-capture-stop" });
				}
				return {
					audioElementCount: document.querySelectorAll("audio").length,
					mediaSourceStates: [...document.querySelectorAll("audio")].map((element) => ({ paused: element.paused, readyState: element.readyState })),
					kwAudioKeys: Object.keys(window.KW ?? {}).filter((key) => /audio|sound|sink/i.test(key)),
					soundHost: sound ? {
						enabled: sound.enabled,
						probed: sound.probed,
						state: sound.state,
						stats: sinkStats,
						captureState: sound.captureState,
						captureStats: sound.captureStats,
					} : null,
					soundSink: {
						frames: sinkStats?.frames ?? null,
						chunks: sinkStats?.chunks ?? null,
					},
					audioWorklet: {
						mode: node ? "worklet" : null,
						state: node?.context?.state ?? null,
						sampleRate: node?.context?.sampleRate ?? capture?.sampleRate ?? null,
						framesRendered: capture?.frames ?? 0,
						underruns: capture?.workletStats?.underruns ?? 0,
						dropped: capture?.workletStats?.dropped ?? 0,
						droppedChunks: capture?.workletStats?.dropped ?? 0,
					},
					capture: capture ? {
						stage: "audio-worklet-output",
						format: "f32le",
						channels: 2,
						sampleRate: capture.sampleRate ?? node?.context?.sampleRate ?? null,
						incremental: false,
						frames: capture.frames ?? 0,
						overflow: capture.overflow === true,
						instrumentationError: capture.instrumentationError ?? null,
						dataBase64,
					} : null,
					audioOut: window.KW?.audioOut?.stats?.() ?? window.KW?.soundOut?.stats?.() ?? null,
				};
			}, kind === "c1" && audioSnapshotCount >= 3);
			return { ...browserAudio, guestAudioRoute: runtimeMeta.audioBackend };
		},
		async snapshotRuntimeMeta() { return runtimeMeta; },
	};

	const ctx = {
		contractVersion: "official-page-consumer-v1",
		contract,
		outDir: runDir,
		runIndex,
		totalRuns,
		scenarioOptions: { ...scenarioOptions, flavour },
		page,
		relay,
		telemetry,
		shutdownSamePageVm,
	};
	let result;
	try {
		result = await consumer.runOfficialPageScenario(ctx);
	} catch (error) {
		result = {
			contractVersion: "official-page-consumer-v1",
			scenarioId: expectedScenarioId,
			runIndex,
			status: "FAIL",
			rendererClass: "swiftshader_functional_only",
			perfClaimAllowed: false,
			runtimeMeta,
			metrics: { runnerException: error?.stack ?? String(error), pageErrors },
			machineClose: null,
			artifacts: [],
			failureReason: error?.message ?? String(error),
		};
		writeFileSync(resolve(runDir, "runner-exception.json"), JSON.stringify(result, null, 2) + "\n");
	}
	const machineClose = shutdownPromise ? await shutdownPromise : await shutdownSamePageVm();
	if (result && result.machineClose && !cleanExit(result.machineClose)) {
		result.status = "FAIL";
		result.failureReason = [result.failureReason, "consumer reported non-clean same-page VM shutdown"].filter(Boolean).join(" | ");
	}
	if (!cleanExit(machineClose)) {
		result.status = "FAIL";
		result.failureReason = [result.failureReason, "same-page VM close failed " + JSON.stringify(machineClose)].filter(Boolean).join(" | ");
	}
	if (pageErrors.length) {
		result.metrics = { ...(result.metrics ?? {}), pageErrors };
		result.status = "FAIL";
		result.failureReason = [result.failureReason, "page_errors=" + pageErrors.length].filter(Boolean).join(" | ");
	}
	result.machineClose ??= machineClose;
	result.runnerMachineClose = machineClose;
	writeFileSync(resolve(runDir, "c3-runner-result.json"), JSON.stringify(result, null, 2) + "\n");
	await page.screenshot({ path: resolve(runDir, "final-page.png") }).catch((error) => console.error("[screenshot run=" + runIndex + "] " + error.message));
	await page.close().catch(() => {});
	activePage = null;
	activeShutdown = null;
	console.log("C3_OFFICIAL_PAGE_CONSUMER run=" + runIndex + "/" + totalRuns + " kind=" + kind + " status=" + result.status + " same_page_halt=" + cleanExit(machineClose));
	runRecords.push({ runIndex, status: result.status, scenarioId: result.scenarioId, runtimeMeta, machineClose, resultPath: "run-" + runIndex + "/c3-runner-result.json" });
	if (result.status !== "PASS") overallFailure = true;
}

try {
	await waitForChrome();
	browser = await playwright.chromium.connectOverCDP("http://127.0.0.1:" + dport, { timeout: 30_000 });
	browserContext = browser.contexts()[0] ?? await browser.newContext();
	for (let runIndex = 1; runIndex <= totalRuns; runIndex++) await runOne(runIndex);
} catch (error) {
	overallFailure = true;
	writeFileSync(resolve(outDir, "runner-failure.txt"), (error?.stack ?? String(error)) + "\n");
	console.error(error?.stack ?? error);
	if (activePage) {
		let close;
		try { close = activeShutdown ? await activeShutdown({ timeoutMs: 60_000 }) : null; }
		catch (closeError) { close = { samePageVm: true, separateBootFallback: false, awaitedVmExited: false, forcedStop: false, timedOut: false, syncExitCode: null, poweroffMarker: false, exit: { code: null, kind: "error", reason: closeError?.message ?? String(closeError) } }; }
		writeFileSync(resolve(outDir, "failure-close.json"), JSON.stringify(close, null, 2) + "\n");
		await activePage.screenshot({ path: resolve(outDir, "failed-page.png") }).catch(() => {});
		await activePage.close().catch(() => {});
		activePage = null;
		activeShutdown = null;
	}
} finally {
	writeFileSync(resolve(outDir, "summary.json"), JSON.stringify({
		contractVersion: "official-page-consumer-v1",
		kind,
		consumerScenarioId: expectedScenarioId,
		consumerPath,
		totalRuns,
		rendererClass: "swiftshader_functional_only",
		perfClaimAllowed: false,
		allPassed: !overallFailure && runRecords.length === totalRuns,
		runs: runRecords,
	}, null, 2) + "\n");
	await browser?.close().catch(() => {});
	chrome.kill("SIGTERM");
	await Promise.race([new Promise((resolveExit) => chrome.once("exit", resolveExit)), sleep(3000)]);
	await server.kill();
	rmSync(profile, { recursive: true, force: true, maxRetries: 5 });
}
if (overallFailure || runRecords.length !== totalRuns) process.exitCode = 1;
else console.log("C3_OFFICIAL_PAGE_CONSUMER_PASS kind=" + kind + " runs=" + totalRuns + " renderer=swiftshader_functional_only perf_claim=false");
