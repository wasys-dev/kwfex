// SPDX-License-Identifier: MIT
// C1-only, opt-in tap of the pinned upstream kw-pcm AudioWorklet output.
// Loaded by the C3 runner before navigation; it does not alter the guest or
// the normal official-page baseline. Capture starts on the first C1 snapshot.
(() => {
	if (window.__C3_AUDIO_CAPTURE) return;
	const capture = {
		active: false,
		started: false,
		chunks: [],
		bytes: 0,
		frames: 0,
		overflow: false,
		sampleRate: null,
		workletStats: { underruns: 0, dropped: 0 },
		nodes: new Set(),
		lastNode: null,
		instrumentationError: null,
	};
	window.__C3_AUDIO_CAPTURE = capture;

	const NativeNode = globalThis.AudioWorkletNode;
	if (NativeNode) {
		globalThis.AudioWorkletNode = new Proxy(NativeNode, {
			construct(target, args, newTarget) {
				const node = Reflect.construct(target, args, newTarget);
				if (args[1] === "kw-pcm") {
					capture.nodes.add(node);
					capture.lastNode = node;
					node.port.addEventListener("message", (event) => {
						const message = event.data;
						if (message?.__c3AudioCapture === true) {
							event.stopImmediatePropagation();
							if (capture.active && message.data instanceof Float32Array && message.channels === 2) {
								if (capture.bytes + message.data.byteLength <= 12 * 1024 * 1024) {
									capture.chunks.push(message.data);
									capture.frames += message.data.length / 2;
									capture.bytes += message.data.byteLength;
									capture.sampleRate = Number(message.sampleRate) || node.context.sampleRate;
								} else {
									capture.overflow = true;
									capture.active = false;
									for (const activeNode of capture.nodes) activeNode.port.postMessage({ t: "c3-capture-stop" });
								}
							}
						} else if (Number.isFinite(message?.underruns) && Number.isFinite(message?.dropped)) {
							capture.workletStats = { underruns: message.underruns, dropped: message.dropped };
						}
					});
					node.port.start();
					if (capture.started) node.port.postMessage({ t: "c3-capture-start" });
				}
				return node;
			},
		});
	}

	const wrapAddModule = (originalAddModule) => async function (moduleUrl, options) {
		if (String(moduleUrl).startsWith("blob:")) {
			try {
				let source = await fetch(moduleUrl).then((response) => {
					if (!response.ok) throw new Error("worklet blob fetch returned " + response.status);
					return response.text();
				});
				const messageNeedle = 'const m = e.data;\n\t\t\tif (m.t === "pcm") {';
				const processNeedle = "for (; i < n; i++) L[i] = R[i] = 0;\n\t\tif ((this.report += n)";
				if (source.includes('registerProcessor("kw-pcm", KwPcm);') && source.includes(messageNeedle) && source.includes(processNeedle)) {
					source = source.replace(messageNeedle,
						'const m = e.data;\n\t\t\tif (m.t === "c3-capture-start") { this.c3Capture = true; return; }\n' +
						'\t\t\tif (m.t === "c3-capture-stop") { this.c3Capture = false; return; }\n' +
						'\t\t\tif (m.t === "pcm") {');
					source = source.replace(processNeedle,
						"for (; i < n; i++) L[i] = R[i] = 0;\n" +
						"\t\tif (this.c3Capture) {\n" +
						"\t\t\tconst data = new Float32Array(n * 2);\n" +
						"\t\t\tfor (let j = 0; j < n; j++) { data[j * 2] = L[j]; data[j * 2 + 1] = R[j]; }\n" +
						"\t\t\tthis.port.postMessage({ __c3AudioCapture: true, sampleRate, channels: 2, data }, [data.buffer]);\n" +
						"\t\t}\n" +
						"\t\tif ((this.report += n)");
					const instrumentedUrl = URL.createObjectURL(new Blob([source], { type: "text/javascript" }));
					try {
						return await originalAddModule.call(this, instrumentedUrl, options);
					} finally {
						URL.revokeObjectURL(instrumentedUrl);
					}
				}
				capture.instrumentationError = "pinned kw-pcm worklet source did not match the C1 capture overlay";
			} catch (error) {
				capture.instrumentationError = String(error?.message ?? error);
			}
		}
		return originalAddModule.call(this, moduleUrl, options);
	};

	const workletPrototype = globalThis.AudioWorklet?.prototype;
	if (workletPrototype && typeof workletPrototype.addModule === "function") {
		workletPrototype.addModule = wrapAddModule(workletPrototype.addModule);
	} else {
		const patchedWorklets = new WeakSet();
		const instrumentWorklet = (worklet) => {
			if (!worklet || patchedWorklets.has(worklet) || typeof worklet.addModule !== "function") return;
			patchedWorklets.add(worklet);
			worklet.addModule = wrapAddModule(worklet.addModule);
		};
		const contextName = globalThis.AudioContext ? "AudioContext" : globalThis.webkitAudioContext ? "webkitAudioContext" : "";
		const NativeContext = contextName ? globalThis[contextName] : null;
		if (!NativeContext) {
			capture.instrumentationError = "AudioContext is unavailable";
			return;
		}
		globalThis[contextName] = new Proxy(NativeContext, {
			construct(target, args, newTarget) {
				const context = Reflect.construct(target, args, newTarget);
				instrumentWorklet(context.audioWorklet);
				return context;
			},
		});
	}
})();
