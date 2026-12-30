// SPDX-License-Identifier: MIT
import assert from "node:assert/strict";
import {readFileSync,writeFileSync} from "node:fs";
import {resolve} from "node:path";
import {createKernel,openDisk} from "../../vendor/unkernel/js/node.ts";

const [width]=process.argv.slice(2);
assert.ok(["32","64"].includes(width));
const expectedPe="1a48fa7c8a6e7e2a17af904bac7329d67ee01b48e47869a3f52bdb9fa7950929";
assert.equal(readFileSync("results/pe.sha256","utf8").trim().split(/\s+/)[0],expectedPe);
const root=resolve(process.env.RUNNER_TEMP,"wine-linux");
const serialParts=[];
const sound={onState(){},onChunk(){return 0;}};
const startedUs=Number(process.hrtime.bigint()/1000n);
const vm=await createKernel({
  kernel:resolve("inputs/up/kernel"+width+".wasm"),
  initrd:root+"/init.cpio",
  disks:[await openDisk(root+"/wine.img",{snapshot:true})],
  cpus:1,memoryMiB:1536,
  cmdline:"console=hvc0 rdinit=/init kw.wine=audio kw.winealsa_arm=reset-drop kw.winealsa_probe=1",
  sound,net:false,vsock:false,worker:false,
  log:line=>process.stderr.write(String(line)+"\n"),
  onOutput:chunk=>{
    const bytes=Buffer.from(chunk);
    serialParts.push(bytes);
    process.stdout.write(bytes);
  },
});
const exit=await vm.exited;
const endedUs=Number(process.hrtime.bigint()/1000n);
const serial=Buffer.concat(serialParts).toString("utf8").replaceAll("\r","");
const marker=/^WINEALSA_EXPLICIT_DROP_PROBE frames=(\d+) before_state=(\d+) avail_before=(-?\d+) delay_rc=(-?\d+) delay_before=(-?\d+) drop_rc=(-?\d+) after_state=(\d+) close_rc=(-?\d+)$/m.exec(serial);
assert.ok(marker,"explicit snd_pcm_drop probe result missing");
assert.match(serial,/^WINEALSA_EXPLICIT_DROP_NEGATIVE_CONTROL=PASS$/m);
assert.match(serial,/^KW_WINE_RESULT=0$/m);
assert.match(serial,/^KW_WINE_SHUTDOWN$/m);
assert.equal(exit.kind,"halt");
assert.equal(exit.reason,"halt");
assert.equal(exit.code,0);
const traceLines=serial.split("\n").filter(line=>line.startsWith("WINEALSA_COMPLETION "));
assert.ok(traceLines.some(line=>line.includes("call=snd_pcm_drop ")));
assert.ok(traceLines.some(line=>line.includes("call=snd_pcm_close ")));
assert.equal(traceLines.filter(line=>line.includes("call=bounded_drain ")).length,0,
  "explicit short drop was converted into an experimental drain");
const result={width,expectedPe,exit,elapsedHostMs:(endedUs-startedUs)/1000,
  writtenFrames:Number(marker[1]),beforeState:Number(marker[2]),
  availBefore:Number(marker[3]),delayRc:Number(marker[4]),delayBefore:Number(marker[5]),
  dropRc:Number(marker[6]),afterState:Number(marker[7]),closeRc:Number(marker[8]),
  explicitDropNotDrained:true,traceLines};
writeFileSync(`results/${width}-reset-drop-probe.json`,JSON.stringify(result));
writeFileSync(`results/${width}-reset-drop-probe.serial.txt`,serial);
console.log("WINEALSA_EXPLICIT_DROP_NEGATIVE_CONTROL=PASS",JSON.stringify(result));
