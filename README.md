# kwfex

kwfex builds a CPU library for [unkernel](https://github.com/pithings/unkernel).
The new integration track uses the upstream kwemu interpreter, Wasm JIT,
code cache and memory translation. It keeps the original CPU contract
and aims to accelerate selected library calls through optional thunks.

**Status** — The current archive is the unmodified upstream CPU with
thunks disabled. It has no wafex or FEX runtime dependency. This is a
development build. The published Wasys 0.1.0 runtime remains unchanged.

## Building the CPU library

[upstream.lock](upstream.lock) pins a full unkernel revision. Use a clean
checkout of that revision, Zig 0.16.0 and a separate output directory.
The build checks both the revision and the ABI 10 header digest.

```sh
export UNKERNEL=/path/to/unkernel
export OUT=/path/to/output
upstream/build-cpu.sh up
upstream/build-cpu.sh smp
```

The output directories contain `libkwfex.a`, the matching header, build
metadata and SHA-256 checksums. Use `KWEMU` for the single-CPU kernel and
`KWEMU_SMP` for the atomic SMP build. Each archive is a wasm64 static
library. The upstream kernel build produces the memory32 variant after
linking. Upstream kernel and CPU revisions must match, including when
the numeric ABI version stays the same.

## Integration checks

The [Linux workflow](.github/workflows/upstream.yml) uses a standalone
patched LLD with LLVM 22, builds the upstream kernel and boots a small
initramfs under Node. Each boot starts an x86-64 supervisor. It runs the upstream
arm64 FlagM test, reaps it, then runs the mixed-ISA test as x86-64, arm64 and x86-64 in sequence,
checking COW isolation, address reuse and executable mappings at each
step. The supervisor reaps the child and powers off Linux.

The matrix requires two boots each for UP memory64, UP memory32 and SMP
memory32. The mixed-image smoke test does not establish Alpine loader
compatibility, browser performance or a working thunk. Those need separate
application runs. Compare stock and external CPUs on the same upstream
revision and root filesystem. A fallback to guest code never counts as an
accelerated call.

The Wine regression uses the [same PE and test driver](https://github.com/wasys-dev/kwfex/tree/49c69b99bd9d13f7ed0eaa0d573eed3577131cb1/test/wine-game)
as the ABI 9 control. Both UP widths run twice with fresh overlays on one
Debian disk. The checks cover scripted input, GDI frame changes, score,
WinMM output samples, process exit and shutdown. This exercises x86-64
Wine 10 under Xvfb. It does not test the separate arm64 Proton/FEX route,
DXVK, browser presentation or GPU performance.

## Source and distribution

The build scripts and supervisor carry MIT identifiers. Refer to the
[pinned upstream source](https://github.com/pithings/unkernel/tree/242405bba3ba617b63044c03e6d7d8ce53bf82f1)
for kwemu, the Linux patch series and their respective license notices.
Preserve those notices and corresponding source when distributing artifacts.

## Earlier wafex CPU experiment

The earlier code connects the experimental wafex CPU package to an x86-64
unkernel Linux test kernel. In that configuration, **wafex owns both compilation and execution**,
including all FEX frame layout and Wasm code generation. kwfex supplies
the Linux integration, including page resolution, JitHost slot management
and execution-loop handoff.

The [dispatch experiment](test/wafex/README.md) runs small static x86-64
programs from entry through Linux shutdown with the Zig CPU entry disabled.
The earlier single-block test remains a separate memory-binding control.
The source snapshot contains the CPU adapter and Linux integration fixtures.
Historical integration drivers may require a separately prepared kernel,
SDK and matching staging directory specified by STATE_ROOT.
There is no local compiler or FEX implementation in this integration.
The dedicated compiler heap is separate from the Linux memory used by
the generated code. The [ExternalMM adapter](backends/wafex/wasm/external_mm.h)
resolves Linux pages for the supported single-vCPU snapshot profile.
General-purpose execution remains experimental.

See [THIRD-PARTY.md](THIRD-PARTY.md), [LICENSE](LICENSE) and
[LICENSE-MIT](LICENSE-MIT) for the existing component notices. The new
glue and fixture files carry MIT identifiers.
