# kwfex · wafex CPU integration experiment

This branch connects the experimental wafex CPU package to an x86-64
unkernel Linux test kernel. **wafex owns both compilation and execution**,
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
