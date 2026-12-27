# Wafex Mode 0 cache ABI gate

`WAFEX_MODE0_CACHE` defaults to `0`. The official v1.7 backend therefore
dispatches through `WafexDispatchSnapshots`; it still uses Wafex's compiler
and kwfex's page, invalidation, and module-slot glue.

The v1.7 runtime contains `codecache.o` and exports
`WafexExtCachePrepareBlock`, but its `ExternalDispatchBridge.h` and
`dispatch.o` expose the earlier `WafexPersistentDispatchHooks` ABI. That ABI
has no `prepare_block` callback before lookup and no `compile_snapshot`
callback returning the exact guest byte span. The compiler import currently
returns a Wasm module length and decoded instruction count only. Pairing those
objects with the newer C3 header would mix incompatible hook layouts; using
the old hooks cannot provide the page dependencies required for a sound
lookup.

The v1.8 enable point is a matching set of `codecache.o`, `dispatch.o`, and
`ExternalDispatchBridge.h` with `WafexPersistentPrepareBlockFn` and
`WafexPersistentCompileSnapshotFn`. The compile callback must report the exact
guest bytes consumed. Its prepare callback maps the current Sv48 page PFNs,
page generations, writable state, and pending flush request into
`WafexExtCachePrepareBlock`; cache lookup, reuse, eviction, and invalidation
remain inside Wafex. `kwfex_glue` supplies only the page/event/slot callbacks
and the frame-addressed ExternalGuestMemory flush.

Until that matching package is present and verified, setting
`WAFEX_MODE0_CACHE=1` fails at the build gate. It never silently falls back
to a partial cache adapter.
