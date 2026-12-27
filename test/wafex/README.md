# wafex x86-64 Linux integration pilots

Run locally with a trusted build and the supplied ELF only. The test kernel
has an extra import and must never be distributed as a general executor.

## Whole-program dispatch

With the environment below, run `bash test/wafex/verify-dispatch.sh`.
This path supplies the Linux execution boundary to the packaged wafex
dispatcher. It has no fixed entry-PC comparison or instruction-byte list.
Only use the supplied trusted programs. The runner checks the link map
against the Wasm code section, replaces the old CPU function body with a
trap in the in-memory test copy and records the resulting kernel hash.
No fallback is permitted. The original kernel files are never patched.

The adapter walks current Linux mappings for instruction fetch, requires
executable user pages with the accessed bit set and returns missing
translations to Linux. It reports writable code to the CPU package for
single stepping. The CPU package owns decoding, execution, flags, control flow and
the loop cache. The resident compiler runs independently of the guest
address space. Kernel syscalls operate on the actual user mappings.

| Fixture | Required observable result |
| --- | --- |
| basic | getpid, conditional sum loop, write and reboot |
| fork | child writes and exits, parent waits for the expected PID then completes the sum |
| negative | intentionally incorrect comparison produces CPU_FAIL |
| sliced | a 32-instruction slice forces returns to Linux before the loop finishes |

Every row checks the reported instruction count, syscall sequence, slot
release, expected application marker and halt status. The fork case checks
the returned PID and output ordering, not the child exit status word.
The programs use registers and Linux I/O. General data loads/stores,
cross-page instructions, exceptions, signals and concurrent execution
are outside this test. Unsupported operations fail the run.

## ExternalMM data access

The [Linux MM adapter](../../backends/wafex/wasm/external_mm.h) resolves
executable, readable, writable and read-modify-write pages. The Linux
page tables own permissions, accessed/dirty state and COW. Denials return
the original lookup's present bit and access kind. The wrapper adds
tracing and maps the result to the x86 fault event. Only 4 KiB leaves
and one vCPU are supported. The execution contract is experimental.

Build the snapshot package with `--memory-provider external`. The fixture
links the package's `memory.o` and supplies the Linux GPR and XMM arrays
to the matching dispatcher. Rebuild both parts after a dispatch ABI change.
The stock JitHost supplies only memory and table. For the memory tests,
the launcher calls wafex's `instantiateMemoryBlock` to bind the requested
Wasm exports, installs the result in one reserved test slot, then restores
the slot on release.
The JavaScript launcher never translates individual data accesses.

### Static musl application

With x86-64 musl-gcc, binutils and the same kernel inputs, run
`OUT=/absolute/output bash test/wafex/verify-musl.sh`. Use a fresh output
directory. The test builds an ordinary static C executable with its stock
startup files, obtains a native reference and places the same file in the
initramfs. The small PID 1 supervisor forks, calls execve, checks the child
PID and wait status, and powers down. Only the supervisor has a custom entry.

Both instruction limits (1 and 32) must reach the ELF entry, main, the
indirect comparator and puts. The runner matches CALL and RET sites from
objdump to stack operations in the trace, checks sorted stdout, slot
release and kernel shutdown, and compares retirement across both boots.
This is a specific static workload, with symbols retained for verification.
It does not exercise the dynamic linker or general signal delivery.

### Synchronous x86 faults

Run `bash test/wafex/verify-traps.sh` with ExternalMM and a fresh `OUT`.
The default x86 Linux image handles unsigned division by zero, signed
division overflow and UD2. Each child must die from the expected signal.
The supervisor checks wait4. The runner checks the fault vector, signal
code, operand registers, flags, exact RIP, retirement and module release
with block limits of 1 and 32.

An unaligned MOVAPS needs a distinct general protection event. The
optional [Linux patch](linux-x86-gp.patch) adds this event to a matched
test image. Event 7 is local to the experiment. It must never be enabled
for a stock kernel. Use a disposable export of the patched x86 Linux
source matching the link bundle (tested with d98566c47), without a
`.git` directory, and a separate Kbuild output directory.

```sh
export GP_SOURCE=/absolute/path/to/linux-export GP_BUILD=/absolute/path/to/build
export REAL_LLVM=/absolute/path/to/patched-llvm/bin
make -C "$GP_SOURCE" O="$GP_BUILD" ARCH=wasm LLVM="$UNKERNEL/kernel/tools/fake-llvm/" \
  REAL_LLVM="$REAL_LLVM/" CROSS_COMPILE=wasm64-unknown-unknown- HOSTCC=gcc \
  KW_USER_ARCH=x86_64 kw_x86_64_defconfig
bash test/wafex/build-gp.sh
OUT=/absolute/output-with-gp bash test/wafex/verify-traps.sh
unset GP_BUILD
```

The helper rebuilds the x86 user entry with Kbuild. The test linker
selects that entry via `--wrap=user_mode_loop`. The extended run checks
all four cases and requires SIGSEGV with no data page walk for the
unaligned load. The test only verifies default signal disposition.
It does not verify user signal frames or rt_sigreturn.

### x87 state across signal return and fork

Use a matching wafex package with `WafexRun.x87` and an independent output
directory. Run `bash test/wafex/verify-x87.sh` with the ExternalMM inputs.
The program uses a SIGUSR1 handler to populate the Linux signal frame,
then returns via rt_sigreturn. TOP is 6, so the three populated logical
slots map to physical slots 6, 7 and 0. Their values exercise normal,
negative zero and infinity tags alongside empty slots.

The child and parent check the control and status words with FNSTCW and
FNSTSW AX. The child resets its state with FNINIT. The runner compares
physical slots, full tags and FIP at syscall boundaries, checks isolation
after wait4 and compares block limits 1 and 32. This case does not cover
recovery from synchronous faults or general x87 arithmetic.

Run `bash test/wafex/verify-external.sh` with the matching wafex snapshot
package and the same link inputs as above. Set `TEXT_ADDRESS` to relocate
the static ELF. Both variants disable the legacy CPU entry. Each boots
Linux, maps two private anonymous pages, reads zero, writes 11 and checks
an unaligned 64-bit store/load pair using the cached translations. Linux
handles missing and protected PTEs, accessed/dirty state and copying.

* In `cow` the child writes 73 to the inherited page, reads it back and
  exits with status 37. Its write retries at the same PC on a new page.
* In `readonly` the child calls mprotect before attempting the same write.
  Linux reports the fault at the store PC and the child dies from SIGSEGV.

The parent verifies the PID, the status word written by wait4 into the
second page and the original value 11 before munmap and shutdown. Each
`dispatch.json` includes translation rows of hexadecimal PC, virtual
address, write bit, leaf PTE, resolved linear page base (zero on miss),
block start, completed instruction count and compiler request number.
The verifier checks those rows against the ELF symbols and the Linux log.
This profile accepts up to 32 instructions per block. Its bounded trace and
4 KiB leaf walker are for these single-vCPU fixtures only.

### Mid-block restart

Run `bash test/wafex/verify-restart.sh` to boot the same kernel and ELF
with instruction limits 1 and 32 for each permission case. A seven-instruction
block increments a counter in the hot page and sets carry and zero via
32-bit ADD. The sixth instruction stores into a cold second page. After
Linux resolves the fault the program checks both flags, a live register,
the counter (exactly 1) and the second page. A later child store follows
two completed instructions before either COW or a fatal protection fault.

The verifier compares instruction retirement, syscall sequence, ordered
translation outcomes, module installation and release, application status
and shutdown. The comparison measures module counts, not elapsed time.

### Split-page scalar access

Run `bash test/wafex/verify-split.sh` for two Linux boots with MAP_SHARED.
The child writes eight bytes starting at offset 4093. With a writable
second page Linux first handles a fault at the next page base, then the
child retries and reads the value back. The parent checks both pieces
independently. With a read-only second page the child must die with
SIGSEGV at the store and the parent must still see every original byte.
Sharing the mapping makes a partial first-page write observable. The test
checks failure before commit on one CPU and makes no atomicity guarantee
with concurrent writers.

### Instruction fetch and code edits

Run `bash test/wafex/verify-fetch.sh` at block limits 1 and 32. Each
program sets FS and GS via arch_prctl, checks both bases after fork and
modifies the child's TLS page. The parent checks the original values.
The trace includes requests for extra instruction bytes and fault rows
containing RIP, fault address, x86 page-fault error code and R14 in hex.

| Case | Required result |
| --- | --- |
| cross | MADV_DONTNEED removes the second executable page's PTE. A split MOV faults with error 0x14, resumes at the original RIP and returns 42. |
| nx | A present read-only second page faults with error 0x15. The first page's completed prefix is visible and Linux delivers SIGSEGV. |
| edge | A two-byte jump ending at the page boundary succeeds without querying the non-executable next page. |
| smc | A write changes the immediately following instruction on a writable executable page. The same PC produces 11 and then 73. |

The code-edit case uses one virtual mapping on a single CPU. It does
not cover concurrent writers, an RX alias of writable storage, or a
persistent multi-block code cache.

### Freestanding C program

Run `bash test/wafex/verify-tls.sh` with x86-64 GCC and binutils. The
test compiles `tls.c` at -O2 with a real TLS segment. It supplies a minimal
thread area for a single zero-initialized local-exec TLS variable and uses
Linux syscalls directly. The child inherits the parent's TLS and MXCSR,
changes both, and checks them after getpid. The parent checks the original
values after wait4. The verifier also checks that Linux supplied separate
writable physical pages. This test has no libc or dynamic loader.

### Replacing a hot mapping

Run `bash test/wafex/verify-replace.sh`. The x86 program writes 41 into
one page and 97 into its neighbor. MAP_FIXED replaces the first page with
a fresh private anonymous mapping. Its first read must fault and return
zero. ADD must trigger a write fault on the zero page, retry and produce
13. The neighboring page must retain its backing and value. Compare the
same ELF at block limits 1 and 32.

### Ordinary read-modify-write

Run `bash test/wafex/verify-memory.sh rmw`. The child executes a 32-bit
ADD into a private page or a 64-bit INC across a shared 3+5 split.
Both paths verify the faulting RIP, operands, six arithmetic flags from
the preceding CMP and the x86 page-fault error code. The INC must preserve
carry on success. A denied second page must leave the first unchanged.
The trace records global retirement at each fault for diagnosis. Only
total retirement is deterministic across parent and child scheduling.

### Locked read-modify-write

Run `bash test/wafex/verify-atomic.sh` with the same environment. It runs
four cases with instruction limits of 1 and 32. In the private mapping,
LOCK XADD must retry after COW, return 11 and leave 73 in the child.
XCHG and two LOCK CMPXCHG operations then check the old value, success
and failure flags, and final value without additional translation calls.
The read-only variant must fault at the first locked instruction.

The MAP_SHARED cases perform a 64-bit LOCK XADD with a 3+5 split.
The parent verifies both fragments after the child exits or dies from
SIGSEGV. The unaligned fallback requires exclusive single-vCPU execution.
The paired runs compare the same ELF and kernel, allowing the parent's
wait4 to precede or follow the child's exit or mprotect.

### SSE register state and vector memory

Run `bash test/wafex/verify-memory.sh vector` for four Linux boots at
each instruction limit (1 and 32). The parent loads XMM15 before fork
and checks its original low half after wait4. The child doubles four
32-bit lanes with PADDD just before a faulting MOVDQU store. A successful
retry must preserve the updated register and skip the completed addition.
The child reloads all 16 bytes and checks both halves. The private case
also starts with a cold vector load and checks that a hot page needs no
extra translation. The shared case splits the store into 3 and 13 bytes
so the parent can detect a partial write if the second page is read-only.

## Earlier single-block memory control

1. The parent writes 11 into a private page, forks and waits. In the child,
   a syscall returns at the test block. A link-time wrapper checks the
   mode, RIP, budget, RBX and all 21 bytes from the current Linux mapping.
2. Node hands the snapshot to the supplied wafex CPU package. Its
   wasm64 compiler performs FEX decoding, IR generation, register allocation
   and code generation in a fresh WebAssembly instance. No native compiler
   process runs during the test. The package adapts the module envelope.
3. JitHost installs the block in a reserved function-table slot. The block,
   wafex executor and Linux use the same WebAssembly.Memory object. The
   compiler has a separate private SDK heap.
4. Linux resolves a known page for reading and then writing, performing
   COW. The wafex executor binds the writable address to the scratch RBX.
   Six instructions load, compute `3 * 11 + 9`, move into XMM1, shift,
   move back and store. The executor validates exit state and restores
   the guest RBX. The integration accounts for six guest instructions
   and releases the slot before handing control back. An invalid exit
   traps to prevent replay of a possible store.
5. The child checks EAX, the page, RBX and XMM1, then exits 37 on success.
   The parent checks the waited PID, status and unchanged data. Both
   success and deliberate failure request a normal Linux halt.

## Reproduce

Use an x86-64 Linux host, Node with native TypeScript and memory64
support (tested with 25.9.0), Python 3, binutils, cpio, Clang 22 and the
unkernel patched wasm-ld. Set WAFEX_CPU to the output directory of
`scripts/build-snapshot-compiler.py` from wafex (tested at `efaed84`).
See that repository's `docs/SNAPSHOT_COMPILER.md`. No wafex source
checkout is required by this harness. Use absolute paths.

The kernel input is a **single-CPU wasm64 x86-64** Linux link directory
with the regular FEX-IR configuration and fallback enabled. A strict-only
image can trap in the reference or decline control. The wrapper is linked
only into the test image. The source tree and original image stay intact.

```bash
set -eu
# Set UNKERNEL, KOUT, WASM_LD and WAFEX_CPU to your existing builds.
export UNKERNEL WASM_LD WAFEX_CPU
work=$(mktemp -d)
export KERNEL_INPUTS="$work/inputs" OUT="$work/runs"
mkdir "$KERNEL_INPUTS"
cp "$KOUT/vmlinux.o" "$KOUT/.vmlinux.export.o" "$KOUT/init/version-timestamp.o" \
   "$KOUT/arch/wasm/kernel/vmlinux.lds" "$KERNEL_INPUTS/"
cp "$KOUT/vmlinux" "$KERNEL_INPUTS/reference.wasm"
bash test/wafex/verify-dispatch.sh
bash test/wafex/verify.sh
```

The stock loader can warn about `kwfex_test.compile` before the test
runner installs the import. The runner checks the complete import delta.
Each boot writes the serial output and a JSON record under `OUT`.

| Case | Required evidence for shifts 7 and 3 |
| --- | --- |
| reference | Unmodified kernel, same initramfs, WFX_PASS |
| normal | One post-RA block installed, executed and freed, changed COW address, stored 5376 or 336, WFX_PASS |
| wrong | Change only the compiler's immediate, reproduce the opposite block hash and result, WFX_FAIL |
| decline | No wafex installation or execution, original CPU completes, WFX_PASS |

Every case must halt with code zero. The marker and actual execution
counters distinguish a successful run from fallback and intentional failure.

## Single-block control limits

The Linux wrapper checks readable bytes from a known RX segment. It does
not implement general instruction-fetch authorization. The data binding
relies on an exact whitelist, one aligned operand on a private RW page and
a register used only for addressing. **Arbitrary DirectFlat blocks cannot
be run this way.** There is no general-purpose mapping from guest virtual
addresses to linear addresses here. Production use requires execute checks,
permission faults and restart, per-access translation, invalidation after
mapping changes or fork, precise state on exceptions, and SMP coordination.
This test
does not measure browser compatibility, general application support or speed.
