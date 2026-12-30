# Offline package workloads on the UP stream pilot

This opt-in experiment uses an x86-64 Alpine Linux guest for both Wasm
memory widths. The Actions matrix runs three independent cases:

* pip 25.0.1 installs Pygments 2.19.1 from a wheel without dependency
  resolution or bytecode generation. Check every file under pygments/,
  excluding generated installer metadata and entry points.
* Node resolves the tar dependency from the installed npm CLI and calls
  tar.x on the published lodash 4.17.21 tarball. Report just tar.x as well
  as total time from process creation to exit.
* npm install uses the same local archive offline with scripts, audit and
  package lock generation disabled. Compare all installed lodash files.

Verify registry hashes before staging. The reference file lists and SHA-256
digests are computed outside the guest from the same archives. All extraction
and package installation measurements run inside Linux; downloads, kernel
startup and post-run file hashing are excluded. Diagnostics on process exit
are included. Each case boots a clean guest for every mode, then repeats
in reverse order on the same runner. Compare modes **within** one job.
Do not compare absolute timings across runners or interpret these two pairs
as a statistical regression gate.

The stock CPU and idle extension run without interception. Copy and borrow
run the same extension and preload. Only borrow requests page-local reads.
Mixed or large ranges still use staging and all output is preflighted and
copied. Counters distinguish stream opens from actual borrowed input bytes.
A separate, untimed probe checks auto-detect, a damaged gzip trailer and
recovery with the same inflater. Application hits must be independent of
that probe. No guest or SDK configuration is enabled by default.

Scope: the pinned clients, one vCPU, no custom dictionary or stream cloning.
No guarantee for arbitrary LD_PRELOAD users, allocator accounting, fork with
active streams, abrupt exit, or SMP. Do not enable globally based on this run.

After each pip and npm-tar measurement, another process reads the exact same
archive into memory. The wheel case includes ZipFile entry lookup, decoding
and CRC checks for the package sources. The npm case uses Node unzipSync
without parsing tar. Verify all outputs outside the timer. Report the median
of the last three of four samples. This isolates payload handling, not the
proportion of wall time spent in zlib in the original installer. In particular
the two clients may use different chunk sizes and access patterns.

The pinned npm install process has been observed to exit with its final
inflater still open. The unpack-only shim claims outstanding tokens at normal
exit without touching application memory. Reaping requires an acknowledged
end and rejection of a subsequent reset. Track that separately from normal
client closes. Only npm install may require one such reaping. This does not
cover abrupt termination, exec, active workers or forked streams.
