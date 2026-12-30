# Paired Linux checksum experiment

Use a successful CPU transport run that produced both stock and extension
UP kernels. Both kernels must have passed the same opt-in and fallback probe.
The workflow reads the existing Actions archive, checks its hashes, and
builds one static x86-64 process image with the producer's pinned zlib,
guest wrapper and ABI codec. The input archive expires after seven days.
For later comparisons supply a fresh successful source run.

Run the identical image in stock / extension / extension / stock order,
separately for memory64 and memory32. Within each boot measure direct zlib,
disabled wrapper and enabled wrapper in alternating order. Enabled on the
stock CPU measures unavailable-service fallback. Enabled on the extension
requires every measured call to use the service. A missing call, fallback
on the enabled extension, digest mismatch, missing sample, or failed halt
invalidates the comparison.

The timer is CLOCK_MONOTONIC inside Linux, after one untimed batch per mode.
These are repeated checksum workloads, not whole-application performance
or a guarantee that every block has entered the JIT. The short buffer
crosses a page on purpose. Raw logs accompany the medians so differences
between boots and effects of tiering can be inspected.
