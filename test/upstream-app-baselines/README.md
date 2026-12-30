# Upstream application baselines

This Actions-only suite boots one shared Alpine 3.21.3 amd64 root filesystem
against the three pinned ABI 9 Linux kernels. It records unmodified application
baselines; the profile names do not describe a stock-versus-external comparison.
The root filesystem has no preload libraries or thunks.

## Pinned inputs

- pithings/unkernel revision 3aa13b15fb25da369d3ce861cd1b6f6ae491624d
- Z3 staging tools from wasys-dev/wasys revision a00995467e5579b824d5f0f36000e07b3065b331
- KWFEX Linux artifact 18229420799, source run 52721160423
- UP64 kernel SHA-256 bb1a247ea585e811466875edc196c85caa50f32b0524929111aec37f90686505
- UP32 kernel SHA-256 fc46eee8279813e4cf787534b37ba16bdee1ef7e4ebac19691129d2d78f83b24
- SMP32 kernel SHA-256 d5e78d8ce048288db84de0ac8a79e54238c53fa89e0be4279ac979751b13a512

The workflow builds and stages the shared image once, then boots that same CPIO
once per profile. Each guest executes every workload in cold and warm phases.
The host runner requires an exact {code: 0, kind: halt, reason: halt}
result, the guest C3_GUEST_POWERDOWN marker, all fourteen workload result markers,
and matching output digests across phases and profiles.

## Workloads

- tar-gzip-cli: create a deterministic multi-file tree, tar -czf, list it,
  extract it into a fresh directory, and compare a SHA-256 file manifest.
- node-startup: time a separate bare Node child running
  `node -e 'process.stdout.write("OK\n")'`.
- node-zlib-inproc: after the Node process starts, time only in-process zlib
  work over a deterministic 1 MiB payload: streaming gzip/gunzip, gzip
  autodetection through `createUnzip()` (Node's `windowBits=32` path), and
  raw-deflate/inflate, with exact payload and digest checks.
- npm-startup: time a separate `npm -v` invocation.
- npm-pack: time offline `npm pack` for a deterministic local fixture package.
- tar-extract: separately time `tar -xzf` and exact extracted-file SHA-256 and
  module-load verification.
- python-sqlite-tarfile: Python sqlite3 WAL database with 2,000 indexed rows,
  deterministic aggregate checks, integrity validation, and a tarfile gzip
  round trip with database SHA-256 verification.

The Actions artifact contains run-report.json, a host-side JSON record for
each profile, full guest serial logs, and rootfs staging provenance. Guest
timings are reported separately for tar-gzip-cli, node-startup,
node-zlib-inproc, npm-startup, npm-pack, tar-extract, and
python-sqlite-tarfile in each cold and warm phase; boot wall time is reported
per profile. The Python SQLite query semantics and expected aggregate remain
unchanged at 9,295,731.
