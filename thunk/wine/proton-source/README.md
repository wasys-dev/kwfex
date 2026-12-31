# GE-Proton source overlay for Wasm Wine work

This directory pins the exact GE-Proton x86_64 distribution in unkernel ABI 10
bundle #91 and the source inputs needed to configure and build its Wine
`win32u` component in GitHub Actions. The workflow does not run GE-Proton or a
PE; it audits the immutable package and produces a source-matched ELF pair for
Z2 plus a configured source/header overlay for H3.

The pin file is `proton-source-pins.json`. It records the #91 artifact digest,
GE release tag and tarball SHA-256, the annotated tag's source commit, the
Wine and Wine-Staging gitlinks, GE's preparation script, SteamRT SDK image,
and the build settings used by the tagged GE repository. The release workflow
at that tag initializes recursive submodules, runs
`patches/protonprep-valve-staging.sh` (the upstream release workflow tolerates
its nonzero status), then configures and builds with the x86_64 SteamRT SDK.
This workflow records the prep result and resulting Wine diff explicitly.

The artifact audit inspects `wine-opt.ext4` from #91 in the Actions runner.
That ext4 disk is the packaged `/opt/wine` tree. Separately, #91's `disk.mjs
--prefixes wow64` operation prepares the wow64 prefix in `wine-data.img`; the
command does not prepare a Proton prefix. A package file or prepared prefix is
not evidence that `proton-x86_64` was mounted or executed. The #91 bundle job
staged the x86_64 Proton distribution; the ABI 10 bundle's ARM64 page route is
not an x86-64 Proton execution result.

The source job uses the tagged GE `protonprep-valve-staging.sh` and its pinned
submodules, then uses GE's own `configure.sh`/Makefile with the tagged SteamRT
SDK. It captures generated `config.h`/headers and `config.status`, then builds
stock `win32u.so`. It applies the Z2 #112 patch from its pinned commit to the
same prepared source and build configuration, and builds the diagnostic
modified `win32u.so`. It compares ELF class/machine, SONAME, NEEDED entries,
and dynamic export names against the packaged #91 file. All hashes and build
logs are emitted as Actions artifacts.

Wine and its generated/built outputs remain under their original LGPL-2.1-or-
later source/build provenance in CI artifacts. GE-Proton, Wine-Staging and
submodule notices are retained in the source overlay artifact. No Wine source
or generated binary is copied into this MIT repository.

All download, ext4 inspection, source preparation, configuration, compilation,
and ELF inspection in this task run only in GitHub Actions. Do not run these
scripts on the host.
