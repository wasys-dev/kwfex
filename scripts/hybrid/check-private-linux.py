#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Extract only the verified inputs for the private-write Linux experiment."""
import hashlib
import json
from pathlib import Path
import sys
import zipfile


def sha(data):
    return hashlib.sha256(data).hexdigest()


def checked(read):
    manifest = json.loads(read("result/manifest.json"))
    if (manifest["schema"] != "track-b-abi10-formal-bundle-v1"
            or manifest["kernel_cpus"] != 1
            or manifest["wafex_int_commit"] != "1a2875c406abd78e403be989f72cde06fc5d9044"):
        raise ValueError("unexpected kernel/compiler contract")
    kernel = read("result/kernel32.wasm")
    compiler = read("wafex-ci-external/compiler.wasm")
    if (sha(kernel) != manifest["artifacts"]["kernel32.wasm"]["sha256"]
            or sha(compiler) != manifest["compiler_wasm_sha256"]):
        raise ValueError("kernel/compiler checksum mismatch")
    return kernel, compiler


def main():
    root = Path(sys.argv[1])
    candidate = root / "candidate-bundle"
    new_kernel, new_compiler = checked(lambda name: (candidate / name).read_bytes())
    with zipfile.ZipFile(root / "baseline.zip") as archive:
        old_kernel, old_compiler = checked(archive.read)
    if new_compiler != old_compiler:
        raise ValueError("the two kernels must use the identical compiler")
    (root / "baseline.wasm").write_bytes(old_kernel)
    (root / "candidate.wasm").write_bytes(new_kernel)
    (root / "compiler.wasm").write_bytes(new_compiler)
    print(json.dumps({"baseline": sha(old_kernel), "candidate": sha(new_kernel),
                      "compiler": sha(new_compiler)}))


if __name__ == "__main__":
    main()
