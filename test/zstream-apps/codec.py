# SPDX-License-Identifier: MIT
# Separate process after the measured installation. No installer or filesystem
# extraction in these timings. The same payload is checked after every sample.
import hashlib, io, json, pathlib, time, zipfile

base = pathlib.Path("/opt/packages")
archive = next(base.glob("*.whl")).read_bytes()
expected = json.loads((base/"expected.json").read_text())[0]
times = []
with zipfile.ZipFile(io.BytesIO(archive)) as source:
    for _ in range(4):
        start = time.monotonic_ns()
        result = {name: source.read(name) for name in expected}
        times.append(time.monotonic_ns()-start)
        assert {name:hashlib.sha256(buf).hexdigest() for name,buf in result.items()} == expected
        del result
print("IN_MEMORY_NS="+json.dumps(times))
