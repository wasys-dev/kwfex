# SPDX-License-Identifier: MIT
import gzip, hashlib, json, tarfile, zipfile, pathlib
p = pathlib.Path("packages")
with zipfile.ZipFile(next(p.glob("*.whl"))) as w:
    wheel = {f: hashlib.sha256(w.read(f)).hexdigest() for f in w.namelist()
             if f.startswith("pygments/") and not f.endswith("/")}
with tarfile.open(p/"lodash.tgz") as t:
    npm = {m.name.removeprefix("package/"): hashlib.sha256(t.extractfile(m).read()).hexdigest()
           for m in t if m.isfile() and m.name.startswith("package/")}
if len(wheel) < 100 or len(npm) < 1000:
    raise ValueError("incomplete source package")
(p/"expected.json").write_text(json.dumps([wheel, npm], sort_keys=True))
(p/"tar.sha256").write_text(hashlib.sha256(gzip.decompress((p/"lodash.tgz").read_bytes())).hexdigest())
