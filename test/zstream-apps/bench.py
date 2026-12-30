# SPDX-License-Identifier: MIT
import hashlib, json, os, pathlib, subprocess, sys, time

p = pathlib.Path("/opt/packages")
wheel, npm = json.loads((p/"expected.json").read_text())
mode = sys.argv[1]
assert mode in ("direct", "idle", "batch")
env = dict(os.environ, PYTHONPATH=str(p/"tools"), PYTHONDONTWRITEBYTECODE="1")
if mode == "batch":
    env.update(LD_PRELOAD=str(p/"stream.so"), KW_ZSTREAM_PILOT="unpack-v1",
               KW_ZSTREAM_BATCH="1", KW_ZSTREAM_REPORT="1")

def measure(name, cmd, root, expected):
    print("APP_BEGIN="+name, flush=True)
    start = time.monotonic_ns()
    r = subprocess.run(cmd, cwd="/tmp", env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    elapsed = time.monotonic_ns()-start
    lines = r.stdout.decode(errors="replace").splitlines()
    print("\n".join(lines[-15:]), flush=True)
    r.check_returncode()
    counts = [json.loads(line.partition("=")[2]) for line in lines if line.startswith("ZS_STATS=")]
    if mode == "batch":
        assert len(counts) == 1, counts
        c, = counts
        assert len(c) == 11 and c[0] == 0 and c[1] == c[2], c
        if name == "pip":
            assert c[1] and c[4] and c[9] and c[10], c
    else:
        assert not counts
    actual = {str(f.relative_to(root)): hashlib.sha256(f.read_bytes()).hexdigest()
              for f in root.rglob("*") if f.is_file() and (name != "pip" or f.is_relative_to(root/"pygments"))}
    assert actual == expected, (len(actual), len(expected), list(actual.keys() ^ expected.keys())[:3])
    digest = hashlib.sha256(json.dumps(actual, sort_keys=True).encode()).hexdigest()
    print("APP_OBS="+json.dumps([name,elapsed,len(actual),digest,counts]), flush=True)

tmp = pathlib.Path("/tmp")
measure("pip", [sys.executable,"-B","-m","pip","--isolated","--disable-pip-version-check",
        "install","--no-index","--no-deps","--no-cache-dir","--no-compile","--ignore-installed",
        "--target","/tmp/site",str(next(p.glob("*.whl")))], tmp/"site", wheel)  # package files only
(tmp/"tar").mkdir()
measure("npm-tar", ["/usr/bin/node",str(p/"extract.cjs")], tmp/"tar", npm)
(tmp/"package.json").write_text('{"name":"offline-unpack","version":"1.0.0","private":true}')
measure("npm-install", ["/usr/bin/node",os.path.realpath("/usr/bin/npm"),"install",
        "--offline","--no-audit","--no-fund","--ignore-scripts","--no-package-lock",
        "--no-update-notifier",str(p/"lodash.tgz")], tmp/"node_modules/lodash", npm)
