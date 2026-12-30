# SPDX-License-Identifier: MIT
import hashlib, json, os, pathlib, subprocess, sys, time

p = pathlib.Path("/opt/packages")
wheel, npm = json.loads((p/"expected.json").read_text())
target = (p/"case").read_text().strip()
mode = sys.argv[1]
assert mode in ("direct", "idle", "copy", "borrow")
env = dict(os.environ, PYTHONPATH=str(p/"tools"), PYTHONDONTWRITEBYTECODE="1")
if mode in ("copy", "borrow"):
    env.update(LD_PRELOAD=str(p/"stream.so"), KW_ZSTREAM_PILOT="unpack-v1",
               KW_ZSTREAM_BATCH="0", KW_ZSTREAM_BORROW=str(int(mode=="borrow")), KW_ZSTREAM_REPORT="1")

def measure(name, cmd, root=None, expected=None):
    if name not in (target,"members","payload"):
        return
    print("APP_BEGIN="+name, flush=True)
    start = time.monotonic_ns()
    r = subprocess.run(cmd, cwd="/tmp", env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    elapsed = time.monotonic_ns()-start
    lines = r.stdout.decode(errors="replace").splitlines()
    print("\n".join(lines[-15:]), flush=True)
    r.check_returncode()
    detail = [json.loads(line.partition("=")[2]) for line in lines if line.startswith("ZS_DETAIL=")]
    reaps = [int(line.partition("=")[2]) for line in lines if line.startswith("ZS_REAPED=")]
    counts = [json.loads(line.partition("=")[2]) for line in lines if line.startswith("ZS_STATS=")]
    if mode in ("copy", "borrow"):
        assert len(counts) == 1, counts
        c, = counts
        reaped, = reaps
        assert 0 <= reaped <= (1 if name == "npm-install" else 0), reaped
        (auto, resets, loans, used), = detail
        if mode == "copy":
            assert loans == used == 0, detail
        if name == "members":
            assert auto == 2 and resets == 4 and c[1] == 2, (detail, counts)
            if mode == "borrow":
                assert loans == 6 and used > 0, detail
        assert len(c) == 11 and c[0] == 0 and c[1] == c[2] + reaped, (c,reaped)
        if name in ("pip","npm-tar","npm-install"):
            assert c[1] and c[4] and c[9] and c[10], c
        if name.startswith("npm-"):
            assert auto == c[1] and c[3] == 0, (detail, counts)
        if name == "pip":
            if mode == "borrow":
                assert loans and 0 < used <= c[9], detail
    else:
        assert not counts and not detail and not reaps
    if name == "members":
        assert lines.count("MEMBERS_OK") == 1
        print("APP_CONTROL="+json.dumps([mode,counts,detail]), flush=True)
        return
    if name == "payload":
        times, = [json.loads(line.partition("=")[2]) for line in lines if line.startswith("IN_MEMORY_NS=")]
        assert len(times) == 4 and all(t > 0 for t in times)
        if counts:
            assert c[1] and c[9] and c[10] and c[3] == 0, counts
        print("APP_PAYLOAD="+json.dumps([times,counts,detail]),flush=True)
        return
    actual = {str(f.relative_to(root)): hashlib.sha256(f.read_bytes()).hexdigest()
              for f in root.rglob("*") if f.is_file() and (name != "pip" or f.is_relative_to(root/"pygments"))}
    assert actual == expected, (len(actual), len(expected), list(actual.keys() ^ expected.keys())[:3])
    digest = hashlib.sha256(json.dumps(actual, sort_keys=True).encode()).hexdigest()
    tar_ns = [int(line.partition("=")[2]) for line in lines if line.startswith("TAR_NS=")]
    if name == "npm-tar":
        assert len(tar_ns) == 1 and 0 < tar_ns[0] <= elapsed
    print("APP_OBS="+json.dumps([name,elapsed,len(actual),digest,counts,detail,tar_ns,reaps]), flush=True)

measure("members", [str(p/"members")])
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

if target == "pip":
    measure("payload",[sys.executable,"-B",str(p/"codec.py")])
elif target == "npm-tar":
    measure("payload",["/usr/bin/node",str(p/"codec.cjs")])
