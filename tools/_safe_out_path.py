# SPDX-License-Identifier: MIT
# Keep diagnostic output outside the runtime input directory.
# Refuses empty paths, non-allowlisted suffixes, and any path (including
# symlink-resolved ancestor) located inside a `/runtime/` directory.
from pathlib import Path
import re


def _resolve_with_missing_tail(target: str) -> str:
    p = Path(target).expanduser().absolute()
    parts = []
    cur = p
    while True:
        if cur.exists():
            real = cur.resolve()
            return str(real.joinpath(*reversed(parts))) if parts else str(real)
        if cur.parent == cur:
            return str(p)
        parts.append(cur.name)
        cur = cur.parent


def assert_safe_out_path(out_path: str, allowed_exts=(".json", ".log", ".md")) -> str:
    if not isinstance(out_path, str) or not out_path or "\0" in out_path:
        raise ValueError(f"invalid output path: {out_path!r}")
    abs_p = str(Path(out_path).expanduser().absolute())
    real_p = _resolve_with_missing_tail(out_path)
    if not any(abs_p.endswith(ext) for ext in allowed_exts):
        raise ValueError(
            f"refusing to write output to disallowed suffix ({', '.join(allowed_exts)}): {out_path}"
        )
    if re.search(r"(?:^|/)runtime(?:/|$)", abs_p) or re.search(r"(?:^|/)runtime(?:/|$)", real_p):
        raise ValueError(
            f"refusing to write output inside read-only runtime/ directory: {out_path}"
        )
    return abs_p
