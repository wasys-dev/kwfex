#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Prepare an op-3 transport overlay inside a disposable Actions workspace."""

from pathlib import Path
import os
import subprocess
import sys

UPSTREAM_SHA = "242405bba3ba617b63044c03e6d7d8ce53bf82f1"


def replace_once(text: str, before: str, after: str, label: str) -> str:
    count = text.count(before)
    if count != 1:
        raise SystemExit(f"{label}: expected exactly one anchor, found {count}")
    return text.replace(before, after, 1)


def main() -> None:
    if len(sys.argv) != 4:
        raise SystemExit("usage: overlay.py UNKERNEL MM_REFERENCE OUTPUT_C")
    root = Path(sys.argv[1]).resolve()
    mm_ref = Path(sys.argv[2]).resolve()
    output = Path(sys.argv[3]).resolve()
    runner_temp = os.environ.get("RUNNER_TEMP")
    if not runner_temp:
        raise SystemExit("RUNNER_TEMP is required")
    temp = Path(runner_temp).resolve()
    if not root.is_relative_to(temp) or not output.is_relative_to(temp):
        raise SystemExit("overlay inputs and output must be under RUNNER_TEMP")
    actual = subprocess.check_output(
        ["git", "-C", str(root), "rev-parse", "HEAD"], text=True
    ).strip()
    if actual != UPSTREAM_SHA:
        raise SystemExit(f"unexpected ABI 10 source pin: {actual}")

    service_path = mm_ref / "thunk/fastmem-fex/mm/guest_service.c"
    source = service_path.read_text()
    source = replace_once(
        source,
        "#define UPDATE_ARGS_BYTES 32u\n",
        "#define UPDATE_ARGS_BYTES 32u\n#define ZLIB_ARGS_BYTES 64u\n#define KWFEX_FT_OP_ZLIB_UNCOMPRESS 3u\n",
        "op-3 constants",
    )
    source = replace_once(
        source,
        "static uint8_t g_args[UPDATE_ARGS_BYTES > COPY_ARGS_BYTES ? UPDATE_ARGS_BYTES : COPY_ARGS_BYTES];",
        "static uint8_t g_args[ZLIB_ARGS_BYTES];",
        "op-3 argument buffer",
    )
    source = replace_once(
        source,
        "\t\t    (op == KWFEX_FT_OP_VK_UPDATE_DESCRIPTOR_SETS && args_bytes != UPDATE_ARGS_BYTES) ||\n\t\t    (op != KWFEX_FT_OP_VK_CMD_COPY_BUFFER &&\n\t\t     op != KWFEX_FT_OP_VK_UPDATE_DESCRIPTOR_SETS))",
        "\t\t    (op == KWFEX_FT_OP_VK_UPDATE_DESCRIPTOR_SETS && args_bytes != UPDATE_ARGS_BYTES) ||\n\t\t    (op == KWFEX_FT_OP_ZLIB_UNCOMPRESS && args_bytes != ZLIB_ARGS_BYTES) ||\n\t\t    (op != KWFEX_FT_OP_VK_CMD_COPY_BUFFER &&\n\t\t     op != KWFEX_FT_OP_VK_UPDATE_DESCRIPTOR_SETS &&\n\t\t     op != KWFEX_FT_OP_ZLIB_UNCOMPRESS))",
        "op-3 envelope validation",
    )
    source = replace_once(
        source,
        "\t\t} else {\n\t\t\tstatus = KWFEX_FT_ERR_INVALID_ARG;\n\t\t}\n\t\tif (read_status == KWFEX_FT_GVA_OK &&",
        "\t\t} else if (op == KWFEX_FT_OP_ZLIB_UNCOMPRESS) {\n\t\t\ta[0] = get64(g_args + 32u);\n\t\t\ta[1] = get64(g_args + 40u);\n\t\t\ta[2] = get64(g_args + 48u);\n\t\t\ta[3] = get64(g_args + 56u);\n\t\t\ta[4] = args_va;\n\t\t\ta[5] = 32u;\n\t\t} else {\n\t\t\tstatus = KWFEX_FT_ERR_INVALID_ARG;\n\t\t}\n\t\tif (read_status == KWFEX_FT_GVA_OK &&",
        "op-3 argument decode",
    )
    source = replace_once(
        source,
        "\t\tif (read_status == KWFEX_FT_GVA_OK &&\n\t\t    (op == KWFEX_FT_OP_VK_CMD_COPY_BUFFER ||\n\t\t     op == KWFEX_FT_OP_VK_UPDATE_DESCRIPTOR_SETS)) {",
        "\t\tif (read_status == KWFEX_FT_GVA_OK &&\n\t\t    (op == KWFEX_FT_OP_VK_CMD_COPY_BUFFER ||\n\t\t     op == KWFEX_FT_OP_VK_UPDATE_DESCRIPTOR_SETS ||\n\t\t     op == KWFEX_FT_OP_ZLIB_UNCOMPRESS)) {",
        "op-3 host dispatch",
    )
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(source)
    print("KWFEX_ZLIB_CI_OVERLAY_PASS upstream=242405bba3ba617b63044c03e6d7d8ce53bf82f1 op=3 bytes=64")


if __name__ == "__main__":
    main()
