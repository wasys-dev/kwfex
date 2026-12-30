#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Add one-shot shutdown stage markers to the diagnostic Linux kernel."""

from pathlib import Path
import sys


if len(sys.argv) != 2:
    raise SystemExit("usage: apply-shutdown-trace.py LINUX_SRC")

path = Path(sys.argv[1]) / "kernel/reboot.c"
source = path.read_text()


def replace_once(before: str, after: str, marker: str) -> None:
    global source
    count = source.count(before)
    if marker in source or count != 1:
        raise SystemExit(
            f"unexpected pinned reboot source: marker={marker!r} "
            f"(present={marker in source}, before_count={count})"
        )
    source = source.replace(before, after, 1)


replace_once(
    """\tint ret = 0;

\t/* We only trust the superuser with rebooting the system. */""",
    """\tint ret = 0;

\tpr_emerg("KWFEX_REBOOT_SYSCALL cmd=%08x\\n", cmd);
	/* We only trust the superuser with rebooting the system. */""",
    "KWFEX_REBOOT_SYSCALL",
)
replace_once(
    """\tmutex_lock(&system_transition_mutex);
\tswitch (cmd) {""",
    """\tpr_emerg("KWFEX_REBOOT_SELECTED cmd=%08x\\n", cmd);
\tmutex_lock(&system_transition_mutex);
\tswitch (cmd) {""",
    "KWFEX_REBOOT_SELECTED",
)
replace_once(
    """static void kernel_shutdown_prepare(enum system_states state)
{
\tblocking_notifier_call_chain(&reboot_notifier_list,
\t\t(state == SYSTEM_HALT) ? SYS_HALT : SYS_POWER_OFF, NULL);
\tsystem_state = state;
\tusermodehelper_disable();
\tdevice_shutdown();
}""",
    """static void kernel_shutdown_prepare(enum system_states state)
{
\tpr_emerg("KWFEX_SHUTDOWN_PREPARE_BEGIN state=%d\\n", state);
\tblocking_notifier_call_chain(&reboot_notifier_list,
\t\t(state == SYSTEM_HALT) ? SYS_HALT : SYS_POWER_OFF, NULL);
\tsystem_state = state;
\tusermodehelper_disable();
\tpr_emerg("KWFEX_DEVICE_SHUTDOWN_BEGIN\\n");
\tdevice_shutdown();
\tpr_emerg("KWFEX_DEVICE_SHUTDOWN_DONE\\n");
}""",
    "KWFEX_DEVICE_SHUTDOWN_DONE",
)
replace_once(
    """void kernel_halt(void)
{
\tkernel_shutdown_prepare(SYSTEM_HALT);""",
    """void kernel_halt(void)
{
\tpr_emerg("KWFEX_KERNEL_HALT_ENTER\\n");
\tkernel_shutdown_prepare(SYSTEM_HALT);""",
    "KWFEX_KERNEL_HALT_ENTER",
)
replace_once(
    """void kernel_power_off(void)
{
\tkernel_shutdown_prepare(SYSTEM_POWER_OFF);""",
    """void kernel_power_off(void)
{
\tpr_emerg("KWFEX_KERNEL_POWER_OFF_ENTER\\n");
\tkernel_shutdown_prepare(SYSTEM_POWER_OFF);""",
    "KWFEX_KERNEL_POWER_OFF_ENTER",
)
replace_once(
    """\tdo_kernel_power_off_prepare();
\tmigrate_to_reboot_cpu();
\tsyscore_shutdown();
\tpr_emerg("Power down\\n");""",
    """\tpr_emerg("KWFEX_POWER_OFF_PREPARE_DONE\\n");
\tdo_kernel_power_off_prepare();
\tpr_emerg("KWFEX_POWER_OFF_NOTIFIERS_DONE\\n");
\tmigrate_to_reboot_cpu();
\tpr_emerg("KWFEX_REBOOT_CPU_MIGRATED\\n");
\tsyscore_shutdown();
\tpr_emerg("KWFEX_SYSCORE_SHUTDOWN_DONE\\n");
\tpr_emerg("Power down\\n");""",
    "KWFEX_SYSCORE_SHUTDOWN_DONE",
)

path.write_text(source)
print("Applied KWFEX diagnostic reboot/shutdown stage markers")
