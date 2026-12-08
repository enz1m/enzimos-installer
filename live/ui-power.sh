#!/usr/bin/bash
# SPDX-License-Identifier: MIT
set -euo pipefail

scoped_power_vt() {
    local options
    read -r options < /proc/cmdline
    [[ " $options " == *" fbcon=vc:2-62,nodefer "* ]]
}

if [[ ${1:-} == daemon && $# == 2 ]]; then
    case $2 in
        plymouth-reboot) mode=reboot ;;
        plymouth-poweroff|plymouth-halt) mode=shutdown ;;
        *) exit 2 ;;
    esac
    tty=()
    if scoped_power_vt && [[ $(< /sys/class/tty/tty0/active) == tty63 ]]; then
        tty=(--tty=/dev/tty63)
    fi
    exec /usr/bin/plymouthd "--mode=$mode" --attach-to-session "${tty[@]}"
fi

if [[ $# != 1 ]]; then exit 2; fi
case $1 in
    reboot|poweroff) action=$1 ;;
    *) exit 2 ;;
esac
unit="plymouth-$action.service"

set_power_vt_mode() {
    /usr/bin/python3 - "$1" <<'PY'
import fcntl
import sys

with open("/dev/tty63", "rb", buffering=0) as tty:
    fcntl.ioctl(tty, 0x4B3A, int(sys.argv[1]))  # KDSETMODE
PY
}

restore_installer_vt() {
    /usr/bin/timeout 3 /usr/bin/systemctl stop "$unit" || true
    /usr/bin/timeout 3 /usr/bin/chvt 1 || true
    set_power_vt_mode 0 || true  # KD_TEXT
}

if scoped_power_vt &&
    [[ -e /run/enzimos-drm-handoff/active && $(< /sys/class/tty/tty0/active) == tty1 ]] &&
    /usr/bin/systemctl is-active --quiet enzimos-installer-ui.service &&
    ! /usr/bin/systemctl is-active --quiet "$unit" &&
    set_power_vt_mode 1; then  # KD_GRAPHICS
    trap restore_installer_vt EXIT
    if /usr/bin/timeout 3 /usr/bin/chvt 63 &&
        /usr/bin/timeout 5 /usr/bin/systemctl start "$unit" &&
        /usr/bin/plymouth --has-active-vt &&
        /usr/bin/awk '$1 == "plymouthd" && $4 == "y" {master=1} END{exit !master}' /sys/kernel/debug/dri/[0-9]*/clients; then
        /usr/bin/systemctl --no-block --no-wall "$action"
        trap - EXIT
        exit 0
    fi
    restore_installer_vt
    trap - EXIT
fi

exec /usr/bin/systemctl --no-block --no-wall "$action"
