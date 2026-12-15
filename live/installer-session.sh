#!/bin/sh
# SPDX-License-Identifier: MIT
# Set ENZIMOS_INSTALLER_ARGS=--demo to preview the installer.
export XDG_SESSION_TYPE=wayland WINIT_UNIX_BACKEND=wayland
export ENZIMOS_INSTALLER_ARGS="${ENZIMOS_INSTALLER_ARGS:-}"
build=/usr/lib/enzimos-desktop/compositor/hyprland-current-build
compositor=$build/enzimos-hyprland
control=$build/hyprctl/enzimos-hyprctl
if [ ! -x "$compositor" ] && [ ! -x "$control" ]; then
    compositor=/usr/bin/enzimos-hyprland
    control=/usr/bin/enzimos-hyprctl
fi
export ENZUI_HYPR_CONTROL_BIN="$control"
# Under systemd (the live medium) the compositor logs to the journal; otherwise to a file.
if [ -n "${INVOCATION_ID:-}" ]; then
    export ENZUI_PLYMOUTH_HANDOFF=1 AQ_DRM_RETAIN_SCANOUT=1
    exec "$compositor" --config /usr/share/enzimos-installer-ui/hyprland.lua
fi
state="${XDG_STATE_HOME:-${HOME:-/tmp}/.local/state}/enzimos-installer"
mkdir -p "$state"
exec "$compositor" --config /usr/share/enzimos-installer-ui/hyprland.lua > "$state/compositor.log" 2>&1
