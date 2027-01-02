#!/usr/bin/env bash
# Continuous DRM/display initialization tracer. Started as early as
# multi-user.target allows, runs for the life of the session, and gives a
# single timestamped record of everything from kernel DRM readiness through
# a confirmed-stable XFCE session. Intended for alpha/beta diagnostic use
# only; strip before a production release (see build script --public-build
# notes).
set -u
LOG=/var/log/hardened-drm-trace.log
mkdir -p /var/log 2>/dev/null

ts() { date +%s.%N; }

{
    echo "===================================================="
    echo "[$(ts)] hardened-drm-trace starting"
    echo "[$(ts)] kernel: $(uname -r 2>/dev/null)"
    for card in /sys/class/drm/card*; do
        [ -e "$card" ] || continue
        name=$(basename "$card")
        status_file="$card/status"
        if [ -r "$status_file" ]; then
            echo "[$(ts)] $name status: $(cat "$status_file" 2>/dev/null)"
        fi
    done
} >> "$LOG" 2>/dev/null

# Real-time DRM subsystem events, timestamped by udev itself as they occur.
# This is the actual evidence trail for a hardware-timing race: it shows the
# exact moment DRM devices/connectors come and go, independent of anything
# userspace decides to log on its own.
if command -v udevadm >/dev/null 2>&1; then
    (
        udevadm monitor --udev --subsystem-match=drm 2>/dev/null \
            | while IFS= read -r line; do
                echo "[$(ts)] udev: $line" >> "$LOG" 2>/dev/null
            done
    ) &
fi

# Kernel-ring-buffer DRM/GPU messages in follow mode, same timestamping
# discipline, catches driver-level detail udev alone will not show.
if command -v dmesg >/dev/null 2>&1; then
    (
        dmesg -w 2>/dev/null \
            | grep -i -E "drm|gpu|vgaarb|becoming.*master|nomodeset" \
            | while IFS= read -r line; do
                echo "[$(ts)] dmesg: $line" >> "$LOG" 2>/dev/null
            done
    ) &
fi

wait
