#!/usr/bin/env bash
# Session diagnostics run as the desktop user. Never require a system log.
set -u
state_dir="${XDG_STATE_HOME:-$HOME/.local/state}/hardened"
if ! mkdir -p -- "$state_dir" || ! LOG=$(mktemp "$state_dir/xfce-session.XXXXXXXX"); then
    exec /usr/bin/startxfce4.real "$@"
fi
exec 3>>"$LOG" || exec /usr/bin/startxfce4.real "$@"

ts() { date +%s.%N; }

{
    echo "[$(ts)] startxfce4 wrapper: launch requested"
    for card in /sys/class/drm/card*; do
        [ -e "$card" ] || continue
        status_file="$card/status"
        if [ -r "$status_file" ]; then
            echo "[$(ts)] $(basename "$card") status at launch: $(cat "$status_file" 2>/dev/null)"
        fi
    done
} >&3 2>/dev/null

/usr/bin/startxfce4.real "$@" >&3 2>&1 &
XFCE_PID=$!

echo "[$(ts)] startxfce4.real pid=$XFCE_PID" >&3 2>/dev/null || true

# Observe startup asynchronously. Require two consecutive complete samples.
(
    samples=0
    for attempt in {1..30}; do
        sleep 1
        kill -0 "$XFCE_PID" 2>/dev/null || break
        missing=""
        for proc in xfwm4 xfce4-panel xfdesktop; do
            pgrep -u "$UID" -x "$proc" >/dev/null 2>&1 || missing="$missing $proc"
        done
        if [[ -n "$missing" ]]; then
            samples=0
        else
            (( ++samples >= 2 )) && break
        fi
    done
    if (( samples >= 2 )); then
        result="READY: xfwm4, xfce4-panel and xfdesktop running at sample $attempt"
    else
        result="INCOMPLETE: sample $attempt, missing ${missing:-unknown} or session ended"
    fi
    echo "[$(ts)] $result" >&3
    mkdir -p "$HOME/.config/hardened" && echo "[$(ts)] $result" >>"$HOME/.config/hardened/panel-crash.log"
) &

wait "$XFCE_PID"
RC=$?
echo "[$(ts)] startxfce4 wrapper: session process exited with code $RC" >&3 2>/dev/null
exit "$RC"
