#!/bin/sh
set -u

[ -x /usr/bin/plymouthd ] || exit 0
[ -x /usr/bin/plymouth ] || exit 0

mkdir -p /run/plymouth

if [ -s /run/plymouth/pid ]; then
    pid=$(cat /run/plymouth/pid 2>/dev/null || true)
    [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null && exit 0
fi

/usr/bin/plymouthd --mode=boot --pid-file=/run/plymouth/pid >/dev/null 2>&1 || exit 0

/usr/bin/plymouth show-splash >/dev/null 2>&1 || true

/usr/bin/plymouth display-message --text="Starting Corbett's Hardened Linux" >/dev/null 2>&1 || true

exit 0
