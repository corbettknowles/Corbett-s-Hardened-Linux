#!/bin/sh
export QT_LINUX_ACCESSIBILITY_ALWAYS_ON=1
export QT_ACCESSIBILITY=1

if command -v xkbset >/dev/null 2>&1; then
    xkbset sticky -twokey latchlock >/dev/null 2>&1 || true
    xkbset exp 64 =sticky >/dev/null 2>&1 || true
fi

exit 0
