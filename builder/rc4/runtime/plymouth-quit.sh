#!/bin/sh
[ -x /usr/bin/plymouth ] || exit 0
/usr/bin/plymouth quit >/dev/null 2>&1 || true
exit 0
