#!/usr/bin/env bash
set -Eeuo pipefail
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

BASE=/run/hardened-live
SOURCE_DEVICE_FILE="$BASE/source-device"
MEDIA_MNT="$BASE/medium"

echo "Corbett's Hardened Linux installation media verifier"
echo

if [[ ! -r "$SOURCE_DEVICE_FILE" ]]; then
    echo "Could not determine the boot device: $SOURCE_DEVICE_FILE is missing." >&2
    echo "The early-boot media discovery step did not record its source." >&2
    exec /bin/bash
fi
SOURCE_DEVICE=$(cat "$SOURCE_DEVICE_FILE")
echo "Boot device:    $SOURCE_DEVICE"

if ! mountpoint -q "$MEDIA_MNT"; then
    echo "Media is not mounted at $MEDIA_MNT." >&2
    echo "Attempting to remount $SOURCE_DEVICE read-only for verification..." >&2
    mkdir -p "$MEDIA_MNT"
    mount -t iso9660 -o ro "$SOURCE_DEVICE" "$MEDIA_MNT" 2>/dev/null \
        || mount -o ro "$SOURCE_DEVICE" "$MEDIA_MNT" 2>/dev/null \
        || {
            echo "Could not mount $SOURCE_DEVICE for verification." >&2
            exec /bin/bash
        }
fi

MANIFEST="$MEDIA_MNT/hardened/build-manifest.json"
ROOTFS="$MEDIA_MNT/hardened/rootfs.sfs"

if [[ ! -f "$MANIFEST" ]]; then
    echo "Build manifest is missing from the media: $MANIFEST" >&2
    exec /bin/bash
fi
if [[ ! -f "$ROOTFS" ]]; then
    echo "Root filesystem image is missing from the media: $ROOTFS" >&2
    exec /bin/bash
fi

EXPECTED=$(jq -r '.rootfs_sha512' "$MANIFEST" | tr 'A-F' 'a-f')
if [[ -z "$EXPECTED" || "$EXPECTED" == null ]]; then
    echo "Build manifest does not contain a rootfs_sha512 field." >&2
    exec /bin/bash
fi

echo "Manifest version: $(jq -r '.version' "$MANIFEST")"
echo "Built:            $(jq -r '.built_utc' "$MANIFEST")"
echo
echo "Hashing $ROOTFS ..."
ACTUAL=$(sha512sum "$ROOTFS" | awk '{print $1}')

echo
echo "Expected SHA-512: $EXPECTED"
echo "Actual SHA-512:   $ACTUAL"
echo

if [[ "$ACTUAL" == "$EXPECTED" ]]; then
    echo "VERIFICATION PASSED: this media matches the recorded build."
else
    echo "VERIFICATION FAILED: this media does not match the recorded build." >&2
    echo "Do not install from this media. Re-download or re-write it." >&2
    exec /bin/bash
fi

echo
echo "Press Enter to reboot, or Ctrl+C for a shell."
read -r _ || true
reboot -f
