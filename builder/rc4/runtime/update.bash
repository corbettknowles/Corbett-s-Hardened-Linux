#!/usr/bin/env bash
set -Eeuo pipefail
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

CONFIG=/etc/hardened-arch/update.conf
[[ -r "$CONFIG" ]] && source "$CONFIG"
MANIFEST_URL=${MANIFEST_URL:-https://sourceforge.net/projects/hardened-linux-updater/files/updates/update-xfce.json/download}
LOCAL_VERSION=$(sed -n 's/^VERSION_ID=//p' /usr/lib/os-release 2>/dev/null | tr -d '"' | head -n1)
LOCAL_VERSION=${LOCAL_VERSION:-unknown}

usage() {
    echo "Usage: hardened-update [--download DIRECTORY] [--manifest URL] [--interactive]"
}

DOWNLOAD_DIR=
INTERACTIVE=0
while (($#)); do
    case "$1" in
        --download) DOWNLOAD_DIR=${2:?missing directory}; shift 2 ;;
        --manifest) MANIFEST_URL=${2:?missing URL}; shift 2 ;;
        --interactive) INTERACTIVE=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) echo "Unknown option: $1" >&2; usage; exit 2 ;;
    esac
done

if [[ -z "$MANIFEST_URL" || "$MANIFEST_URL" == __REPO_PLACEHOLDER__ ]]; then
    echo "Update repository is not configured."
    echo "Set MANIFEST_URL in $CONFIG after the SourceForge manifest is published."
    (( INTERACTIVE )) && exec /bin/bash
    exit 1
fi
case "$MANIFEST_URL" in
    https://*) ;;
    *) echo "Refusing a non-HTTPS update manifest: $MANIFEST_URL" >&2; exit 1 ;;
esac

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
MANIFEST="$TMP/manifest.json"

echo "Checking $MANIFEST_URL"
if ! curl --proto '=https' --proto-redir '=https' -fL --retry 3 --connect-timeout 15 --max-time 120 \
        -o "$MANIFEST" "$MANIFEST_URL"; then
    echo "Update check failed. Configure networking first (nmtui is useful when available)." >&2
    (( INTERACTIVE )) && exec /bin/bash
    exit 1
fi

if jq -e 'has("manifest_version") or has("test_only") or has("updates_enabled")' "$MANIFEST" >/dev/null; then
    if jq -e '.manifest_version == 1 and .distribution_id == "chl" and .edition == "XFCE" and
              .channel == "alpha" and .status == "testing" and .test_only == true and
              .updates_enabled == false and .updates == [] and (has("iso") or has("artifacts") or has("update_available") | not)' "$MANIFEST" >/dev/null; then
        echo "XFCE test manifest verified. Updates are disabled."
        exit 0
    fi
    echo "Unsupported XFCE manifest. No downloads permitted." >&2
    exit 1
fi
if jq -e '.schema == 1 and .edition == "xfce" and .update_available == false and (.version | strings | length > 0)' "$MANIFEST" >/dev/null; then
    echo "No verified XFCE update is available."
    exit 0
fi
jq -e '.schema == 1 and (.edition == null or .edition == "xfce") and (.update_available == null or .update_available == true) and (.version|type == "string") and (.iso.url|type == "string") and (.iso.sha512|type == "string")' \
    "$MANIFEST" >/dev/null
REMOTE_VERSION=$(jq -r '.version' "$MANIFEST")
ISO_URL=$(jq -r '.iso.url' "$MANIFEST")
ISO_SHA=$(jq -r '.iso.sha512' "$MANIFEST" | tr 'A-F' 'a-f')
ISO_NAME=$(jq -r '.iso.filename // ("chl-" + .version + "-x86_64.iso")' "$MANIFEST")
NOTES_URL=$(jq -r '.notes_url // empty' "$MANIFEST")

printf '\nInstalled version: %s\nAvailable version: %s\n' "$LOCAL_VERSION" "$REMOTE_VERSION"
if [[ "$LOCAL_VERSION" == "$REMOTE_VERSION" ]]; then
    echo "This system matches the published version."
elif [[ "$LOCAL_VERSION" == unknown ]] || [[ $(printf '%s\n%s\n' "$LOCAL_VERSION" "$REMOTE_VERSION" | sort -V | tail -n1) == "$REMOTE_VERSION" ]]; then
    echo "An update is available."
else
    echo "The installed build is newer than the published manifest."
fi
[[ -n "$NOTES_URL" ]] && echo "Release notes: $NOTES_URL"
echo "ISO SHA-512: $ISO_SHA"

if [[ -n "$DOWNLOAD_DIR" ]]; then
    [[ "$ISO_NAME" =~ ^[a-zA-Z0-9_+-][a-zA-Z0-9_.+-]*\.iso$ && "$ISO_SHA" =~ ^[a-f0-9]{128}$ ]] || exit 1
    mkdir -p "$DOWNLOAD_DIR"
    DEST="$DOWNLOAD_DIR/$ISO_NAME"
    PART="$DEST.part"
    echo "Downloading to $DEST"
    curl --proto '=https' --proto-redir '=https' -fL --retry 3 -C - -o "$PART" "$ISO_URL"
    ACTUAL=$(sha512sum "$PART" | awk '{print $1}')
    if [[ "$ACTUAL" != "$ISO_SHA" ]]; then
        echo "SHA-512 verification failed." >&2
        echo "Expected: $ISO_SHA" >&2
        echo "Actual:   $ACTUAL" >&2
        exit 1
    fi
    mv -f "$PART" "$DEST"
    echo "Verified download: $DEST"
fi

if (( INTERACTIVE )); then
    echo
    echo "Use: hardened-update --download /path/to/writable/storage"
    exec /bin/bash
fi
