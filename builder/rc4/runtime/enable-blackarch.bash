#!/usr/bin/env bash
set -euo pipefail
echo "Enabling BlackArch repo and keyring (best-effort, non-interactive)."
if ! command -v pacman >/dev/null 2>&1; then
  echo "pacman not found in this environment; run this inside an installed system or chroot with network access." >&2
  exit 1
fi
tmpdir=$(mktemp -d)
cd "$tmpdir" || exit 1
curl -fLO https://blackarch.org/keyring/blackarch-keyring.pkg.tar.xz || { echo "Could not fetch BlackArch keyring" >&2; exit 1; }
pacman -Sy --noconfirm --needed archlinux-keyring gnupg curl || true
pacman -U --noconfirm ./blackarch-keyring.pkg.tar.xz || true
pacman-key --init || true
pacman-key --populate archlinux || true
echo "BlackArch helper completed; verify the key via https://blackarch.org before trusting packages."
