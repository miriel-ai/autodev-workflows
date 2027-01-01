#!/usr/bin/env bash
# install-gitleaks.sh — install a pinned gitleaks release, verifying its checksum.
#
# Usage: install-gitleaks.sh [<dest-dir>]      (default: ./gitleaks-bin)
#
# Downloads the release tarball for this runner's architecture from the
# gitleaks GitHub releases, checks its SHA-256 against the value pinned below
# (NOT against a checksums file fetched from the same place), and extracts only
# the "gitleaks" binary into <dest-dir>. The gitleaks/gitleaks-action wrapper
# is deliberately not used: it needs a paid licence for organizations. The
# gitleaks binary itself is MIT-licensed and free.
#
# To bump the version: change GITLEAKS_VERSION and both checksums together,
# copying the checksums from the release's gitleaks_<version>_checksums.txt.
#
# GITLEAKS_DOWNLOAD_BASE overrides the download location (tests use a file://
# URL); the pinned checksum still has to match, so it cannot be used to swap in
# a different binary.
set -euo pipefail

GITLEAKS_VERSION="8.30.1"
SHA256_LINUX_X64="551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb"
SHA256_LINUX_ARM64="e4a487ee7ccd7d3a7f7ec08657610aa3606637dab924210b3aee62570fb4b080"

dest="${1:-./gitleaks-bin}"
base="${GITLEAKS_DOWNLOAD_BASE:-https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}}"

case "$(uname -s)/$(uname -m)" in
  Linux/x86_64)
    asset="gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz"; want="$SHA256_LINUX_X64" ;;
  Linux/aarch64|Linux/arm64)
    asset="gitleaks_${GITLEAKS_VERSION}_linux_arm64.tar.gz"; want="$SHA256_LINUX_ARM64" ;;
  *) echo "install-gitleaks: unsupported platform $(uname -s)/$(uname -m)" >&2; exit 2 ;;
esac

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

curl --fail --silent --show-error --location --retry 3 --retry-delay 2 \
  --output "$tmp/$asset" "$base/$asset"

got="$(sha256sum "$tmp/$asset" | cut -d' ' -f1)"
if [ "$got" != "$want" ]; then
  echo "install-gitleaks: CHECKSUM MISMATCH for $asset (expected $want, got $got); refusing to install" >&2
  exit 1
fi

mkdir -p "$dest"
tar --no-same-owner --no-same-permissions -xzf "$tmp/$asset" -C "$dest" gitleaks
chmod +x "$dest/gitleaks"
echo "install-gitleaks: installed gitleaks ${GITLEAKS_VERSION} to $dest/gitleaks"
