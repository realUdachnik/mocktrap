#!/usr/bin/env sh
set -eu

REPO="realUdachnik/mocktrap"
VERSION="${MOCKTRAP_VERSION:-v0.2.0}"
INSTALL_DIR="${MOCKTRAP_INSTALL_DIR:-$HOME/.local/bin}"

OS="$(uname -s)"
ARCH="$(uname -m)"

case "$OS" in
  Linux)
    case "$ARCH" in
      x86_64|amd64) ASSET="mocktrap-${VERSION}-x86_64-unknown-linux-musl.tar.gz" ;;
      *)
        echo "No prebuilt binary for Linux/${ARCH} yet. Install via: cargo install --git https://github.com/${REPO}.git mocktrap-cli" >&2
        exit 1
        ;;
    esac
    ;;
  *)
    echo "No prebuilt binary for ${OS}/${ARCH} yet. Install via: cargo install --git https://github.com/${REPO}.git mocktrap-cli" >&2
    exit 1
    ;;
esac

URL="https://github.com/${REPO}/releases/download/${VERSION}/${ASSET}"
SUMS_URL="https://github.com/${REPO}/releases/download/${VERSION}/SHA256SUMS.txt"

TMPDIR="$(mktemp -d)"
trap 'rm -rf "$TMPDIR"' EXIT INT TERM

echo "Downloading ${URL}..."
curl -fsSL "$URL" -o "$TMPDIR/$ASSET"

if curl -fsSL "$SUMS_URL" -o "$TMPDIR/SHA256SUMS.txt" 2>/dev/null; then
  if command -v sha256sum >/dev/null 2>&1; then
    (cd "$TMPDIR" && grep " ${ASSET}\$" SHA256SUMS.txt | sha256sum -c - >/dev/null)
    echo "SHA-256 checksum verified."
  fi
fi

tar -xzf "$TMPDIR/$ASSET" -C "$TMPDIR"
mkdir -p "$INSTALL_DIR"
install -m 0755 "$TMPDIR/mocktrap" "$INSTALL_DIR/mocktrap"

echo "Installed mocktrap ${VERSION} to ${INSTALL_DIR}/mocktrap"
case ":${PATH}:" in
  *":${INSTALL_DIR}:"*) ;;
  *) echo "Add to PATH: export PATH=\"${INSTALL_DIR}:\$PATH\"" ;;
esac
echo "Try the 3 ms demo: mocktrap demo"
