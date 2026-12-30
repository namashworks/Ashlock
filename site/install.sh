#!/bin/sh
# Ashlock installer for macOS and Linux.
#   curl -fsSL https://ashlock.chromoworks.com/install.sh | sh
set -e

REPO="namashworks/Ashlock"
OS="$(uname -s)"
ARCH="$(uname -m)"

case "$OS" in
  Linux)  PLAT=linux ;;
  Darwin) PLAT=macos ;;
  *) echo "Unsupported OS: $OS. See https://github.com/$REPO"; exit 1 ;;
esac
case "$ARCH" in
  x86_64|amd64)   A=x86_64 ;;
  arm64|aarch64)  A=arm64 ;;
  *) echo "Unsupported architecture: $ARCH"; exit 1 ;;
esac

# Current prebuilt targets: linux-x86_64, macos-arm64, macos-x86_64.
ASSET="ashlock-${PLAT}-${A}.tar.gz"
URL="https://github.com/${REPO}/releases/latest/download/${ASSET}"
DEST="$HOME/.ashlock/bin"

echo "Installing Ashlock ($ASSET) ..."
mkdir -p "$DEST"
tmp="$(mktemp)"
if ! curl -fsSL "$URL" -o "$tmp"; then
  echo "Could not download $URL"
  echo "A release with prebuilt binaries may not exist yet; see https://github.com/$REPO/releases"
  exit 1
fi
tar xzf "$tmp" -C "$DEST"
rm -f "$tmp"
chmod +x "$DEST"/ashlock "$DEST"/ashlock-rt 2>/dev/null || true

echo ""
echo "Installed to $DEST"
case ":$PATH:" in
  *":$DEST:"*) ;;
  *)
    echo "Add it to your PATH by appending this line to ~/.profile (or ~/.zshrc):"
    echo "  export PATH=\"\$HOME/.ashlock/bin:\$PATH\""
    ;;
esac
echo "Then run:  ashlock --version"
