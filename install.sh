#!/bin/bash
# mini-agentd installer: build -> token -> sign -> LaunchAgent -> grant steps.
# Usage: ./install.sh [bind-ip]     (default 127.0.0.1; use your Tailscale
# IP only if a remote agent must reach it — never a LAN/WAN address)
set -euo pipefail
BIND="${1:-127.0.0.1}"
DIR="$HOME/mini-agent"
SRC="$(cd "$(dirname "$0")" && pwd)"
LABEL="com.example.mini-agent"
CERT="mini-agentd-signing"

[ "$(uname)" = "Darwin" ] || { echo "macOS only (Accessibility API)"; exit 1; }
command -v swiftc >/dev/null || { echo "swiftc not found — install Xcode Command Line Tools: xcode-select --install"; exit 1; }

mkdir -p "$DIR/src" "$HOME/Library/Logs/MiniAgent"
cp "$SRC/src/main.swift" "$DIR/src/main.swift"
[ -f "$DIR/policy.json" ] || cp "$SRC/policy.json.example" "$DIR/policy.json"

echo "Building..."
swiftc -O -o "$DIR/mini-agentd" "$DIR/src/main.swift"

if [ ! -f "$DIR/token" ]; then
  # Random per-install token. Copy this file to your agent over a trusted
  # channel; anyone holding it can drive allowlisted apps. Never commit it.
  (umask 077; openssl rand -hex 32 > "$DIR/token")
  echo "Generated $DIR/token (chmod 600)"
fi
chmod 600 "$DIR/token"

# Stable code-signing identity: macOS ties the Accessibility grant to the
# signing identity, so an ad-hoc binary loses its grant on every rebuild.
# A self-signed cert keeps the grant across rebuilds.
if security find-identity -v -p codesigning 2>/dev/null | grep -q "$CERT"; then
  echo "Signing with existing '$CERT' identity..."
  codesign --force --sign "$CERT" "$DIR/mini-agentd"
else
  cat <<EOF

No '$CERT' code-signing identity found. Create one once (2 minutes):
  1. Open Keychain Access -> menu: Certificate Assistant -> Create a Certificate
  2. Name: $CERT   Identity Type: Self Signed Root   Certificate Type: Code Signing
  3. Create -> Continue. Then re-run ./install.sh
Skipping signing for now: the daemon will run ad-hoc signed and macOS may
drop its Accessibility grant after the next rebuild.
EOF
fi

"$DIR/mini-agentd" --self-test

PLIST="$HOME/Library/LaunchAgents/$LABEL.plist"
sed -e "s|__HOME__|$HOME|g" -e "s|__BIND__|$BIND|g" \
  "$SRC/launchd/com.example.mini-agent.plist" > "$PLIST"
launchctl bootout "gui/$(id -u)/$LABEL" 2>/dev/null || true
launchctl bootstrap "gui/$(id -u)" "$PLIST"
sleep 1

cat <<EOF

Installed. One manual step remains — grant Accessibility:
  System Settings -> Privacy & Security -> Device Control and Data Access
  (older macOS calls this pane "Accessibility")
  -> + -> $DIR/mini-agentd -> toggle ON

If ax_trusted stays false after toggling (stale grant from an older
binary identity): select the mini-agentd entry, remove it with -, re-add
the same path with +, toggle ON.

Verify:  MINI_AGENT_URL=http://$BIND:8178 python3 "$SRC/scripts/client.py" /v1/ping
Expect:  "ax_trusted": true
EOF
