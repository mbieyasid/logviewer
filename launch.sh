#!/bin/bash
# ═══════════════════════════════════════════════════════════════
#  LogVault macOS Launcher
#  Opens LogVault as a standalone app window in Chrome/Safari
# ═══════════════════════════════════════════════════════════════

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
HTML_FILE="$SCRIPT_DIR/index.html"

echo "🪵  Starting LogVault..."

# Try Chrome app mode first (best experience)
if command -v /Applications/Google\ Chrome.app/Contents/MacOS/Google\ Chrome &>/dev/null; then
  /Applications/Google\ Chrome.app/Contents/MacOS/Google\ Chrome \
    --app="file://$HTML_FILE" \
    --window-size=1440,900 \
    --window-position=100,50 \
    --no-default-browser-check \
    --no-first-run \
    2>/dev/null &
  echo "✅  Launched in Chrome App Mode"

# Try Chromium
elif command -v /Applications/Chromium.app/Contents/MacOS/Chromium &>/dev/null; then
  /Applications/Chromium.app/Contents/MacOS/Chromium \
    --app="file://$HTML_FILE" \
    --window-size=1440,900 \
    2>/dev/null &
  echo "✅  Launched in Chromium App Mode"

# Fallback: open in Safari
elif command -v open &>/dev/null; then
  open -a Safari "$HTML_FILE"
  echo "✅  Opened in Safari (tip: install Chrome for best experience)"

else
  echo "❌  Cannot find a browser. Please open index.html manually."
  exit 1
fi
