#!/usr/bin/env bash
# plugin-engine.sh <plugin> — the codegen engine a plugin's stubs are generated
# with: the one of its line, read off requires_sdk (an rc exactly, a release
# by its minor). Without it the console's newest release generates, and a 0.3
# plugin got stubs in the 0.2 vocabulary, which numbers w17.db.Method's fields
# differently: the 0.3 SDK read its ops as `batched`.
set -euo pipefail
p=${1:?usage: $0 <plugin>}
sdk=$(sed -n 's/^requires_sdk:[[:space:]]*//p' "$p/plugin.yaml" | tr -d '"[:space:]' | head -1)
case "$sdk" in
*-rc.*) echo "$sdk" ;;
v*) echo "$sdk" | cut -d. -f1,2 ;;
*) echo "!! $p/plugin.yaml names no requires_sdk" >&2; exit 1 ;;
esac
