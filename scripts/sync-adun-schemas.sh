#!/usr/bin/env bash
# Copy Adun's permission protocol schemas into pkg/permission/schema.
# Usage: scripts/sync-adun-schemas.sh [path to the adun checkout]
set -euo pipefail

adun="${1:-$HOME/local/projects/adun}"
src="$adun/packages/protocol/schema"
dst="$(cd "$(dirname "$0")/.." && pwd)/pkg/permission/schema"

for name in permission-check-request permission-check-response permission-grant-request permission-grant-response; do
  cp "$src/$name.schema.json" "$dst/$name.schema.json"
done

commit="$(git -C "$adun" log -1 --format='%H (%cs)' -- packages/protocol/schema)"
cat > "$dst/SOURCE" <<SOURCE
These files are copies of Adun's protocol JSON Schemas, from https://github.com/vleonbonnet/adun at packages/protocol/schema/, commit $commit.

Do not edit them here. Run scripts/sync-adun-schemas.sh to copy them again, then run go test ./pkg/permission/.
SOURCE
echo "Copied the schemas from $src at commit $commit."
