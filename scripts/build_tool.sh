#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
CC="${CC:-aarch64-linux-android21-clang}"

# Full tool
mkdir -p "$ROOT/src/full" "$ROOT/src/guardian"
cp -f "$ROOT/prebuilt/cve_v2.so" "$ROOT/src/full/cve_v2.so"
cp -f "$ROOT/prebuilt/su_daemon_jer" "$ROOT/src/full/su_daemon_jer"
( cd "$ROOT/src/full" && "$CC" -O2 -static -o "$ROOT/bin/nova7p-root-full" parent.c jerblob_v2.S subin.S )

# Guardian tool
cp -f "$ROOT/prebuilt/cve_v2.so" "$ROOT/src/guardian/cve_v2.so"
( cd "$ROOT/src/guardian" && "$CC" -O2 -static -o "$ROOT/bin/nova7p-root-guardian" guardian.c guardblob.S )
echo "built: $ROOT/bin/nova7p-root-full and $ROOT/bin/nova7p-root-guardian"
