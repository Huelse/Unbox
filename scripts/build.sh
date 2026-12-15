#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
sha256sum --check <<'EOF'
0b58a64e71ebdf53751cd954cad1cc552c6a11ef51336bee6acafbdc54c28c1f  app/bin/x86_64.7zzs
265e45b5847392c0cd97a84acb6b3f9933c3e43d698fb5a2979f5e9a80c05758  app/bin/arm64.7zzs
EOF
mkdir -p build dist
stage=$(mktemp -d "$PWD/build/Unbox.XXXXXX")
trap 'rm -rf "$stage"' EXIT
cp -R manifest cmd config ICON.PNG ICON_256.PNG "$stage/"
mkdir -p "$stage/app/server"
cp app/server/*.py "$stage/app/server/"
cp -R app/ui app/www "$stage/app/"
install -Dm755 -t "$stage/app/bin" app/bin/{x86_64,arm64}.7zzs
cp app/bin/License.txt app/bin/README.md "$stage/app/bin/"
(cd "$stage" && fnpack build)
mv "$stage/Unbox.fpk" "dist/Unbox.fpk"
echo "已生成 dist/Unbox.fpk"
