#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
case ${1:-$(uname -m)} in
  x86_64|x64|x86) arch=x86_64; platform=x86; digest=0b58a64e71ebdf53751cd954cad1cc552c6a11ef51336bee6acafbdc54c28c1f ;;
  aarch64|arm64|arm) arch=arm64; platform=arm; digest=265e45b5847392c0cd97a84acb6b3f9933c3e43d698fb5a2979f5e9a80c05758 ;;
  *) echo '用法: scripts/build.sh [x86_64|arm64]' >&2; exit 2 ;;
esac
echo "$digest  7-zip/$arch.7zzs" | sha256sum --check
mkdir -p build dist
stage=$(mktemp -d "$PWD/build/$arch.XXXXXX")
trap 'rm -rf "$stage"' EXIT
cp -R cmd config ICON.PNG ICON_256.PNG "$stage/"
mkdir -p "$stage/app/server"
cp app/server/*.py "$stage/app/server/"
cp -R app/ui app/www "$stage/app/"
sed "s/^platform = .*/platform = $platform/" manifest > "$stage/manifest"
install -Dm755 "7-zip/$arch.7zzs" "$stage/app/bin/7zz"
cp 7-zip/License.txt 7-zip/README.md "$stage/app/bin/"
(cd "$stage" && fnpack build)
mv "$stage/Unbox.fpk" "dist/Unbox-$arch.fpk"
echo "已生成 dist/Unbox-$arch.fpk"
