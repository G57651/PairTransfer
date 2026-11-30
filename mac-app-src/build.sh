#!/bin/bash
# 构建 macOS 原生 App 包:mac-app/PairTransfer.app
set -euo pipefail
cd "$(dirname "$0")"

APP="${PAIRTRANSFER_APP_PATH:-../mac-app/PairTransfer.app}"
ARCH="${PAIRTRANSFER_ARCH:-$(uname -m)}"
TARGET="${ARCH}-apple-macos13.0"
SDK="$(xcrun --show-sdk-path)"
SIGN_ID="${PAIRTRANSFER_SIGN_ID:--}"

BUILD_ROOT="$(mktemp -d "${TMPDIR:-/tmp}/pairtransfer-build.XXXXXX")"
STAGE="$BUILD_ROOT/PairTransfer.app"
BIN="$STAGE/Contents/MacOS/PairTransfer"
cleanup() { rm -rf "$BUILD_ROOT"; }
trap cleanup EXIT

mkdir -p "$STAGE/Contents/MacOS" "$STAGE/Contents/Resources"
export CLANG_MODULE_CACHE_PATH="$BUILD_ROOT/clang-module-cache"
export SWIFT_MODULE_CACHE_PATH="$BUILD_ROOT/swift-module-cache"
mkdir -p "$CLANG_MODULE_CACHE_PATH" "$SWIFT_MODULE_CACHE_PATH"

echo "==> 编译 C/Swift ($TARGET) …"
xcrun clang -O -target "$TARGET" -isysroot "$SDK" -c smbconns.c -o "$BUILD_ROOT/smbconns.o"
xcrun swiftc -O -swift-version 5 -target "$TARGET" -sdk "$SDK" \
  -o "$BIN" main.swift "$BUILD_ROOT/smbconns.o"

echo "==> 复制资源 …"
cp Info.plist "$STAGE/Contents/Info.plist"
cp ui.html "$STAGE/Contents/Resources/ui.html"
cp 使用说明.txt "$STAGE/Contents/Resources/使用说明.txt"

if [ ! -f AppIcon.icns ]; then
  echo "==> 生成图标 …"
  swift make-icon.swift
  rm -rf AppIcon.iconset
  mkdir AppIcon.iconset
  for s in 16 32 128 256 512; do
    sips -z $s $s icon_1024.png --out "AppIcon.iconset/icon_${s}x${s}.png" >/dev/null
    d=$((s * 2))
    sips -z $d $d icon_1024.png --out "AppIcon.iconset/icon_${s}x${s}@2x.png" >/dev/null
  done
  iconutil -c icns AppIcon.iconset -o AppIcon.icns
fi
cp AppIcon.icns "$STAGE/Contents/Resources/AppIcon.icns"

echo "==> 清理扩展属性 …"
xattr -cr "$STAGE"

echo "==> 替换旧 App …"
mkdir -p "$(dirname "$APP")"
OLD_APP="$BUILD_ROOT/previous.app"
if [ -e "$APP" ]; then mv "$APP" "$OLD_APP"; fi
if ! mv "$STAGE" "$APP"; then
  if [ -e "$OLD_APP" ]; then mv "$OLD_APP" "$APP"; fi
  echo "替换 App 失败,已保留旧版本。" >&2
  exit 1
fi

echo "==> 签名(ad-hoc)…"
# 桌面/云同步会在移动后重新补 FinderInfo 等扩展属性,必须在最终位置清理并签名。
# 若桌面同步仍持续抢写,可指定其他输出目录:
#   PAIRTRANSFER_APP_PATH="$PWD/../dist/PairTransfer.app" ./build.sh
sign_app() {
  xattr -cr "$APP"
  xattr -c "$APP"
  codesign --force --sign "$SIGN_ID" -i com.pairtransfer.mac "$APP"
}
restore_old() {
  rm -rf "$APP"
  if [ -e "$OLD_APP" ]; then mv "$OLD_APP" "$APP"; fi
}
if ! sign_app; then
  sign_app || true
fi
if ! codesign --verify --deep --strict "$APP"; then
  # 桌面/云同步可能持续重写根目录扩展属性；重试一次后仍失败则回滚，不交付坏包
  sleep 1
  xattr -cr "$APP"
  xattr -c "$APP"
  codesign --force --sign "$SIGN_ID" -i com.pairtransfer.mac "$APP" || true
fi
if ! codesign --verify --deep --strict "$APP"; then
  echo "签名校验失败,已回滚旧版本。" >&2
  echo "若输出目录的同步服务持续写入扩展属性,请改用其他输出目录:" >&2
  echo "  PAIRTRANSFER_APP_PATH=\"\$PWD/../dist/PairTransfer.app\" ./build.sh" >&2
  restore_old
  exit 1
fi
echo "签名校验通过"

echo "完成: $APP"
