#!/usr/bin/env bash
# IR-Client DMG 构建脚本（仅维护者在 macOS 上执行）
# 产物：dist/ir-client-v<ver>-mac.dmg —— 双击挂载，拖入 Applications 即用
set -e
cd "$(dirname "$0")"

VER="0.2.0"
DMG="dist/ir-client-v${VER}-mac.dmg"

echo "== [1/6] 单元测试 =="
./venv/bin/python -m pytest tests/ -q

echo "== [2/6] 前端构建 =="
(cd web && npm run build >/dev/null)

echo "== [3/6] PyInstaller 打包自包含 .app =="
./venv/bin/pyinstaller --name "IR-Client" --windowed --noconfirm --clean \
  --add-data "ir_client/web:ir_client/web" \
  --hidden-import "uvicorn.logging" \
  --hidden-import "uvicorn.loops" --hidden-import "uvicorn.loops.auto" --hidden-import "uvicorn.loops.asyncio" \
  --hidden-import "uvicorn.protocols" --hidden-import "uvicorn.protocols.http" \
  --hidden-import "uvicorn.protocols.http.auto" --hidden-import "uvicorn.protocols.http.h11_impl" \
  --hidden-import "uvicorn.protocols.websockets" --hidden-import "uvicorn.protocols.websockets.auto" \
  --hidden-import "uvicorn.lifespan" --hidden-import "uvicorn.lifespan.on" \
  --hidden-import "webview.platforms.cocoa" \
  --hidden-import "ir_client.main" \
  run_app.py >/dev/null

echo "== [4/6] 数据零残留校验（安全门禁）=="
# app bundle 内绝不允许出现任何数据/凭据文件
if find "dist/IR-Client.app" \( -name "*.db" -o -name "*.db-wal" -o -name "*.db-shm" \
        -o -name ".keyfile" -o -name "*.sqlite*" \) 2>/dev/null | grep -q .; then
    echo "!! 校验失败：app 内混入数据文件"; exit 1
fi
# 全 bundle 二进制扫描密钥特征（sk- + 20 位以上随机串；无匹配时 grep 返回 1，勿触发 set -e）
if grep -rqE "sk-[A-Za-z0-9]{20,}" "dist/IR-Client.app" 2>/dev/null; then
    echo "!! 校验失败：产物内发现密钥特征"; exit 1
fi
echo "OK：app 内无任何数据文件与密钥特征"

echo "== [5/6] 制作 DMG =="
STAGING=$(mktemp -d /tmp/ir-dmg-staging.XXXX)
cp -R "dist/IR-Client.app" "$STAGING/"
ln -s /Applications "$STAGING/Applications"
printf 'IR-Client 安装\n\n将 IR-Client 拖入右侧 Applications 文件夹完成安装。\n首次打开：右键 app → 打开（未签名分发，仅需一次）。\n\n数据（凭据/快照）存储于本机 ~/Library/Application Support/IR-Client，不随 app 分发。\n' > "$STAGING/安装说明.txt"
rm -f "$DMG"
hdiutil create -volname "IR-Client" -srcfolder "$STAGING" -ov -format UDZO "$DMG" >/dev/null
rm -rf "$STAGING"

echo "== [6/6] 校验 =="
hdiutil verify "$DMG" | tail -1
# DMG 挂载卷最终校验：除程序与说明外无任何文件
hdiutil attach "$DMG" -nobrowse -quiet
VOL_FILES=$(find /Volumes/IR-Client -maxdepth 1 ! -name "IR-Client.app" ! -name "Applications" ! -name "安装说明.txt" ! -path "/Volumes/IR-Client" | head -3)
hdiutil detach /Volumes/IR-Client -quiet
if [ -n "$VOL_FILES" ]; then
    echo "!! 校验失败：DMG 内出现异常文件：$VOL_FILES"; exit 1
fi
echo "OK：DMG 卷内容干净（仅 app + Applications 快捷方式 + 说明）"
echo "体积：$(du -h "$DMG" | cut -f1)"
shasum -a 256 "$DMG"
echo "完成：$DMG"
