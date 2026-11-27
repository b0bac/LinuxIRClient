#!/usr/bin/env bash
# IR-Client 一键部署脚本（macOS / Linux）
# 用法：解压发布包后进入目录，执行 ./install.sh
# 安装后启动：./bin/ir-client   （自动拉起浏览器 http://127.0.0.1:17776）
# 可重复执行（幂等）；自定义 pip 镜像：IR_PIP_INDEX=https://… ./install.sh
set -e

cd "$(dirname "$0")"
DIR="$(pwd)"
MIRROR="${IR_PIP_INDEX:-https://pypi.tuna.tsinghua.edu.cn/simple}"

echo "== IR-Client 安装 =="

# 1. Python 版本检查（>= 3.10）
if ! command -v python3 >/dev/null 2>&1; then
    echo "[错误] 未找到 python3，请先安装 Python 3.10+"; exit 1
fi
if ! python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)'; then
    echo "[错误] 需要 Python 3.10+，当前：$(python3 --version)"; exit 1
fi
echo "[1/4] Python $(python3 --version 2>&1) 满足要求"

# 2. venv
if [ ! -x "./venv/bin/python" ]; then
    python3 -m venv venv
fi
echo "[2/4] 虚拟环境就绪 (./venv)"

# 3. 依赖（官方源失败自动切换镜像）
echo "[3/4] 安装依赖（约 1-2 分钟）…"
if ! ./venv/bin/pip install -q -r requirements.txt 2>/dev/null; then
    echo "  官方源不通，切换镜像 ${MIRROR} …"
    ./venv/bin/pip install -q -i "$MIRROR" -r requirements.txt
fi

# 4. 启动器
mkdir -p bin
cat > bin/ir-client <<EOF
#!/usr/bin/env bash
cd "$DIR"
exec ./venv/bin/python -m ir_client "\$@"
EOF
chmod +x bin/ir-client
echo "[4/5] 命令行启动器已生成 (bin/ir-client)"

# 5. 桌面应用入口
if [ "$(uname)" = "Darwin" ]; then
    APP="IR-Client.app"
    mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
    cat > "$APP/Contents/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleName</key><string>IR-Client</string>
    <key>CFBundleDisplayName</key><string>IR-Client</string>
    <key>CFBundleIdentifier</key><string>sec.irclient.app</string>
    <key>CFBundleVersion</key><string>0.2.0</string>
    <key>CFBundleShortVersionString</key><string>0.2.0</string>
    <key>CFBundleExecutable</key><string>IR-Client</string>
    <key>CFBundlePackageType</key><string>APPL</string>
    <key>LSMinimumSystemVersion</key><string>11.0</string>
    <key>NSHighResolutionCapable</key><true/>
</dict>
</plist>
PLIST
    cat > "$APP/Contents/MacOS/IR-Client" <<EOF
#!/usr/bin/env bash
cd "$DIR"
exec ./bin/ir-client "\$@"
EOF
    chmod +x "$APP/Contents/MacOS/IR-Client"
    echo "[5/5] 已生成桌面应用 $DIR/$APP"
    APP_HINT="  图标启动：双击 IR-Client.app（建议拖入 /Applications 或 Dock）
  首次打开若提示\"无法验证开发者\"：右键点击 app → 打开 → 再点\"打开\"（未签名分发属正常）"
else
    mkdir -p "$HOME/.local/share/applications"
    cat > "$HOME/.local/share/applications/ir-client.desktop" <<EOF
[Desktop Entry]
Name=IR-Client
Exec=$DIR/bin/ir-client
Type=Application
Terminal=false
Categories=Utility;Security;
Comment=Linux 应急响应客户端
EOF
    echo "[5/5] 已生成应用菜单项（应用列表中搜索 IR-Client）"
    APP_HINT="  图标启动：应用列表 → IR-Client"
fi

cat <<BANNER

== 安装完成 ==
  原生窗口：直接 ./bin/ir-client（默认打开独立应用窗口，无需浏览器）
$APP_HINT
  其他模式：--browser 系统浏览器    --no-browser 纯服务模式
  参数：    --port N   指定端口
  测试：    ./venv/bin/python -m pytest tests/ -q
  升级依赖：./venv/bin/pip install -U -r requirements.txt
  本脚本可重复执行（幂等）

  安全说明：
  - SSH 凭据与大模型 api_key 以本机密钥加密存储于 ./data/（首次运行自动生成）
  - ./data/ 含采集快照与凭据，严禁外发、严禁拷入发布包
  - 工具唯一出站流量为所配置的 LLM API

BANNER
