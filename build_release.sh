#!/usr/bin/env bash
# IR-Client 发布打包脚本（仅维护者在项目根目录执行）
# 产物：dist/ir-client-v<ver>-<date>.tar.gz
# 安全红线：绝不打包 data/（含 SSH 凭据库、LLM key、快照、审计）
set -e
cd "$(dirname "$0")"

VER="0.2.0"
NAME="ir-client-v${VER}-$(date +%Y%m%d).tar.gz"

echo "== [1/4] 单元测试 =="
./venv/bin/python -m pytest tests/ -q

echo "== [2/4] 前端构建 =="
(cd web && npm run build >/dev/null)

echo "== [3/4] 打包 $NAME =="
mkdir -p dist
rm -f "dist/$NAME"
tar --exclude='./data' \
    --exclude='./venv' \
    --exclude='./dist' \
    --exclude='.pytest_cache' \
    --exclude='__pycache__' \
    --exclude='.DS_Store' \
    --exclude='*.pyc' \
    -czf "dist/$NAME" \
    ir_client requirements.txt README.md PRD.md tests pytest.ini install.sh

echo "== [4/4] 安全校验 =="
# 必须包含前端构建产物
if ! tar -tzf "dist/$NAME" | grep -q 'ir_client/web/index.html'; then
    echo "!! 校验失败：包内缺少前端产物"; exit 1
fi
# 绝不能包含敏感数据
if tar -tzf "dist/$NAME" | grep -E '(^|/)data/|keyfile|ir_client\.db'; then
    echo "!! 校验失败：敏感文件混入发布包"; exit 1
fi
echo "OK：前端产物齐全，无敏感文件"

echo "包体积：$(du -h "dist/$NAME" | cut -f1)"
shasum -a 256 "dist/$NAME"
echo "完成：dist/$NAME"
