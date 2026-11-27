"""启动入口：

  python -m ir_client               # 默认：原生应用窗口（pywebview，无需浏览器）
  python -m ir_client --browser     # 系统浏览器模式（旧行为）
  python -m ir_client --no-browser  # 纯服务模式（调试/远程访问）
"""
from __future__ import annotations

import argparse
import threading
import time
import urllib.request
import webbrowser

import uvicorn

# 显式导入：PyInstaller 静态分析需要看到（uvicorn.run 使用字符串导入）
from . import main as _main_module  # noqa: F401
from .core.config import DEFAULT_HOST, DEFAULT_PORT


def wait_ready(url: str, timeout: float = 20.0) -> bool:
    """轮询 health 直到后端就绪。"""
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(f"{url}/api/health", timeout=2) as r:
                if r.status == 200:
                    return True
        except OSError:
            time.sleep(0.3)
    return False


def run_app_window(url: str) -> int:
    """pywebview 原生窗口模式。"""
    try:
        import webview
    except Exception as e:
        print(f"[IR-Client] 原生窗口不可用（{e}），回退浏览器模式")
        webbrowser.open(url)
        return 0
    webview.create_window(
        "IR-Client — Linux 应急响应", url,
        width=1440, height=900, min_size=(1024, 680),
        background_color="#070b12",
    )
    webview.start()  # 阻塞至窗口关闭
    return 0


def main() -> None:
    parser = argparse.ArgumentParser(description="IR-Client — Linux 应急响应客户端")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    parser.add_argument("--host", type=str, default=DEFAULT_HOST)
    parser.add_argument("--browser", action="store_true", help="用系统浏览器打开（而非原生窗口）")
    parser.add_argument("--no-browser", action="store_true", help="纯服务模式，不打开任何界面")
    args = parser.parse_args()

    url = f"http://{args.host}:{args.port}"
    headless = args.no_browser

    server = threading.Thread(
        target=lambda: uvicorn.run(
            "ir_client.main:app", host=args.host, port=args.port,
            log_level="warning", access_log=False,
        ),
        daemon=True,
    )
    server.start()

    if headless:
        print(f"IR-Client 服务模式: {url} (Ctrl+C 退出)")
        try:
            while True:
                time.sleep(3600)
        except KeyboardInterrupt:
            return

    if not wait_ready(url):
        print("[IR-Client] 后端启动超时，请检查端口占用（--port 换端口重试）")
        return

    if args.browser:
        print(f"IR-Client 启动: {url}（浏览器模式，Ctrl+C 退出）")
        webbrowser.open(url)
        try:
            while True:
                time.sleep(3600)
        except KeyboardInterrupt:
            return
    else:
        # 原生应用窗口；窗口关闭后进程退出
        run_app_window(url)


if __name__ == "__main__":
    main()
