"""PyInstaller 打包入口：以模块方式调用 ir_client.__main__，保证包内相对导入正常。"""
from ir_client.__main__ import main

if __name__ == "__main__":
    main()
