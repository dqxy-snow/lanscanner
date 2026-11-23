"""PyInstaller 打包入口。

不能直接把 app/main.py 当打包入口：它内部使用相对导入（from .api.routes import ...），
作为顶层脚本运行时缺少包上下文会直接 ImportError。这里从包外导入，保证相对导入有效。
"""
import multiprocessing

if __name__ == "__main__":
    multiprocessing.freeze_support()
    from app.main import main

    main()
