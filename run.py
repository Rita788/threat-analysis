"""威胁分析工作平台 —— 启动入口。

用法：
    python run.py
    # 或用环境变量覆盖监听地址
    #   TAP_HOST=0.0.0.0  TAP_PORT=8080  TAP_DEBUG=1  python run.py
"""

from __future__ import annotations

import os

from app import create_app

app = create_app()


if __name__ == "__main__":
    host = os.environ.get("TAP_HOST", "127.0.0.1")
    port = int(os.environ.get("TAP_PORT", "5000"))
    debug = os.environ.get("TAP_DEBUG", "0") == "1"

    print(f"威胁分析工作平台 已启动： http://{host}:{port}")
    app.run(host=host, port=port, debug=debug)
