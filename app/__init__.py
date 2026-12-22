"""威胁分析工作平台 —— Flask 应用工厂。"""

from __future__ import annotations

import os

from flask import Flask


def create_app(test_config: dict | None = None) -> Flask:
    """创建并配置 Flask 应用。

    默认配置全部来自环境变量，方便在容器/CI 里覆盖；
    传入 test_config 可在测试中覆盖任意配置项。
    """
    app = Flask(__name__, template_folder="templates", static_folder="static")

    app.config.from_mapping(
        APP_NAME="威胁分析工作平台",
        APP_TAGLINE="AI 智能查询 · 威胁情报研判 · 攻击链还原",
        # 可选的大模型兜底（见 app/services/llm.py），不配置也能完整运行
        LLM_BASE_URL=os.environ.get("TAP_LLM_BASE_URL", ""),
        LLM_API_KEY=os.environ.get("TAP_LLM_API_KEY", ""),
        LLM_MODEL=os.environ.get("TAP_LLM_MODEL", ""),
        MAX_QUERY_LENGTH=500,
    )
    if test_config:
        app.config.update(test_config)

    from .routes.api import bp as api_bp
    from .routes.pages import bp as pages_bp

    app.register_blueprint(pages_bp)
    app.register_blueprint(api_bp)

    register_template_helpers(app)
    register_error_handlers(app)
    return app


def register_template_helpers(app: Flask) -> None:
    """把所有页面都要用到的东西（导航模块、应用信息）注入模板。"""
    from .services.modules import all_modules

    @app.context_processor
    def inject_globals():
        return {
            "app_name": app.config["APP_NAME"],
            "app_tagline": app.config["APP_TAGLINE"],
            "nav_modules": all_modules(),
        }

    @app.template_filter("compact")
    def compact(value):
        """把列表拼成一行，空值统一显示为 '-'。"""
        if isinstance(value, (list, tuple)):
            return "、".join(str(v) for v in value) or "-"
        return "-" if value in (None, "") else str(value)


def register_error_handlers(app: Flask) -> None:
    from flask import jsonify, render_template, request

    def wants_json() -> bool:
        return request.path.startswith("/api/")

    @app.errorhandler(404)
    def handle_404(error):
        if wants_json():
            return jsonify({"ok": False, "error": "接口不存在"}), 404
        return render_template("error.html", code=404, message="页面不存在，请从首页重新进入。"), 404

    @app.errorhandler(405)
    def handle_405(error):
        if wants_json():
            return jsonify({"ok": False, "error": "请求方法不被允许"}), 405
        return render_template("error.html", code=405, message="请求方法不被允许。"), 405

    @app.errorhandler(500)
    def handle_500(error):
        if wants_json():
            return jsonify({"ok": False, "error": "服务端内部错误"}), 500
        return render_template("error.html", code=500, message="服务端内部错误，请查看日志。"), 500
