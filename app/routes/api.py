"""接口路由。

    GET  /api/health                     健康检查 + 数据集规模
    GET  /api/modules                    查询模块清单
    POST /api/ai/query                   AI 智能查询（自动判断模块）
    POST /api/module/<module_id>/query   在指定模块内查询（模块页调用）
"""

from __future__ import annotations

from flask import Blueprint, current_app, jsonify, request

from ..services import datastore, engine, llm
from ..services.modules import all_modules, get_module

bp = Blueprint("api", __name__, url_prefix="/api")


@bp.get("/health")
def health():
    return jsonify({
        "ok": True,
        "app": current_app.config["APP_NAME"],
        "data": {
            "ioc": len(datastore.iocs()),
            "asset": len(datastore.assets()),
            "log": len(datastore.logs()),
            "vuln": len(datastore.vulns()),
            "incident": len(datastore.incidents()),
        },
        "ai_engine": llm.status(),
    })


@bp.get("/modules")
def modules():
    return jsonify({"ok": True, "modules": all_modules()})


@bp.post("/ai/query")
def ai_query():
    """AI 智能查询：不指定模块，由引擎自动判断该用哪个模块。"""
    query, error = read_query()
    if error:
        return jsonify({"ok": False, "error": error}), 400
    return jsonify(execute(query, hint=None))


@bp.post("/module/<module_id>/query")
def module_query(module_id: str):
    """在指定模块内查询：模块 id 作为解析提示，得分相同时优先命中该模块。"""
    if get_module(module_id) is None:
        return jsonify({"ok": False, "error": f"查询模块不存在：{module_id}"}), 404

    query, error = read_query()
    if error:
        return jsonify({"ok": False, "error": error}), 400
    return jsonify(execute(query, hint=module_id))


# ---------------------------------------------------------------------------
# 内部工具
# ---------------------------------------------------------------------------
def read_query() -> tuple[str, str | None]:
    """从请求体里取出查询内容，做空值校验与长度截断。"""
    payload = request.get_json(silent=True) or {}
    query = str(payload.get("query", "")).strip()
    if not query:
        return "", "查询内容不能为空，请先填写要查询的内容"

    limit = current_app.config["MAX_QUERY_LENGTH"]
    if len(query) > limit:
        query = query[:limit]
    return query, None


def execute(query: str, hint: str | None) -> dict:
    """执行查询；规则引擎置信度偏低时，尝试用可选的大模型兜底。"""
    result = engine.run_query(query, hint)

    if result["ai"]["confidence"] >= 0.7 or not llm.is_configured():
        return result

    llm_module = llm.classify(query)
    if not llm_module or llm_module == result["module"]:
        return result

    retry = engine.run_query(query, llm_module)
    retry["ai"]["steps"].append(
        f"规则引擎置信度偏低（{result['ai']['confidence']}），"
        f"已由大模型兜底判定为「{llm_module}」。"
    )
    return retry
