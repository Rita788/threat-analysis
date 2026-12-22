"""页面路由。

需求「全局查询直接改为 AI 智能查询，给几个查询模块页面，点击想要查询的模块，
修改查询内容即可」在这里落地：

    /                    首页：查询模块入口列表
    /module/<module_id>  查询模块页：进页就填好查询模板，改内容即可查询
    /ai-query            AI 智能查询页：一句话自由输入，自动判断模块
"""

from __future__ import annotations

from flask import Blueprint, abort, render_template

from ..services import datastore
from ..services.modules import all_modules, get_module

bp = Blueprint("pages", __name__)


@bp.get("/")
def index():
    """首页：列出所有查询模块，点击即进入对应模块页。"""
    return render_template(
        "index.html",
        modules=all_modules(),
        stats=collect_stats(),
        active="home",
    )


@bp.get("/module/<module_id>")
def module_page(module_id: str):
    """查询模块页：查询框已预填模板，用户改内容即可。"""
    module = get_module(module_id)
    if module is None:
        abort(404)
    return render_template("module.html", module=module, active=module_id)


@bp.get("/ai-query")
def ai_query_page():
    """AI 智能查询页：无需先选模块，一句话自动判断意图。"""
    return render_template("ai_query.html", module=None, active="ai")


def collect_stats() -> dict:
    """首页展示用的数据集规模统计。"""
    return {
        "ioc": len(datastore.iocs()),
        "asset": len(datastore.assets()),
        "log": len(datastore.logs()),
        "vuln": len(datastore.vulns()),
        "incident": len(datastore.incidents()),
    }
