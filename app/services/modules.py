"""查询模块注册表。

每个模块对应一个独立的「查询模块页面」：
页面进入时已经预置一条查询模板，用户只需要
① 点击想要的查询模块 ② 修改查询内容 ③ 点击查询，
即可完成一次 AI 智能查询。
"""

from __future__ import annotations

# ---------------------------------------------------------------------------
# 模块定义
#   id         模块唯一标识，同时作为路由 /module/<id>
#   name       模块展示名
#   icon       卡片图标
#   tagline    卡片上的一句话卖点
#   description 模块页顶部说明
#   template   进入模块页时预填到查询框里的模板（用户改这里即可）
#   examples   可一键替换的示例查询
#   accepts    AI 解析时该模块能识别的实体类型
# ---------------------------------------------------------------------------
MODULES: list[dict] = [
    {
        "id": "ioc",
        "name": "IOC 情报查询",
        "icon": "🎯",
        "tagline": "IP / 域名 / URL / 哈希 威胁画像",
        "description": "对单个或多个 IOC 做威胁情报画像，返回判定结论、置信度、家族归属、"
        "地理位置与首末次出现时间。支持一次查询多个指标。",
        "template": "查询 IP 45.83.12.77 的威胁情报",
        "examples": [
            "查询 IP 45.83.12.77 的威胁情报",
            "查询域名 evil-update.xyz 的信誉",
            "查询 URL https://evil-update.xyz/payload/agent.bin 的情报",
            "查询文件哈希 5f4dcc3b5aa765d61d8327deb882cf99 的威胁情报",
        ],
        "accepts": ["ip", "domain", "url", "hash"],
    },
    {
        "id": "asset",
        "name": "资产查询",
        "icon": "🖥️",
        "tagline": "主机、端口、归属与责任人",
        "description": "按主机名、IP 或业务线检索内网资产，返回操作系统、开放端口、"
        "负责人与重要级别，用于判断攻击面与影响范围。",
        "template": "查询主机 oa-web 的资产信息",
        "examples": [
            "查询主机 oa-web 的资产信息",
            "查询 IP 10.20.30.41 的资产归属",
            "查询办公自动化项目组的所有资产",
        ],
        "accepts": ["ip", "hostname", "keyword"],
    },
    {
        "id": "log",
        "name": "日志检索",
        "icon": "📜",
        "tagline": "按等级、主机、源 IP 检索安全日志",
        "description": "在安全日志中按严重级别、主机、源 IP、时间窗口与关键字组合检索，"
        "用于还原攻击行为在时间轴上的落地情况。",
        "template": "检索 host 为 oa-web 且 severity 为 high 的日志",
        "examples": [
            "检索 host 为 oa-web 且 severity 为 high 的日志",
            "检索源 IP 为 45.83.12.77 的日志",
            "检索最近 24 小时的高危日志",
            "搜索关键字 webshell 相关的日志",
        ],
        "accepts": ["ip", "hostname", "severity", "keyword", "time"],
    },
    {
        "id": "vuln",
        "name": "漏洞查询",
        "icon": "🩹",
        "tagline": "CVE 详情、受影响资产与修复建议",
        "description": "按 CVE 编号或产品名称检索漏洞详情，返回 CVSS 评分、受影响资产、"
        "利用条件与修复建议。",
        "template": "查询漏洞 CVE-2021-44228 的详情",
        "examples": [
            "查询漏洞 CVE-2021-44228 的详情",
            "查询 Log4j 相关的漏洞",
            "查询所有高危漏洞",
        ],
        "accepts": ["cve", "keyword", "severity"],
    },
    {
        "id": "incident",
        "name": "事件查询",
        "icon": "🚨",
        "tagline": "安全事件、处置状态与关联 IOC",
        "description": "按事件编号、严重级别或状态检索安全事件工单，返回发现时间、"
        "处置状态、关联 IOC 与时间线摘要。",
        "template": "查询与 IP 45.83.12.77 相关的安全事件",
        "examples": [
            "查询与 IP 45.83.12.77 相关的安全事件",
            "查询所有高风险未闭环的事件",
            "查询事件 INC-2026-0012 的详情",
        ],
        "accepts": ["ip", "domain", "incident_id", "severity", "status"],
    },
    {
        "id": "chain",
        "name": "攻击链分析",
        "icon": "🔗",
        "tagline": "从一个指标还原完整攻击链路",
        "description": "以单个 IOC 或主机为起点，串联情报、日志与事件，还原"
        "「投递 → 执行 → 外联 → 横向」的完整攻击链路。",
        "template": "追踪 IP 45.83.12.77 的攻击链",
        "examples": [
            "追踪 IP 45.83.12.77 的攻击链",
            "溯源域名 evil-update.xyz 的攻击链路",
            "分析主机 oa-web 的横向移动",
        ],
        "accepts": ["ip", "domain", "hostname"],
    },
    {
        "id": "report",
        "name": "AI 研判报告",
        "icon": "📊",
        "tagline": "自动汇总情报、事件与处置结论",
        "description": "针对一个指标或一台主机，自动汇总情报判定、涉及事件、"
        "日志证据与处置状态，生成一份可直接粘贴进工单的研判结论。",
        "template": "生成 IP 45.83.12.77 的研判报告",
        "examples": [
            "生成 IP 45.83.12.77 的研判报告",
            "总结主机 oa-web 的安全现状",
            "汇总近期高危事件的处置情况",
        ],
        "accepts": ["ip", "domain", "hostname", "keyword"],
    },
]

MODULE_INDEX: dict[str, dict] = {m["id"]: m for m in MODULES}


def get_module(module_id: str) -> dict | None:
    """按 id 取模块定义，取不到返回 None。"""
    return MODULE_INDEX.get(module_id)


def all_modules() -> list[dict]:
    """返回模块列表的浅拷贝，避免调用方污染注册表。"""
    return [dict(m) for m in MODULES]


def module_ids() -> list[str]:
    return [m["id"] for m in MODULES]
