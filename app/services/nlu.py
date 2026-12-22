"""AI 智能查询 —— 自然语言解析引擎（NLU）。

职责：把用户的一句自然语言查询，解析成结构化意图：

    {"query": "查询 IP 45.83.12.77 的威胁情报"}
        ↓ parse()
    {
      "module": "ioc",                       # 命中的查询模块
      "entities": {"ips": ["45.83.12.77"]},  # 抽出的实体
      "filters": {"severity": "high"},       # 抽出的过滤条件
      "confidence": 0.92,
      "explanation": "...",                  # 给用户看的解析说明
      "steps": [...]                         # 解析步骤，前端用作「AI 思考过程」
    }

该引擎为**确定性的本地规则引擎**：不依赖外网与模型 API，随时可跑、结果可复现。
若配置了 LLM（见 app/services/llm.py），可由 LLM 做兜底意图识别。
"""

from __future__ import annotations

import re

# ---------------------------------------------------------------------------
# 实体识别正则
# ---------------------------------------------------------------------------
IPV4_RE = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b"
)
CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
URL_RE = re.compile(r"https?://[^\s，。,;；、）)】\]]+", re.IGNORECASE)
# 32/40/64 位十六进制：md5 / sha1 / sha256
HASH_RE = re.compile(r"\b(?:[a-fA-F0-9]{64}|[a-fA-F0-9]{40}|[a-fA-F0-9]{32})\b")
DOMAIN_RE = re.compile(
    r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+"
    r"(?:com|net|org|cn|io|ru|xyz|top|info|biz|cc|me|pw|site|online|club|shop)\b",
    re.IGNORECASE,
)
# 事件编号 INC-2026-0012
INCIDENT_RE = re.compile(r"\bINC-\d{4}-\d{3,5}\b", re.IGNORECASE)
# host: / host= / host 为 X / hostname X / 主机 X / 资产 X
# 注意：中文前面不能加 \b —— 汉字本身属于 \w，「查询主机」里「主」前面没有词边界。
HOST_RE = re.compile(
    r"(?:\bhost(?:name)?\s*(?:[=:：]|为|是)?\s*"
    r"|主机(?:名)?\s*(?:[=:：]|为|是)?\s*"
    r"|资产\s*(?:[=:：]|为|是)?\s*)"
    r"([a-zA-Z][a-zA-Z0-9\-_]{1,30})",
    re.IGNORECASE,
)
# 端口
PORT_RE = re.compile(r"(?:port|端口)\s*[=:：]?\s*(\d{1,5})", re.IGNORECASE)
# "severity 为 high" / "级别：高危" 这类字段-取值对，取值已由 _find_word 单独抽取
SEVERITY_FIELD_RE = re.compile(
    r"(?:severity|level|级别|等级|严重级别)\s*(?:[=:：]|为|是)?\s*[A-Za-z\u4e00-\u9fa5]{0,8}",
    re.IGNORECASE,
)

# ---------------------------------------------------------------------------
# 严重级别 / 状态 词表
# ---------------------------------------------------------------------------
SEVERITY_WORDS = {
    "critical": ["critical", "严重", "紧急", "最高", "极高", "致命"],
    "high": ["high", "高危", "高风险", "高级", "高"],
    "medium": ["medium", "中危", "中风险", "中级", "中"],
    "low": ["low", "低危", "低风险", "低级", "低"],
}
STATUS_WORDS = {
    "处置中": ["处置中", "处理中", "排查中", "进行中", "未闭环", "open"],
    "已闭环": ["已闭环", "已处理", "已关闭", "已解决", "closed", "已完成"],
}
# 时间窗口："最近 24 小时" / "最近 7 天"
TIME_RE = re.compile(r"(?:最近|近|过去|last)\s*(\d{1,3})\s*(小时|天|日|周)", re.IGNORECASE)
TIME_UNIT_HOURS = {"小时": 1, "天": 24, "日": 24, "周": 24 * 7}

# ---------------------------------------------------------------------------
# 意图关键词打分表：关键词 -> 权重
# ---------------------------------------------------------------------------
INTENT_KEYWORDS: dict[str, dict[str, int]] = {
    "ioc": {"威胁情报": 5, "情报": 3, "信誉": 4, "ioc": 5, "画像": 3, "黑名单": 3, "恶意": 2, "标记": 1},
    "asset": {"资产": 5, "asset": 5, "主机": 2, "机器": 2, "归属": 3, "负责人": 3, "端口": 2, "业务线": 3, "部署": 1},
    "log": {"日志": 5, "log": 5, "logs": 5, "告警记录": 3, "审计": 3, "原始记录": 3, "检索": 1},
    "vuln": {"漏洞": 5, "vuln": 5, "cve": 5, "补丁": 3, "受影响": 2, "修复建议": 3, "cvss": 3},
    "incident": {"事件": 4, "incident": 5, "案件": 3, "工单": 4, "告警单": 4, "处置": 2, "工单号": 4},
    "chain": {"攻击链": 6, "溯源": 5, "chain": 5, "横向": 4, "渗透路径": 5, "链路": 4, "关联分析": 4, "attack path": 5},
    "report": {"报告": 5, "report": 5, "总结": 3, "汇总": 3, "研判": 4, "综述": 4, "结论": 2},
}

# 实体类型 -> 模块的弱提示（分数加成）
ENTITY_MODULE_BONUS: dict[str, dict[str, float]] = {
    "cve": {"vuln": 5.0},
    "incident_id": {"incident": 5.0},
    "hash": {"ioc": 2.0},
    "url": {"ioc": 2.0},
    "domain": {"ioc": 1.5},
    "ip": {"ioc": 1.0},
    "hostname": {"asset": 1.5, "log": 1.0},
    "severity": {"log": 1.5, "vuln": 1.0, "incident": 1.0},
    "time": {"log": 2.0},
    "port": {"asset": 1.5},
}

# 当前所在模块的加分：让「用户点了哪个模块」在解析时真正起作用
HINT_BOOST = 1.5

# 多实体同时出现时候选模块的兜底优先级（越大越优先）
_MODULE_PRIORITY = {
    "chain": 7,
    "report": 6,
    "incident": 5,
    "vuln": 4,
    "log": 3,
    "asset": 2,
    "ioc": 1,
}


# ---------------------------------------------------------------------------
# 实体抽取
# ---------------------------------------------------------------------------
def extract_entities(text: str) -> dict:
    """从查询语句里抽取各类实体。返回的每一类都是去重后的有序列表。"""
    entities: dict = {}

    # 1) URL 优先抽，抽完从文本里抹掉，避免 URL 里的 IP/域名被重复命中
    urls = _uniq(URL_RE.findall(text))
    if urls:
        entities["urls"] = urls
    residual = URL_RE.sub(" ", text)

    # 2) CVE
    cves = _uniq([c.upper() for c in CVE_RE.findall(residual)])
    if cves:
        entities["cves"] = cves
    residual = CVE_RE.sub(" ", residual)

    # 3) 哈希（md5/sha1/sha256）
    hashes = _uniq(HASH_RE.findall(residual))
    if hashes:
        entities["hashes"] = hashes
    residual = HASH_RE.sub(" ", residual)

    # 4) 事件编号
    incidents = _uniq([i.upper() for i in INCIDENT_RE.findall(residual)])
    if incidents:
        entities["incident_ids"] = incidents
    residual = INCIDENT_RE.sub(" ", residual)

    # 5) IPv4
    ips = _uniq(IPV4_RE.findall(residual))
    if ips:
        entities["ips"] = ips
    residual = IPV4_RE.sub(" ", residual)

    # 6) 域名
    domains = _uniq([d.lower() for d in DOMAIN_RE.findall(residual)])
    if domains:
        entities["domains"] = domains
    residual = DOMAIN_RE.sub(" ", residual)

    # 7) 主机名
    hosts = _uniq([h for h in HOST_RE.findall(residual) if h.lower() not in {"为", "是"}])
    if hosts:
        entities["hostnames"] = hosts

    # 8) 端口
    ports = _uniq(PORT_RE.findall(text))
    if ports:
        entities["ports"] = [p for p in ports]

    # 9) 严重级别
    severity = _find_word(text, SEVERITY_WORDS)
    if severity:
        entities["severity"] = severity

    # 10) 状态
    status = _find_word(text, STATUS_WORDS)
    if status:
        entities["status"] = status

    # 11) 时间窗口
    m = TIME_RE.search(text)
    if m:
        amount, unit = int(m.group(1)), m.group(2)
        entities["time_window_hours"] = amount * TIME_UNIT_HOURS[unit]
        entities["time_window_text"] = m.group(0)

    return entities


def _uniq(items) -> list:
    """去重且保持原顺序。"""
    seen, out = set(), []
    for it in items:
        it = str(it).strip()
        if it and it not in seen:
            seen.add(it)
            out.append(it)
    return out


def _find_word(text: str, table: dict[str, list[str]]) -> str | None:
    """在文本里找词表命中的规范值。

    规则：命中的词越长越优先（避免 "高危" 被 "高" 抢先），词长相同则取靠前的。
    """
    lowered = text.lower()
    best_canonical, best_len, best_pos = None, -1, 10**9
    for canonical, words in table.items():
        for word in words:
            idx = lowered.find(word.lower())
            if idx < 0:
                continue
            if len(word) > best_len or (len(word) == best_len and idx < best_pos):
                best_canonical, best_len, best_pos = canonical, len(word), idx
    return best_canonical


# ---------------------------------------------------------------------------
# 意图（模块）识别
# ---------------------------------------------------------------------------
def detect_module(text: str, entities: dict, hint: str | None = None) -> tuple[str, dict[str, float]]:
    """根据关键词 + 实体，判断这句话属于哪个查询模块。

    返回 (最佳模块 id, 各模块得分表)。若传入 hint（用户已在某个模块页内查询），
    则在得分相同时优先该模块。
    """
    scores: dict[str, float] = {mid: 0.0 for mid in INTENT_KEYWORDS}
    lowered = text.lower()

    # 1) 关键词打分
    for module_id, kw in INTENT_KEYWORDS.items():
        for word, weight in kw.items():
            if word.lower() in lowered:
                scores[module_id] += weight

    # 2) 实体类型加分
    entity_kinds: set[str] = set()
    if entities.get("urls"):
        entity_kinds.add("url")
    if entities.get("cves"):
        entity_kinds.add("cve")
    if entities.get("hashes"):
        entity_kinds.add("hash")
    if entities.get("incident_ids"):
        entity_kinds.add("incident_id")
    if entities.get("ips"):
        entity_kinds.add("ip")
    if entities.get("domains"):
        entity_kinds.add("domain")
    if entities.get("hostnames"):
        entity_kinds.add("hostname")
    if entities.get("severity"):
        entity_kinds.add("severity")
    if entities.get("time_window_hours"):
        entity_kinds.add("time")
    if entities.get("ports"):
        entity_kinds.add("port")

    for kind in entity_kinds:
        for module_id, bonus in ENTITY_MODULE_BONUS.get(kind, {}).items():
            scores[module_id] += bonus

    # 用户在某个模块页内查询时，给当前模块一点加权：
    # 同分时它胜出，比分接近时也不至于被别的模块抢走。
    if hint and hint in scores:
        scores[hint] += HINT_BOOST

    # 3) 全无效时兜底：仅有指标但没说意图，按 IOC 处理
    if max(scores.values()) <= 0:
        if entity_kinds & {"ip", "domain", "url", "hash"}:
            scores["ioc"] += 2.0
        else:
            scores["ioc"] += 0.5

    # 4) 得分相同时的优先级（含 hint 优先）
    def sort_key(mid: str):
        return (scores[mid], 1 if mid == hint else 0, _MODULE_PRIORITY.get(mid, 0))

    best = max(scores, key=sort_key)
    return best, scores


# ---------------------------------------------------------------------------
# 过滤条件抽取
# ---------------------------------------------------------------------------
def extract_filters(text: str, entities: dict) -> dict:
    """把实体整理成引擎可直接使用的过滤条件。"""
    filters: dict = {}
    if entities.get("severity"):
        filters["severity"] = entities["severity"]
    if entities.get("status"):
        filters["status"] = entities["status"]
    if entities.get("time_window_hours"):
        filters["time_window_hours"] = entities["time_window_hours"]
    if entities.get("ports"):
        filters["port"] = entities["ports"][0]

    # 关键字：把已识别实体、字段-取值对与停用词剔除后，剩下的就是用户真正想搜的词
    residual = text
    for pattern in (
        URL_RE, CVE_RE, HASH_RE, INCIDENT_RE, IPV4_RE, DOMAIN_RE,
        HOST_RE, SEVERITY_FIELD_RE, PORT_RE, TIME_RE,
    ):
        residual = pattern.sub(" ", residual)

    # 中文没有空格分词，先把停用词按子串整体抹掉（长词优先，避免被短词切开）
    for word in sorted(_STOPWORDS, key=len, reverse=True):
        if len(word) >= 2:
            residual = residual.replace(word, " ")

    # 单字虚词直接抹掉，否则会粘在候选词尾部（如「办公自动化项目组的」）
    for particle in _PARTICLES:
        residual = residual.replace(particle, " ")

    # 严重级别 / 状态词属于「过滤条件」而不是搜索关键字，一并抹掉
    for table in (SEVERITY_WORDS, STATUS_WORDS):
        for words in table.values():
            for word in words:
                if len(word) >= 2:
                    residual = residual.replace(word, " ")

    candidates = [
        w for w in re.split(r"[\s,，。；;、?？!！：:=＝「」【】()（）]+", residual)
        if len(w) >= 2 and w.lower() not in _STOPWORDS
    ]
    keyword = _pick_keyword(candidates)
    if keyword:
        filters["keyword"] = keyword
        if len(candidates) > 1:
            filters["keywords"] = candidates
    return filters


def _pick_keyword(candidates: list[str]) -> str | None:
    """从候选词里挑出最像「用户真正要搜的词」的那一个。

    优先级：纯英文/数字词（通常是资产名、产品名、产品关键词）> 最长的候选词。
    """
    if not candidates:
        return None
    ascii_like = [c for c in candidates if re.fullmatch(r"[A-Za-z0-9._\-]+", c)]
    pool = ascii_like or candidates
    return max(pool, key=len)


# 单字虚词：删掉它们，避免粘在候选关键字尾部
_PARTICLES = ["的", "了", "和", "与", "及", "在", "是", "为", "且", "吗", "呢", "吧", "把", "将", "对"]

# 查询语句里的动词、虚词、「模块指示词」与「字段名」——它们说明意图或指定字段，
# 但都不该被当成用户真正想搜索的关键字。
_STOPWORDS = {
    # 动词 / 虚词
    "查询", "检索", "搜索", "查找", "查看", "获取", "帮我", "请", "一下", "所有", "全部",
    "相关", "以及", "并且", "有哪些", "哪些", "多少", "几个", "列出", "显示", "展示",
    "统计", "生成", "追踪", "溯源", "分析", "总结", "汇总", "研判", "完整", "详细", "具体",
    # 泛化名词
    "信息", "详情", "内容", "情况", "是什么", "安全", "平台", "数据", "命中", "记录",
    "结果", "用途", "范围", "位置", "摘要", "描述", "证据", "建议", "标题",
    # 模块指示词
    "日志", "资产", "主机", "机器", "漏洞", "事件", "情报", "攻击链", "链路", "威胁",
    "威胁情报", "处置", "状态", "报告", "画像", "信誉", "告警",
    # 字段名
    "关键字", "关键词", "搜索关键字", "归属", "负责人", "端口", "服务", "操作系统", "系统",
    "部门", "业务线", "主机名", "名称", "级别", "等级", "严重级别", "严重性", "版本",
    "开放", "存在", "可用", "有效", "最新", "最近", "近期", "当前", "目前", "全部",
    # 英文虚词与字段名
    "where", "select", "from", "and", "the", "query", "host", "hostname", "severity",
    "level", "port", "ip", "log", "logs", "asset", "vuln", "incident", "report",
}


# ---------------------------------------------------------------------------
# 主入口
# ---------------------------------------------------------------------------
def parse(text: str, hint: str | None = None) -> dict:
    """解析一条自然语言查询。

    text : 用户输入的查询语句
    hint : 当前所在模块 id（模块页调用时传入），用于得分相同时优先命中
    """
    raw = (text or "").strip()
    steps: list[str] = []

    if not raw:
        return {
            "module": hint or "ioc",
            "entities": {},
            "filters": {},
            "confidence": 0.0,
            "explanation": "查询内容为空，请先填写要查询的内容。",
            "steps": ["输入为空，未做任何解析。"],
            "is_valid": False,
        }

    entities = extract_entities(raw)
    steps.append("实体识别：" + _describe_entities(entities))

    module_id, scores = detect_module(raw, entities, hint)
    steps.append(
        f"意图识别：命中模块「{module_id}」（得分 {scores[module_id]:.1f}，"
        f"次优 {_runner_up(scores, module_id):.1f}）"
    )

    filters = extract_filters(raw, entities)
    steps.append("条件抽取：" + _describe_filters(filters))

    # 置信度：得分越高、实体越明确越自信
    top = scores[module_id]
    confidence = min(0.99, 0.55 + 0.06 * top + 0.04 * len(entities))

    missing = _missing_entities(module_id, entities, filters)
    valid = not missing
    if missing:
        steps.append("缺少必要实体：" + "、".join(missing))
    else:
        steps.append("解析完成，可直接执行查询。")

    return {
        "module": module_id,
        "entities": entities,
        "filters": filters,
        "confidence": round(confidence, 2),
        "explanation": _explanation(module_id, entities, missing),
        "steps": steps,
        "is_valid": valid,
        "missing": missing,
    }


def _runner_up(scores: dict[str, float], best: str) -> float:
    others = [v for k, v in scores.items() if k != best]
    return max(others) if others else 0.0


def _describe_entities(entities: dict) -> str:
    if not entities:
        return "未识别到明确实体"
    parts = []
    label_map = {
        "ips": "IP", "domains": "域名", "urls": "URL", "hashes": "哈希",
        "cves": "CVE", "incident_ids": "事件编号", "hostnames": "主机",
        "ports": "端口", "severity": "级别", "status": "状态",
        "time_window_hours": "时间窗口(小时)",
    }
    for key, label in label_map.items():
        if entities.get(key):
            value = entities[key]
            parts.append(f"{label}={'、'.join(value) if isinstance(value, list) else value}")
    return "；".join(parts) if parts else "未识别到明确实体"


def _describe_filters(filters: dict) -> str:
    if not filters:
        return "无附加过滤条件"
    return "；".join(f"{k}={v}" for k, v in filters.items())


def _missing_entities(module_id: str, entities: dict, filters: dict) -> list[str]:
    """每个模块查询所需的最小实体集，缺失则提示用户补全。

    注意：只列「没有它就没法查」的项。像日志检索这类靠过滤条件就能跑的模块，
    允许完全没有实体（例如「检索高危日志」）。
    """
    need = {
        "ioc": ["ip|domain|url|hash"],
        "asset": ["ip|hostname|keyword|port"],
        "log": [],
        "vuln": ["cve|keyword|severity"],
        "incident": ["ip|domain|incident_id|keyword|severity|status"],
        "chain": ["ip|domain|hostname"],
        "report": ["ip|domain|hostname|keyword"],
    }.get(module_id, [])

    have = {
        "ip": bool(entities.get("ips")),
        "domain": bool(entities.get("domains")),
        "url": bool(entities.get("urls")),
        "hash": bool(entities.get("hashes")),
        "cve": bool(entities.get("cves")),
        "hostname": bool(entities.get("hostnames")),
        "incident_id": bool(entities.get("incident_ids")),
        "port": bool(filters.get("port")),
        "severity": bool(filters.get("severity")),
        "status": bool(filters.get("status")),
        "keyword": bool(filters.get("keyword")),
    }

    missing = []
    for req in need:
        options = req.split("|")
        if not any(have.get(o) for o in options):
            missing.append(" 或 ".join(options))
    return missing


def _explanation(module_id: str, entities: dict, missing: list[str]) -> str:
    name = {
        "ioc": "IOC 情报查询", "asset": "资产查询", "log": "日志检索",
        "vuln": "漏洞查询", "incident": "事件查询", "chain": "攻击链分析",
        "report": "AI 研判报告",
    }.get(module_id, module_id)
    if missing:
        return (
            f"这句话最接近「{name}」，但还缺 {('、'.join(missing))}，"
            f"请把要查询的对象补进查询内容后再试。"
        )
    return f"识别为「{name}」，已抽取查询对象（{_describe_entities(entities)}），开始执行查询。"
