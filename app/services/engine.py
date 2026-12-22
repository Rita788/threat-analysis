"""查询执行引擎。

把 NLU 解析出的结构化意图，落到本地数据集上执行，产出统一的「表格 + 结论」结构，
供接口与前端渲染。每个模块一个执行器，互不耦合。
"""

from __future__ import annotations

from . import datastore, nlu
from .modules import get_module

# 严重级别：排序与中文展示
SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3, "critical": 4}
SEVERITY_LABEL = {"low": "低", "medium": "中", "high": "高", "critical": "严重"}

# 攻击链阶段归类：日志事件 -> 阶段名
STAGE_BY_EVENT = {
    "auth.fail": "① 初始访问",
    "auth.login": "① 初始访问",
    "mail.intercept": "① 初始访问",
    "url.request": "① 初始访问",
    "http.upload": "① 初始访问",
    "waf.alert": "① 初始访问",
    "file.create": "② 落地 / 持久化",
    "schedule.create": "② 落地 / 持久化",
    "process.start": "③ 执行",
    "sample.match": "③ 执行",
    "memory.scan": "③ 执行",
    "dns.query": "④ 命令与控制",
    "network.connect": "④ 命令与控制",
    "edr.beacon": "④ 命令与控制",
    "intel.match": "④ 命令与控制",
    "http.response": "④ 命令与控制",
    "network.scan": "⑤ 横向移动",
    "smb.connect": "⑤ 横向移动",
    "network.block": "⑥ 处置 / 响应",
    "host.isolate": "⑥ 处置 / 响应",
    "process.kill": "⑥ 处置 / 响应",
    "service.stop": "⑥ 处置 / 响应",
    "patch.apply": "⑥ 处置 / 响应",
    "config.change": "⑥ 处置 / 响应",
    "file.delete": "⑥ 处置 / 响应",
    "log.forward": "⑦ 其他",
    "health.check": "⑦ 其他",
}


def _col(key: str, label: str) -> dict:
    return {"key": key, "label": label}


def _join(value) -> str:
    if isinstance(value, (list, tuple)):
        return "、".join(str(v) for v in value)
    return "-" if value in (None, "") else str(value)


def _has_any(text: str, words: list[str]) -> bool:
    lowered = text.lower()
    return any(w.lower() in lowered for w in words)


def _collect_indicators(entities: dict) -> list[str]:
    """按 ip -> domain -> url -> hash 的顺序汇总查询目标。"""
    out: list[str] = []
    for key in ("ips", "domains", "urls", "hashes"):
        out.extend(entities.get(key, []))
    seen, uniq = set(), []
    for v in out:
        if v not in seen:
            seen.add(v)
            uniq.append(v)
    return uniq


# ---------------------------------------------------------------------------
# 各模块执行器
# ---------------------------------------------------------------------------
def _query_ioc(parsed: dict, text: str) -> dict:
    entities = parsed["entities"]
    targets = _collect_indicators(entities)

    records = datastore.iocs()
    by_value = {rec["value"].lower(): rec for rec in records}

    rows, found, missing = [], [], []
    for target in targets:
        rec = by_value.get(target.lower())
        if rec is None and target.lower().startswith(("http://", "https://")):
            # URL 没直接命中时，退一步用它的域名去匹配
            host = target.split("//", 1)[-1].split("/", 1)[0].lower()
            rec = by_value.get(host)
        if rec is None:
            missing.append(target)
            continue
        found.append(rec["value"])
        rows.append({
            "value": rec["value"],
            "type": rec["type"],
            "verdict": rec["verdict"],
            "confidence": rec["confidence"],
            "labels": _join(rec.get("labels")),
            "family": _join(rec.get("family")),
            "geo": _join(rec.get("geo")),
            "asn": _join(rec.get("asn")),
            "first_seen": _join(rec.get("first_seen")),
            "last_seen": _join(rec.get("last_seen")),
            "source": _join(rec.get("source")),
            "description": _join(rec.get("description")),
        })

    columns = [
        _col("value", "指标"), _col("type", "类型"), _col("verdict", "判定"),
        _col("confidence", "置信度"), _col("labels", "标签"), _col("family", "家族"),
        _col("geo", "地理位置"), _col("asn", "ASN"), _col("first_seen", "首次出现"),
        _col("last_seen", "最近出现"), _col("source", "情报来源"), _col("description", "说明"),
    ]

    malicious = [r["value"] for r in rows if r["verdict"] == "恶意"]
    summary = f"共查询 {len(targets)} 个指标，命中 {len(rows)} 条情报，其中判定为恶意 {len(malicious)} 条。"
    if missing:
        summary += f" 未收录的指标：{'、'.join(missing)}。"
    return {"columns": columns, "rows": rows, "summary": summary, "not_found": missing}


def _query_asset(parsed: dict, text: str) -> dict:
    entities, filters = parsed["entities"], parsed["filters"]
    hostnames = [h.lower() for h in entities.get("hostnames", [])]
    ips = [i for i in entities.get("ips", [])]
    port = filters.get("port")
    keyword = (filters.get("keyword") or "").lower()

    rows = []
    for rec in datastore.assets():
        if hostnames and rec["hostname"].lower() not in hostnames:
            continue
        if ips and rec["ip"] not in ips:
            continue
        if port and int(port) not in rec.get("open_ports", []):
            continue
        if keyword and not _match_asset_keyword(rec, keyword):
            continue
        rows.append({
            "hostname": rec["hostname"],
            "ip": rec["ip"],
            "os": rec["os"],
            "owner": rec["owner"],
            "business": rec["business"],
            "department": rec["department"],
            "criticality": rec["criticality"],
            "open_ports": _join(rec.get("open_ports")),
            "services": _join(rec.get("services")),
            "exposed": "是" if rec.get("internet_exposed") else "否",
            "last_online": _join(rec.get("last_online")),
        })

    columns = [
        _col("hostname", "主机名"), _col("ip", "IP"), _col("os", "操作系统"),
        _col("owner", "负责人"), _col("business", "业务线"), _col("department", "部门"),
        _col("criticality", "重要级别"), _col("open_ports", "开放端口"),
        _col("services", "运行服务"), _col("exposed", "公网暴露"), _col("last_online", "最近在线"),
    ]

    if rows:
        exposed = sum(1 for r in rows if r["exposed"] == "是")
        summary = f"命中 {len(rows)} 台资产，其中公网暴露 {exposed} 台。"
    else:
        summary = "未查询到符合条件的资产，请确认主机名或 IP 是否正确。"
    return {"columns": columns, "rows": rows, "summary": summary}


def _match_asset_keyword(rec: dict, keyword: str) -> bool:
    haystack = " ".join([
        rec["hostname"], rec["ip"], rec["os"], rec["owner"], rec["business"],
        rec["department"], " ".join(rec.get("services", [])), " ".join(rec.get("tags", [])),
    ]).lower()
    return keyword in haystack


def _query_log(parsed: dict, text: str) -> dict:
    entities, filters = parsed["entities"], parsed["filters"]
    hostnames = [h.lower() for h in entities.get("hostnames", [])]
    ips = entities.get("ips", [])
    severity = filters.get("severity")
    keyword = (filters.get("keyword") or "").lower()
    hours = filters.get("time_window_hours")
    port = filters.get("port")
    at_least = _has_any(text, ["以上", "及以上", "不低于", "至少"])

    start = datastore.window_start(hours) if hours else None

    matched = []
    for rec in datastore.logs():
        if hostnames and rec["host"].lower() not in hostnames:
            continue
        if ips and rec.get("src_ip") not in ips and rec.get("dst_ip") not in ips:
            continue
        if severity:
            if at_least:
                if SEVERITY_ORDER.get(rec.get("severity", ""), 0) < SEVERITY_ORDER.get(severity, 0):
                    continue
            elif rec.get("severity") != severity:
                continue
        if port and str(rec.get("dst_port", "")) != str(port):
            continue
        if start and datastore.parse_ts(rec.get("ts", "")) < start:
            continue
        if keyword and not _match_log_keyword(rec, keyword):
            continue
        matched.append(rec)

    matched.sort(key=lambda r: r.get("ts", ""), reverse=True)

    rows = [{
        "ts": r.get("ts", ""),
        "host": r.get("host", ""),
        "severity": SEVERITY_LABEL.get(r.get("severity", ""), r.get("severity", "")),
        "event": r.get("event", ""),
        "src_ip": _join(r.get("src_ip")),
        "dst_ip": _join(r.get("dst_ip")),
        "dst_port": _join(r.get("dst_port")) if r.get("dst_port") else "-",
        "user": _join(r.get("user")),
        "action": r.get("action", ""),
        "detail": r.get("detail", ""),
    } for r in matched]

    columns = [
        _col("ts", "时间"), _col("host", "主机"), _col("severity", "级别"),
        _col("event", "事件"), _col("src_ip", "源IP"), _col("dst_ip", "目标IP"),
        _col("dst_port", "目标端口"), _col("user", "账号"), _col("action", "动作"),
        _col("detail", "详情"),
    ]

    if rows:
        summary = f"命中 {len(rows)} 条日志，时间范围 {rows[-1]['ts']} ~ {rows[0]['ts']}。"
        if hours:
            summary += f"（时间窗口：最近 {hours} 小时，基准时间 {datastore.reference_time():%Y-%m-%d %H:%M}）"
    else:
        summary = "未命中任何日志，可放宽过滤条件（级别、时间窗口）后重试。"
    return {"columns": columns, "rows": rows, "summary": summary}


def _match_log_keyword(rec: dict, keyword: str) -> bool:
    haystack = " ".join([
        str(rec.get("host", "")), str(rec.get("event", "")), str(rec.get("detail", "")),
        str(rec.get("user", "")), str(rec.get("action", "")), str(rec.get("severity", "")),
    ]).lower()
    return keyword in haystack


def _query_vuln(parsed: dict, text: str) -> dict:
    entities, filters = parsed["entities"], parsed["filters"]
    cves = [c.upper() for c in entities.get("cves", [])]
    severity = filters.get("severity")
    keyword = (filters.get("keyword") or "").lower()
    at_least = _has_any(text, ["以上", "及以上", "不低于", "至少"])

    rows = []
    for rec in datastore.vulns():
        if cves and rec["cve"].upper() not in cves:
            continue
        if severity:
            if at_least:
                if SEVERITY_ORDER.get(rec.get("severity", ""), 0) < SEVERITY_ORDER.get(severity, 0):
                    continue
            elif rec.get("severity") != severity:
                continue
        if keyword and not _match_vuln_keyword(rec, keyword):
            continue
        rows.append({
            "cve": rec["cve"],
            "title": rec["title"],
            "severity": SEVERITY_LABEL.get(rec.get("severity", ""), rec.get("severity", "")),
            "cvss": rec.get("cvss", "-"),
            "product": rec.get("product", "-"),
            "affected_assets": _join(rec.get("affected_assets")),
            "exploited": "是" if rec.get("exploit_in_the_wild") else "否",
            "fixed_in": _join(rec.get("fixed_in")),
            "recommendation": _join(rec.get("recommendation")),
        })

    rows.sort(key=lambda r: SEVERITY_ORDER.get(
        {"严重": "critical", "高": "high", "中": "medium", "低": "low"}.get(r["severity"], ""), 0
    ), reverse=True)

    columns = [
        _col("cve", "CVE"), _col("title", "漏洞标题"), _col("severity", "级别"),
        _col("cvss", "CVSS"), _col("product", "影响产品"), _col("affected_assets", "受影响资产"),
        _col("exploited", "在野利用"), _col("fixed_in", "修复版本"), _col("recommendation", "修复建议"),
    ]

    if rows:
        exploited = sum(1 for r in rows if r["exploited"] == "是")
        summary = f"命中 {len(rows)} 个漏洞，其中已在野利用 {exploited} 个。"
    else:
        summary = "未查询到对应漏洞，请确认 CVE 编号或产品名称。"
    return {"columns": columns, "rows": rows, "summary": summary}


def _match_vuln_keyword(rec: dict, keyword: str) -> bool:
    haystack = " ".join([
        rec.get("cve", ""), rec.get("title", ""), rec.get("product", ""),
        rec.get("summary", ""), rec.get("recommendation", ""),
        str(rec.get("affected_versions", "")), " ".join(rec.get("affected_assets", [])),
    ]).lower()
    return keyword in haystack


def _query_incident(parsed: dict, text: str) -> dict:
    entities, filters = parsed["entities"], parsed["filters"]
    ids = [i.upper() for i in entities.get("incident_ids", [])]
    indicators = entities.get("ips", []) + entities.get("domains", [])
    hostnames = [h.lower() for h in entities.get("hostnames", [])]
    severity = filters.get("severity")
    status = filters.get("status")
    keyword = (filters.get("keyword") or "").lower()

    rows = []
    for rec in datastore.incidents():
        if ids and rec["id"].upper() not in ids:
            continue
        if indicators:
            related = [str(x).lower() for x in rec.get("related_iocs", [])]
            if not any(ind.lower() in related for ind in indicators):
                continue
        if hostnames:
            if not any(h in [a.lower() for a in rec.get("assets", [])] for h in hostnames):
                continue
        if severity and rec.get("severity") != severity:
            continue
        if status and rec.get("status") != status:
            continue
        if keyword and not _match_incident_keyword(rec, keyword):
            continue
        rows.append({
            "id": rec["id"],
            "title": rec["title"],
            "severity": SEVERITY_LABEL.get(rec.get("severity", ""), rec.get("severity", "")),
            "status": rec.get("status", ""),
            "discovered_at": rec.get("discovered_at", ""),
            "owner": rec.get("owner", ""),
            "assets": _join(rec.get("assets")),
            "related_iocs": _join(rec.get("related_iocs")),
            "summary": rec.get("summary", ""),
        })

    rows.sort(key=lambda r: r["discovered_at"], reverse=True)

    columns = [
        _col("id", "事件编号"), _col("title", "标题"), _col("severity", "级别"),
        _col("status", "处置状态"), _col("discovered_at", "发现时间"), _col("owner", "责任人"),
        _col("assets", "涉及资产"), _col("related_iocs", "关联IOC"), _col("summary", "摘要"),
    ]

    if rows:
        open_count = sum(1 for r in rows if r["status"] == "处置中")
        summary = f"命中 {len(rows)} 个安全事件，其中处置中 {open_count} 个。"
    else:
        summary = "未命中相关事件，可换用事件编号或调整级别/状态条件。"
    return {"columns": columns, "rows": rows, "summary": summary}


def _match_incident_keyword(rec: dict, keyword: str) -> bool:
    haystack = " ".join([
        rec.get("id", ""), rec.get("title", ""), rec.get("summary", ""),
        rec.get("owner", ""), " ".join(rec.get("related_iocs", [])),
        " ".join(rec.get("assets", [])),
    ]).lower()
    return keyword in haystack


def _query_chain(parsed: dict, text: str) -> dict:
    entities = parsed["entities"]
    targets = _collect_indicators(entities) + entities.get("hostnames", [])

    matched_logs: list[dict] = []
    for rec in datastore.logs():
        for target in targets:
            low = target.lower()
            if (low in (rec.get("src_ip", "") or "").lower()
                    or low in (rec.get("dst_ip", "") or "").lower()
                    or low == (rec.get("host", "") or "").lower()):
                matched_logs.append(rec)
                break

    matched_logs.sort(key=lambda r: r.get("ts", ""))

    rows = [{
        "stage": STAGE_BY_EVENT.get(r.get("event", ""), "⑦ 其他"),
        "ts": r.get("ts", ""),
        "host": r.get("host", ""),
        "event": r.get("event", ""),
        "src_ip": _join(r.get("src_ip")),
        "dst_ip": _join(r.get("dst_ip")),
        "detail": r.get("detail", ""),
    } for r in matched_logs]

    columns = [
        _col("stage", "攻击阶段"), _col("ts", "时间"), _col("host", "主机"),
        _col("event", "事件"), _col("src_ip", "源IP"), _col("dst_ip", "目标IP"),
        _col("detail", "证据详情"),
    ]

    # 顺带把关联的事件与情报一起带出来，形成完整链路视图
    related_incidents = [
        {"id": r["id"], "title": r["title"], "severity": SEVERITY_LABEL.get(r["severity"], r["severity"]),
         "status": r["status"]}
        for r in datastore.incidents()
        if any(t.lower() in [str(x).lower() for x in r.get("related_iocs", [])] for t in targets)
    ]

    stages = sorted({r["stage"] for r in rows})
    if rows:
        summary = (
            f"以 {'、'.join(targets)} 为起点还原出 {len(rows)} 条链路节点，"
            f"覆盖 {len(stages)} 个攻击阶段，关联事件 {len(related_incidents)} 个。"
        )
    else:
        summary = "未在该指标上还原出链路节点，可改用源 IP、目标域名或主机名再试。"
    return {
        "columns": columns,
        "rows": rows,
        "summary": summary,
        "extra": {"related_incidents": related_incidents},
    }


def _query_report(parsed: dict, text: str) -> dict:
    entities, filters = parsed["entities"], parsed["filters"]
    targets = _collect_indicators(entities) + entities.get("hostnames", []) + [
        filters.get("keyword", "")
    ]
    targets = [t for t in targets if t]
    target = targets[0] if targets else "（未指定目标）"

    ioc = None
    for rec in datastore.iocs():
        if rec["value"].lower() == target.lower():
            ioc = rec
            break

    related_incidents = [
        r for r in datastore.incidents()
        if target.lower() in [str(x).lower() for x in r.get("related_iocs", [])]
        or target.lower() in [str(x).lower() for x in r.get("assets", [])]
    ]

    related_logs = [
        r for r in datastore.logs()
        if target.lower() in (r.get("src_ip", "") or "").lower()
        or target.lower() in (r.get("dst_ip", "") or "").lower()
        or target.lower() == (r.get("host", "") or "").lower()
    ]
    related_logs.sort(key=lambda r: r.get("ts", ""))

    lines: list[str] = []
    lines.append(f"【AI 研判报告】目标：{target}")
    lines.append("")

    lines.append("一、情报判定")
    if ioc:
        lines.append(
            f"  · {ioc['value']}（{ioc['type']}）判定为「{ioc['verdict']}」，"
            f"置信度 {ioc['confidence']}，标签：{_join(ioc.get('labels'))}"
        )
        lines.append(
            f"  · 归属：{_join(ioc.get('geo'))} / {_join(ioc.get('asn'))}；"
            f"家族：{_join(ioc.get('family'))}"
        )
        lines.append(
            f"  · 首末次出现：{_join(ioc.get('first_seen'))} ~ {_join(ioc.get('last_seen'))}"
        )
    else:
        lines.append("  · 本地情报库未收录该指标，建议补充云端情报源后复核。")
    lines.append("")

    lines.append("二、关联事件")
    if related_incidents:
        for r in related_incidents:
            lines.append(
                f"  · {r['id']}｜{r['title']}｜级别 {SEVERITY_LABEL.get(r['severity'], r['severity'])}"
                f"｜状态 {r['status']}"
            )
    else:
        lines.append("  · 无关联安全事件。")
    lines.append("")

    lines.append("三、日志证据")
    if related_logs:
        lines.append(
            f"  · 命中 {len(related_logs)} 条日志，时间跨度 "
            f"{related_logs[0]['ts']} ~ {related_logs[-1]['ts']}"
        )
        for r in related_logs[-3:]:
            lines.append(
                f"  · {r['ts']}［{SEVERITY_LABEL.get(r['severity'], r['severity'])}］"
                f"{r['host']} {r['event']}：{r['detail']}"
            )
    else:
        lines.append("  · 无直接关联日志。")
    lines.append("")

    lines.append("四、结论与建议")
    if ioc and ioc["verdict"] == "恶意":
        lines.append("  · 该指标判定为恶意，建议在出口与终端侧同步封禁，并核查历史访问痕迹。")
    elif ioc:
        lines.append("  · 该指标为非恶意或待观察，建议结合账号与访问行为进一步判定。")
    else:
        lines.append("  · 情报缺失，暂不下结论，需补充数据源。")
    open_incidents = [r for r in related_incidents if r["status"] == "处置中"]
    if open_incidents:
        lines.append(f"  · 仍有 {len(open_incidents)} 个事件处于处置中，需跟进闭环。")
    else:
        lines.append("  · 关联事件均已闭环。")

    text_body = "\n".join(lines)

    rows = [
        {"item": "情报判定", "value": f"{ioc['verdict']}（置信度 {ioc['confidence']}）" if ioc else "未收录"},
        {"item": "关联事件", "value": f"{len(related_incidents)} 个"},
        {"item": "日志证据", "value": f"{len(related_logs)} 条"},
        {"item": "待跟进事件", "value": f"{len(open_incidents)} 个"},
    ]
    columns = [_col("item", "汇总项"), _col("value", "结果")]
    return {
        "columns": columns,
        "rows": rows,
        "summary": f"已为 {target} 生成研判报告，摘要见下。",
        "text": text_body,
    }


_EXECUTORS = {
    "ioc": _query_ioc,
    "asset": _query_asset,
    "log": _query_log,
    "vuln": _query_vuln,
    "incident": _query_incident,
    "chain": _query_chain,
    "report": _query_report,
}


# ---------------------------------------------------------------------------
# 统一入口
# ---------------------------------------------------------------------------
def run_query(text: str, module_hint: str | None = None) -> dict:
    """解析并执行一条自然语言查询，返回可直接 JSON 化的结果。

    text        : 用户在查询框里填写的查询内容
    module_hint : 用户点击的查询模块 id（模块页传入），得分相同时优先命中
    """
    parsed = nlu.parse(text, module_hint)
    module_id = parsed["module"]
    module = get_module(module_id) or {"id": module_id, "name": module_id}

    payload = {
        "ok": bool(parsed.get("is_valid")),
        "query": text,
        "module": module_id,
        "module_name": module["name"],
        "ai": {
            "confidence": parsed["confidence"],
            "explanation": parsed["explanation"],
            "steps": parsed["steps"],
            "entities": parsed["entities"],
            "filters": parsed["filters"],
        },
        "columns": [],
        "rows": [],
        "count": 0,
        "summary": parsed["explanation"],
    }

    if not parsed.get("is_valid"):
        payload["missing"] = parsed.get("missing", [])
        return payload

    result = _EXECUTORS[module_id](parsed, text)
    payload["columns"] = result.get("columns", [])
    payload["rows"] = result.get("rows", [])
    payload["count"] = len(payload["rows"])
    payload["summary"] = result.get("summary", "")
    if result.get("text"):
        payload["text"] = result["text"]
    if result.get("not_found"):
        payload["not_found"] = result["not_found"]
    if result.get("extra"):
        payload["extra"] = result["extra"]
    return payload
