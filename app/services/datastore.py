"""数据访问层。

从 app/data/ 读取示例数据集（IOC / 资产 / 日志 / 漏洞 / 事件），
带「文件修改时间」失效的缓存，避免每次查询都重新解析文件。

约定：所有「最近 N 小时」这类时间窗口，均以**数据集里最新一条日志的时间**为基准，
而不是系统当前时间。这样无论什么时候执行查询，结果都稳定可复现，便于自动化测试。
"""

from __future__ import annotations

import json
import os
import threading
from datetime import datetime, timedelta

DATA_DIR = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data"
)

_TS_FORMAT = "%Y-%m-%dT%H:%M:%S"
_cache: dict[str, tuple[float, object]] = {}
_lock = threading.Lock()


def _path(name: str) -> str:
    return os.path.join(DATA_DIR, name)


def _load_json(name: str):
    path = _path(name)
    mtime = os.path.getmtime(path)
    with _lock:
        hit = _cache.get(name)
        if hit and hit[0] == mtime:
            return hit[1]
    with open(path, "r", encoding="utf-8") as fp:
        data = json.load(fp)
    with _lock:
        _cache[name] = (mtime, data)
    return data


def _load_jsonl(name: str) -> list[dict]:
    path = _path(name)
    mtime = os.path.getmtime(path)
    with _lock:
        hit = _cache.get(name)
        if hit and hit[0] == mtime:
            return hit[1]
    rows: list[dict] = []
    with open(path, "r", encoding="utf-8") as fp:
        for line in fp:
            line = line.strip()
            if line:
                rows.append(json.loads(line))
    with _lock:
        _cache[name] = (mtime, rows)
    return rows


# ---------------------------------------------------------------------------
# 对外读取接口
# ---------------------------------------------------------------------------
def iocs() -> list[dict]:
    return _load_json("iocs.json")


def assets() -> list[dict]:
    return _load_json("assets.json")


def vulns() -> list[dict]:
    return _load_json("vulns.json")


def incidents() -> list[dict]:
    return _load_json("incidents.json")


def logs() -> list[dict]:
    return _load_jsonl("logs.jsonl")


# ---------------------------------------------------------------------------
# 时间工具
# ---------------------------------------------------------------------------
def parse_ts(value: str) -> datetime:
    """解析日志/事件时间戳。支持 '2026-12-22T15:40:26' 与 '2026-12-22 15:40'。"""
    text = (value or "").strip().replace(" ", "T")
    for fmt in (_TS_FORMAT, "%Y-%m-%dT%H:%M", "%Y-%m-%d"):
        try:
            return datetime.strptime(text, fmt)
        except ValueError:
            continue
    return datetime.min


def reference_time() -> datetime:
    """时间窗口的相对基准：数据集里最新一条日志的时间。

    这样「最近 24 小时」在任何时候执行都能得到稳定、可复现的结果。
    数据集为空时退回到系统当前时间。
    """
    latest = datetime.min
    for row in logs():
        ts = parse_ts(row.get("ts", ""))
        if ts > latest:
            latest = ts
    return latest if latest > datetime.min else datetime.now()


def window_start(hours: int) -> datetime:
    """返回时间窗口的起始时间点。"""
    return reference_time() - timedelta(hours=int(hours))


def clear_cache() -> None:
    """测试或热加载时清空缓存。"""
    with _lock:
        _cache.clear()
