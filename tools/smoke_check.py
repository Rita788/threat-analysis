"""手工冒烟验证脚本：启动服务后跑一遍页面与接口。

用法：python tools/smoke_check.py [base_url]
"""
from __future__ import annotations

import json
import sys
import urllib.request

BASE = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:5055"

PAGES = ["/", "/ai-query", "/module/ioc", "/module/asset", "/module/log",
         "/module/vuln", "/module/incident", "/module/chain", "/module/report"]

failures: list[str] = []


def get(path: str) -> tuple[int, str]:
    with urllib.request.urlopen(BASE + path, timeout=15) as resp:
        return resp.status, resp.read().decode("utf-8")


def post(path: str, payload: dict) -> dict:
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        BASE + path, data=data,
        headers={"Content-Type": "application/json"}, method="POST",
    )
    with urllib.request.urlopen(req, timeout=15) as resp:
        return json.loads(resp.read().decode("utf-8"))


def check(condition: bool, message: str) -> None:
    print(("  [OK]   " if condition else "  [FAIL] ") + message)
    if not condition:
        failures.append(message)


print("== 页面 ==")
for path in PAGES:
    status, body = get(path)
    check(status == 200 and "威胁分析工作平台" in body, f"{path} 返回 200 且含平台名")

print("\n== 模块页预填查询模板 ==")
modules = json.loads(get("/api/modules")[1])["modules"]
for module in modules:
    status, body = get(f"/module/{module['id']}")
    check(module["template"] in body, f"/module/{module['id']} 查询框已预填模板")
    check(f"/api/module/{module['id']}/query" in body, f"/module/{module['id']} 指向自己的查询接口")

print("\n== 每个模块模板都能查出结果 ==")
for module in modules:
    result = post(f"/api/module/{module['id']}/query", {"query": module["template"]})
    check(result["ok"] and result["count"] > 0,
          f"{module['id']}: {result['summary']}")

print("\n== AI 智能查询（自动判断模块）==")
for query, expected in [
    ("查询 IP 45.83.12.77 的威胁情报", "ioc"),
    ("查询主机 oa-web 的资产信息", "asset"),
    ("检索 host 为 oa-web 且 severity 为 high 的日志", "log"),
    ("查询漏洞 CVE-2021-44228 的详情", "vuln"),
    ("查询与 IP 45.83.12.77 相关的安全事件", "incident"),
    ("追踪 IP 45.83.12.77 的攻击链", "chain"),
    ("生成 IP 45.83.12.77 的研判报告", "report"),
]:
    result = post("/api/ai/query", {"query": query})
    check(result["module"] == expected and result["ok"],
          f"{query} → {result['module']}（期望 {expected}），命中 {result['count']} 条")

print("\n== 研判报告正文 ==")
report = post("/api/ai/query", {"query": "生成 IP 45.83.12.77 的研判报告"})
print(report["text"])

print("\n== 攻击链节点 ==")
chain = post("/api/ai/query", {"query": "追踪 IP 45.83.12.77 的攻击链"})
for row in chain["rows"]:
    print(f"  {row['stage']} | {row['ts']} | {row['host']} | {row['detail']}")

print()
if failures:
    print(f"FAILED: {len(failures)} 项未通过")
    for item in failures:
        print(" - " + item)
    sys.exit(1)
print("全部通过")
