"""可选的大模型意图识别适配器。

默认不启用：平台开箱即用靠的是 app/services/nlu.py 里的**本地规则引擎**，
不依赖外网与模型 API，随时可跑、结果可复现。

如果需要更强的语义理解（例如用户写了很口语化、规则覆盖不到的查询），
可以配置一个 OpenAI 兼容的接口，本模块会在规则引擎置信度偏低时兜底：

    set TAP_LLM_BASE_URL=https://api.example.com/v1
    set TAP_LLM_API_KEY=sk-xxxx
    set TAP_LLM_MODEL=deepseek-chat

未配置时所有函数都会安静地返回 None，平台行为不受影响。
"""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request

from .modules import MODULES


def is_configured() -> bool:
    """是否配好了可用的模型接口。"""
    return bool(
        os.environ.get("TAP_LLM_BASE_URL")
        and os.environ.get("TAP_LLM_API_KEY")
        and os.environ.get("TAP_LLM_MODEL")
    )


def status() -> dict:
    """给前端/运维看的配置状态，绝不回显密钥本身。"""
    return {
        "configured": is_configured(),
        "base_url": os.environ.get("TAP_LLM_BASE_URL", ""),
        "model": os.environ.get("TAP_LLM_MODEL", ""),
        "mode": "LLM 兜底 + 本地规则引擎" if is_configured() else "纯本地规则引擎",
    }


def classify(query: str, timeout: float = 15.0) -> str | None:
    """请模型判断查询应归属哪个模块，返回模块 id；失败或未配置时返回 None。

    这是**兜底**路径：只有在规则引擎判断不出来时才会被调用，
    因此即便模型接口不可用，平台的核心查询能力也不受影响。
    """
    if not is_configured() or not query.strip():
        return None

    base = os.environ["TAP_LLM_BASE_URL"].rstrip("/")
    model = os.environ["TAP_LLM_MODEL"]
    api_key = os.environ["TAP_LLM_API_KEY"]

    catalog = "\n".join(f"- {m['id']}: {m['name']}（{m['tagline']}）" for m in MODULES)
    prompt = (
        "你是威胁分析平台的查询意图分类器。根据用户的查询语句，判断它属于下面哪个查询模块，"
        "只返回模块 id，不要解释。\n\n可用模块：\n"
        f"{catalog}\n\n用户查询：{query}\n模块 id："
    )

    body = json.dumps({
        "model": model,
        "messages": [{"role": "user", "content": prompt}],
        "temperature": 0,
        "max_tokens": 16,
    }).encode("utf-8")

    request = urllib.request.Request(
        f"{base}/chat/completions",
        data=body,
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {api_key}",
        },
        method="POST",
    )

    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            payload = json.loads(response.read().decode("utf-8"))
        content = payload["choices"][0]["message"]["content"].strip()
    except (urllib.error.URLError, KeyError, ValueError, TimeoutError, OSError):
        # 模型不可用时静默降级到规则引擎，不影响主流程
        return None

    valid_ids = {m["id"] for m in MODULES}
    candidate = content.strip().strip("\"'` ").split()[0].lower() if content else ""
    return candidate if candidate in valid_ids else None
