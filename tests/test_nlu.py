"""AI 智能查询 —— 自然语言解析（NLU）单元测试。"""

from __future__ import annotations

import unittest

from app.services import nlu


class ExtractEntitiesTest(unittest.TestCase):
    """实体抽取：IP / 域名 / 哈希 / CVE / 主机 / 端口 / 级别 / 时间窗口。"""

    def test_extract_ip(self):
        entities = nlu.extract_entities("查询 IP 45.83.12.77 的威胁情报")
        self.assertEqual(entities.get("ips"), ["45.83.12.77"])

    def test_extract_multiple_ips_dedup(self):
        entities = nlu.extract_entities("查一下 45.83.12.77 和 103.94.185.12，还有 45.83.12.77")
        self.assertEqual(entities.get("ips"), ["45.83.12.77", "103.94.185.12"])

    def test_extract_domain(self):
        entities = nlu.extract_entities("查询域名 evil-update.xyz 的信誉")
        self.assertEqual(entities.get("domains"), ["evil-update.xyz"])

    def test_extract_url_not_double_counted(self):
        """URL 里的 IP/域名不该被再抽成 IP 或域名实体。"""
        entities = nlu.extract_entities("查询 URL https://evil-update.xyz/payload/agent.bin 的情报")
        self.assertEqual(entities.get("urls"), ["https://evil-update.xyz/payload/agent.bin"])
        self.assertNotIn("domains", entities)

    def test_extract_md5(self):
        entities = nlu.extract_entities("查询哈希 5f4dcc3b5aa765d61d8327deb882cf99 的威胁情报")
        self.assertEqual(entities.get("hashes"), ["5f4dcc3b5aa765d61d8327deb882cf99"])

    def test_extract_sha256(self):
        value = "9f1c2c8f6e9b3d4a7c5e1f2b8d6a3c4e5f7a9b1c3d5e7f9a1b3c5d7e9f1a3b5c"
        entities = nlu.extract_entities(f"查询哈希 {value} 的威胁情报")
        self.assertEqual(entities.get("hashes"), [value])

    def test_extract_cve(self):
        entities = nlu.extract_entities("查询漏洞 CVE-2021-44228 的详情")
        self.assertEqual(entities.get("cves"), ["CVE-2021-44228"])

    def test_extract_incident_id(self):
        entities = nlu.extract_entities("查询事件 INC-2026-0012 的详情")
        self.assertEqual(entities.get("incident_ids"), ["INC-2026-0012"])

    def test_extract_hostname(self):
        entities = nlu.extract_entities("查询主机 oa-web 的资产信息")
        self.assertEqual(entities.get("hostnames"), ["oa-web"])

    def test_extract_hostname_with_field_syntax(self):
        entities = nlu.extract_entities("检索 host 为 oa-web 且 severity 为 high 的日志")
        self.assertEqual(entities.get("hostnames"), ["oa-web"])

    def test_extract_severity_prefers_longer_word(self):
        """「高危」不能被「高」抢先命中，也不能被当作低危。"""
        entities = nlu.extract_entities("查询所有高危漏洞")
        self.assertEqual(entities.get("severity"), "high")

    def test_extract_status(self):
        entities = nlu.extract_entities("查询所有高风险未闭环的事件")
        self.assertEqual(entities.get("status"), "处置中")

    def test_extract_time_window_hours(self):
        entities = nlu.extract_entities("检索最近 24 小时的高危日志")
        self.assertEqual(entities.get("time_window_hours"), 24)
        self.assertEqual(entities.get("severity"), "high")

    def test_extract_time_window_days(self):
        entities = nlu.extract_entities("检索最近 7 天的告警日志")
        self.assertEqual(entities.get("time_window_hours"), 168)

    def test_extract_port(self):
        entities = nlu.extract_entities("查询开放端口 8080 的资产")
        self.assertEqual(entities.get("ports"), ["8080"])


class DetectModuleTest(unittest.TestCase):
    """意图识别：一句话该落到哪个查询模块。"""

    def assertModule(self, query, expected):
        module_id, _ = nlu.detect_module(query, nlu.extract_entities(query))
        self.assertEqual(module_id, expected, f"查询「{query}」应命中 {expected}")

    def test_ioc(self):
        self.assertModule("查询 IP 45.83.12.77 的威胁情报", "ioc")

    def test_asset(self):
        self.assertModule("查询主机 oa-web 的资产信息", "asset")

    def test_log(self):
        self.assertModule("检索 host 为 oa-web 且 severity 为 high 的日志", "log")

    def test_vuln(self):
        self.assertModule("查询漏洞 CVE-2021-44228 的详情", "vuln")

    def test_incident(self):
        self.assertModule("查询与 IP 45.83.12.77 相关的安全事件", "incident")

    def test_chain(self):
        self.assertModule("追踪 IP 45.83.12.77 的攻击链", "chain")

    def test_report(self):
        self.assertModule("生成 IP 45.83.12.77 的研判报告", "report")

    def test_module_hint_wins_on_tie(self):
        """用户在某个模块页内查询时，得分相同的模块应让位给当前模块。"""
        query = "45.83.12.77"
        entities = nlu.extract_entities(query)
        module_id, _ = nlu.detect_module(query, entities, hint="incident")
        self.assertEqual(module_id, "incident")

    def test_bare_indicator_falls_back_to_ioc(self):
        module_id, _ = nlu.detect_module("45.83.12.77", nlu.extract_entities("45.83.12.77"))
        self.assertEqual(module_id, "ioc")


class ParseTest(unittest.TestCase):
    """端到端的解析结果结构。"""

    def test_empty_query_is_invalid(self):
        parsed = nlu.parse("   ")
        self.assertFalse(parsed["is_valid"])
        self.assertEqual(parsed["confidence"], 0.0)

    def test_parse_returns_steps_and_explanation(self):
        parsed = nlu.parse("查询 IP 45.83.12.77 的威胁情报")
        self.assertTrue(parsed["is_valid"])
        self.assertEqual(parsed["module"], "ioc")
        self.assertTrue(parsed["steps"])
        self.assertIn("IOC 情报查询", parsed["explanation"])

    def test_missing_entity_is_reported(self):
        """只想查漏洞但没给 CVE 和产品名，应提示缺什么。"""
        parsed = nlu.parse("查询漏洞详情")
        self.assertEqual(parsed["module"], "vuln")
        self.assertFalse(parsed["is_valid"])
        self.assertTrue(parsed["missing"])

    def test_confidence_is_bounded(self):
        parsed = nlu.parse("查询 IP 45.83.12.77 的威胁情报")
        self.assertGreaterEqual(parsed["confidence"], 0.0)
        self.assertLessEqual(parsed["confidence"], 0.99)


class ExtractFiltersTest(unittest.TestCase):
    """过滤条件抽取，重点是「关键字」不要被模块指示词污染。"""

    def test_keyword_from_english_token(self):
        filters = nlu.extract_filters("查询 Log4j 相关的漏洞", nlu.extract_entities("查询 Log4j 相关的漏洞"))
        self.assertEqual(filters.get("keyword"), "Log4j")

    def test_keyword_search_term(self):
        query = "搜索关键字 webshell 相关的日志"
        filters = nlu.extract_filters(query, nlu.extract_entities(query))
        self.assertEqual(filters.get("keyword"), "webshell")

    def test_keyword_from_chinese_owner(self):
        query = "查询办公自动化项目组的所有资产"
        filters = nlu.extract_filters(query, nlu.extract_entities(query))
        self.assertEqual(filters.get("keyword"), "办公自动化项目组")

    def test_no_keyword_when_only_module_words(self):
        """「查询所有高危漏洞」不该把「高危漏洞」当成搜索关键字。"""
        query = "查询所有高危漏洞"
        filters = nlu.extract_filters(query, nlu.extract_entities(query))
        self.assertNotIn("keyword", filters)
        self.assertEqual(filters.get("severity"), "high")


if __name__ == "__main__":
    unittest.main()
