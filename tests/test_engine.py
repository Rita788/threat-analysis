"""查询执行引擎单元测试：每个查询模块都要能返回可预期的结果。"""

from __future__ import annotations

import unittest

from app.services import engine


class IocQueryTest(unittest.TestCase):
    def test_lookup_known_ip(self):
        result = engine.run_query("查询 IP 45.83.12.77 的威胁情报")
        self.assertTrue(result["ok"])
        self.assertEqual(result["module"], "ioc")
        self.assertEqual(result["count"], 1)
        self.assertEqual(result["rows"][0]["verdict"], "恶意")

    def test_lookup_domain(self):
        result = engine.run_query("查询域名 evil-update.xyz 的信誉")
        self.assertEqual(result["module"], "ioc")
        self.assertEqual(result["count"], 1)
        self.assertEqual(result["rows"][0]["value"], "evil-update.xyz")

    def test_lookup_hash(self):
        result = engine.run_query("查询文件哈希 5f4dcc3b5aa765d61d8327deb882cf99 的威胁情报")
        self.assertEqual(result["count"], 1)
        self.assertEqual(result["rows"][0]["type"], "md5")

    def test_lookup_url_falls_back_to_domain(self):
        """URL 没直接收录时，应退回用它的域名匹配。"""
        result = engine.run_query("查询 URL https://oa-qihoo-cdn.top/xxx 的情报")
        self.assertEqual(result["count"], 1)
        self.assertEqual(result["rows"][0]["value"], "oa-qihoo-cdn.top")

    def test_unknown_indicator_reported(self):
        result = engine.run_query("查询 IP 8.8.8.8 的威胁情报")
        self.assertTrue(result["ok"])
        self.assertEqual(result["count"], 0)
        self.assertIn("8.8.8.8", result["not_found"])

    def test_multiple_indicators_in_one_query(self):
        result = engine.run_query("查询 45.83.12.77 和 103.94.185.12 的威胁情报")
        self.assertEqual(result["count"], 2)


class AssetQueryTest(unittest.TestCase):
    def test_lookup_by_hostname(self):
        result = engine.run_query("查询主机 oa-web 的资产信息")
        self.assertTrue(result["ok"])
        self.assertEqual(result["module"], "asset")
        self.assertEqual(result["rows"][0]["hostname"], "oa-web")

    def test_lookup_by_ip(self):
        result = engine.run_query("查询 IP 10.20.30.41 的资产归属")
        self.assertEqual(result["module"], "asset")
        self.assertEqual(result["rows"][0]["hostname"], "oa-web")

    def test_lookup_by_business_keyword(self):
        result = engine.run_query("查询办公自动化项目组的所有资产")
        self.assertEqual(result["module"], "asset")
        self.assertEqual(result["count"], 2)

    def test_lookup_by_port(self):
        result = engine.run_query("查询开放端口 3389 的资产")
        hostnames = {row["hostname"] for row in result["rows"]}
        self.assertIn("file-srv", hostnames)

class LogQueryTest(unittest.TestCase):
    def test_host_and_severity(self):
        result = engine.run_query("检索 host 为 oa-web 且 severity 为 high 的日志")
        self.assertTrue(result["ok"])
        self.assertEqual(result["module"], "log")
        self.assertGreater(result["count"], 0)
        self.assertTrue(all(row["host"] == "oa-web" for row in result["rows"]))
        self.assertTrue(all(row["severity"] == "高" for row in result["rows"]))

    def test_by_source_ip(self):
        result = engine.run_query("检索源 IP 为 45.83.12.77 的日志")
        self.assertGreater(result["count"], 0)
        self.assertTrue(any("45.83.12.77" in row["dst_ip"] for row in result["rows"]))

    def test_time_window_uses_dataset_reference_time(self):
        """「最近 24 小时」以数据集最新日志时间为基准，结果应稳定可复现。"""
        result = engine.run_query("检索最近 24 小时的高危日志")
        self.assertGreater(result["count"], 0)
        self.assertTrue(all(row["severity"] == "高" for row in result["rows"]))
        # 结果按时间倒序
        timestamps = [row["ts"] for row in result["rows"]]
        self.assertEqual(timestamps, sorted(timestamps, reverse=True))

    def test_keyword_search(self):
        result = engine.run_query("搜索关键字 webshell 相关的日志")
        self.assertGreater(result["count"], 0)
        for row in result["rows"]:
            combined = f"{row['event']} {row['detail']}".lower()
            self.assertIn("webshell", combined)

    def test_free_text_without_entities(self):
        """没有实体也应能返回全部高危日志。"""
        result = engine.run_query("检索高危日志")
        self.assertTrue(result["ok"])
        self.assertGreater(result["count"], 0)


class VulnQueryTest(unittest.TestCase):
    def test_lookup_by_cve(self):
        result = engine.run_query("查询漏洞 CVE-2021-44228 的详情")
        self.assertTrue(result["ok"])
        self.assertEqual(result["module"], "vuln")
        self.assertEqual(result["count"], 1)
        self.assertEqual(result["rows"][0]["cve"], "CVE-2021-44228")

    def test_lookup_by_product_keyword(self):
        result = engine.run_query("查询 Log4j 相关的漏洞")
        self.assertEqual(result["module"], "vuln")
        self.assertGreater(result["count"], 0)

    def test_filter_by_severity(self):
        result = engine.run_query("查询所有高危漏洞")
        self.assertTrue(result["ok"])
        self.assertEqual(result["module"], "vuln")
        self.assertGreater(result["count"], 0)
        self.assertTrue(all(row["severity"] == "高" for row in result["rows"]))


class IncidentQueryTest(unittest.TestCase):
    def test_lookup_by_related_ioc(self):
        result = engine.run_query("查询与 IP 45.83.12.77 相关的安全事件")
        self.assertTrue(result["ok"])
        self.assertEqual(result["module"], "incident")
        self.assertEqual(result["count"], 1)
        self.assertEqual(result["rows"][0]["id"], "INC-2026-0012")

    def test_lookup_by_incident_id(self):
        result = engine.run_query("查询事件 INC-2026-0012 的详情")
        self.assertEqual(result["count"], 1)

    def test_filter_open_high_risk(self):
        result = engine.run_query("查询所有高风险未闭环的事件")
        self.assertEqual(result["module"], "incident")
        self.assertGreater(result["count"], 0)
        for row in result["rows"]:
            self.assertEqual(row["severity"], "高")
            self.assertEqual(row["status"], "处置中")


class ChainQueryTest(unittest.TestCase):
    def test_chain_from_ip(self):
        result = engine.run_query("追踪 IP 45.83.12.77 的攻击链")
        self.assertTrue(result["ok"])
        self.assertEqual(result["module"], "chain")
        self.assertGreater(result["count"], 0)
        # 链路节点按时间正序，便于回放
        timestamps = [row["ts"] for row in result["rows"]]
        self.assertEqual(timestamps, sorted(timestamps))
        # 应带出关联事件
        self.assertTrue(result["extra"]["related_incidents"])

    def test_chain_from_domain(self):
        result = engine.run_query("溯源域名 evil-update.xyz 的攻击链路")
        self.assertEqual(result["module"], "chain")
        self.assertGreater(result["count"], 0)

    def test_chain_from_hostname(self):
        result = engine.run_query("分析主机 oa-web 的横向移动")
        self.assertEqual(result["module"], "chain")
        self.assertGreater(result["count"], 0)

    def test_stage_is_classified(self):
        result = engine.run_query("追踪 IP 45.83.12.77 的攻击链")
        stages = {row["stage"] for row in result["rows"]}
        self.assertTrue(any("命令与控制" in stage for stage in stages))


class ReportQueryTest(unittest.TestCase):
    def test_report_contains_sections(self):
        result = engine.run_query("生成 IP 45.83.12.77 的研判报告")
        self.assertTrue(result["ok"])
        self.assertEqual(result["module"], "report")
        text = result["text"]
        for section in ("情报判定", "关联事件", "日志证据", "结论与建议"):
            self.assertIn(section, text)
        self.assertIn("45.83.12.77", text)

    def test_report_for_unknown_indicator(self):
        result = engine.run_query("生成 IP 8.8.8.8 的研判报告")
        self.assertIn("未收录", result["text"])


class InvalidQueryTest(unittest.TestCase):
    def test_missing_entity_blocks_execution(self):
        result = engine.run_query("查询漏洞详情")
        self.assertFalse(result["ok"])
        self.assertEqual(result["rows"], [])
        self.assertTrue(result["missing"])

    def test_empty_query(self):
        result = engine.run_query("")
        self.assertFalse(result["ok"])
        self.assertEqual(result["count"], 0)


class ModuleHintTest(unittest.TestCase):
    def test_hint_keeps_user_in_chosen_module(self):
        """在资产模块页里只填了一个 IP，应落在资产模块而不是情报模块。"""
        result = engine.run_query("10.20.30.41", module_hint="asset")
        self.assertTrue(result["ok"])
        self.assertEqual(result["module"], "asset")
        self.assertEqual(result["rows"][0]["hostname"], "oa-web")


if __name__ == "__main__":
    unittest.main()
