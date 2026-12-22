"""页面与接口的集成测试（Flask 测试客户端）。"""

from __future__ import annotations

import unittest

from app import create_app


class ApiTest(unittest.TestCase):
    def setUp(self):
        app = create_app({"TESTING": True})
        self.client = app.test_client()

    # ------------------------------ 健康检查 ------------------------------
    def test_health(self):
        response = self.client.get("/api/health")
        self.assertEqual(response.status_code, 200)
        payload = response.get_json()
        self.assertTrue(payload["ok"])
        self.assertGreater(payload["data"]["ioc"], 0)
        self.assertIn("ai_engine", payload)

    def test_modules_list(self):
        response = self.client.get("/api/modules")
        self.assertEqual(response.status_code, 200)
        modules = response.get_json()["modules"]
        self.assertEqual(len(modules), 7)
        for module in modules:
            for key in ("id", "name", "template", "examples"):
                self.assertIn(key, module)
            # 每个模块页的查询框都预填了一条模板，用户改内容即可
            self.assertTrue(module["template"])

    # ------------------------------ AI 智能查询 ------------------------------
    def test_ai_query_auto_detects_module(self):
        response = self.client.post("/api/ai/query", json={"query": "查询 IP 45.83.12.77 的威胁情报"})
        self.assertEqual(response.status_code, 200)
        payload = response.get_json()
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["module"], "ioc")
        self.assertEqual(payload["count"], 1)
        self.assertTrue(payload["ai"]["steps"])

    def test_ai_query_empty_body_rejected(self):
        response = self.client.post("/api/ai/query", json={"query": "   "})
        self.assertEqual(response.status_code, 400)
        self.assertFalse(response.get_json()["ok"])

    def test_ai_query_without_body(self):
        response = self.client.post("/api/ai/query")
        self.assertEqual(response.status_code, 400)

    def test_ai_query_unparsable_returns_ok_false(self):
        response = self.client.post("/api/ai/query", json={"query": "查询漏洞详情"})
        self.assertEqual(response.status_code, 200)
        payload = response.get_json()
        self.assertFalse(payload["ok"])
        self.assertTrue(payload["missing"])

    def test_ai_query_long_text_is_truncated(self):
        response = self.client.post("/api/ai/query", json={"query": "查询 IP 45.83.12.77 的威胁情报 " + "x" * 2000})
        self.assertEqual(response.status_code, 200)
        self.assertLessEqual(len(response.get_json()["query"]), 500)

    # ------------------------------ 模块内查询 ------------------------------
    def test_module_query_respects_module(self):
        response = self.client.post("/api/module/asset/query", json={"query": "查询主机 oa-web 的资产信息"})
        self.assertEqual(response.status_code, 200)
        payload = response.get_json()
        self.assertEqual(payload["module"], "asset")
        self.assertEqual(payload["rows"][0]["hostname"], "oa-web")

    def test_module_query_unknown_module_404(self):
        response = self.client.post("/api/module/not-exist/query", json={"query": "查询 IP 45.83.12.77"})
        self.assertEqual(response.status_code, 404)
        self.assertFalse(response.get_json()["ok"])

    def test_every_module_template_is_executable(self):
        """每个模块页预填的模板都必须能真正查出结果 —— 否则用户点进去就是空页面。"""
        modules = self.client.get("/api/modules").get_json()["modules"]
        for module in modules:
            with self.subTest(module=module["id"]):
                response = self.client.post(
                    f"/api/module/{module['id']}/query",
                    json={"query": module["template"]},
                )
                payload = response.get_json()
                self.assertTrue(payload["ok"], f"{module['id']} 模板不可执行：{payload.get('summary')}")
                self.assertEqual(payload["module"], module["id"])
                self.assertGreater(payload["count"], 0, f"{module['id']} 模板查不到结果")

    # ------------------------------ 未知接口 ------------------------------
    def test_unknown_api_returns_json_404(self):
        response = self.client.get("/api/not-exist")
        self.assertEqual(response.status_code, 404)
        self.assertFalse(response.get_json()["ok"])


class PageTest(unittest.TestCase):
    def setUp(self):
        app = create_app({"TESTING": True})
        self.client = app.test_client()

    def test_index_lists_all_modules(self):
        response = self.client.get("/")
        self.assertEqual(response.status_code, 200)
        body = response.get_data(as_text=True)
        self.assertIn("AI 智能查询", body)
        for module_path in ("/module/ioc", "/module/asset", "/module/log", "/module/vuln",
                            "/module/incident", "/module/chain", "/module/report"):
            self.assertIn(module_path, body)

    def test_every_module_page_renders_and_prefills_template(self):
        modules = self.client.get("/api/modules").get_json()["modules"]
        for module in modules:
            with self.subTest(module=module["id"]):
                response = self.client.get(f"/module/{module['id']}")
                self.assertEqual(response.status_code, 200)
                body = response.get_data(as_text=True)
                self.assertIn(module["name"], body)
                # 查询框里已经预填好查询模板，用户改内容即可
                self.assertIn(module["template"], body)
                self.assertIn(f"/api/module/{module['id']}/query", body)

    def test_ai_query_page(self):
        response = self.client.get("/ai-query")
        self.assertEqual(response.status_code, 200)
        body = response.get_data(as_text=True)
        self.assertIn("AI 智能查询", body)
        self.assertIn("/api/ai/query", body)

    def test_unknown_module_page_404_html(self):
        response = self.client.get("/module/not-exist")
        self.assertEqual(response.status_code, 404)
        self.assertIn("页面不存在", response.get_data(as_text=True))

    def test_static_assets_served(self):
        for path in ("/static/css/style.css", "/static/js/app.js"):
            with self.subTest(path=path):
                response = self.client.get(path)
                self.assertEqual(response.status_code, 200)
                response.close()


if __name__ == "__main__":
    unittest.main()
