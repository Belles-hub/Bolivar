import json
import sys
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest.mock import Mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "app"))

from web import Assistant, create_server

SETTINGS = {
    "bot": {"name": "Teste"},
    "ai": {"provider": "falso"},
    "permissions": {"read_logs": True, "network_analysis": True},
}


class WebTest(unittest.TestCase):
    def setUp(self):
        self.ask = Mock(return_value="resposta")
        self.server = create_server(Assistant(SETTINGS, self.ask, Mock()), "segredo")
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.base = f"http://127.0.0.1:{self.server.server_port}"

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()

    def post(self, path, data, token="segredo", **headers):
        request = urllib.request.Request(
            self.base + path, data=json.dumps(data).encode(),
            headers={"X-Token": token, **headers},
        )
        try:
            with urllib.request.urlopen(request, timeout=5) as response:
                return response.status, json.load(response)
        except urllib.error.HTTPError as error:
            return error.code, json.load(error)

    def test_refuses_without_token_or_with_foreign_host(self):
        self.assertEqual(self.post("/api/conversa", {"text": "oi"}, token="errado")[0], 403)
        self.assertEqual(self.post("/api/conversa", {"text": "oi"}, Host="outro.example")[0], 403)
        self.ask.assert_not_called()

    def test_sends_only_after_confirmation_what_was_shown(self):
        status, preview = self.post("/api/resumo", {"source": "exemplo"})
        self.assertEqual(status, 200)
        self.ask.assert_not_called()
        self.assertEqual(self.post("/api/enviar", {"id": "outro"})[0], 400)
        self.assertEqual(self.post("/api/enviar", {"id": preview["id"]})[1], {"answer": "resposta"})
        self.assertIn(preview["summary"], self.ask.call_args[0][0][-1]["content"])

    def test_rejects_paths_and_missing_permission(self):
        self.assertEqual(self.post("/api/resumo", {"source": "..\\.env"})[0], 400)
        status, result = self.post("/api/diagnostico", {})
        self.assertEqual(status, 400)
        self.assertIn("system_diagnostics", result["error"])


if __name__ == "__main__":
    unittest.main()
