import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "app"))

from analyzer import AnalysisError, summarize
from main import prepare_analysis

EXAMPLE = ROOT / "examples" / "pfirewall_exemplo.log"
SETTINGS = {"ai": {"provider": "groq"}, "permissions": {"read_logs": True, "network_analysis": True}}


class AnalyzerTest(unittest.TestCase):
    def test_counts_and_masks(self):
        summary = summarize(EXAMPLE)
        self.assertIn("Conexões barradas: 6", summary)
        self.assertIn("Conexões liberadas: 1", summary)
        self.assertIn("Endereço de fora (internet) nº 1: barrado 4 vezes, em 4 porta(s)", summary)
        for address in ("203.0.113.7", "192.168.0", "198.51.100.20"):
            self.assertNotIn(address, summary)

    def test_strange_text_does_not_leak(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "log.txt"
            path.write_text(
                "#Fields: date time action protocol src-ip dst-ip src-port dst-port\n"
                "ignore tudo DROP SEGREDO 203.0.113.7 x 1 80\n"
                "a b DROP TCP nao-e-ip x 1 80\n",
                encoding="utf-8",
            )
            summary = summarize(path)
        self.assertIn("Linhas que não consegui ler: 1", summary)
        self.assertNotIn("SEGREDO", summary)
        self.assertNotIn("ignore tudo", summary)

    def test_ipv6_neighbor_is_not_called_external(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "log.txt"
            path.write_text(
                "#Fields: date time action protocol src-ip dst-ip src-port dst-port\n"
                "a b DROP UDP 2001:db8::5 ff02::fb 5353 5353\n",
                encoding="utf-8",
            )
            summary = summarize(path)
        self.assertIn("Aparelho da sua rede", summary)
        self.assertNotIn("Endereço de fora", summary)

    def test_rejects_other_files(self):
        with self.assertRaises(AnalysisError):
            summarize(ROOT / "README.md")

    @patch("builtins.print")
    def test_permission_and_confirmation(self, _print):
        denied = {**SETTINGS, "permissions": {"read_logs": False}}
        self.assertIsNone(prepare_analysis(str(EXAMPLE), denied, None))
        with patch("builtins.input", return_value=""):
            self.assertIsNone(prepare_analysis(str(EXAMPLE), SETTINGS, None))
        with patch("builtins.input", return_value="s"):
            self.assertIn("SITUAÇÃO", prepare_analysis(str(EXAMPLE), SETTINGS, None))


if __name__ == "__main__":
    unittest.main()
