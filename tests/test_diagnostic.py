import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "app"))

from diagnostic import report
from main import run_diagnostic


class DiagnosticTest(unittest.TestCase):
    def test_without_data_never_says_ok(self):
        text = report({})
        self.assertNotIn("[OK]", text)
        self.assertIn("[NÃO SEI]", text)

    def test_reads_antivirus_state(self):
        text = report({"antivirus": [{"name": "Windows Defender", "state": 393472},
                                     {"name": "McAfee", "state": 266240}]})
        self.assertIn("atualizado: McAfee", text)
        self.assertNotIn("Defender", text)
        text = report({"antivirus": [{"name": "Windows Defender", "state": 393472}]})
        self.assertIn("Nenhum antivírus aparece ligado", text)

    @patch("builtins.print")
    def test_permission_blocks_execution(self, _print):
        with patch("main.collect") as collect:
            run_diagnostic({"permissions": {"system_diagnostics": False}}, None)
        collect.assert_not_called()


if __name__ == "__main__":
    unittest.main()
