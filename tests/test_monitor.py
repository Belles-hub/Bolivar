import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "app"))

from monitor import check_news

HEADER = "#Fields: date time action protocol src-ip dst-ip src-port dst-port"


class MonitorTest(unittest.TestCase):
    def test_reports_only_what_is_new(self):
        with tempfile.TemporaryDirectory() as folder:
            log, state = Path(folder) / "log.txt", Path(folder) / "referencia.json"
            old = "a b DROP UDP 192.168.0.5 224.0.0.251 5353 5353"
            log.write_text(f"{HEADER}\n{old}\n", encoding="utf-8")
            self.assertIn("Primeira vez", check_news(log, state))
            self.assertIn("Nada novo", check_news(log, state))

            log.write_text(f"{HEADER}\n{old}\na b DROP TCP 203.0.113.7 192.168.0.9 1 3389\n",
                           encoding="utf-8")
            text = check_news(log, state)
        self.assertIn("porta 3389", text)
        self.assertIn("Endereço de fora (internet)': 1", text)
        self.assertNotIn("porta 5353", text)
        self.assertNotIn("203.0.113.7", text)


if __name__ == "__main__":
    unittest.main()
