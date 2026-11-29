import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "app"))

from permissions import PermissionDenied, require


class PermissionsTest(unittest.TestCase):
    def test_only_true_allows_and_refusal_is_recorded(self):
        require({"permissions": {"read_logs": True}}, "read_logs")
        for settings in ({}, {"permissions": {"read_logs": "true"}}):
            with self.assertLogs("bolivar") as logs, self.assertRaises(PermissionDenied):
                require(settings, "read_logs")
            self.assertIn("AUDITORIA recusado", logs.output[0])


if __name__ == "__main__":
    unittest.main()
