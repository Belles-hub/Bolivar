import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "app"))

from memory import MemoryStoreError, forget, load, remember, with_memory
from permissions import PermissionDenied

ON = {"permissions": {"memory": True}}
OFF = {"permissions": {"memory": False}}
CHAT = [{"role": "system", "content": "regras"}, {"role": "user", "content": "oi"}]


class MemoryTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name) / "memoria.json"

    def test_remember_use_and_forget(self):
        remember(ON, "  uso   Windows 11 ", self.path)
        self.assertEqual(load(self.path), ["uso Windows 11"])
        self.assertIn("uso Windows 11", with_memory(CHAT, ON, self.path)[0]["content"])
        self.assertEqual(CHAT[0]["content"], "regras")
        forget(ON, "1", self.path)
        self.assertEqual(with_memory(CHAT, ON, self.path), CHAT)

    def test_permission_off_saves_and_sends_nothing(self):
        remember(ON, "segredo", self.path)
        with self.assertRaises(PermissionDenied):
            remember(OFF, "outra", self.path)
        self.assertEqual(with_memory(CHAT, OFF, self.path), CHAT)

    def test_damaged_file_is_not_overwritten(self):
        self.path.write_text("{estragado", encoding="utf-8")
        with self.assertRaises(MemoryStoreError):
            remember(ON, "nova", self.path)
        self.assertEqual(self.path.read_text(encoding="utf-8"), "{estragado")

    def test_refuses_bad_number(self):
        remember(ON, "uma", self.path)
        for number in ("0", "2", "x", None):
            with self.assertRaises(MemoryStoreError):
                forget(ON, number, self.path)


if __name__ == "__main__":
    unittest.main()
