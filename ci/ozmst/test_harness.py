# SPDX-License-Identifier: MIT
import subprocess
import sys
import tempfile
from pathlib import Path
import unittest
import run as harness


class HarnessFailureTest(unittest.TestCase):
    def test_zero_or_missing_junit_execution_never_passes(self):
        for text in ("", "Build succeeded", "OK (0 tests)", "OK (69 tests)", "OK (74 tests)", "FAILURES!!!\nTests run: 69"):
            with self.assertRaises(ValueError):
                harness.junit_count(text)
        self.assertEqual(76, harness.junit_count("JUnit version 4.13.2\nOK (76 tests)\n"))

    def test_real_failed_child_cannot_hide_behind_success_text(self):
        with tempfile.TemporaryDirectory() as directory:
            output, records = Path(directory), []
            with self.assertRaises(RuntimeError):
                harness.run([sys.executable, "-c", 'print("OK (69 tests)"); raise SystemExit(4)'],
                            output, output, "bad-child", records)
            self.assertEqual(4, records[0]["exit_code"])
            self.assertIn("OK (69 tests)", (output / "bad-child.log").read_text())

    def test_real_zero_exit_without_test_execution_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            text = harness.run([sys.executable, "-c", 'print("Build succeeded")'],
                               output, output, "empty-child", [])
            with self.assertRaises(ValueError):
                harness.junit_count(text)

    def test_named_but_changed_dependency_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            cache = Path(directory)
            (cache / "junit-4.13.2.jar").write_bytes(b"incorrect jar with expected name")
            with self.assertRaisesRegex(ValueError, "checksum mismatch"):
                harness.checked_dependency("junit-4.13.2.jar", cache, cache)


if __name__ == "__main__":
    unittest.main()
