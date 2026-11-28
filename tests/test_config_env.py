"""Tests for the stdlib .env loader (config.load_dotenv)."""
import os
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "src"))

from inbox_agent.config import load_dotenv  # noqa: E402

KEY = "INBOX_AGENT_TEST_DOTENV_KEY"


class TestDotenv(unittest.TestCase):
    def tearDown(self):
        os.environ.pop(KEY, None)

    def _write_env(self, tmp, text):
        path = Path(tmp) / ".env"
        path.write_text(text, encoding="utf-8")
        return path

    def test_loads_values_ignoring_comments_and_blanks(self):
        os.environ.pop(KEY, None)
        with tempfile.TemporaryDirectory() as tmp:
            path = self._write_env(
                tmp, f"# a comment\n\n{KEY}=from-file\nOTHER=ignored-by-test\n")
            load_dotenv(path)
        self.assertEqual(os.environ.get(KEY), "from-file")

    def test_existing_environment_wins(self):
        os.environ[KEY] = "from-env"
        with tempfile.TemporaryDirectory() as tmp:
            path = self._write_env(tmp, f"{KEY}=from-file\n")
            load_dotenv(path)
        self.assertEqual(os.environ[KEY], "from-env")

    def test_missing_file_is_a_no_op(self):
        os.environ.pop(KEY, None)
        load_dotenv(Path(tempfile.gettempdir()) / "definitely-missing-.env")
        self.assertNotIn(KEY, os.environ)


if __name__ == "__main__":
    unittest.main()
