import subprocess
import sys
import unittest
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parents[2]


class LauncherTests(unittest.TestCase):
    def test_root_launcher_starts_and_exits_cleanly(self):
        result = subprocess.run(
            [sys.executable, str(REPO_ROOT / "run.py")],
            input="0\n",
            text=True,
            capture_output=True,
            cwd=REPO_ROOT,
            timeout=10,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Lightwave v1.9.3", result.stdout)
        self.assertIn("До свидания!", result.stdout)


if __name__ == "__main__":
    unittest.main()
