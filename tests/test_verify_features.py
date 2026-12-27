"""scripts/verify-features.php, run by any PHP 8."""

import os
import pathlib
import re
import shutil
import subprocess
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
PHP = shutil.which("php")


@unittest.skipUnless(PHP or os.environ.get("CI"), "needs a php command")
class VerifyFeaturesTests(unittest.TestCase):
    def test_only_modules_the_build_has_are_checked(self):
        # Without its php.ini a distribution's PHP has few modules, like a build whose
        # branch leaves some out.
        modules = subprocess.run([PHP, "-n", "-m"], capture_output=True, text=True, check=True)
        loaded = {line.lower() for line in modules.stdout.splitlines()}
        result = subprocess.run(
            [PHP, "-n", str(ROOT / "scripts/verify-features.php")], capture_output=True, text=True, check=False,
        )
        named = set(re.findall(r"^  - (\w+): ", result.stderr, re.M))
        self.assertLessEqual(named, loaded)
        self.assertEqual(1 if named else 0, result.returncode, result.stderr)
        if not named:
            self.assertRegex(result.stdout, r"passed: [1-9]\d* features")


if __name__ == "__main__":
    unittest.main()
