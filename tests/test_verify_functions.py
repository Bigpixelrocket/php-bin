"""scripts/verify-functions.php against small php-src trees, run by any PHP 8."""

import os
import pathlib
import shutil
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
PHP = shutil.which("php")
HAS_TOKENIZER = not PHP or "tokenizer" in subprocess.run(
    [PHP, "-n", "-m"], capture_output=True, text=True, check=False,
).stdout.split()


@unittest.skipUnless(PHP or os.environ.get("CI"), "needs a php command")
class VerifyFunctionsTests(unittest.TestCase):
    def setUp(self):
        self.source = pathlib.Path(tempfile.mkdtemp(prefix="php-bin-functions."))
        self.addCleanup(shutil.rmtree, self.source)
        # Enough declarations to pass the check that the stubs were really read.
        self.stub("standard", "\n".join(["function strlen(string $string): int {}"] * 1500))

    def stub(self, module, body, name="module"):
        folder = self.source / "ext" / module
        folder.mkdir(parents=True, exist_ok=True)
        (folder / f"{name}.stub.php").write_text(f"<?php\n\n{body}\n")

    def verify(self, *left_out):
        # No -n here: some Linux distributions load the tokenizer from their php.ini folder.
        return subprocess.run(
            [PHP, str(ROOT / "scripts/verify-functions.php"), str(self.source), *left_out],
            capture_output=True, text=True, check=False,
        )

    def test_a_build_with_every_declared_function_passes(self):
        self.stub("spl", """
            #if ZEND_DEBUG
            function config_get_hash(): array {}
            #endif
            function sapi_windows_cp_get(string $kind = ""): int {}
            class ArrayObject { public const int FUNCTION = 1; public function count(): int {} }
        """)
        result = self.verify()
        self.assertEqual((0, ""), (result.returncode, result.stderr))
        self.assertIn("Function check passed", result.stdout)

    def test_a_conditional_function_the_build_lacks_fails_by_name(self):
        self.stub("spl", """
            #ifdef HAVE_OPTIONAL_LIBRARY
            function &spl_optional(): array {}
            #endif
            class ArrayObject { public function optionalMethod(): void {} }
        """)
        result = self.verify()
        self.assertEqual(1, result.returncode)
        self.assertIn("- spl: spl_optional()\n", result.stderr)
        self.assertIn("- spl: ArrayObject::optionalMethod()\n", result.stderr)
        self.assertNotIn("strlen", result.stderr)

    def test_namespaced_functions_are_looked_up_with_their_namespace(self):
        self.stub("spl", "namespace {\nfunction strlen(string $s): int {}\n}\nnamespace Optional {\nfunction strlen(string $s): int {}\n}")
        result = self.verify()
        self.assertIn("- spl: Optional\\strlen()\n", result.stderr)
        self.assertEqual(1, result.stderr.count("- spl:"))

    def test_a_module_the_build_does_not_have_is_not_checked(self):
        self.stub("no_such_module", "function no_such_function(): void {}")
        self.assertEqual(0, self.verify().returncode)

    def test_functions_of_a_left_out_extension_that_is_no_module_are_not_required(self):
        self.stub("spl", "function mb_split(string $pattern): array {}\nfunction spl_optional(): void {}")
        result = self.verify("imap", "mbregex")
        self.assertIn("spl_optional()", result.stderr)
        self.assertNotIn("mb_split", result.stderr)

    @unittest.skipIf(HAS_TOKENIZER, "needs a php whose tokenizer comes from php.ini")
    def test_a_build_without_a_tokenizer_is_not_checked(self):
        self.stub("spl", "function spl_optional(): void {}")
        result = subprocess.run(
            [PHP, "-n", str(ROOT / "scripts/verify-functions.php"), str(self.source)],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertIn("Function check skipped", result.stdout)

    def test_stubs_that_are_no_longer_found_fail_instead_of_passing(self):
        self.stub("standard", "function strlen(string $string): int {}")
        result = self.verify()
        self.assertEqual(1, result.returncode)
        self.assertIn("no longer reads them", result.stderr)


if __name__ == "__main__":
    unittest.main()
