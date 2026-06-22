import tempfile
import unittest
import zipfile
from pathlib import Path

from scanners.apk_scanner import scan_apk


class ApkScannerTestCase(unittest.TestCase):
    def test_detects_cleartext_url(self):
        with tempfile.TemporaryDirectory() as folder:
            apk = Path(folder) / "training.apk"
            with zipfile.ZipFile(apk, "w") as archive:
                archive.writestr("AndroidManifest.xml", b"binary-placeholder")
                archive.writestr(
                    "classes.dex",
                    b"http://schemas.android.com/apk/res/android http://example.test/api",
                )

            findings, metadata = scan_apk(apk)
            rule_ids = {finding["rule_id"] for finding in findings}
            self.assertIn("APK-NET-001", rule_ids)
            network_finding = next(item for item in findings if item["rule_id"] == "APK-NET-001")
            self.assertNotIn(
                "http://schemas.android.com/apk/res/android", network_finding["evidence"]["examples"]
            )
            self.assertEqual(metadata["dex_files"], 1)
            self.assertEqual(len(metadata["sha256"]), 64)


if __name__ == "__main__":
    unittest.main()
