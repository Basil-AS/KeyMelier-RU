"""Version consistency tests for the Russian fork metadata."""
import re
from pathlib import Path
import unittest

from keymelier_core import app_update, diagnostics, version as ver

ROOT = Path(__file__).resolve().parent.parent


class ForkVersionTests(unittest.TestCase):
    def test_full_version_matches_updater_pattern_and_parses(self):
        self.assertRegex(ver.FULL_VERSION, f"^{app_update.VERSION_PATTERN}$")
        parsed = app_update._parse(ver.FULL_VERSION)
        self.assertIsNotNone(parsed)
        base = app_update._parse(ver.__version__)
        self.assertIsNotNone(base)
        self.assertGreater(parsed, base)

    def test_numeric_version_has_four_integers(self):
        parts = ver.NUMERIC_VERSION.split(".")
        self.assertEqual(len(parts), 4)
        self.assertTrue(all(re.fullmatch(r"\d+", p) for p in parts))
        self.assertEqual(parts[-1], str(ver.RU_REVISION))

    def test_inno_setup_exposes_full_and_numeric_versions(self):
        iss = (ROOT / "packaging" / "keymelier.iss").read_text(encoding="utf-8")
        self.assertIn("AppNumericVersion", iss)
        self.assertIn("VersionInfoProductTextVersion={#AppVersion}", iss)
        self.assertIn("VersionInfoTextVersion={#AppVersion}", iss)
        self.assertIn("VersionInfoVersion={#AppNumericVersion}", iss)
        self.assertIn("VersionInfoProductVersion={#AppNumericVersion}", iss)
        self.assertIn("AppVersion={#AppVersion}", iss)

    def test_diagnostics_reports_full_and_base_versions(self):
        report = diagnostics.build(
            settings={},
            data_status={},
            sync_status={},
            connected=0,
            in_history=0,
            errors=[],
            gui=None,
            keyring=None,
        )
        self.assertEqual(report["app"]["version"], ver.FULL_VERSION)
        self.assertEqual(report["app"]["base_version"], ver.__version__)


if __name__ == "__main__":
    unittest.main()
