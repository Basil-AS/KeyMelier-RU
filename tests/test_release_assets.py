"""Tests for versioned release asset aliases and Russian release notes generation."""
import os
from pathlib import Path
import stat
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import release_assets  # noqa: E402
from keymelier_core import release_names  # noqa: E402
from keymelier_core.version import FULL_VERSION  # noqa: E402


class ReleaseAssetsTests(unittest.TestCase):
    def test_alias_copies_bytes_preserves_legacy_and_exec_bit(self):
        tag = f"v{FULL_VERSION}"
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            win = folder / "KeyMelier-Windows-Setup.exe"
            win.write_bytes(b"win-installer-bytes")
            appimg = folder / "KeyMelier-Linux-x86_64.AppImage"
            appimg.write_bytes(b"elf-appimage-bytes")
            appimg.chmod(0o755)

            created = release_assets.alias_assets(folder, tag)
            self.assertEqual(len(created), 2)

            v_win = folder / release_names.versioned(win.name, FULL_VERSION)
            v_app = folder / release_names.versioned(appimg.name, FULL_VERSION)
            self.assertTrue(win.is_file() and v_win.is_file())
            self.assertEqual(win.read_bytes(), v_win.read_bytes())
            self.assertTrue(appimg.is_file() and v_app.is_file())
            self.assertEqual(appimg.read_bytes(), v_app.read_bytes())
            if os.name != "nt":
                self.assertTrue(bool(stat.S_IMODE(v_app.stat().st_mode) & 0o111))

    def test_alias_rejects_mismatched_tag(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ValueError):
                release_assets.alias_assets(Path(tmp), "v0.0.0-ru.99")
            rc = release_assets.main(["alias", tmp, "--tag", "v0.0.0-ru.99"])
            self.assertEqual(rc, 1)

    def test_notes_include_table_links_changelog_and_skip_missing_files(self):
        tag = f"v{FULL_VERSION}"
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            win = folder / release_names.versioned("KeyMelier-Windows-Setup.exe", FULL_VERSION)
            win.write_bytes(b"0" * (2 * 1024 * 1024))
            changelog = folder / "CHANGELOG.md"
            changelog.write_text(
                f"# Changelog\n\n**Русская редакция {FULL_VERSION} — 2026-12-25**\n\n- Тестовый пункт.\n\n**Русская редакция 1.8.9-ru.5 — 2026-12-22**\n\n- Старый пункт.\n",
                encoding="utf-8",
            )
            notes = release_assets.render_notes(folder, tag, "a" * 40, changelog_path=changelog)
            self.assertIn(f"## KeyMelier-RU {tag}", notes)
            self.assertIn("- Тестовый пункт.", notes)
            self.assertNotIn("- Старый пункт.", notes)
            self.assertIn(f"https://github.com/Basil-AS/KeyMelier-RU/releases/download/{tag}/{win.name}", notes)
            self.assertIn("2.00 МБ", notes)
            self.assertNotIn("KeyMelier-RU-" + FULL_VERSION + "-macOS-arm64.dmg", notes)
            self.assertIn("SHA256SUMS.txt.sig", notes)
            self.assertIn("`aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa`", notes)


if __name__ == "__main__":
    unittest.main()
