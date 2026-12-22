"""Tests for Russian localization, WebView2 document size budget, and Windows storage helper."""

import base64
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from keymelier_core import windows_webview as app
from keymelier_core.page import build_html

ROOT = Path(__file__).resolve().parent.parent
WEBVIEW2_DATA_URL_LIMIT = 2 * 1024 * 1024


class RussianLocaleAndWindowsTests(unittest.TestCase):
    def test_native_ui_includes_complete_russian_translations(self):
        native = json.loads((ROOT / "data" / "native-ui.json").read_text(encoding="utf-8"))
        self.assertIn("ru", native)
        self.assertEqual(len(native), 12)
        self.assertEqual(set(native["ru"]), set(native["en"]))
        for key, value in native["ru"].items():
            self.assertIsInstance(value, str)
            self.assertTrue(value.strip(), f"Empty native-ui.json string for ru:{key}")

    def test_inlined_page_stays_under_webview2_data_url_limit(self):
        html = build_html()
        data_url_bytes = (
            len("data:text/html;charset=utf-8;base64,")
            + len(base64.b64encode(html.encode("utf-8")))
        )
        self.assertLess(
            data_url_bytes,
            WEBVIEW2_DATA_URL_LIMIT,
            f"build_html() data URL ({data_url_bytes} bytes) exceeds WebView2 2 MiB limit",
        )

    def test_i18n_js_complete_for_all_12_languages_including_russian(self):
        node = shutil.which("node")
        if not node:
            self.skipTest("node is not installed")
        script = r"""
const fs = require('node:fs');
const vm = require('node:vm');
const ctx = {
  navigator: { languages: ['ru-RU', 'en-US'] },
  document: { documentElement: {}, querySelectorAll: () => [] },
};
vm.createContext(ctx);
vm.runInContext(fs.readFileSync('static/i18n.js', 'utf8'), ctx);
const STRINGS = vm.runInContext('STRINGS', ctx);
const LANGUAGES = vm.runInContext('LANGUAGES', ctx);
const SYSTEM_LANG = vm.runInContext('SYSTEM_LANG', ctx);
const enKeys = Object.keys(STRINGS.en);
const langs = Object.keys(LANGUAGES);
if (langs.length !== 12) throw new Error('Expected 12 languages, got ' + langs.length);
if (LANGUAGES.ru !== 'Русский') throw new Error('Missing LANGUAGES.ru');
if (SYSTEM_LANG !== 'ru') throw new Error('Expected SYSTEM_LANG=ru, got ' + SYSTEM_LANG);
for (const lang of langs) {
  const dict = STRINGS[lang];
  if (!dict) throw new Error('Missing STRINGS.' + lang);
  for (const key of enKeys) {
    if (typeof dict[key] !== 'string' || !dict[key].length) {
      throw new Error(`Missing or empty ${lang}:${key}`);
    }
    const enVars = [...STRINGS.en[key].matchAll(/\{(\w+)\}/g)].map(m => m[1]).sort().join(',');
    const curVars = [...dict[key].matchAll(/\{(\w+)\}/g)].map(m => m[1]).sort().join(',');
    if (enVars !== curVars) {
      throw new Error(`Placeholder mismatch in ${lang}:${key}: ${enVars} vs ${curVars}`);
    }
  }
}
"""
        proc = subprocess.run([node, "-e", script], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

    def test_windows_webview_storage_uses_ephemeral_session_subdir(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp) / "WebView2"
            with patch.object(app.sys, "platform", "linux"), patch.dict(
                os.environ, {"WEBVIEW2_USER_DATA_FOLDER": str(base)}, clear=False
            ):
                self.assertEqual(app.prepare_profile(), (None, None))

            with patch.object(app.sys, "platform", "win32"), patch.dict(
                os.environ, {"WEBVIEW2_USER_DATA_FOLDER": ""}, clear=False
            ), patch("keymelier_core.windows_webview._identities", return_value=("same", "same")):
                self.assertEqual(app.prepare_profile(), (None, None))

            with patch.object(app.sys, "platform", "win32"), patch.dict(
                os.environ, {"WEBVIEW2_USER_DATA_FOLDER": str(base)}, clear=False
            ):
                session_dir, cleanup = app.prepare_profile()
                self.assertIsNotNone(session_dir)
                self.assertIsNotNone(cleanup)
                session_path = Path(session_dir)
                self.assertTrue(session_path.is_dir())
                self.assertEqual(session_path.parent, base)
                self.assertTrue(session_path.name.startswith("session-"))
                self.assertEqual(os.environ["WEBVIEW2_USER_DATA_FOLDER"], session_dir)
                cleanup()
                self.assertEqual(os.environ["WEBVIEW2_USER_DATA_FOLDER"], str(base))
                self.assertFalse(session_path.exists())
                self.assertTrue(base.is_dir(), "Parent directory and its ACLs must be preserved")


if __name__ == "__main__":
    unittest.main()
