"""Profile decisions can be tested without devices or Windows account access."""
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from keymelier_core import windows_webview as w


class ProfileTests(unittest.TestCase):
    def setUp(self):
        self.env = patch.dict(os.environ, {w.PROFILE_ENV: "", w.STRICT_ENV: ""})
        self.env.start()
        self.addCleanup(self.env.stop)
        self.platform = patch.object(w.sys, "platform", "win32")
        self.platform.start()
        self.addCleanup(self.platform.stop)
        self.argv = patch.object(w.sys, "argv", ["app.py"])
        self.argv.start()
        self.addCleanup(self.argv.stop)

    def test_same_user_never_changes_profile(self):
        with patch.object(w, "_identities", return_value=("same", "same")), patch.object(w, "_confirm") as confirm:
            self.assertEqual(w.prepare_profile(), (None, None))
            confirm.assert_not_called()

    def test_unknown_session_never_shares(self):
        with patch.object(w, "_identities", side_effect=OSError), \
             patch.object(w, "_is_elevated", return_value=False), \
             patch.object(w, "_compat_profile") as create:
            self.assertEqual(w.prepare_profile(), (None, None))
            create.assert_not_called()

    def test_cross_user_auto_isolates_profile_without_blocking_prompt(self):
        with tempfile.TemporaryDirectory() as folder:
            profile = Path(folder) / "session-test"
            profile.mkdir()
            with patch.object(w, "_identities", return_value=("S-1-5-21-1-2-3-500", "S-1-5-21-1-2-3-1001")), \
                 patch.object(w, "_confirm") as confirm, \
                 patch.object(w, "_compat_profile", return_value=(profile, lambda: profile.rmdir())):
                path, cleanup = w.prepare_profile()
                self.assertEqual(Path(path), profile)
                self.assertEqual(os.environ[w.PROFILE_ENV], path)
                confirm.assert_not_called()
                cleanup()
                self.assertFalse(profile.exists())
                self.assertEqual(os.environ[w.PROFILE_ENV], "")

    def test_strict_mode_requires_confirmation_and_raises_on_decline(self):
        os.environ[w.STRICT_ENV] = "1"
        with patch.object(w, "_identities", return_value=("admin", "desktop")), \
             patch.object(w, "_confirm", return_value=False), \
             patch.object(w, "_compat_profile") as create:
            with self.assertRaises(w.ProfileCancelled):
                w.prepare_profile()
            create.assert_not_called()

    def test_elevated_fallback_uses_interactive_sid_when_desktop_sid_unavailable(self):
        fake_k32 = type("K32", (), {"GetCurrentProcess": staticmethod(lambda: 1)})()
        fake_api = type("API", (), {"kernel32": fake_k32})()
        with patch.object(w, "_api", return_value=fake_api), \
             patch.object(w, "_enable_debug_privilege"), \
             patch.object(w, "_process_sid", return_value="S-1-5-21-1-2-3-500"), \
             patch.object(w, "_desktop_sid", return_value=None), \
             patch.object(w, "_is_elevated", return_value=True):
            self.assertEqual(w._identities(), ("S-1-5-21-1-2-3-500", w._INTERACTIVE_SID))

    def test_elevated_unknown_desktop_creates_compat_profile(self):
        with tempfile.TemporaryDirectory() as folder:
            profile = Path(folder) / "session-desktop"
            profile.mkdir()
            with patch.object(w, "_is_elevated", return_value=True), \
                 patch.object(w, "_identities", return_value=("S-1-5-21-1-2-3-500", None)), \
                 patch.object(w, "_compat_profile", return_value=(profile, lambda: None)) as compat:
                path, cleanup = w.prepare_profile()
                self.assertEqual(Path(path), profile)
                compat.assert_called_once_with("S-1-5-21-1-2-3-500", w._INTERACTIVE_SID)
                cleanup()

    def test_elevated_unknown_process_creates_compat_profile_and_clean_sddl(self):
        sddl = w._build_sddl(None, w._INTERACTIVE_SID)
        self.assertTrue(sddl.startswith("D:P"))
        self.assertNotIn(";;;)", sddl)
        self.assertIn(f"(A;OICI;FA;;;{w._INTERACTIVE_SID})", sddl)
        with tempfile.TemporaryDirectory() as folder:
            profile = Path(folder) / "session-proc"
            profile.mkdir()
            with patch.object(w, "_is_elevated", return_value=True), \
                 patch.object(w, "_identities", return_value=(None, "S-1-5-21-1-2-3-1001")), \
                 patch.object(w, "_compat_profile", return_value=(profile, lambda: None)) as compat:
                path, cleanup = w.prepare_profile()
                self.assertEqual(Path(path), profile)
                compat.assert_called_once_with(None, "S-1-5-21-1-2-3-1001")
                cleanup()

    def test_elevated_identity_exception_falls_back_to_compat_profile(self):
        with tempfile.TemporaryDirectory() as folder:
            profile = Path(folder) / "session-exc"
            profile.mkdir()
            with patch.object(w, "_is_elevated", return_value=True), \
                 patch.object(w, "_identities", side_effect=OSError("access denied")), \
                 patch.object(w, "_compat_profile", return_value=(profile, lambda: None)) as compat:
                path, cleanup = w.prepare_profile()
                self.assertEqual(Path(path), profile)
                compat.assert_called_once_with(None, w._INTERACTIVE_SID)
                cleanup()

    def test_preflight_failure_raises_profile_error_and_cleans_up(self):
        cleaned = []
        with tempfile.TemporaryDirectory() as folder:
            profile = Path(folder) / "session-ro"
            profile.mkdir()
            with patch.object(w, "_is_elevated", return_value=True), \
                 patch.object(w, "_identities", return_value=("admin", "desktop")), \
                 patch.object(w, "_compat_profile", return_value=(profile, lambda: cleaned.append(True))), \
                 patch.object(w, "_preflight_writable", side_effect=w.ProfileError("read-only")):
                with self.assertRaises(w.ProfileError):
                    w.prepare_profile()
            self.assertEqual(cleaned, [True])

    def test_module_never_mutates_global_ctypes_windll(self):
        source = Path(w.__file__).read_text(encoding="utf-8")
        # Only a docstring mention is allowed; no executable ctypes.windll.* calls.
        code_lines = [line for line in source.splitlines() if "ctypes.windll." in line and not line.strip().startswith(("#", '"', "'", "Global "))]
        self.assertEqual(code_lines, [])

    def test_sddl_grants_direct_full_control_to_desktop_sid_and_excludes_everyone(self):
        sddl = w._build_sddl("S-1-5-21-1-2-3-500", "S-1-5-21-1-2-3-1001")
        self.assertTrue(sddl.startswith("D:P"))
        self.assertIn("(A;OICI;FA;;;S-1-5-21-1-2-3-500)", sddl)
        self.assertIn("(A;OICI;FA;;;S-1-5-21-1-2-3-1001)", sddl)
        self.assertIn("(A;OICI;0x1200a9;;;S-1-15-2-1)", sddl)
        self.assertNotIn("S-1-1-0", sddl)
        self.assertNotIn("S-1-5-32-545", sddl)

    def test_explicit_override_never_passes_shared_parent_to_runtime(self):
        with tempfile.TemporaryDirectory() as folder:
            os.environ[w.PROFILE_ENV] = folder
            marker = Path(folder) / "keep.txt"
            marker.touch()
            with patch.object(w, "_identities") as detect:
                path, cleanup = w.prepare_profile()
                self.assertEqual(Path(path).parent, Path(folder))
                self.assertEqual(os.environ[w.PROFILE_ENV], path)
                self.assertNotEqual(path, folder)
                detect.assert_not_called()
                cleanup()
            self.assertTrue(marker.exists())
            self.assertFalse(Path(path).exists())
            self.assertEqual(os.environ[w.PROFILE_ENV], folder)

    def test_bad_override_fails_without_silent_fallback(self):
        os.environ[w.PROFILE_ENV] = "relative/path"
        with self.assertRaises(w.ProfileError):
            w.prepare_profile()

    def test_compat_failure_does_not_use_inaccessible_default(self):
        with patch.object(w, "_identities", return_value=("admin", "desktop")), \
             patch.object(w, "_compat_profile", side_effect=OSError):
            with self.assertRaises(w.ProfileError):
                w.prepare_profile()

    def test_explicit_compat_flag_overrides_strict_mode(self):
        with tempfile.TemporaryDirectory() as folder:
            profile = Path(folder) / "profile"
            profile.mkdir()
            os.environ[w.STRICT_ENV] = "1"
            w.sys.argv.append("--webview2-compat")
            with patch.object(w, "_identities", return_value=("admin", "desktop")), \
                 patch.object(w, "_confirm") as confirm, \
                 patch.object(w, "_compat_profile", return_value=(profile, lambda: None)):
                path, cleanup = w.prepare_profile()
                self.assertEqual(Path(path), profile)
                confirm.assert_not_called()
                cleanup()


@unittest.skipUnless(os.name == "nt", "requires real Windows ACL APIs")
class WindowsAclTests(unittest.TestCase):
    def test_real_programdata_isolated_session_profile(self):
        import win32api
        import win32con
        import win32security

        token = win32security.OpenProcessToken(win32api.GetCurrentProcess(), win32con.TOKEN_QUERY)
        try:
            current = win32security.GetTokenInformation(token, win32security.TokenUser)[0]
        finally:
            token.Close()
        owner = win32security.ConvertSidToStringSid(current)
        # A synthetic SID, not a real account and never Everyone/Users.
        desktop = "S-1-5-21-11111111-22222222-33333333-1234"
        profile, cleanup = w._compat_profile(owner, desktop)
        try:
            sd = win32security.GetNamedSecurityInfo(
                str(profile), win32security.SE_FILE_OBJECT, win32security.DACL_SECURITY_INFORMATION
            )
            dacl = sd.GetSecurityDescriptorDacl()
            aces = [
                (ace[0][1], ace[1], win32security.ConvertSidToStringSid(ace[2]))
                for ace in (dacl.GetAce(i) for i in range(dacl.GetAceCount()))
            ]
            # Direct Full Control (write + delete child + write DAC) for desktop SID
            self.assertTrue(any(sid == desktop and not (flags & 8) and (mask & 0x1F01FF) == 0x1F01FF for flags, mask, sid in aces))
            # Never grant write access to Everyone, Users, or Authenticated Users
            self.assertFalse(any(sid in {"S-1-1-0", "S-1-5-32-545", "S-1-5-11"} and (mask & 2) for _, mask, sid in aces))
            self.assertTrue(profile.is_dir())
        finally:
            cleanup()
        self.assertFalse(profile.exists())


if __name__ == "__main__":
    unittest.main()
