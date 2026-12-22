"""Profile decisions can be tested without devices or Windows account access."""
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from keymelier_core import windows_webview as w


class ProfileTests(unittest.TestCase):
    def setUp(self):
        self.env = patch.dict(os.environ, {w.PROFILE_ENV: ""})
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
        with patch.object(w, "_identities", side_effect=OSError), patch.object(w, "_compat_profile") as create:
            self.assertEqual(w.prepare_profile(), (None, None))
            create.assert_not_called()

    def test_cross_user_decline_never_creates_profile(self):
        with patch.object(w, "_identities", return_value=("admin", "desktop")), patch.object(w, "_confirm", return_value=False), patch.object(w, "_compat_profile") as create:
            with self.assertRaises(w.ProfileCancelled):
                w.prepare_profile()
            create.assert_not_called()

    def test_cross_user_consent_isolates_profile_and_restores_environment(self):
        with tempfile.TemporaryDirectory() as folder:
            parent = Path(folder) / "protected"
            parent.mkdir()
            profile = parent / "profile"
            profile.mkdir()
            with patch.object(w, "_identities", return_value=("admin", "desktop")), patch.object(w, "_confirm", return_value=True), patch.object(w, "_compat_parent", return_value=parent):
                # Let the real helper create a fresh child.
                profile.rmdir()
                path, cleanup = w.prepare_profile()
                self.assertEqual(Path(path), profile)
                self.assertEqual(os.environ[w.PROFILE_ENV], path)
                cleanup()
                self.assertFalse(parent.exists())
                self.assertEqual(os.environ[w.PROFILE_ENV], "")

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
        with patch.object(w, "_identities", return_value=("admin", "desktop")), patch.object(w, "_confirm", return_value=True), patch.object(w, "_compat_profile", side_effect=OSError):
            with self.assertRaises(w.ProfileError):
                w.prepare_profile()

    def test_explicit_compat_flag_is_consent(self):
        with tempfile.TemporaryDirectory() as folder:
            profile = Path(folder) / "profile"
            profile.mkdir()
            w.sys.argv.append("--webview2-compat")
            with patch.object(w, "_identities", return_value=("admin", "desktop")), patch.object(w, "_confirm") as confirm, patch.object(w, "_compat_profile", return_value=(profile, lambda: None)):
                path, cleanup = w.prepare_profile()
                self.assertEqual(Path(path), profile)
                confirm.assert_not_called()
                cleanup()


@unittest.skipUnless(os.name == "nt", "requires real Windows ACL APIs")
class WindowsAclTests(unittest.TestCase):
    def test_real_programdata_isolated_parent_and_child(self):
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
            def access(path):
                sd = win32security.GetNamedSecurityInfo(str(path), win32security.SE_FILE_OBJECT, win32security.DACL_SECURITY_INFORMATION)
                dacl = sd.GetSecurityDescriptorDacl()
                return [(ace[0][1], ace[1], win32security.ConvertSidToStringSid(ace[2]))
                        for ace in (dacl.GetAce(i) for i in range(dacl.GetAceCount()))]
            parent_aces = access(profile.parent)
            child_aces = access(profile)
            self.assertTrue(any(sid == desktop and flags & 8 and mask & 2
                                for flags, mask, sid in parent_aces))
            self.assertFalse(any(sid == desktop and not flags & 8 and mask & 2
                                 for flags, mask, sid in parent_aces))
            self.assertTrue(any(sid == desktop and not flags & 8 and mask & 2
                                for flags, mask, sid in child_aces))
            for aces in (parent_aces, child_aces):
                self.assertFalse(any(sid in {"S-1-1-0", "S-1-5-32-545", "S-1-5-11"} and mask & 2
                                     for _, mask, sid in aces))
            self.assertTrue(profile.is_dir())
        finally:
            cleanup()
        self.assertFalse(profile.parent.exists())


if __name__ == "__main__":
    unittest.main()
