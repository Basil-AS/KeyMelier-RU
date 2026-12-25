"""Unit tests for automatic driver installer (HTTPS allowlist, Authenticode, OS methods)."""
from __future__ import annotations

from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from keymelier_core import vendor_drivers
from keymelier_core.pin import PinError


class _FakeResp:
    def __init__(self, status_code: int = 200, headers: dict | None = None, body: bytes = b"payload"):
        self.status_code = status_code
        self.headers = headers or {}
        self._body = body

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def iter_content(self, chunk_size: int = 65536):
        yield self._body

    def iter_content_raw(self):
        return self._body


class VendorDriverTests(unittest.TestCase):
    def test_driver_capabilities_per_platform(self):
        with patch.object(vendor_drivers.sys, "platform", "win32"), patch.object(vendor_drivers.shutil, "which", return_value="C:\\winget.exe"):
            caps = vendor_drivers.driver_capabilities()
            self.assertEqual(caps["platform"], "windows")
            self.assertTrue(caps["rutoken"]["auto"])
            self.assertTrue(caps["opensc"]["auto"])
            self.assertEqual(caps["opensc"]["method"], "winget")
            self.assertFalse(caps["jacarta"]["auto"])

        with patch.object(vendor_drivers.sys, "platform", "linux"), patch.object(
            vendor_drivers.shutil, "which", side_effect=lambda x: f"/usr/bin/{x}" if x in ("pkexec", "apt-get") else None
        ):
            caps = vendor_drivers.driver_capabilities()
            self.assertEqual(caps["platform"], "linux")
            self.assertFalse(caps["rutoken"]["auto"])
            self.assertTrue(caps["opensc"]["auto"])
            self.assertEqual(caps["opensc"]["method"], "apt-get")

        with patch.object(vendor_drivers.sys, "platform", "darwin"), patch.object(
            vendor_drivers.shutil, "which", side_effect=lambda x: "/opt/homebrew/bin/brew" if x == "brew" else None
        ):
            caps = vendor_drivers.driver_capabilities()
            self.assertEqual(caps["platform"], "macos")
            self.assertFalse(caps["rutoken"]["auto"])
            self.assertTrue(caps["opensc"]["auto"])
            self.assertEqual(caps["opensc"]["method"], "brew")

    def test_download_blocks_untrusted_host_and_untrusted_redirect(self):
        with tempfile.TemporaryDirectory() as td:
            dest = Path(td) / "rtDrivers.exe"
            with self.assertRaises(PinError) as ctx:
                vendor_drivers._download_verified("https://evil.example.com/rtDrivers.exe", dest)
            self.assertEqual(ctx.exception.code, "driver_host_blocked")

            with self.assertRaises(PinError) as ctx:
                vendor_drivers._download_verified("http://download.rutoken.ru/rtDrivers.exe", dest)
            self.assertEqual(ctx.exception.code, "driver_host_blocked")

            redir = _FakeResp(status_code=302, headers={"Location": "https://evil.example.com/file.exe"})
            with patch.object(vendor_drivers, "bounded_get", return_value=redir):
                with self.assertRaises(PinError) as ctx:
                    vendor_drivers._download_verified(vendor_drivers.RUTOKEN_WIN_URL, dest)
                self.assertEqual(ctx.exception.code, "driver_host_blocked")

    def test_authenticode_rejects_invalid_or_wrong_signer_and_deletes_file(self):
        with tempfile.TemporaryDirectory() as td:
            f = Path(td) / "rtDrivers.exe"
            f.write_bytes(b"MZ-fake")
            bad = subprocess.CompletedProcess([], 0, stdout='{"Status":"HashMismatch","Subject":"CN=Aktiv"}', stderr="")
            with patch.object(vendor_drivers.subprocess, "run", return_value=bad):
                with self.assertRaises(PinError) as ctx:
                    vendor_drivers._verify_windows_authenticode(f, ("aktiv",), require_signed=True)
                self.assertEqual(ctx.exception.code, "driver_signature_invalid")
            self.assertFalse(f.exists())

            f.write_bytes(b"MZ-fake")
            wrong = subprocess.CompletedProcess([], 0, stdout='{"Status":"Valid","Subject":"CN=Other Co"}', stderr="")
            with patch.object(vendor_drivers.subprocess, "run", return_value=wrong):
                with self.assertRaises(PinError) as ctx:
                    vendor_drivers._verify_windows_authenticode(f, ("aktiv",), require_signed=True)
                self.assertEqual(ctx.exception.code, "driver_signature_invalid")
            self.assertFalse(f.exists())

            f.write_bytes(b"MZ-fake")
            good = subprocess.CompletedProcess([], 0, stdout='{"Status":"Valid","Subject":"CN=Aktiv-Soft"}', stderr="")
            with patch.object(vendor_drivers.subprocess, "run", return_value=good):
                sig = vendor_drivers._verify_windows_authenticode(f, ("aktiv",), require_signed=True)
                self.assertEqual(sig["status"], "Valid")
            self.assertTrue(f.exists())

    def test_install_driver_windows_rutoken_and_opensc(self):
        with tempfile.TemporaryDirectory() as td:
            with patch.object(vendor_drivers.sys, "platform", "win32"), patch.object(
                vendor_drivers, "_driver_dir", return_value=Path(td)
            ), patch.object(vendor_drivers, "_download_verified", return_value="abc123"), patch.object(
                vendor_drivers, "_verify_windows_authenticode", return_value={"status": "Valid", "subject": "CN=Aktiv"}
            ), patch.object(vendor_drivers.subprocess, "Popen") as popen:
                res = vendor_drivers.install_driver("rutoken")
                self.assertEqual(res["status"], "launched")
                self.assertEqual(res["target"], "rutoken")
                popen.assert_called_once()

            # OpenSC via winget
            ok_proc = subprocess.CompletedProcess([], 0, stdout="ok", stderr="")
            with patch.object(vendor_drivers.sys, "platform", "win32"), patch.object(
                vendor_drivers.shutil, "which", return_value="winget"
            ), patch.object(vendor_drivers.subprocess, "run", return_value=ok_proc):
                res = vendor_drivers.install_driver("opensc")
                self.assertEqual(res["method"], "winget")
                self.assertEqual(res["status"], "installed")

            # OpenSC via MSI fallback
            with patch.object(vendor_drivers.sys, "platform", "win32"), patch.object(
                vendor_drivers.shutil, "which", return_value=None
            ), patch.object(vendor_drivers, "_driver_dir", return_value=Path(td)), patch.object(
                vendor_drivers, "_opensc_release_asset", return_value=("OpenSC-win64.msi", "https://github.com/OpenSC/OpenSC/releases/download/0.27/OpenSC-win64.msi")
            ), patch.object(vendor_drivers, "_download_verified", return_value="def456"), patch.object(
                vendor_drivers, "_verify_windows_authenticode", return_value={"status": "NotSigned", "subject": ""}
            ), patch.object(vendor_drivers.subprocess, "Popen") as popen:
                res = vendor_drivers.install_driver("opensc")
                self.assertEqual(res["method"], "msi")
                self.assertEqual(res["status"], "launched")
                popen.assert_called_once()

    def test_install_driver_linux_macos_and_unsupported(self):
        ok_proc = subprocess.CompletedProcess([], 0, stdout="", stderr="")
        with patch.object(vendor_drivers.sys, "platform", "linux"), patch.object(
            vendor_drivers.shutil, "which", side_effect=lambda x: f"/usr/bin/{x}" if x in ("pkexec", "apt-get") else None
        ), patch.object(vendor_drivers.subprocess, "run", return_value=ok_proc):
            res = vendor_drivers.install_driver("opensc")
            self.assertEqual(res["method"], "apt-get")
            self.assertEqual(res["status"], "installed")

        with patch.object(vendor_drivers.sys, "platform", "darwin"), patch.object(
            vendor_drivers.shutil, "which", return_value="/opt/homebrew/bin/brew"
        ), patch.object(vendor_drivers.subprocess, "run", return_value=ok_proc):
            res = vendor_drivers.install_driver("opensc")
            self.assertEqual(res["method"], "brew")
            self.assertEqual(res["status"], "installed")

        for unsupported in ("jacarta", "esmart", "unknown"):
            with self.assertRaises(PinError) as ctx:
                vendor_drivers.install_driver(unsupported)
            self.assertEqual(ctx.exception.code, "unsupported")


if __name__ == "__main__":
    unittest.main()
