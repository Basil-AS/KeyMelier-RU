"""Read-only OS platform store inspection, CSV/JSON passkey import and KeyService integration.

All OS calls (webauthn.dll, crypt32.dll, bioutil, ioreg, security) are simulated;
no real OS keychain, certificate store or hardware device is accessed.
"""

import ctypes
import datetime
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from keymelier_core import platform_store
from keymelier_core import service as service_mod
from keymelier_core.history import History
from keymelier_core.pin import PinError


def _make_cert(*, cn: str, is_ca: bool = False, days: int = 180):
    key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.datetime.now(datetime.timezone.utc)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    builder = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=days))
        .add_extension(x509.BasicConstraints(ca=is_ca, path_length=None), critical=True)
    )
    return builder.sign(key, hashes.SHA256())


class FakeScanner:
    def set_callbacks(self, **kw):
        pass

    def get_all(self):
        return []


class PlatformStoreUnitTests(unittest.TestCase):
    def test_windows_webauthn_v7_and_v2_and_not_found(self):
        # Build real ctypes structs for a simulated webauthn.dll v7 response
        rp = platform_store._WebAuthnRpEntity(1, "github.com", "GitHub", None)
        uid = (ctypes.c_ubyte * 4)(1, 2, 3, 4)
        cid = (ctypes.c_ubyte * 4)(0xAA, 0xBB, 0xCC, 0xDD)
        user = platform_store._WebAuthnUserEntity(1, 4, uid, "erika", None, "Erika")
        detail = platform_store._WebAuthnCredentialDetails(
            1, 4, cid, ctypes.pointer(rp), ctypes.pointer(user), 0, 1
        )
        detail_ptr = ctypes.pointer(detail)
        arr = (ctypes.POINTER(platform_store._WebAuthnCredentialDetails) * 1)(detail_ptr)
        cred_list = platform_store._WebAuthnCredentialDetailsList(1, arr)
        freed = []

        class FakeWebAuthnV7:
            def WebAuthnGetApiVersionNumber(self):
                return 7

            def WebAuthnIsUserVerifyingPlatformAuthenticatorAvailable(self, out_ptr):
                out_ptr._obj.value = 1
                return 0

            def WebAuthnGetPlatformCredentialList(self, _opts_ptr, list_out_ptr):
                list_out_ptr._obj.contents = cred_list
                return 0

            def WebAuthnFreePlatformCredentialList(self, ptr):
                freed.append(bool(ptr))

        res = platform_store._inspect_windows_webauthn(FakeWebAuthnV7())
        self.assertTrue(res["available"])
        self.assertTrue(res["biometrics"])
        self.assertEqual(res["webauthn_api_version"], 7)
        self.assertTrue(res["passkey_list_api"])
        self.assertTrue(res["passkey_list_ok"])
        self.assertEqual(len(res["credentials"]), 1)
        self.assertEqual(res["credentials"][0]["rp_id"], "github.com")
        self.assertEqual(res["credentials"][0]["user_name"], "erika")
        self.assertEqual(res["credentials"][0]["credential_id"], "aabbccdd")
        self.assertTrue(freed and freed[0])

        class FakeWebAuthnNotFound(FakeWebAuthnV7):
            def WebAuthnGetPlatformCredentialList(self, _opts_ptr, _list_out_ptr):
                return -2146893807  # 0x80090011 NTE_NOT_FOUND

        nf = platform_store._inspect_windows_webauthn(FakeWebAuthnNotFound())
        self.assertTrue(nf["passkey_list_ok"])
        self.assertEqual(nf["credentials"], [])

        class FakeWebAuthnV2:
            def WebAuthnGetApiVersionNumber(self):
                return 2

            def WebAuthnIsUserVerifyingPlatformAuthenticatorAvailable(self, out_ptr):
                out_ptr._obj.value = 1
                return 0

        v2 = platform_store._inspect_windows_webauthn(FakeWebAuthnV2())
        self.assertTrue(v2["available"])
        self.assertEqual(v2["webauthn_api_version"], 2)
        self.assertFalse(v2["passkey_list_api"])
        self.assertFalse(v2["passkey_list_ok"])

    def test_windows_cert_store_filters_ca_and_extracts_end_entity(self):
        leaf = _make_cert(cn="Example User", is_ca=False, days=90)
        ca = _make_cert(cn="Example Root CA", is_ca=True, days=365)
        ders = [
            leaf.public_bytes(serialization.Encoding.DER),
            ca.public_bytes(serialization.Encoding.DER),
        ]
        ctxs = []
        for der in ders:
            buf = (ctypes.c_ubyte * len(der)).from_buffer_copy(der)
            ctxs.append((buf, platform_store._CertContext(1, buf, len(der), None, None)))
        closed = []

        class FakeCrypt32:
            def __init__(self):
                self.idx = 0

            def CertOpenSystemStoreW(self, _prov, name):
                assert name == "MY"
                return 12345

            def CertEnumCertificatesInStore(self, _store, _prev):
                if self.idx >= len(ctxs):
                    return ctypes.POINTER(platform_store._CertContext)()
                ctx = ctxs[self.idx][1]
                self.idx += 1
                return ctypes.pointer(ctx)

            def CertCloseStore(self, store, _flags):
                closed.append(store)
                return 1

        ok, certs = platform_store._inspect_windows_certs(FakeCrypt32())
        self.assertTrue(ok)
        self.assertEqual(closed, [12345])
        self.assertEqual(len(certs), 1)
        self.assertIn("Example User", certs[0]["subject"])
        self.assertEqual(certs[0]["algorithm"], "ECC P-256")
        self.assertIn("BEGIN CERTIFICATE", certs[0]["pem"])

    def test_macos_inspection_filters_ca_and_reads_status(self):
        leaf = _make_cert(cn="macOS Personal Cert", is_ca=False, days=120)
        ca = _make_cert(cn="Apple Root CA", is_ca=True, days=1000)
        pem_bundle = (
            leaf.public_bytes(serialization.Encoding.PEM).decode("ascii")
            + ca.public_bytes(serialization.Encoding.PEM).decode("ascii")
        )

        def fake_run(args, timeout=3.0):
            if args[:2] == ["/usr/bin/bioutil", "-r"]:
                return "User 501:\n    Biometrics for unlock: 1\n"
            if args[:2] == ["/usr/sbin/ioreg", "-rd1"]:
                return "+-o AppleSEPManager <class AppleSEPManager>"
            if args[:2] == ["/usr/bin/security", "list-keychains"]:
                return '    "/Users/test/Library/Keychains/login.keychain-db"\n    "/Library/Keychains/System.keychain"\n'
            if args[:2] == ["/usr/bin/security", "list-smartcards"]:
                return "com.apple.pivtoken:1234\n"
            if args[:2] == ["/usr/bin/security", "find-certificate"]:
                return pem_bundle
            return None

        with patch.object(platform_store, "_run_cmd", side_effect=fake_run):
            raw = platform_store._inspect_macos()
        self.assertTrue(raw["available"])
        self.assertTrue(raw["biometrics"])
        self.assertTrue(raw["secure_enclave"])
        self.assertEqual(raw["keychain_count"], 2)
        self.assertEqual(raw["ctk_tokens"], 1)
        self.assertTrue(raw["certificates_readable"])
        self.assertEqual(len(raw["certificates"]), 1)
        self.assertIn("macOS Personal Cert", raw["certificates"][0]["subject"])

    def test_passkey_import_discards_passwords_and_supports_csv_and_bitwarden_json(self):
        apple_csv = (
            "Title,URL,Username,Password,Notes,OTPAuth\n"
            "GitHub,https://www.github.com/login,erika@example.com,SUPER-SECRET-PW-1,private note,otpauth://totp/x\n"
            "Google,https://accounts.google.com,erika@example.com,SUPER-SECRET-PW-2,,\n"
        )
        parsed_csv = platform_store.parse_passkey_import(apple_csv)
        dumped_csv = json.dumps(parsed_csv)
        self.assertNotIn("SUPER-SECRET-PW", dumped_csv)
        self.assertNotIn("otpauth", dumped_csv)
        self.assertNotIn("private note", dumped_csv)
        self.assertEqual([s["rp_id"] for s in parsed_csv], ["accounts.google.com", "github.com"])
        self.assertEqual(parsed_csv[1]["users"][0]["name"], "erika@example.com")

        bw_json = json.dumps({
            "items": [{
                "name": "Bitwarden Entry",
                "login": {
                    "username": "erika",
                    "password": "TOP-SECRET-BW-PASSWORD",
                    "fido2Credentials": [{
                        "rpId": "proton.me",
                        "rpName": "Proton",
                        "userName": "erika@proton.me",
                        "userDisplayName": "Erika",
                        "keyValue": "PRIVATE-KEY-NEVER-KEPT",
                    }],
                },
            }]
        })
        parsed_json = platform_store.parse_passkey_import(bw_json)
        dumped_json = json.dumps(parsed_json)
        self.assertNotIn("TOP-SECRET-BW-PASSWORD", dumped_json)
        self.assertNotIn("PRIVATE-KEY-NEVER-KEPT", dumped_json)
        self.assertEqual(parsed_json[0]["rp_id"], "proton.me")
        self.assertEqual(parsed_json[0]["users"][0]["name"], "erika@proton.me")


class PlatformStoreServiceTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        p = patch.object(service_mod, "SETTINGS_FILE", self.tmp / "settings.json")
        p.start()
        self.addCleanup(p.stop)
        leaf = _make_cert(cn="Alice Cert", is_ca=False, days=120)
        self.pem = leaf.public_bytes(serialization.Encoding.PEM).decode("ascii")
        self.snapshot = {
            "platform": "win32",
            "meta": platform_store.PLATFORM_META["win32"],
            "serial": "deadbeef",
            "firmware_str": "API v7",
            "info": {
                "platform": "win32", "authenticator": "windows_hello",
                "store_label": "Windows Credential Manager & CertStore",
                "available": True, "biometrics": True, "keyring_ready": True,
                "keyring_backend": "keyring.backends.Windows", "webauthn_api_version": 7,
                "passkey_list_api": True, "passkey_list_ok": True, "passkey_list_error": None,
                "certificates_readable": True, "certificate_count": 1,
                "expired_certificates": 0, "expiring_certificates": 0, "smartcard_readers": 1,
                "keychain_count": None, "ctk_tokens": None, "secure_enclave": None, "udev_ready": None,
            },
            "credentials": [{
                "rp_id": "github.com", "rp_name": "GitHub", "user_name": "alice",
                "display_name": "Alice", "credential_id": "aabb", "user_id": "ccdd",
                "removable": False, "backed_up": True, "manual": False,
            }],
            "certificates": [platform_store._parse_x509_cert(leaf, self.pem, slot_id="win-1", has_private_key=True, provider="Microsoft Platform Crypto Provider")],
        }
        insp = patch.object(platform_store, "inspect_platform", return_value=self.snapshot)
        insp.start()
        self.addCleanup(insp.stop)
        self.svc = service_mod.KeyService(FakeScanner(), None, history=History(self.tmp / "h.json", enabled=True, encrypted=False))

    def test_toggle_passkeys_import_and_cert_export(self):
        self.svc.set_settings({"show_platform_store": True})
        toks = self.svc.tokens()["tokens"]
        self.assertEqual(len(toks), 1)
        tok = toks[0]
        self.assertTrue(tok["is_platform"])
        self.assertEqual(tok["id"], "platform-windows")

        # Live passkey + manual add + CSV import + remove
        pk = self.svc.passkeys(tok["id"])
        self.assertTrue(pk["platform"])
        self.assertEqual([rp["rp_id"] for rp in pk["rps"]], ["github.com"])

        pk = self.svc.platform_passkey_add("example.org", "alice@example.org", "Alice")
        self.assertEqual([rp["rp_id"] for rp in pk["rps"]], ["example.org", "github.com"])

        imp = self.svc.platform_passkey_import("URL,Username,Password\nhttps://google.com,alice@gmail.com,DO-NOT-STORE\n")
        self.assertEqual(imp["imported_accounts"], 1)
        self.assertNotIn("DO-NOT-STORE", (self.tmp / "h.json").read_text(encoding="utf-8"))

        pk = self.svc.platform_passkey_remove("example.org", "alice@example.org")
        self.assertNotIn("example.org", [rp["rp_id"] for rp in pk["rps"]])

        # Read-only certificates & PEM export
        piv = self.svc.piv(tok["id"])
        self.assertTrue(piv["platform"])
        self.assertEqual(len(piv["certificates"]), 1)
        self.assertNotIn("pem", piv["certificates"][0])
        exported = self.svc.piv_export(tok["id"], "win-1")
        self.assertEqual(exported["pem"], self.pem)

        # Refresh & status & disable
        read = self.svc.read_contents(tok["id"])
        self.assertEqual(read["piv"], 1)
        st = self.svc.platform_status()
        self.assertTrue(st["enabled"])
        self.assertEqual(st["info"]["webauthn_api_version"], 7)

        self.svc.set_settings({"show_platform_store": False})
        self.assertEqual(self.svc.tokens()["tokens"], [])
        with self.assertRaises(PinError):
            self.svc.set_settings({"show_platform_store": "yes"})

    def test_default_enabled_on_desktop_initializes_via_set_settings_and_init(self):
        from keymelier_core import app_update  # import before patching sys.platform

        with patch.object(app_update, "is_msix", return_value=False), \
             patch.object(service_mod.sys, "platform", "darwin"):
            svc1 = service_mod.KeyService(FakeScanner(), None, history=History(self.tmp / "h1.json", enabled=True, encrypted=False))
            self.assertTrue(svc1.get_settings()["show_platform_store"])
            svc1.set_settings({"show_platform_store": True})
            self.assertEqual([t["id"] for t in svc1.tokens()["tokens"]], ["platform-windows"])

            svc2 = service_mod.KeyService(FakeScanner(), None, history=History(self.tmp / "h2.json", enabled=True, encrypted=False))
            svc2._init_platform_store()
            self.assertEqual([t["id"] for t in svc2.tokens()["tokens"]], ["platform-windows"])


if __name__ == "__main__":
    unittest.main()
