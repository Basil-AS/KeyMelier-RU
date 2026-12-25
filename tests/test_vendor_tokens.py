"""Unit and KeyService integration tests for clean-room PKCS#11 vendor token support."""
from datetime import datetime, timedelta, timezone
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID, ObjectIdentifier

from keymelier_core import service as service_mod
from keymelier_core import vendor_tokens
from keymelier_core.history import History
from keymelier_core.pin import PinError


def _make_cert(cn: str = "Ivan Petrov", kep: bool = False, expired: bool = False) -> bytes:
    key = ec.generate_private_key(ec.SECP256R1())
    attrs = [x509.NameAttribute(NameOID.COMMON_NAME, cn)]
    if kep:
        attrs.append(x509.NameAttribute(ObjectIdentifier("1.2.643.100.1"), "1027700000000"))
    subject = x509.Name(attrs)
    now = datetime.now(timezone.utc)
    nb = now - timedelta(days=400 if expired else 30)
    na = now - timedelta(days=5) if expired else now + timedelta(days=365)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Example CA")]))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(nb)
        .not_valid_after(na)
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.DER)


class FakeScanner:
    def __init__(self):
        self.on_connected = None
        self.on_disconnected = None

    def set_callbacks(self, **kw):
        pass

    def get_all(self):
        return []

    def get(self, _id):
        return None


class VendorTokenUnitTests(unittest.TestCase):
    def test_decode_mechanism_covers_oasis_and_tc26_gost(self):
        self.assertEqual(vendor_tokens.decode_mechanism(0x00000040), "SHA256-RSA-PKCS")
        self.assertEqual(vendor_tokens.decode_mechanism(0x00001201), "ГОСТ Р 34.10 (Подпись)")
        self.assertEqual(vendor_tokens.decode_mechanism(0xD4321008), "ГОСТ Р 34.10-2012 (512 + Стрибог)")
        self.assertEqual(vendor_tokens.decode_mechanism(0xD4321012), "Стрибог-256 (ГОСТ Р 34.11-2012)")
        self.assertEqual(vendor_tokens.decode_mechanism(0xD4321018), "Кузнечик (ГОСТ Р 34.12-2015)")
        self.assertEqual(vendor_tokens.decode_mechanism(0x12345678), "0x12345678")

    def test_parse_der_cert_detects_kep_and_expiry(self):
        der = _make_cert("Example User", kep=True, expired=False)
        parsed = vendor_tokens._parse_der_cert(der, "pkcs11-1", "UserCert")
        self.assertEqual(parsed["slot"], "pkcs11-1")
        self.assertEqual(parsed["subject"], "Example User")
        self.assertEqual(parsed["issuer"], "Example CA")
        self.assertTrue(parsed["kep"])
        self.assertFalse(parsed["expired"])
        self.assertIn("BEGIN CERTIFICATE", parsed["pem"])

        exp_der = _make_cert("Old Cert", kep=False, expired=True)
        exp_parsed = vendor_tokens._parse_der_cert(exp_der, "pkcs11-2")
        self.assertFalse(exp_parsed["kep"])
        self.assertTrue(exp_parsed["expired"])

    def test_build_records_sets_pkcs11_fields_and_warns_on_retired_ecp2(self):
        cert = vendor_tokens._parse_der_cert(_make_cert("User", kep=True), "pkcs11-1")
        inv = {
            "busy": False,
            "modules": [
                {
                    "id": "rutoken-ecp",
                    "vendor": "Rutoken",
                    "status": "ok",
                    "library": "2.23",
                    "cryptoki": "2.40",
                    "description": "Rutoken ECP PKCS#11",
                    "tokens": [
                        {
                            "label": "MyRutoken",
                            "manufacturer": "Aktiv Co.",
                            "model": "Rutoken ECP 3.0",
                            "serial": "4100ABCD",
                            "reader": "Aktiv Rutoken ECP 00 00",
                            "firmware": "30.3",
                            "hardware": "20.5",
                            "flags": "0x0000040D",
                            "pin_flags": ["CKF_USER_PIN_INITIALIZED", "CKF_TOKEN_INITIALIZED"],
                            "min_pin": 6,
                            "max_pin": 32,
                            "free_private": 96000,
                            "total_private": 131072,
                            "mechanisms": ["ГОСТ Р 34.10-2012 (512)", "Стрибог-256 (ГОСТ Р 34.11-2012)"],
                            "has_gost": True,
                            "certificates": {"items": [cert], "unreadable": 0, "limited": False},
                        },
                        {
                            "label": "OldToken",
                            "manufacturer": "Aktiv Co.",
                            "model": "Rutoken ECP 2.0",
                            "serial": "2000BEEF",
                            "reader": "Aktiv Rutoken ECP 01 00",
                            "firmware": "23.2",
                            "hardware": "20.2",
                            "flags": "0x0000040D",
                            "pin_flags": ["CKF_TOKEN_INITIALIZED"],
                            "mechanisms": ["ГОСТ Р 34.10 (Подпись)"],
                            "has_gost": True,
                            "certificates": {"items": [], "unreadable": 0, "limited": False},
                        },
                    ],
                },
                {
                    "id": "jacarta",
                    "vendor": "JaCarta",
                    "status": "not_found",
                },
            ],
            "pcsc_readers": [{"reader": "Aktiv Rutoken ECP 00 00", "vendor": "Rutoken"}],
        }
        entries = vendor_tokens.build_records(inv)
        self.assertEqual(len(entries), 2)
        ecp3, ecp2 = entries
        self.assertEqual(ecp3["record"].id, "pkcs11-rutoken-ecp-4100abcd")
        self.assertEqual(ecp3["record"].serial_source, "pkcs11")
        self.assertEqual(ecp3["record"].form_factor, "token-rutoken")
        self.assertEqual(ecp3["record"].security_status, "OK")
        self.assertTrue(ecp3["record"].is_pkcs11)
        self.assertEqual(ecp2["record"].security_status, "WARNING")
        self.assertTrue(ecp2["info"]["retired_ecp2"])

    def test_build_records_pcsc_without_middleware(self):
        inv = {
            "busy": False,
            "modules": [
                {"id": "rutoken-ecp", "vendor": "Rutoken", "status": "not_found"},
                {"id": "jacarta", "vendor": "JaCarta", "status": "ok", "library": "3.3", "cryptoki": "2.40", "tokens": []},
            ],
            "pcsc_readers": [
                {"reader": "Aktiv Rutoken Lite 00 00", "vendor": "Rutoken"},
                {"reader": "Aktiv Rutoken Lite 01 00", "vendor": "Rutoken"},
                {"reader": "Aladdin JaCarta 00 00", "vendor": "JaCarta"},
                {"reader": "Generic CCID Reader 00 00", "vendor": "UnknownVendor"},
            ],
        }
        entries = vendor_tokens.build_records(inv)
        self.assertEqual(len(entries), 2)
        ids = [e["record"].id for e in entries]
        self.assertEqual(len(set(ids)), 2)
        for entry, expected_reader in zip(entries, ("Aktiv Rutoken Lite 00 00", "Aktiv Rutoken Lite 01 00")):
            rec = entry["record"]
            info = entry["info"]
            self.assertTrue(rec.id.startswith("pcsc-rutoken-"))
            self.assertTrue(rec.is_pkcs11)
            self.assertEqual(rec.security_status, "WARNING")
            self.assertEqual(info["middleware"], "missing")
            self.assertEqual(info["reader"], expected_reader)
            self.assertEqual(info["missing"], ["PKCS#11 модуль Rutoken"])
            self.assertEqual(entry["certificates"], [])

    def test_usb_vendor_catalog_has_verified_entries(self):
        self.assertIn(0x0A89, vendor_tokens.USB_VENDOR_CATALOG["vendors"])
        self.assertIn(0x24DC, vendor_tokens.USB_VENDOR_CATALOG["vendors"])
        self.assertEqual(vendor_tokens.USB_VENDOR_CATALOG["products"][(0x0A89, 0x0025)], ("Rutoken", "Рутокен Lite"))

    def test_normalize_reader_name_and_identify_usb_and_parse_atr(self):
        self.assertEqual(vendor_tokens.normalize_reader_name("Aktiv   Rutoken Lite\x00 00 00"), "Aktiv Rutoken Lite")
        self.assertEqual(vendor_tokens.normalize_reader_name("Aladdin JaCarta 01 02"), "Aladdin JaCarta")
        exact = vendor_tokens.identify_usb_device(0x0A89, 0x0025)
        self.assertEqual(exact["confidence"], "exact")
        self.assertEqual(exact["model"], "Рутокен Lite")
        by_vendor = vendor_tokens.identify_usb_device(0x24DC, 0x9999)
        self.assertEqual(by_vendor["confidence"], "vendor")
        self.assertEqual(by_vendor["vendor"], "JaCarta")
        self.assertIsNone(vendor_tokens.identify_usb_device(0x1234, 0x5678))

        atr = vendor_tokens.parse_atr("3B 8B 01 52 75 74 6F 6B 65 6E 20 44 53 20 C1")
        self.assertEqual(atr["convention"], "direct")
        self.assertEqual(atr["protocols"], ["T=1"])
        self.assertIn("Rutoken DS", atr["historical_ascii"])
        with self.assertRaises(ValueError):
            vendor_tokens.parse_atr("00 01")


class VendorTokenServiceTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name)
        patcher = patch.object(service_mod, "SETTINGS_FILE", self.tmp / "settings.json")
        patcher.start()
        self.addCleanup(patcher.stop)
        cert = vendor_tokens._parse_der_cert(_make_cert("Ivan Petrov", kep=True), "pkcs11-1")
        self.pem = cert["pem"]
        self.fake_inv = {
            "busy": False,
            "modules": [
                {
                    "id": "jacarta",
                    "vendor": "JaCarta",
                    "status": "ok",
                    "library": "3.3",
                    "cryptoki": "2.40",
                    "description": "Aladdin JaCarta PKCS#11",
                    "tokens": [
                        {
                            "label": "JaCarta GOST",
                            "manufacturer": "Aladdin R.D.",
                            "model": "JaCarta-3 GOST",
                            "serial": "JC300011",
                            "reader": "Aladdin JaCarta 00 00",
                            "firmware": "3.1",
                            "hardware": "3.0",
                            "flags": "0x0000040D",
                            "pin_flags": ["CKF_TOKEN_INITIALIZED"],
                            "min_pin": 6,
                            "max_pin": 32,
                            "free_private": 110000,
                            "total_private": 131072,
                            "mechanisms": ["ГОСТ Р 34.10-2012 (512 + Стрибог)"],
                            "has_gost": True,
                            "certificates": {"items": [cert], "unreadable": 0, "limited": False},
                        }
                    ],
                }
            ],
            "pcsc_readers": [{"reader": "Aladdin JaCarta 00 00", "vendor": "JaCarta"}],
        }
        inv_patch = patch.object(vendor_tokens, "inventory", return_value=self.fake_inv)
        inv_patch.start()
        self.addCleanup(inv_patch.stop)
        self.svc = service_mod.KeyService(
            FakeScanner(), None, history=History(self.tmp / "h.json", enabled=True, encrypted=False)
        )

    def test_inventory_tokens_piv_export_and_toggle(self):
        res = self.svc.vendor_token_inventory()
        self.assertTrue(res["enabled"])
        toks = self.svc.tokens()["tokens"]
        self.assertEqual([t["id"] for t in toks], ["pkcs11-jacarta-jc300011"])
        tid = toks[0]["id"]
        self.assertTrue(toks[0]["is_pkcs11"])
        self.assertEqual(self.svc.card_apps(tid)["apps"]["piv"], True)

        piv = self.svc.piv(tid)
        self.assertTrue(piv["pkcs11"])
        self.assertEqual(len(piv["certificates"]), 1)
        self.assertNotIn("pem", piv["certificates"][0])
        self.assertTrue(piv["certificates"][0]["kep"])
        self.assertEqual(self.svc.piv_export(tid, "pkcs11-1")["pem"], self.pem)
        self.assertEqual(self.svc.read_contents(tid)["piv"], 1)

        self.svc.set_settings({"show_pkcs11_tokens": False})
        self.assertEqual(self.svc.tokens()["tokens"], [])
        with self.assertRaises(PinError):
            self.svc.set_settings({"show_pkcs11_tokens": "yes"})


if __name__ == "__main__":
    unittest.main()
