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

    def test_piv_returns_pkcs11_metadata_and_default_pins(self):
        rutoken_inv = {
            "busy": False,
            "modules": [
                {
                    "id": "rutoken-ecp",
                    "vendor": "Rutoken",
                    "status": "ok",
                    "library": "2.23",
                    "cryptoki": "2.40",
                    "tokens": [
                        {
                            "label": "Rutoken Lite",
                            "manufacturer": "Aktiv Co.",
                            "model": "Rutoken lite",
                            "serial": "4100ABCD",
                            "reader": "Aktiv Rutoken lite 00 00",
                            "firmware": "20.1",
                            "hardware": "10.0",
                            "flags": "0x0000040D",
                            "pin_flags": ["CKF_USER_PIN_INITIALIZED", "CKF_TOKEN_INITIALIZED"],
                            "min_pin": 6,
                            "max_pin": 32,
                            "mechanisms": ["RSA PKCS#1"],
                            "has_gost": False,
                            "certificates": {"items": [], "unreadable": 0, "limited": False},
                        }
                    ],
                }
            ],
            "pcsc_readers": [],
        }
        with patch.object(vendor_tokens, "inventory", return_value=rutoken_inv):
            svc = service_mod.KeyService(
                FakeScanner(), None, history=History(self.tmp / "h_rt.json", enabled=True, encrypted=False)
            )
            svc.vendor_token_inventory()
            toks = svc.tokens()["tokens"]
            self.assertEqual(len(toks), 1)
            piv = svc.piv(toks[0]["id"])
            self.assertTrue(piv["pkcs11"])
            self.assertEqual(piv["vendor"], "Rutoken")
            self.assertEqual(piv["min_pin"], 6)
            self.assertEqual(piv["max_pin"], 32)
            self.assertEqual(piv["default_pins"]["user"][0]["value"], "12345678")
            self.assertEqual(piv["default_pins"]["so"][0]["value"], "87654321")

    def test_decode_extra_mechanisms_and_deduplication(self):
        self.assertEqual(vendor_tokens.decode_mechanism(0x00000200), "MD2")
        self.assertEqual(vendor_tokens.decode_mechanism(0x00000210), "MD5")
        self.assertEqual(vendor_tokens.decode_mechanism(0x00000220), "SHA-1")
        self.assertEqual(vendor_tokens.decode_mechanism(0x00000350), "Generic-Secret-KeyGen")

        tok_a = {
            "label": "Rutoken ECP",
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
            "mechanisms": ["ГОСТ Р 34.10-2012 (512)"],
            "has_gost": True,
            "certificates": {"items": [], "unreadable": 0, "limited": False},
        }
        tok_b = {
            **tok_a,
            "serial": "4100ABCE",
            "reader": "Aktiv Rutoken ECP 01 00",
        }
        inv = {
            "busy": False,
            "modules": [
                {"id": "rutoken-ecp", "vendor": "Rutoken", "status": "ok", "library": "2.23", "cryptoki": "2.40", "tokens": [tok_a]},
                {"id": "rutoken-legacy", "vendor": "Rutoken", "status": "ok", "library": "2.10", "cryptoki": "2.20", "tokens": [tok_a]},
                {"id": "opensc", "vendor": "OpenSC", "status": "ok", "library": "0.27", "cryptoki": "2.40", "tokens": [tok_a, tok_b]},
            ],
            "pcsc_readers": [{"reader": "Aktiv Rutoken ECP 00 00", "vendor": "Rutoken"}],
        }
        entries = vendor_tokens.build_records(inv)
        self.assertEqual(len(entries), 2)
        first, second = entries
        self.assertEqual(first["info"]["module_id"], "rutoken-ecp")
        self.assertEqual(first["record"].serial_number, "4100ABCD")
        self.assertEqual(first["info"]["default_pins"]["user"][0]["value"], "12345678")
        self.assertEqual(first["info"]["default_pins"]["so"][0]["value"], "87654321")
        self.assertEqual(second["record"].serial_number, "4100ABCE")
        self.assertEqual(second["info"]["vendor"], "Rutoken")


_MOCK_PKCS11_C = r"""
#include <stdint.h>
#include <string.h>

typedef unsigned long CK_ULONG;
typedef uint8_t CK_BYTE;
typedef CK_ULONG CK_RV;
typedef CK_ULONG CK_SLOT_ID;
typedef CK_ULONG CK_SESSION_HANDLE;
typedef CK_ULONG CK_OBJECT_HANDLE;
typedef CK_ULONG CK_USER_TYPE;
typedef CK_ULONG CK_FLAGS;
typedef CK_ULONG CK_ATTRIBUTE_TYPE;
typedef CK_ULONG CK_MECHANISM_TYPE;

typedef struct { CK_BYTE major; CK_BYTE minor; } CK_VERSION;
typedef struct {
    CK_BYTE description[64]; CK_BYTE manufacturer[32]; CK_FLAGS flags;
    CK_VERSION hardware; CK_VERSION firmware;
} CK_SLOT_INFO;
typedef struct {
    CK_BYTE label[32]; CK_BYTE manufacturer[32]; CK_BYTE model[16]; CK_BYTE serial[16];
    CK_FLAGS flags; CK_ULONG u[10]; CK_VERSION hardware; CK_VERSION firmware; CK_BYTE utc[16];
} CK_TOKEN_INFO;
typedef struct { CK_ATTRIBUTE_TYPE type; void *pValue; CK_ULONG ulValueLen; } CK_ATTRIBUTE;
typedef struct { CK_MECHANISM_TYPE mechanism; void *pParameter; CK_ULONG ulParameterLen; } CK_MECHANISM;

typedef struct {
    CK_VERSION version;
    void *fn[68];
} CK_FUNCTION_LIST;

static char g_user_pin[32] = "12345678";
static char g_so_pin[32] = "87654321";
static char g_label[33] = "MockToken";
static int g_logged_role = -1;
static int g_private_value_requested = 0;
static CK_OBJECT_HANDLE g_find_list[16];
static CK_ULONG g_find_count = 0;
static CK_ULONG g_find_pos = 0;

typedef struct {
    int used;
    CK_ULONG cls;
    CK_ULONG key_type;
    char label[64];
    CK_BYTE id[32];
    CK_ULONG id_len;
    CK_BYTE val[2048];
    CK_ULONG val_len;
} MockObj;

static MockObj g_objs[16];
static int g_inited = 0;

static void reset_objs(void) {
    memset(g_objs, 0, sizeof(g_objs));
    g_objs[0].used = 1; g_objs[0].cls = 3; g_objs[0].key_type = 0;
    strcpy(g_objs[0].label, "ExistingKey");
    g_objs[0].id[0] = 0xAA; g_objs[0].id[1] = 0xBB; g_objs[0].id_len = 2;
    g_inited = 1;
}

static CK_RV m_Initialize(void *p) { (void)p; if (!g_inited) reset_objs(); return 0; }
static CK_RV m_Finalize(void *p) { (void)p; return 0; }
static CK_RV m_GetSlotList(CK_BYTE tp, CK_SLOT_ID *list, CK_ULONG *cnt) {
    (void)tp;
    if (!list) { *cnt = 1; return 0; }
    if (*cnt < 1) { *cnt = 1; return 0x150; }
    list[0] = 1; *cnt = 1; return 0;
}
static CK_RV m_GetSlotInfo(CK_SLOT_ID s, CK_SLOT_INFO *i) {
    (void)s; memset(i, ' ', sizeof(*i));
    memcpy(i->description, "Mock Rutoken Reader 00 00", 25);
    memcpy(i->manufacturer, "Mock Vendor", 11);
    i->flags = 1; i->hardware.major = 1; i->firmware.major = 1; return 0;
}
static CK_RV m_GetTokenInfo(CK_SLOT_ID s, CK_TOKEN_INFO *i) {
    (void)s; memset(i, ' ', sizeof(*i));
    size_t ll = strlen(g_label); if (ll > 32) ll = 32;
    memcpy(i->label, g_label, ll);
    memcpy(i->manufacturer, "Mock Vendor", 11);
    memcpy(i->model, "MockToken", 9);
    memcpy(i->serial, "MOCK0001", 8);
    i->flags = 0x40D;
    for (int k = 0; k < 10; k++) i->u[k] = 0;
    i->u[4] = 32; i->u[5] = 4;
    i->hardware.major = 1; i->firmware.major = 2; return 0;
}
static CK_RV m_InitToken(CK_SLOT_ID s, CK_BYTE *pin, CK_ULONG len, CK_BYTE *label) {
    (void)s;
    if (len != strlen(g_so_pin) || memcmp(pin, g_so_pin, len) != 0) return 0xA0;
    memcpy(g_label, label, 32); g_label[32] = 0;
    reset_objs();
    return 0;
}
static CK_RV m_InitPIN(CK_SESSION_HANDLE h, CK_BYTE *pin, CK_ULONG len) {
    (void)h;
    if (g_logged_role != 0) return 0x101;
    if (len == 0 || len >= sizeof(g_user_pin)) return 0xA2;
    memcpy(g_user_pin, pin, len); g_user_pin[len] = 0;
    return 0;
}
static CK_RV m_SetPIN(CK_SESSION_HANDLE h, CK_BYTE *oldp, CK_ULONG oldl, CK_BYTE *newp, CK_ULONG newl) {
    (void)h;
    char *target = (g_logged_role == 0) ? g_so_pin : g_user_pin;
    if (oldl != strlen(target) || memcmp(oldp, target, oldl) != 0) return 0xA0;
    if (newl == 0 || newl >= 32) return 0xA2;
    memcpy(target, newp, newl); target[newl] = 0;
    return 0;
}
static CK_RV m_OpenSession(CK_SLOT_ID s, CK_FLAGS f, void *a, void *n, CK_SESSION_HANDLE *h) {
    (void)s; (void)f; (void)a; (void)n; *h = 42; return 0;
}
static CK_RV m_CloseSession(CK_SESSION_HANDLE h) { (void)h; g_logged_role = -1; return 0; }
static CK_RV m_Login(CK_SESSION_HANDLE h, CK_USER_TYPE u, CK_BYTE *pin, CK_ULONG len) {
    (void)h;
    const char *exp = (u == 0) ? g_so_pin : g_user_pin;
    if (len != strlen(exp) || memcmp(pin, exp, len) != 0) return 0xA0;
    g_logged_role = (int)u;
    return 0;
}
static CK_RV m_Logout(CK_SESSION_HANDLE h) { (void)h; g_logged_role = -1; return 0; }

static CK_RV m_CreateObject(CK_SESSION_HANDLE h, CK_ATTRIBUTE *tpl, CK_ULONG cnt, CK_OBJECT_HANDLE *out) {
    (void)h;
    for (int i = 0; i < 16; i++) {
        if (!g_objs[i].used) {
            memset(&g_objs[i], 0, sizeof(MockObj));
            g_objs[i].used = 1;
            for (CK_ULONG k = 0; k < cnt; k++) {
                if (tpl[k].type == 0x00 && tpl[k].ulValueLen == sizeof(CK_ULONG))
                    memcpy(&g_objs[i].cls, tpl[k].pValue, sizeof(CK_ULONG));
                else if (tpl[k].type == 0x03 && tpl[k].ulValueLen < 64) {
                    memcpy(g_objs[i].label, tpl[k].pValue, tpl[k].ulValueLen);
                    g_objs[i].label[tpl[k].ulValueLen] = 0;
                } else if (tpl[k].type == 0x102 && tpl[k].ulValueLen <= 32) {
                    memcpy(g_objs[i].id, tpl[k].pValue, tpl[k].ulValueLen);
                    g_objs[i].id_len = tpl[k].ulValueLen;
                } else if (tpl[k].type == 0x11 && tpl[k].ulValueLen <= 2048) {
                    memcpy(g_objs[i].val, tpl[k].pValue, tpl[k].ulValueLen);
                    g_objs[i].val_len = tpl[k].ulValueLen;
                }
            }
            *out = (CK_OBJECT_HANDLE)(i + 1);
            return 0;
        }
    }
    return 0x05;
}
static CK_RV m_DestroyObject(CK_SESSION_HANDLE h, CK_OBJECT_HANDLE obj) {
    (void)h;
    if (obj == 0 || obj > 16 || !g_objs[obj - 1].used) return 0x82;
    g_objs[obj - 1].used = 0;
    return 0;
}
static CK_RV m_GetAttributeValue(CK_SESSION_HANDLE h, CK_OBJECT_HANDLE obj, CK_ATTRIBUTE *tpl, CK_ULONG cnt) {
    (void)h;
    if (obj == 0 || obj > 16 || !g_objs[obj - 1].used) return 0x82;
    MockObj *o = &g_objs[obj - 1];
    for (CK_ULONG k = 0; k < cnt; k++) {
        CK_ATTRIBUTE_TYPE t = tpl[k].type;
        if (t == 0x11 && o->cls == 3) { g_private_value_requested = 1; return 0x11; }
        const void *src = NULL; CK_ULONG len = 0;
        CK_BYTE btrue = 1, bfalse = 0;
        CK_ULONG bits = 2048;
        if (t == 0x00) { src = &o->cls; len = sizeof(CK_ULONG); }
        else if (t == 0x03) { src = o->label; len = (CK_ULONG)strlen(o->label); }
        else if (t == 0x100) { src = &o->key_type; len = sizeof(CK_ULONG); }
        else if (t == 0x102) { src = o->id; len = o->id_len; }
        else if (t == 0x108) { src = &btrue; len = 1; }
        else if (t == 0x162) { src = &bfalse; len = 1; }
        else if (t == 0x121) { src = &bits; len = sizeof(CK_ULONG); }
        else if (t == 0x11 && o->cls == 1) { src = o->val; len = o->val_len; }
        else { return 0x12; }
        if (!tpl[k].pValue) { tpl[k].ulValueLen = len; }
        else { memcpy(tpl[k].pValue, src, len); tpl[k].ulValueLen = len; }
    }
    return 0;
}
static CK_RV m_FindObjectsInit(CK_SESSION_HANDLE h, CK_ATTRIBUTE *tpl, CK_ULONG cnt) {
    (void)h; g_find_count = 0; g_find_pos = 0;
    for (int i = 0; i < 16; i++) {
        if (!g_objs[i].used) continue;
        int ok = 1;
        for (CK_ULONG k = 0; k < cnt; k++) {
            if (tpl[k].type == 0x00) {
                CK_ULONG want; memcpy(&want, tpl[k].pValue, sizeof(CK_ULONG));
                if (g_objs[i].cls != want) ok = 0;
            } else if (tpl[k].type == 0x102) {
                if (g_objs[i].id_len != tpl[k].ulValueLen || memcmp(g_objs[i].id, tpl[k].pValue, tpl[k].ulValueLen) != 0) ok = 0;
            } else if (tpl[k].type == 0x03) {
                if (strlen(g_objs[i].label) != tpl[k].ulValueLen || memcmp(g_objs[i].label, tpl[k].pValue, tpl[k].ulValueLen) != 0) ok = 0;
            }
        }
        if (ok) g_find_list[g_find_count++] = (CK_OBJECT_HANDLE)(i + 1);
    }
    return 0;
}
static CK_RV m_FindObjects(CK_SESSION_HANDLE h, CK_OBJECT_HANDLE *out, CK_ULONG maxc, CK_ULONG *cnt) {
    (void)h; CK_ULONG n = 0;
    while (g_find_pos < g_find_count && n < maxc) out[n++] = g_find_list[g_find_pos++];
    *cnt = n; return 0;
}
static CK_RV m_FindObjectsFinal(CK_SESSION_HANDLE h) { (void)h; return 0; }
static CK_RV m_SignInit(CK_SESSION_HANDLE h, CK_MECHANISM *m, CK_OBJECT_HANDLE k) {
    (void)h; (void)m; (void)k; return 0;
}
static CK_RV m_Sign(CK_SESSION_HANDLE h, CK_BYTE *d, CK_ULONG dl, CK_BYTE *sig, CK_ULONG *sl) {
    (void)h; (void)d; (void)dl;
    if (!sig) { *sl = 16; return 0; }
    for (int i = 0; i < 16; i++) sig[i] = (CK_BYTE)(0xA0 + i);
    *sl = 16; return 0;
}
static CK_RV m_GenerateKeyPair(CK_SESSION_HANDLE h, CK_MECHANISM *m, CK_ATTRIBUTE *pt, CK_ULONG pc,
                               CK_ATTRIBUTE *st, CK_ULONG sc, CK_OBJECT_HANDLE *ph, CK_OBJECT_HANDLE *sh) {
    (void)h; (void)m; (void)pt; (void)pc;
    CK_RV rv = m_CreateObject(h, st, sc, sh);
    if (rv) return rv;
    g_objs[*sh - 1].cls = 3;
    g_objs[*sh - 1].key_type = (m->mechanism == 0xD4321006) ? 0x41 : (m->mechanism == 0x1040 ? 3 : 0);
    *ph = *sh;
    return 0;
}

static CK_FUNCTION_LIST g_funcs;

int mock_private_value_requested(void) { return g_private_value_requested; }

CK_RV C_GetFunctionList(CK_FUNCTION_LIST **pp) {
    memset(&g_funcs, 0, sizeof(g_funcs));
    g_funcs.version.major = 2; g_funcs.version.minor = 40;
    g_funcs.fn[0] = (void*)m_Initialize;
    g_funcs.fn[1] = (void*)m_Finalize;
    g_funcs.fn[4] = (void*)m_GetSlotList;
    g_funcs.fn[5] = (void*)m_GetSlotInfo;
    g_funcs.fn[6] = (void*)m_GetTokenInfo;
    g_funcs.fn[9] = (void*)m_InitToken;
    g_funcs.fn[10] = (void*)m_InitPIN;
    g_funcs.fn[11] = (void*)m_SetPIN;
    g_funcs.fn[12] = (void*)m_OpenSession;
    g_funcs.fn[13] = (void*)m_CloseSession;
    g_funcs.fn[18] = (void*)m_Login;
    g_funcs.fn[19] = (void*)m_Logout;
    g_funcs.fn[20] = (void*)m_CreateObject;
    g_funcs.fn[22] = (void*)m_DestroyObject;
    g_funcs.fn[24] = (void*)m_GetAttributeValue;
    g_funcs.fn[26] = (void*)m_FindObjectsInit;
    g_funcs.fn[27] = (void*)m_FindObjects;
    g_funcs.fn[28] = (void*)m_FindObjectsFinal;
    g_funcs.fn[42] = (void*)m_SignInit;
    g_funcs.fn[43] = (void*)m_Sign;
    g_funcs.fn[59] = (void*)m_GenerateKeyPair;
    *pp = &g_funcs;
    return 0;
}
"""


@unittest.skipUnless(
    __import__("sys").platform.startswith("linux") and __import__("shutil").which("gcc"),
    "Native C mock PKCS#11 test requires Linux + gcc",
)
class NativeMockPkcs11Tests(unittest.TestCase):
    def test_all_eight_pkcs11_operations_against_c_mock(self):
        import ctypes
        import subprocess

        with tempfile.TemporaryDirectory() as td:
            src = Path(td) / "mock_p11.c"
            so = Path(td) / "libmock_p11.so"
            src.write_text(_MOCK_PKCS11_C, encoding="utf-8")
            subprocess.run(["gcc", "-shared", "-fPIC", str(src), "-o", str(so)], check=True)

            base = {"serial": "MOCK0001", "reader": "Mock Rutoken Reader 00 00"}

            # Wrong PIN maps to pin_invalid (CKR_PIN_INCORRECT = 0xA0)
            with self.assertRaises(vendor_tokens.ProbeError) as ctx:
                vendor_tokens.execute_operation(so, {**base, "op": "list_objects", "pin": "00000000"})
            self.assertEqual(vendor_tokens._error_payload(ctx.exception)["code"], "pin_invalid")

            # 1. list_objects (never requests CKA_VALUE on private keys)
            objs = vendor_tokens.execute_operation(so, {**base, "op": "list_objects", "pin": "12345678"})
            self.assertTrue(objs["ok"])
            self.assertEqual(len(objs["objects"]), 1)
            self.assertEqual(objs["objects"][0]["class"], "private_key")

            # 2. change_pin (user)
            res = vendor_tokens.execute_operation(
                so, {**base, "op": "change_pin", "role": "user", "current_pin": "12345678", "new_pin": "11223344"}
            )
            self.assertTrue(res["ok"])

            # 3. unblock_pin (SO -> new user PIN)
            res = vendor_tokens.execute_operation(
                so, {**base, "op": "unblock_pin", "so_pin": "87654321", "new_user_pin": "55667788"}
            )
            self.assertTrue(res["ok"])

            # 4. generate_keypair (GOST-2012-512)
            gen = vendor_tokens.execute_operation(
                so, {**base, "op": "generate_keypair", "pin": "55667788", "algorithm": "GOST-2012-512", "label": "GostKey"}
            )
            self.assertTrue(gen["ok"])
            self.assertEqual(gen["algorithm"], "GOST-2012-512")

            # 5. import_cert (PEM)
            pem = vendor_tokens._parse_der_cert(_make_cert("Mock User", kep=True), "s1")["pem"]
            imp = vendor_tokens.execute_operation(
                so, {**base, "op": "import_cert", "pin": "55667788", "pem": pem, "label": "ImportedCert"}
            )
            self.assertTrue(imp["ok"])
            self.assertEqual(imp["label"], "ImportedCert")

            # 6. sign_test
            sig = vendor_tokens.execute_operation(
                so, {**base, "op": "sign_test", "pin": "55667788", "cka_id": "AABB"}
            )
            self.assertTrue(sig["ok"])
            self.assertEqual(sig["signature_len"], 16)

            # 7. delete_object
            rem = vendor_tokens.execute_operation(
                so, {**base, "op": "delete_object", "pin": "55667788", "obj_class": "certificate", "cka_id": imp["cka_id"]}
            )
            self.assertTrue(rem["ok"])
            self.assertEqual(rem["deleted"], 1)

            # 8. init_token
            init = vendor_tokens.execute_operation(
                so, {**base, "op": "init_token", "so_pin": "87654321", "label": "FreshToken", "new_user_pin": "12345678"}
            )
            self.assertTrue(init["ok"])
            self.assertEqual(init["label"], "FreshToken")

            # Verify CKA_VALUE was NEVER requested on any CKO_PRIVATE_KEY
            lib = ctypes.CDLL(str(so))
            self.assertEqual(lib.mock_private_value_requested(), 0)


if __name__ == "__main__":
    unittest.main()
