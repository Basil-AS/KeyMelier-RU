"""Clean-room read-only PKCS#11 & PC/SC integration for Rutoken, JaCarta & ESMART.

Uses only open standards:
- OASIS PKCS#11 v2.40 / v3.0 C ABI (C_GetFunctionList)
- TC 26 MR 26.2.007-2017 Russian GOST PKCS#11 mechanism constants
- Standard PC/SC CCID reader discovery via pyscard (read-only)

Native vendor PKCS#11 libraries run strictly inside short-lived isolated worker
processes (--vendor-token-probe), never inside the GUI process. No PIN, login,
private-object enumeration, or token-mutating operations are ever executed.
"""
from __future__ import annotations

import ctypes as C
from datetime import datetime, timedelta, timezone
from hashlib import sha1, sha256
import json
import os
from pathlib import Path
import re
import secrets
import stat
import subprocess
import sys
import tempfile
import threading
import unicodedata

MODULES = {
    "rutoken-ecp": ("Rutoken", "rtPKCS11ECP.dll", "librtpkcs11ecp.so", "librtpkcs11ecp.dylib"),
    "rutoken-legacy": ("Rutoken", "rtPKCS11.dll", "librtpkcs11.so", "librtpkcs11.dylib"),
    "jacarta": ("JaCarta", "jcPKCS11-2.dll", "libjcPKCS11-2.so", "libjcPKCS11-2.dylib"),
    "esmart": ("ESMART", "isbc_pkcs11_main.dll", "libisbc_pkcs11_main.so", "libisbc_pkcs11_main.dylib"),
    "opensc": ("OpenSC", "opensc-pkcs11.dll", "opensc-pkcs11.so", "opensc-pkcs11.so"),
}
VENDOR_MANUFACTURERS = {
    "Rutoken": "Aktiv (Rutoken)",
    "JaCarta": "Aladdin R.D. (JaCarta)",
    "ESMART": "ISBC (ESMART)",
    "OpenSC": "OpenSC (PKCS#11)",
}
VENDOR_FORM_FACTORS = {
    "Rutoken": "token-rutoken",
    "JaCarta": "token-jacarta",
    "ESMART": "token-esmart",
    "OpenSC": "token-esmart",
}
DEFAULT_PINS = {
    "Rutoken": {
        "user": [{"label": "Рутокен (User)", "value": "12345678"}],
        "so": [{"label": "Рутокен (Admin / SO)", "value": "87654321"}],
        "doc": "https://dev.rutoken.ru/",
    },
    "JaCarta": {
        "user": [
            {"label": "JaCarta ГОСТ (User)", "value": "1234567890"},
            {"label": "JaCarta PKI (User)", "value": "11111111"},
        ],
        "so": [
            {"label": "JaCarta ГОСТ (Admin / SO)", "value": "0987654321"},
            {"label": "JaCarta PKI (Admin / SO)", "value": "00000000"},
        ],
        "doc": "https://aladdin-rd.ru/support/downloads/jacarta/",
    },
    "ESMART": {
        "user": [{"label": "ESMART (User)", "value": "12345678"}],
        "so": [{"label": "ESMART (Admin / SO)", "value": "87654321"}],
        "doc": "https://esmart.ru/",
    },
}
USB_VENDOR_CATALOG = {
    "vendors": {
        0x0A89: "Aktiv (Rutoken)",
        0x24DC: "Aladdin R.D. (JaCarta)",
    },
    "products": {
        (0x0A89, 0x0025): ("Rutoken", "Рутокен Lite"),
    },
}


def normalize_reader_name(name: str) -> str:
    """Clean control characters, collapse spaces and trim trailing PC/SC slot index."""
    cleaned = "".join(ch for ch in (name or "") if not unicodedata.category(ch).startswith("C"))
    collapsed = re.sub(r"\s+", " ", cleaned).strip()
    trimmed = re.sub(r"\s+\d{2}\s+\d{2}$", "", collapsed).strip()
    return trimmed or collapsed


def identify_usb_device(vid: int, pid: int) -> dict | None:
    """Identify a known vendor token by USB VID/PID with explicit confidence level."""
    exact = USB_VENDOR_CATALOG["products"].get((vid, pid))
    if exact:
        vendor, model = exact
        return {
            "vid": f"{vid:04X}",
            "pid": f"{pid:04X}",
            "vendor": vendor,
            "manufacturer": VENDOR_MANUFACTURERS.get(vendor, vendor),
            "model": model,
            "confidence": "exact",
        }
    manufacturer = USB_VENDOR_CATALOG["vendors"].get(vid)
    if manufacturer:
        return {
            "vid": f"{vid:04X}",
            "pid": f"{pid:04X}",
            "vendor": "Rutoken" if vid == 0x0A89 else "JaCarta",
            "manufacturer": manufacturer,
            "model": None,
            "confidence": "vendor",
        }
    return None


def parse_atr(raw: bytes | str) -> dict:
    """Parse an ISO/IEC 7816-3 ATR (read-only, no hardware access)."""
    if isinstance(raw, str):
        compact = re.sub(r"[\s:-]+", "", raw)
        if not compact or len(compact) % 2 != 0:
            raise ValueError("Invalid ATR hex")
        data = bytes.fromhex(compact)
    else:
        data = bytes(raw)
    if len(data) < 2 or data[0] not in (0x3B, 0x3F):
        raise ValueError("Unsupported ATR TS byte")
    convention = "direct" if data[0] == 0x3B else "inverse"
    t0 = data[1]
    hist_len = t0 & 0x0F
    y = (t0 >> 4) & 0x0F
    idx = 2
    protocols: list[int] = []
    while y and idx < len(data):
        td = None
        for bit in (1, 2, 4, 8):
            if y & bit:
                if idx >= len(data):
                    raise ValueError("Truncated ATR interface bytes")
                if bit == 8:
                    td = data[idx]
                    proto = td & 0x0F
                    if proto not in protocols:
                        protocols.append(proto)
                idx += 1
        y = (td >> 4) & 0x0F if td is not None else 0
    if not protocols:
        protocols.append(0)
    hist = data[idx : idx + hist_len]
    ascii_hist = "".join(chr(b) if 0x20 <= b <= 0x7E else "." for b in hist)
    return {
        "atr": data.hex().upper(),
        "convention": convention,
        "protocols": [f"T={p}" for p in protocols],
        "historical_hex": hist.hex().upper(),
        "historical_ascii": ascii_hist,
    }

MAX_ITEMS = 1024
MAX_RESULT = 2_000_000
TIMEOUT = 12
LOCK = threading.Lock()
U = C.c_ulong
B = C.c_ubyte
UNAVAILABLE = U(-1).value

PIN_FLAGS = {
    0x00000002: "CKF_WRITE_PROTECTED",
    0x00000004: "CKF_LOGIN_REQUIRED",
    0x00000008: "CKF_USER_PIN_INITIALIZED",
    0x00000100: "CKF_PROTECTED_AUTHENTICATION_PATH",
    0x00000400: "CKF_TOKEN_INITIALIZED",
    0x00010000: "CKF_USER_PIN_COUNT_LOW",
    0x00020000: "CKF_USER_PIN_FINAL_TRY",
    0x00040000: "CKF_USER_PIN_LOCKED",
    0x00080000: "CKF_USER_PIN_TO_BE_CHANGED",
    0x00100000: "CKF_SO_PIN_COUNT_LOW",
    0x00200000: "CKF_SO_PIN_FINAL_TRY",
    0x00400000: "CKF_SO_PIN_LOCKED",
    0x00800000: "CKF_SO_PIN_TO_BE_CHANGED",
}

WARN_PIN_FLAGS = {
    "CKF_USER_PIN_COUNT_LOW",
    "CKF_USER_PIN_FINAL_TRY",
    "CKF_USER_PIN_LOCKED",
    "CKF_USER_PIN_TO_BE_CHANGED",
    "CKF_SO_PIN_FINAL_TRY",
    "CKF_SO_PIN_LOCKED",
}

# OASIS PKCS#11 v2.40 + TC 26 MR 26.2.007-2017 mechanism names
MECHANISM_NAMES = {
    0x00000000: "RSA-KeyGen",
    0x00000001: "RSA-PKCS",
    0x00000003: "RSA-X509",
    0x00000005: "MD5-RSA-PKCS",
    0x00000006: "SHA1-RSA-PKCS",
    0x00000009: "RSA-OAEP",
    0x0000000D: "RSA-PSS",
    0x00000040: "SHA256-RSA-PKCS",
    0x00000041: "SHA384-RSA-PKCS",
    0x00000042: "SHA512-RSA-PKCS",
    0x00000043: "SHA256-RSA-PSS",
    0x00000120: "DES-KeyGen",
    0x00000121: "DES-ECB",
    0x00000122: "DES-CBC",
    0x00000130: "DES2-KeyGen",
    0x00000131: "DES3-KeyGen",
    0x00000132: "DES3-ECB",
    0x00000133: "DES3-CBC",
    0x00000200: "MD2",
    0x00000210: "MD5",
    0x00000211: "MD5-HMAC",
    0x00000220: "SHA-1",
    0x00000221: "SHA-1-HMAC",
    0x00000250: "SHA-256",
    0x00000251: "SHA-256-HMAC",
    0x00000260: "SHA-384",
    0x00000261: "SHA-384-HMAC",
    0x00000270: "SHA-512",
    0x00000271: "SHA-512-HMAC",
    0x00000350: "Generic-Secret-KeyGen",
    0x00001040: "EC-KeyGen",
    0x00001041: "ECDSA",
    0x00001042: "ECDSA-SHA1",
    0x00001044: "ECDSA-SHA256",
    0x00001045: "ECDSA-SHA384",
    0x00001046: "ECDSA-SHA512",
    0x00001050: "ECDH1-Derive",
    0x00001055: "EC-Edwards-KeyGen",
    0x00001057: "EdDSA",
    0x00001080: "AES-KeyGen",
    0x00001081: "AES-ECB",
    0x00001082: "AES-CBC",
    0x00001085: "AES-CBC-PAD",
    0x00001087: "AES-GCM",
    # Standard OASIS GOST 2001/2012
    0x00001200: "ГОСТ Р 34.10 (KeyGen)",
    0x00001201: "ГОСТ Р 34.10 (Подпись)",
    0x00001202: "ГОСТ Р 34.10 + Р 34.11",
    0x00001203: "ГОСТ Р 34.10 (KeyWrap)",
    0x00001204: "ГОСТ Р 34.10 (Derive)",
    0x00001210: "ГОСТ Р 34.11-94",
    0x00001211: "ГОСТ Р 34.11-94 HMAC",
    0x00001220: "ГОСТ 28147-89 (KeyGen)",
    0x00001221: "ГОСТ 28147-89 ECB",
    0x00001222: "ГОСТ 28147-89",
    0x00001223: "ГОСТ 28147-89 MAC",
    0x00001224: "ГОСТ 28147-89 KeyWrap",
    # TC 26 MR 26.2.007-2017 extended GOST-2012 / Streebog / Magma / Kuznyechik (0xD4321000 / 0x80001200)
    0xD4321006: "ГОСТ Р 34.10-2012 (512 KeyGen)",
    0xD4321007: "ГОСТ Р 34.10-2012 (512)",
    0xD4321008: "ГОСТ Р 34.10-2012 (512 + Стрибог)",
    0xD4321009: "ГОСТ Р 34.10-2012 (256 + Стрибог)",
    0xD4321012: "Стрибог-256 (ГОСТ Р 34.11-2012)",
    0xD4321013: "Стрибог-512 (ГОСТ Р 34.11-2012)",
    0xD4321014: "Стрибог-256 HMAC",
    0xD4321015: "Стрибог-512 HMAC",
    0xD4321016: "VKO ГОСТ Р 34.10-2012 (256)",
    0xD4321017: "VKO ГОСТ Р 34.10-2012 (512)",
    0xD4321018: "Кузнечик (ГОСТ Р 34.12-2015)",
    0xD4321019: "Магма (ГОСТ Р 34.12-2015)",
    0xD4321020: "KExp15",
}

GOST_KEY_OIDS = {
    "1.2.643.7.1.1.1.1": "ГОСТ Р 34.10-2012 (256)",
    "1.2.643.7.1.1.1.2": "ГОСТ Р 34.10-2012 (512)",
    "1.2.643.2.2.19": "ГОСТ Р 34.10-2001",
    "1.2.840.113549.1.1.1": "RSA",
    "1.2.840.10045.2.1": "ECDSA",
    "1.3.101.112": "Ed25519",
}
KEP_SUBJECT_OIDS = {"1.2.643.100.1", "1.2.643.100.3", "1.2.643.100.4", "1.2.643.3.131.1.1"}


def decode_mechanism(code: int) -> str:
    return MECHANISM_NAMES.get(code, f"0x{code:08X}")


class Struct(C.Structure):
    if sys.platform == "win32":
        _pack_ = 1


class Version(Struct):
    _fields_ = [("major", B), ("minor", B)]


class Info(Struct):
    _fields_ = [
        ("cryptoki", Version), ("manufacturer", B * 32), ("flags", U),
        ("description", B * 32), ("library", Version),
    ]


class SlotInfo(Struct):
    _fields_ = [
        ("description", B * 64), ("manufacturer", B * 32), ("flags", U),
        ("hardware", Version), ("firmware", Version),
    ]


class TokenInfo(Struct):
    _fields_ = [
        ("label", B * 32), ("manufacturer", B * 32), ("model", B * 16),
        ("serial", B * 16), ("flags", U),
        *[(name, U) for name in (
            "max_sessions", "sessions", "max_rw_sessions", "rw_sessions",
            "max_pin", "min_pin", "total_public", "free_public",
            "total_private", "free_private")],
        ("hardware", Version), ("firmware", Version), ("utc", B * 16),
    ]


_FUNCTIONS = (
    "Initialize", "Finalize", "GetInfo", "GetFunctionList", "GetSlotList",
    "GetSlotInfo", "GetTokenInfo", "GetMechanismList", "GetMechanismInfo",
    "InitToken", "InitPIN", "SetPIN", "OpenSession", "CloseSession",
    "CloseAllSessions", "GetSessionInfo", "GetOperationState", "SetOperationState",
    "Login", "Logout", "CreateObject", "CopyObject", "DestroyObject", "GetObjectSize",
    "GetAttributeValue", "SetAttributeValue", "FindObjectsInit", "FindObjects",
    "FindObjectsFinal",
    "EncryptInit", "Encrypt", "EncryptUpdate", "EncryptFinal",
    "DecryptInit", "Decrypt", "DecryptUpdate", "DecryptFinal",
    "DigestInit", "Digest", "DigestUpdate", "DigestKey", "DigestFinal",
    "SignInit", "Sign", "SignUpdate", "SignFinal", "SignRecoverInit", "SignRecover",
    "VerifyInit", "Verify", "VerifyUpdate", "VerifyFinal", "VerifyRecoverInit", "VerifyRecover",
    "DigestEncryptUpdate", "DecryptDigestUpdate", "SignEncryptUpdate", "DecryptVerifyUpdate",
    "GenerateKey", "GenerateKeyPair", "WrapKey", "UnwrapKey", "DeriveKey",
    "SeedRandom", "GenerateRandom", "GetFunctionStatus", "CancelFunction", "WaitForSlotEvent",
)


class FunctionList(Struct):
    _fields_ = [("version", Version)] + [(name, C.c_void_p) for name in _FUNCTIONS]


class Attribute(Struct):
    _fields_ = [("type", U), ("value", C.c_void_p), ("length", U)]


class Mechanism(Struct):
    _fields_ = [("mechanism", U), ("parameter", C.c_void_p), ("parameter_len", U)]


class ProbeError(Exception):
    def __init__(self, code: str, rv: int | None = None):
        super().__init__(code)
        self.code = code
        self.rv = rv


def _check(rv):
    if rv:
        raise ProbeError(f"0x{rv:08X}", rv=rv)


def _version(v):
    return f"{v.major}.{v.minor}"


def _string(raw):
    value = bytes(raw).decode("utf-8", errors="replace").strip(" \0")
    return "".join(ch for ch in value if not unicodedata.category(ch).startswith("C"))


def _number(value):
    return None if value == UNAVAILABLE else value


def _bind(funcs, name, *argtypes):
    ptr = getattr(funcs, name)
    if not ptr:
        raise ProbeError(f"missing_{name}")
    return C.CFUNCTYPE(U, *argtypes)(ptr)


def _list(fn, *prefix):
    count = U()
    _check(fn(*prefix, None, C.byref(count)))
    for _ in range(3):
        if count.value > MAX_ITEMS:
            raise ProbeError("limit")
        if not count.value:
            return []
        capacity = count.value
        array = (U * capacity)()
        rv = fn(*prefix, array, C.byref(count))
        if rv == 0x150 or count.value > capacity:  # CKR_BUFFER_TOO_SMALL
            continue
        _check(rv)
        return list(array[:count.value])
    raise ProbeError("changed")


def _attribute(get_attr, session, obj, attr_type, max_len):
    probe = Attribute(attr_type, None, 0)
    _check(get_attr(session, obj, C.byref(probe), 1))
    if probe.length == UNAVAILABLE or not 0 < probe.length <= max_len:
        raise ProbeError("attr_len")
    buf = (B * probe.length)()
    read = Attribute(attr_type, C.cast(buf, C.c_void_p), probe.length)
    _check(get_attr(session, obj, C.byref(read), 1))
    return bytes(buf[:read.length])


def _cert_cn(name) -> str:
    from cryptography.x509.oid import NameOID
    for oid in (NameOID.COMMON_NAME, NameOID.ORGANIZATION_NAME):
        attrs = name.get_attributes_for_oid(oid)
        if attrs and attrs[0].value:
            return str(attrs[0].value)[:120]
    return name.rfc4514_string()[:120]


def _parse_der_cert(der: bytes, slot_id: str, label: str = "") -> dict:
    from cryptography import x509
    from cryptography.hazmat.primitives.serialization import Encoding

    cert = x509.load_der_x509_certificate(der)
    now = datetime.now(timezone.utc)
    not_before = cert.not_valid_before_utc
    not_after = cert.not_valid_after_utc
    oid_str = cert.public_key_algorithm_oid.dotted_string
    algorithm = GOST_KEY_OIDS.get(oid_str, oid_str)
    if algorithm == "RSA":
        try:
            algorithm = f"RSA-{cert.public_key().key_size}"
        except Exception:
            pass
    elif algorithm == "ECDSA":
        try:
            algorithm = f"ECC {cert.public_key().curve.name}"
        except Exception:
            pass
    kep = any(attr.oid.dotted_string in KEP_SUBJECT_OIDS for attr in cert.subject)
    subject = _cert_cn(cert.subject)
    issuer = _cert_cn(cert.issuer)
    fp = sha256(der).hexdigest().upper()
    return {
        "slot": slot_id,
        "label": label[:80] if label else "",
        "subject": subject,
        "issuer": issuer,
        "self_signed": cert.subject == cert.issuer,
        "not_before": not_before.isoformat(),
        "not_after": not_after.isoformat(),
        "expired": not_after < now,
        "expires_soon": now <= not_after <= now + timedelta(days=60),
        "algorithm": algorithm,
        "kep": kep,
        "sha256": fp[:16],
        "sha256_full": fp,
        "pem": cert.public_bytes(Encoding.PEM).decode("ascii"),
    }


def _public_certificates(funcs, slot):
    open_session = _bind(funcs, "OpenSession", U, U, C.c_void_p, C.c_void_p, C.POINTER(U))
    close_session = _bind(funcs, "CloseSession", U)
    find_init = _bind(funcs, "FindObjectsInit", U, C.POINTER(Attribute), U)
    find_objs = _bind(funcs, "FindObjects", U, C.POINTER(U), U, C.POINTER(U))
    find_final = _bind(funcs, "FindObjectsFinal", U)
    get_attr = _bind(funcs, "GetAttributeValue", U, U, C.POINTER(Attribute), U)

    session = U()
    _check(open_session(slot, 0x00000004, None, None, C.byref(session)))  # CKF_SERIAL_SESSION (RO)
    try:
        cert_class = U(0x00000001)  # CKO_CERTIFICATE
        cert_type = U(0x00000000)   # CKC_X_509
        tpl = (Attribute * 2)(
            Attribute(0x00000000, C.cast(C.byref(cert_class), C.c_void_p), C.sizeof(U)),
            Attribute(0x00000080, C.cast(C.byref(cert_type), C.c_void_p), C.sizeof(U)),
        )
        _check(find_init(session, tpl, 2))
        try:
            handles = (U * 64)()
            found = U()
            _check(find_objs(session, handles, 64, C.byref(found)))
            certs = []
            unreadable = 0
            for idx, obj in enumerate(handles[:found.value], 1):
                try:
                    der = _attribute(get_attr, session, obj, 0x00000011, 65536)  # CKA_VALUE
                    try:
                        label = _string(_attribute(get_attr, session, obj, 0x00000003, 256))  # CKA_LABEL
                    except ProbeError:
                        label = ""
                    certs.append(_parse_der_cert(der, f"pkcs11-{idx}", label))
                except (ProbeError, ValueError):
                    unreadable += 1
            return {"items": certs, "unreadable": unreadable, "limited": found.value >= 64}
        finally:
            find_final(session)
    finally:
        close_session(session)


def inspect_module(path: Path) -> dict:
    # Absolute load and restricted dependent-DLL search on Windows (LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | SYSTEM32).
    lib = C.CDLL(str(path), **({"winmode": 0x900} if sys.platform == "win32" else {}))
    get_list = lib.C_GetFunctionList
    get_list.argtypes = [C.POINTER(C.POINTER(FunctionList))]
    get_list.restype = U
    table = C.POINTER(FunctionList)()
    _check(get_list(C.byref(table)))
    if not table or table.contents.version.major not in (2, 3):
        raise ProbeError("unsupported_abi")
    funcs = table.contents
    initialize = _bind(funcs, "Initialize", C.c_void_p)
    finalize = _bind(funcs, "Finalize", C.c_void_p)
    get_info = _bind(funcs, "GetInfo", C.POINTER(Info))
    slots = _bind(funcs, "GetSlotList", B, C.POINTER(U), C.POINTER(U))
    slotinfo = _bind(funcs, "GetSlotInfo", U, C.POINTER(SlotInfo))
    tokeninfo = _bind(funcs, "GetTokenInfo", U, C.POINTER(TokenInfo))
    mechanisms = _bind(funcs, "GetMechanismList", U, C.POINTER(U), C.POINTER(U))
    rv = initialize(None)
    if rv != 0x191:  # CKR_CRYPTOKI_ALREADY_INITIALIZED
        _check(rv)
    try:
        info = Info()
        _check(get_info(C.byref(info)))
        result = {
            "status": "ok",
            "library": _version(info.library),
            "cryptoki": _version(info.cryptoki),
            "description": _string(info.description),
            "tokens": [],
            "errors": 0,
        }
        for slot in _list(slots, 1):
            try:
                reader, token = SlotInfo(), TokenInfo()
                _check(slotinfo(slot, C.byref(reader)))
                _check(tokeninfo(slot, C.byref(token)))
                entry = {k: _string(getattr(token, k)) for k in ("label", "manufacturer", "model", "serial")}
                entry.update(
                    reader=_string(reader.description),
                    firmware=_version(token.firmware),
                    hardware=_version(token.hardware),
                    flags=f"0x{token.flags:08X}",
                    pin_flags=[name for flag, name in PIN_FLAGS.items() if token.flags & flag],
                    min_pin=_number(token.min_pin),
                    max_pin=_number(token.max_pin),
                    free_public=_number(token.free_public),
                    total_public=_number(token.total_public),
                    free_private=_number(token.free_private),
                    total_private=_number(token.total_private),
                )
                try:
                    raw_mechs = _list(mechanisms, slot)
                    entry["mechanisms"] = [decode_mechanism(m) for m in raw_mechs]
                    entry["has_gost"] = any("ГОСТ" in name or "Стрибог" in name or "Кузнечик" in name or "Магма" in name
                                            for name in entry["mechanisms"])
                except ProbeError:
                    entry["mechanisms"] = None
                    entry["has_gost"] = False
                try:
                    entry["certificates"] = _public_certificates(funcs, slot)
                except Exception:
                    entry["certificates"] = None
                result["tokens"].append(entry)
            except ProbeError:
                result["errors"] += 1
        return result
    finally:
        if rv == 0:
            finalize(None)


def _protected_unix(path: Path) -> Path | None:
    try:
        resolved = path.resolve(strict=True)
        for part in (resolved, *resolved.parents, *path.parents):
            st = part.stat()
            if st.st_uid != 0 or st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
                return None
        return resolved if resolved.is_file() else None
    except (OSError, RuntimeError):
        return None


def _safe_win_dll(path: Path, allowed_parent: Path) -> Path | None:
    try:
        return (
            path
            if path.is_file()
            and path.resolve(strict=True).parent == allowed_parent.resolve(strict=True)
            and not path.is_symlink()
            else None
        )
    except OSError:
        return None


def module_path(module: str) -> Path | None:
    _, windows, linux, mac = MODULES[module]
    if sys.platform == "win32":
        buf = C.create_unicode_buffer(32768)
        size = C.windll.kernel32.GetSystemDirectoryW(buf, len(buf))
        if 0 < size < len(buf):
            root = Path(buf.value)
            hit = _safe_win_dll(root / windows, root)
            if hit is not None:
                return hit
        if module == "opensc":
            pf = os.environ.get("ProgramFiles")
            if pf:
                osc_dir = Path(pf) / "OpenSC Project" / "OpenSC" / "pkcs11"
                hit = _safe_win_dll(osc_dir / windows, osc_dir)
                if hit is not None:
                    return hit
        return None
    if sys.platform == "darwin":
        candidates = [Path("/usr/local/lib") / mac]
        if module == "rutoken-ecp":
            candidates += [
                Path("/Library/rtpkcs11ecp") / mac,
                Path("/Library/Frameworks/rtpkcs11ecp.framework/Versions/Current/rtpkcs11ecp"),
            ]
        elif module == "jacarta":
            candidates += [
                Path("/Library/Frameworks/jcPKCS11-2.framework/Versions/Current/jcPKCS11-2"),
            ]
        elif module == "opensc":
            candidates += [
                Path("/Library/OpenSC/lib") / mac,
                Path("/opt/homebrew/lib") / mac,
            ]
    elif sys.platform.startswith("linux"):
        import platform
        arch = {
            "x86_64": "x86_64-linux-gnu",
            "aarch64": "aarch64-linux-gnu",
            "i686": "i386-linux-gnu",
        }.get(platform.machine())
        roots = ["/usr/lib", "/usr/lib64", "/usr/local/lib"]
        if arch:
            roots.append("/usr/lib/" + arch)
            if module == "opensc":
                roots.append(f"/usr/lib/{arch}/pkcs11")
        candidates = [Path(root) / linux for root in roots]
        if module == "rutoken-ecp":
            candidates += [Path("/opt/aktivco/rtpkcs11ecp/x86_64") / linux]
    else:
        return None
    for candidate in candidates:
        safe = _protected_unix(candidate)
        if safe is not None:
            return safe
    return None


def inspect_pcsc_readers() -> list[dict]:
    """Read-only PC/SC CCID reader discovery to flag hardware without PKCS#11 middleware."""
    out = []
    try:
        from smartcard.System import readers
        for rdr in readers():
            name = str(rdr)
            low = name.lower()
            vendor = None
            if "rutoken" in low or "aktiv" in low:
                vendor = "Rutoken"
            elif "jacarta" in low or "aladdin" in low:
                vendor = "JaCarta"
            elif "esmart" in low or "isbc" in low:
                vendor = "ESMART"
            if vendor:
                out.append({"reader": name[:120], "vendor": vendor})
    except Exception:
        pass
    return out


def worker(module: str, result_file: str) -> None:
    result = {"status": "error"}
    if module in MODULES:
        try:
            path = module_path(module)
            result = inspect_module(path) if path else {"status": "not_found"}
        except (OSError, ProbeError, ValueError, AttributeError):
            pass
    raw = json.dumps(result, ensure_ascii=True)
    Path(result_file).write_text(raw if len(raw) <= MAX_RESULT else '{"status":"error"}', encoding="utf-8")


def _command(module: str, result: Path) -> list[str]:
    if getattr(sys, "frozen", False):
        return [sys.executable, "--vendor-token-probe", module, str(result)]
    return [
        sys.executable,
        str(Path(__file__).resolve().parent.parent / "app.py"),
        "--vendor-token-probe",
        module,
        str(result),
    ]


def _op_command() -> list[str]:
    if getattr(sys, "frozen", False):
        return [sys.executable, "--vendor-token-op"]
    return [
        sys.executable,
        str(Path(__file__).resolve().parent.parent / "app.py"),
        "--vendor-token-op",
    ]


def inventory() -> dict:
    if not LOCK.acquire(blocking=False):
        return {"busy": True, "modules": [], "pcsc_readers": []}
    try:
        out = []
        with tempfile.TemporaryDirectory(prefix="keymelier-pkcs11-") as directory:
            for module, (vendor, *_) in MODULES.items():
                target = Path(directory) / (module + ".json")
                result = {"status": "error"}
                try:
                    subprocess.run(
                        _command(module, target),
                        timeout=TIMEOUT,
                        check=True,
                        stdin=subprocess.DEVNULL,
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                        cwd=directory,
                        **({"creationflags": subprocess.CREATE_NO_WINDOW} if sys.platform == "win32" else {}),
                    )
                    if target.stat().st_size <= MAX_RESULT:
                        result = json.loads(target.read_text(encoding="utf-8"))
                except subprocess.TimeoutExpired:
                    result = {"status": "timeout"}
                except (OSError, ValueError, subprocess.CalledProcessError):
                    pass
                out.append({"id": module, "vendor": vendor, **result})
        return {"busy": False, "modules": out, "pcsc_readers": inspect_pcsc_readers()}
    finally:
        LOCK.release()


def _is_retired_ecp2(model: str) -> bool:
    low = (model or "").lower()
    return "ecp 2.0" in low or "эцп 2.0" in low or "rutoken ecp 2" in low


def _resolve_vendor(mod_vendor: str, tok: dict) -> str:
    if mod_vendor != "OpenSC":
        return mod_vendor
    hay = " ".join(str(tok.get(k) or "") for k in ("manufacturer", "model", "label", "reader")).lower()
    if "rutoken" in hay or "aktiv" in hay:
        return "Rutoken"
    if "jacarta" in hay or "aladdin" in hay:
        return "JaCarta"
    if "esmart" in hay or "isbc" in hay:
        return "ESMART"
    return "OpenSC"


def build_records(inv: dict) -> list[dict]:
    """Convert vendor PKCS#11 inventory into KeyMelier TokenRecord state entries."""
    from keymelier_core.scanner import TokenRecord

    now = datetime.now(timezone.utc).isoformat()
    entries = []
    seen_ids: set[str] = set()
    seen_physical: set[tuple[str, str, str]] = set()
    ok_vendors: set[str] = set()
    for mod in inv.get("modules") or []:
        if mod.get("status") != "ok":
            continue
        mod_id = mod["id"]
        mod_vendor = mod["vendor"]
        if mod_vendor != "OpenSC":
            ok_vendors.add(mod_vendor)
        for idx, tok in enumerate(mod.get("tokens") or [], 1):
            resolved_vendor = _resolve_vendor(mod_vendor, tok)
            ok_vendors.add(resolved_vendor)
            raw_serial = (tok.get("serial") or "").strip()
            reader_raw = (tok.get("reader") or "").strip()
            phys_keys: list[tuple[str, str, str]] = []
            if raw_serial:
                phys_keys.append(("serial", resolved_vendor.lower(), raw_serial.lower()))
            if reader_raw:
                phys_keys.append(("reader", resolved_vendor.lower(), reader_raw.lower()))
            if any(pk in seen_physical for pk in phys_keys):
                continue
            serial = raw_serial or f"{mod_id}-{idx}"
            tok_id = f"pkcs11-{mod_id}-{serial.lower()}"
            if tok_id in seen_ids:
                continue
            seen_ids.add(tok_id)
            for pk in phys_keys:
                seen_physical.add(pk)
            model = tok.get("model") or tok.get("label") or f"{resolved_vendor} PKCS#11"
            certs = (tok.get("certificates") or {}).get("items") or []
            pin_flags = tok.get("pin_flags") or []
            retired_ecp2 = resolved_vendor == "Rutoken" and _is_retired_ecp2(model)
            has_expired = any(c.get("expired") for c in certs)
            has_pin_warn = any(f in WARN_PIN_FLAGS for f in pin_flags)
            status = "WARNING" if (retired_ecp2 or has_expired or has_pin_warn) else "OK"
            fw = tok.get("firmware") or "—"
            hw = tok.get("hardware") or "—"
            info = {
                "module_id": mod_id,
                "vendor": resolved_vendor,
                "library": mod.get("library"),
                "cryptoki": mod.get("cryptoki"),
                "description": mod.get("description"),
                "reader": reader_raw,
                "label": tok.get("label") or "",
                "model": model,
                "hardware": hw,
                "firmware": fw,
                "flags": tok.get("flags") or "",
                "pin_flags": pin_flags,
                "min_pin": tok.get("min_pin"),
                "max_pin": tok.get("max_pin"),
                "free_public": tok.get("free_public"),
                "total_public": tok.get("total_public"),
                "free_private": tok.get("free_private"),
                "total_private": tok.get("total_private"),
                "mechanisms": (tok.get("mechanisms") or [])[:48],
                "mechanism_count": len(tok.get("mechanisms") or []),
                "has_gost": bool(tok.get("has_gost")),
                "certificate_count": len(certs),
                "expired_certificates": sum(1 for c in certs if c.get("expired")),
                "expiring_certificates": sum(1 for c in certs if c.get("expires_soon")),
                "retired_ecp2": retired_ecp2,
                "default_pins": DEFAULT_PINS.get(resolved_vendor),
            }
            record = TokenRecord(
                id=tok_id,
                path=f"pkcs11://{mod_id}/{serial}",
                product_name=model,
                serial_number=serial,
                manufacturer=VENDOR_MANUFACTURERS.get(resolved_vendor, tok.get("manufacturer") or resolved_vendor),
                aaguid="00000000-0000-0000-0000-000000000000",
                fido2_versions=[f"PKCS#11 {mod.get('cryptoki') or '2.40'}"],
                extensions=["ГОСТ ТК 26"] if info["has_gost"] else ["PKI"],
                options={"pkcs11": True, "gost": info["has_gost"]},
                pin_protocols=[],
                max_cred_count=None,
                firmware_version_raw=None,
                firmware_version_str=f"{fw} (HW {hw})",
                first_seen=now,
                form_factor=VENDOR_FORM_FACTORS.get(resolved_vendor, "token-rutoken"),
                min_pin_length=tok.get("min_pin") or 4,
                security_status=status,
                serial_source="pkcs11",
                is_pkcs11=True,
                pkcs11_info=info,
            )
            entries.append({"record": record, "info": info, "certificates": certs})

    for rdr in inv.get("pcsc_readers") or []:
        vendor = rdr.get("vendor")
        reader_name = (rdr.get("reader") or "").strip()
        if not reader_name or vendor not in VENDOR_MANUFACTURERS or vendor in ok_vendors:
            continue
        if ("reader", vendor.lower(), reader_name.lower()) in seen_physical:
            continue
        digest = sha1(reader_name.encode("utf-8")).hexdigest()[:10]
        tok_id = f"pcsc-{vendor.lower()}-{digest}"
        if tok_id in seen_ids:
            continue
        seen_ids.add(tok_id)
        display_model = normalize_reader_name(reader_name) or reader_name
        info = {
            "module_id": None,
            "vendor": vendor,
            "reader": reader_name,
            "middleware": "missing",
            "missing": [f"PKCS#11 модуль {vendor}"],
            "model": display_model,
            "hardware": "—",
            "firmware": "—",
            "pin_flags": [],
            "mechanisms": [],
            "mechanism_count": 0,
            "has_gost": False,
            "certificate_count": 0,
            "expired_certificates": 0,
            "expiring_certificates": 0,
            "retired_ecp2": False,
            "default_pins": DEFAULT_PINS.get(vendor),
        }
        record = TokenRecord(
            id=tok_id,
            path=f"pcsc://{vendor.lower()}/{digest}",
            product_name=display_model,
            serial_number=tok_id,
            manufacturer=VENDOR_MANUFACTURERS[vendor],
            aaguid="00000000-0000-0000-0000-000000000000",
            fido2_versions=[],
            extensions=["PC/SC"],
            options={"pkcs11": True, "middleware_missing": True},
            pin_protocols=[],
            max_cred_count=None,
            firmware_version_raw=None,
            firmware_version_str="—",
            first_seen=now,
            form_factor=VENDOR_FORM_FACTORS.get(vendor, "token-rutoken"),
            min_pin_length=4,
            security_status="WARNING",
            serial_source="pkcs11",
            is_pkcs11=True,
            pkcs11_info=info,
        )
        entries.append({"record": record, "info": info, "certificates": []})
    return entries


# ── PKCS#11 management operations (isolated worker via stdin/stdout) ─────────

_CKR_ERRORS = {
    0x000000A0: ("pin_invalid", "Неверный PIN-код."),
    0x000000A1: ("pin_invalid", "Неверный PIN-код."),
    0x000000A2: ("invalid_input", "Недопустимая длина PIN-кода."),
    0x000000A3: ("pin_expired", "Срок действия PIN истёк — требуется смена."),
    0x000000A4: ("pin_locked", "PIN-код заблокирован. Разблокируйте через PIN администратора (SO)."),
    0x000000E0: ("not_found", "Токен отключён."),
    0x000000E2: ("unsupported", "Токен защищён от записи."),
    0x00000070: ("unsupported", "Токен не поддерживает выбранный алгоритм."),
    0x00000054: ("unsupported", "Операция не поддерживается модулем PKCS#11."),
    0x00000101: ("pin_required", "Требуется вход по PIN."),
}

_OBJ_CLASS_MAP = {
    "data": 0x00000000,
    "certificate": 0x00000001,
    "public_key": 0x00000002,
    "private_key": 0x00000003,
}
_OBJ_CLASS_NAMES = {v: k for k, v in _OBJ_CLASS_MAP.items()}
_KEY_TYPE_NAMES = {
    0x00000000: "RSA",
    0x00000003: "EC",
    0x00000030: "ГОСТ Р 34.10-2001",
    0x00000040: "ГОСТ Р 34.10-2012 (256)",
    0x00000041: "ГОСТ Р 34.10-2012 (512)",
}
_EC_P256_OID_DER = bytes([0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07])
_GOST256_PARAM_DER = bytes([0x06, 0x07, 0x2A, 0x85, 0x03, 0x02, 0x02, 0x23, 0x01])
_GOST512_PARAM_DER = bytes([0x06, 0x09, 0x2A, 0x85, 0x03, 0x07, 0x01, 0x02, 0x01, 0x02, 0x01])


def _attr_ulong(attr_type: int, value: int):
    buf = U(value)
    return Attribute(attr_type, C.cast(C.byref(buf), C.c_void_p), C.sizeof(U)), buf


def _attr_bool(attr_type: int, value: bool):
    buf = B(1 if value else 0)
    return Attribute(attr_type, C.cast(C.byref(buf), C.c_void_p), 1), buf


def _attr_bytes(attr_type: int, data: bytes):
    buf = C.create_string_buffer(data, len(data)) if data else (B * 1)()
    return Attribute(attr_type, C.cast(buf, C.c_void_p) if data else None, len(data)), buf


def _build_template(items: list[tuple[Attribute, object]]):
    arr = (Attribute * len(items))(*[a for a, _ in items])
    keep = [b for _, b in items]
    return arr, len(items), keep


def _opt_attr_bytes(get_attr, session, obj, attr_type: int, max_len: int) -> bytes | None:
    try:
        return _attribute(get_attr, session, obj, attr_type, max_len)
    except ProbeError:
        return None


def _opt_attr_ulong(get_attr, session, obj, attr_type: int) -> int | None:
    raw = _opt_attr_bytes(get_attr, session, obj, attr_type, C.sizeof(U))
    if raw is None or len(raw) != C.sizeof(U):
        return None
    return U.from_buffer_copy(raw).value


def _opt_attr_bool(get_attr, session, obj, attr_type: int) -> bool | None:
    raw = _opt_attr_bytes(get_attr, session, obj, attr_type, 1)
    return bool(raw[0]) if raw else None


def _find_slot(funcs, serial: str, reader: str) -> int:
    slots_fn = _bind(funcs, "GetSlotList", B, C.POINTER(U), C.POINTER(U))
    slotinfo_fn = _bind(funcs, "GetSlotInfo", U, C.POINTER(SlotInfo))
    tokeninfo_fn = _bind(funcs, "GetTokenInfo", U, C.POINTER(TokenInfo))
    want_serial = (serial or "").strip().lower()
    want_reader = (reader or "").strip().lower()
    fallback = None
    for slot in _list(slots_fn, 1):
        si, ti = SlotInfo(), TokenInfo()
        try:
            _check(slotinfo_fn(slot, C.byref(si)))
            _check(tokeninfo_fn(slot, C.byref(ti)))
        except ProbeError:
            continue
        cur_serial = _string(ti.serial).lower()
        cur_reader = _string(si.description).lower()
        if want_serial and cur_serial == want_serial:
            return slot
        if want_reader and cur_reader == want_reader:
            fallback = slot
    if fallback is not None:
        return fallback
    raise ProbeError("not_found", rv=0x000000E0)


def _pin_bytes(pin: str) -> tuple[C.Array, int]:
    raw = str(pin).encode("utf-8")
    if not 1 <= len(raw) <= 128:
        raise ProbeError("invalid_input", rv=0x000000A2)
    buf = (B * len(raw)).from_buffer_copy(raw)
    return buf, len(raw)


def _find_matching_objects(funcs, session: int, tpl_items: list[tuple[Attribute, object]], limit: int = 128) -> list[int]:
    find_init = _bind(funcs, "FindObjectsInit", U, C.POINTER(Attribute), U)
    find_objs = _bind(funcs, "FindObjects", U, C.POINTER(U), U, C.POINTER(U))
    find_final = _bind(funcs, "FindObjectsFinal", U)
    if tpl_items:
        tpl, count, _keep = _build_template(tpl_items)
        _check(find_init(session, tpl, count))
    else:
        _check(find_init(session, None, 0))
    try:
        handles = (U * limit)()
        found = U()
        _check(find_objs(session, handles, limit, C.byref(found)))
        return list(handles[: found.value])
    finally:
        find_final(session)


def execute_operation(path: Path, req: dict) -> dict:
    """Execute a single PKCS#11 management operation on a resolved library path."""
    op = str(req.get("op") or "")
    lib = C.CDLL(str(path), **({"winmode": 0x900} if sys.platform == "win32" else {}))
    get_list = lib.C_GetFunctionList
    get_list.argtypes = [C.POINTER(C.POINTER(FunctionList))]
    get_list.restype = U
    table = C.POINTER(FunctionList)()
    _check(get_list(C.byref(table)))
    if not table or table.contents.version.major not in (2, 3):
        raise ProbeError("unsupported_abi")
    funcs = table.contents
    initialize = _bind(funcs, "Initialize", C.c_void_p)
    finalize = _bind(funcs, "Finalize", C.c_void_p)
    rv = initialize(None)
    if rv != 0x191:
        _check(rv)
    try:
        slot = _find_slot(funcs, req.get("serial") or "", req.get("reader") or "")
        open_session = _bind(funcs, "OpenSession", U, U, C.c_void_p, C.c_void_p, C.POINTER(U))
        close_session = _bind(funcs, "CloseSession", U)
        login = _bind(funcs, "Login", U, U, C.POINTER(B), U)
        logout = _bind(funcs, "Logout", U)

        if op == "init_token":
            so_buf, so_len = _pin_bytes(req.get("so_pin") or "")
            label_raw = (str(req.get("label") or "KeyMelier").encode("utf-8")[:32]).ljust(32, b" ")
            label_buf = (B * 32).from_buffer_copy(label_raw)
            init_token = _bind(funcs, "InitToken", U, C.POINTER(B), U, C.POINTER(B))
            _check(init_token(slot, so_buf, so_len, label_buf))
            new_user_pin = req.get("new_user_pin") or ""
            if new_user_pin:
                up_buf, up_len = _pin_bytes(new_user_pin)
                init_pin = _bind(funcs, "InitPIN", U, C.POINTER(B), U)
                session = U()
                _check(open_session(slot, 0x00000006, None, None, C.byref(session)))  # SERIAL | RW
                logged_in = False
                try:
                    _check(login(session.value, 0, so_buf, so_len))  # CKU_SO
                    logged_in = True
                    _check(init_pin(session.value, up_buf, up_len))
                finally:
                    if logged_in:
                        logout(session.value)
                    close_session(session.value)
            return {"ok": True, "op": op, "label": label_raw.decode("utf-8", errors="replace").strip()}

        rw = op in {"change_pin", "unblock_pin", "generate_keypair", "import_cert", "delete_object"}
        flags = 0x00000006 if rw else 0x00000004
        session = U()
        _check(open_session(slot, flags, None, None, C.byref(session)))
        sid = session.value
        logged_in = False
        try:
            if op == "change_pin":
                role = "so" if req.get("role") == "so" else "user"
                cur_buf, cur_len = _pin_bytes(req.get("current_pin") or "")
                new_buf, new_len = _pin_bytes(req.get("new_pin") or "")
                set_pin = _bind(funcs, "SetPIN", U, C.POINTER(B), U, C.POINTER(B), U)
                _check(login(sid, 0 if role == "so" else 1, cur_buf, cur_len))
                logged_in = True
                _check(set_pin(sid, cur_buf, cur_len, new_buf, new_len))
                return {"ok": True, "op": op, "role": role}

            if op == "unblock_pin":
                so_buf, so_len = _pin_bytes(req.get("so_pin") or "")
                new_buf, new_len = _pin_bytes(req.get("new_user_pin") or "")
                init_pin = _bind(funcs, "InitPIN", U, C.POINTER(B), U)
                _check(login(sid, 0, so_buf, so_len))
                logged_in = True
                _check(init_pin(sid, new_buf, new_len))
                return {"ok": True, "op": op}

            # User-role operations
            pin_buf, pin_len = _pin_bytes(req.get("pin") or "")
            _check(login(sid, 1, pin_buf, pin_len))  # CKU_USER
            logged_in = True

            if op == "list_objects":
                get_attr = _bind(funcs, "GetAttributeValue", U, U, C.POINTER(Attribute), U)
                objs = _find_matching_objects(funcs, sid, [], limit=128)
                out_items = []
                for idx, obj in enumerate(objs, 1):
                    cls_val = _opt_attr_ulong(get_attr, sid, obj, 0x00000000)  # CKA_CLASS
                    cls_name = _OBJ_CLASS_NAMES.get(cls_val, f"0x{cls_val:08X}" if cls_val is not None else "unknown")
                    raw_label = _opt_attr_bytes(get_attr, sid, obj, 0x00000003, 256)  # CKA_LABEL
                    raw_id = _opt_attr_bytes(get_attr, sid, obj, 0x00000102, 128)  # CKA_ID
                    item = {
                        "class": cls_name,
                        "label": _string(raw_label) if raw_label else "",
                        "cka_id": raw_id.hex().upper() if raw_id else "",
                    }
                    if cls_name in ("public_key", "private_key"):
                        kt = _opt_attr_ulong(get_attr, sid, obj, 0x00000100)  # CKA_KEY_TYPE
                        item["key_type"] = _KEY_TYPE_NAMES.get(kt, f"0x{kt:08X}" if kt is not None else "—")
                        item["can_sign"] = _opt_attr_bool(get_attr, sid, obj, 0x00000108)  # CKA_SIGN
                        item["extractable"] = _opt_attr_bool(get_attr, sid, obj, 0x00000162)  # CKA_EXTRACTABLE
                        bits = _opt_attr_ulong(get_attr, sid, obj, 0x00000121)  # CKA_MODULUS_BITS
                        if bits:
                            item["bits"] = bits
                    elif cls_name == "certificate":
                        # Only public X.509 certificate value; never request CKA_VALUE on private keys.
                        der = _opt_attr_bytes(get_attr, sid, obj, 0x00000011, 65536)
                        if der:
                            try:
                                parsed = _parse_der_cert(der, f"pkcs11-obj-{idx}", item["label"])
                                item["subject"] = parsed["subject"]
                                item["issuer"] = parsed["issuer"]
                                item["algorithm"] = parsed["algorithm"]
                                item["not_after"] = parsed["not_after"]
                                item["expired"] = parsed["expired"]
                                item["kep"] = parsed["kep"]
                                item["sha256"] = parsed["sha256"]
                            except Exception:
                                pass
                    out_items.append(item)
                return {"ok": True, "op": op, "objects": out_items}

            if op == "generate_keypair":
                algorithm = str(req.get("algorithm") or "RSA-2048")
                label = str(req.get("label") or f"KeyMelier-{algorithm}")[:64]
                cka_id = secrets.token_bytes(8)
                label_bytes = label.encode("utf-8")
                gen_kp = _bind(
                    funcs, "GenerateKeyPair",
                    U, C.POINTER(Mechanism), C.POINTER(Attribute), U,
                    C.POINTER(Attribute), U, C.POINTER(U), C.POINTER(U),
                )
                pub_items = [
                    _attr_bool(0x00000001, True),        # CKA_TOKEN
                    _attr_bool(0x0000010A, True),        # CKA_VERIFY
                    _attr_bytes(0x00000003, label_bytes),  # CKA_LABEL
                    _attr_bytes(0x00000102, cka_id),     # CKA_ID
                ]
                priv_items = [
                    _attr_bool(0x00000001, True),        # CKA_TOKEN
                    _attr_bool(0x00000002, True),        # CKA_PRIVATE
                    _attr_bool(0x00000103, True),        # CKA_SENSITIVE
                    _attr_bool(0x00000162, False),       # CKA_EXTRACTABLE
                    _attr_bool(0x00000108, True),        # CKA_SIGN
                    _attr_bytes(0x00000003, label_bytes),
                    _attr_bytes(0x00000102, cka_id),
                ]
                if algorithm == "RSA-2048":
                    mech = Mechanism(0x00000000, None, 0)  # CKM_RSA_PKCS_KEY_PAIR_GEN
                    pub_items.append(_attr_ulong(0x00000121, 2048))  # CKA_MODULUS_BITS
                    pub_items.append(_attr_bytes(0x00000122, bytes([0x01, 0x00, 0x01])))  # CKA_PUBLIC_EXPONENT
                elif algorithm == "EC-P256":
                    mech = Mechanism(0x00001040, None, 0)  # CKM_EC_KEY_PAIR_GEN
                    pub_items.append(_attr_bytes(0x00000180, _EC_P256_OID_DER))  # CKA_EC_PARAMS
                elif algorithm == "GOST-2012-256":
                    mech = Mechanism(0x00001200, None, 0)  # CKM_GOSTR3410_KEY_PAIR_GEN
                    pub_items.append(_attr_bytes(0x00000250, _GOST256_PARAM_DER))  # CKA_GOSTR3410_PARAMS
                elif algorithm == "GOST-2012-512":
                    mech = Mechanism(0xD4321006, None, 0)  # CKM_GOSTR3410_512_KEY_PAIR_GEN
                    pub_items.append(_attr_bytes(0x00000250, _GOST512_PARAM_DER))
                else:
                    raise ProbeError("unsupported", rv=0x00000070)
                pub_tpl, pub_n, _k1 = _build_template(pub_items)
                priv_tpl, priv_n, _k2 = _build_template(priv_items)
                pub_h, priv_h = U(), U()
                _check(gen_kp(sid, C.byref(mech), pub_tpl, pub_n, priv_tpl, priv_n, C.byref(pub_h), C.byref(priv_h)))
                return {"ok": True, "op": op, "algorithm": algorithm, "label": label, "cka_id": cka_id.hex().upper()}

            if op == "import_cert":
                from cryptography import x509
                from cryptography.hazmat.primitives.serialization import Encoding

                pem_text = str(req.get("pem") or "").strip()
                try:
                    cert = x509.load_pem_x509_certificate(pem_text.encode("ascii"))
                except Exception:
                    raise ProbeError("invalid_cert") from None
                der = cert.public_bytes(Encoding.DER)
                subject_der = cert.subject.public_bytes()
                label = (str(req.get("label") or "").strip() or _cert_cn(cert.subject))[:64]
                cka_id_hex = re.sub(r"[^0-9a-fA-F]", "", str(req.get("cka_id") or ""))
                cka_id = bytes.fromhex(cka_id_hex) if cka_id_hex and len(cka_id_hex) % 2 == 0 else secrets.token_bytes(8)
                create_obj = _bind(funcs, "CreateObject", U, C.POINTER(Attribute), U, C.POINTER(U))
                tpl, n, _k = _build_template([
                    _attr_ulong(0x00000000, 0x00000001),  # CKO_CERTIFICATE
                    _attr_ulong(0x00000080, 0x00000000),  # CKC_X_509
                    _attr_bool(0x00000001, True),         # CKA_TOKEN
                    _attr_bytes(0x00000011, der),         # CKA_VALUE
                    _attr_bytes(0x00000101, subject_der),  # CKA_SUBJECT
                    _attr_bytes(0x00000003, label.encode("utf-8")),
                    _attr_bytes(0x00000102, cka_id),
                ])
                handle = U()
                _check(create_obj(sid, tpl, n, C.byref(handle)))
                return {"ok": True, "op": op, "label": label, "cka_id": cka_id.hex().upper()}

            if op == "sign_test":
                get_attr = _bind(funcs, "GetAttributeValue", U, U, C.POINTER(Attribute), U)
                sign_init = _bind(funcs, "SignInit", U, C.POINTER(Mechanism), U)
                sign_fn = _bind(funcs, "Sign", U, C.POINTER(B), U, C.POINTER(B), C.POINTER(U))
                tpl_items = [_attr_ulong(0x00000000, 0x00000003)]  # CKO_PRIVATE_KEY
                cka_id_hex = re.sub(r"[^0-9a-fA-F]", "", str(req.get("cka_id") or ""))
                if cka_id_hex and len(cka_id_hex) % 2 == 0:
                    tpl_items.append(_attr_bytes(0x00000102, bytes.fromhex(cka_id_hex)))
                elif req.get("label"):
                    tpl_items.append(_attr_bytes(0x00000003, str(req["label"]).encode("utf-8")))
                objs = _find_matching_objects(funcs, sid, tpl_items, limit=4)
                if not objs:
                    raise ProbeError("not_found", rv=0x000000E0)
                key_h = objs[0]
                kt = _opt_attr_ulong(get_attr, sid, key_h, 0x00000100)
                if kt == 0x00000000:
                    candidates = [(0x00000040, b"KeyMelier-PKCS11-SelfTest"), (0x00000001, sha256(b"KeyMelier-PKCS11-SelfTest").digest())]
                elif kt == 0x00000003:
                    candidates = [(0x00001044, b"KeyMelier-PKCS11-SelfTest"), (0x00001041, sha256(b"KeyMelier-PKCS11-SelfTest").digest())]
                elif kt == 0x00000041:
                    candidates = [(0xD4321008, b"KeyMelier-PKCS11-SelfTest"), (0xD4321007, sha256(b"KeyMelier-PKCS11-SelfTest").digest())]
                else:
                    candidates = [(0xD4321009, b"KeyMelier-PKCS11-SelfTest"), (0x00001201, sha256(b"KeyMelier-PKCS11-SelfTest").digest())]
                last_err: ProbeError | None = None
                for mech_code, data in candidates:
                    mech = Mechanism(mech_code, None, 0)
                    rv_init = sign_init(sid, C.byref(mech), key_h)
                    if rv_init != 0:
                        last_err = ProbeError(f"0x{rv_init:08X}", rv=rv_init)
                        continue
                    data_buf = (B * len(data)).from_buffer_copy(data)
                    sig_len = U()
                    _check(sign_fn(sid, data_buf, len(data), None, C.byref(sig_len)))
                    if not 0 < sig_len.value <= 4096:
                        raise ProbeError("sig_len")
                    sig_buf = (B * sig_len.value)()
                    _check(sign_fn(sid, data_buf, len(data), sig_buf, C.byref(sig_len)))
                    sig_bytes = bytes(sig_buf[: sig_len.value])
                    return {
                        "ok": True,
                        "op": op,
                        "mechanism": decode_mechanism(mech_code),
                        "signature_len": len(sig_bytes),
                        "signature_preview": sig_bytes.hex().upper()[:32],
                    }
                raise last_err or ProbeError("unsupported", rv=0x00000070)

            if op == "delete_object":
                obj_class = str(req.get("obj_class") or "")
                if obj_class not in _OBJ_CLASS_MAP:
                    raise ProbeError("invalid_input")
                tpl_items = [_attr_ulong(0x00000000, _OBJ_CLASS_MAP[obj_class])]
                cka_id_hex = re.sub(r"[^0-9a-fA-F]", "", str(req.get("cka_id") or ""))
                if cka_id_hex and len(cka_id_hex) % 2 == 0:
                    tpl_items.append(_attr_bytes(0x00000102, bytes.fromhex(cka_id_hex)))
                elif req.get("label"):
                    tpl_items.append(_attr_bytes(0x00000003, str(req["label"]).encode("utf-8")))
                else:
                    raise ProbeError("invalid_input")
                objs = _find_matching_objects(funcs, sid, tpl_items, limit=4)
                if not objs:
                    raise ProbeError("not_found", rv=0x000000E0)
                destroy = _bind(funcs, "DestroyObject", U, U)
                _check(destroy(sid, objs[0]))
                return {"ok": True, "op": op, "deleted": 1}

            raise ProbeError("unsupported", rv=0x00000054)
        finally:
            if logged_in:
                logout(sid)
            close_session(sid)
    finally:
        if rv == 0:
            finalize(None)


def _error_payload(err: Exception) -> dict:
    if isinstance(err, ProbeError):
        if err.rv in _CKR_ERRORS:
            code, msg = _CKR_ERRORS[err.rv]
            return {"ok": False, "code": code, "error": msg}
        if err.code == "invalid_cert":
            return {"ok": False, "code": "invalid_input", "error": "Некорректный формат PEM-сертификата."}
        if err.code == "not_found":
            return {"ok": False, "code": "not_found", "error": "Токен или объект не найден."}
        return {"ok": False, "code": "error", "error": f"Ошибка PKCS#11 ({err.code})."}
    return {"ok": False, "code": "error", "error": "Операция PKCS#11 не выполнена."}


def op_worker() -> None:
    """Isolated worker for PKCS#11 management ops; reads JSON request from stdin, writes JSON to stdout."""
    try:
        raw_in = sys.stdin.buffer.read(MAX_RESULT)
        req = json.loads(raw_in.decode("utf-8"))
        module = str(req.get("module_id") or "")
        if module not in MODULES:
            out = {"ok": False, "code": "invalid_input", "error": "Неизвестный модуль PKCS#11."}
        else:
            path = module_path(module)
            if path is None:
                out = {"ok": False, "code": "not_found", "error": "Библиотека PKCS#11 не установлена."}
            else:
                out = execute_operation(path, req)
    except Exception as e:
        out = _error_payload(e)
    sys.stdout.buffer.write(json.dumps(out, ensure_ascii=True).encode("utf-8"))
    sys.stdout.buffer.flush()


def run_operation(module_id: str, serial: str, reader: str, op: str, payload: dict) -> dict:
    """Run a PKCS#11 management operation in an isolated subprocess without secrets in argv or disk."""
    from keymelier_core.pin import PinError

    if module_id not in MODULES:
        raise PinError("Неизвестный модуль PKCS#11.", "invalid_input")
    req = {"module_id": module_id, "serial": serial, "reader": reader, "op": op, **(payload or {})}
    raw_in = json.dumps(req, ensure_ascii=True).encode("utf-8")
    with LOCK:
        try:
            proc = subprocess.run(
                _op_command(),
                input=raw_in,
                capture_output=True,
                timeout=30,
                **({"creationflags": subprocess.CREATE_NO_WINDOW} if sys.platform == "win32" else {}),
            )
        except subprocess.TimeoutExpired:
            raise PinError("Превышено время ожидания ответа от токена.", "busy", status=409) from None
        except OSError:
            raise PinError("Не удалось запустить рабочий процесс PKCS#11.", "error", status=500) from None
    if len(proc.stdout) > MAX_RESULT or not proc.stdout:
        raise PinError("Операция PKCS#11 не вернула результат.", "error", status=500)
    try:
        res = json.loads(proc.stdout.decode("utf-8"))
    except ValueError:
        raise PinError("Некорректный ответ рабочего процесса PKCS#11.", "error", status=500) from None
    if not res.get("ok"):
        code = res.get("code") or "error"
        status = 404 if code == "not_found" else 400 if code in ("invalid_input", "pin_invalid", "pin_locked", "pin_expired", "pin_required", "unsupported") else 500
        raise PinError(res.get("error") or "Операция PKCS#11 не выполнена.", code, status=status)
    return res
