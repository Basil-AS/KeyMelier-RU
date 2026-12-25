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
from pathlib import Path
import re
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
}
VENDOR_MANUFACTURERS = {
    "Rutoken": "Aktiv (Rutoken)",
    "JaCarta": "Aladdin R.D. (JaCarta)",
    "ESMART": "ISBC (ESMART)",
}
VENDOR_FORM_FACTORS = {
    "Rutoken": "token-rutoken",
    "JaCarta": "token-jacarta",
    "ESMART": "token-esmart",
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
    0x00000006: "SHA1-RSA-PKCS",
    0x00000009: "RSA-OAEP",
    0x0000000D: "RSA-PSS",
    0x00000040: "SHA256-RSA-PKCS",
    0x00000041: "SHA384-RSA-PKCS",
    0x00000042: "SHA512-RSA-PKCS",
    0x00000043: "SHA256-RSA-PSS",
    0x00000250: "SHA-256",
    0x00000260: "SHA-384",
    0x00000270: "SHA-512",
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
)


class FunctionList(Struct):
    _fields_ = [("version", Version)] + [(name, C.c_void_p) for name in _FUNCTIONS]


class Attribute(Struct):
    _fields_ = [("type", U), ("value", C.c_void_p), ("length", U)]


class ProbeError(Exception):
    pass


def _check(rv):
    if rv:
        raise ProbeError(f"0x{rv:08X}")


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


def module_path(module: str) -> Path | None:
    _, windows, linux, mac = MODULES[module]
    if sys.platform == "win32":
        buf = C.create_unicode_buffer(32768)
        size = C.windll.kernel32.GetSystemDirectoryW(buf, len(buf))
        if not 0 < size < len(buf):
            return None
        root = Path(buf.value)
        path = root / windows
        try:
            return (
                path
                if path.is_file()
                and path.resolve(strict=True).parent == root.resolve(strict=True)
                and not path.is_symlink()
                else None
            )
        except OSError:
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


def build_records(inv: dict) -> list[dict]:
    """Convert vendor PKCS#11 inventory into KeyMelier TokenRecord state entries."""
    from keymelier_core.scanner import TokenRecord

    now = datetime.now(timezone.utc).isoformat()
    entries = []
    seen_ids: set[str] = set()
    ok_vendors: set[str] = set()
    for mod in inv.get("modules") or []:
        if mod.get("status") != "ok":
            continue
        mod_id = mod["id"]
        vendor = mod["vendor"]
        ok_vendors.add(vendor)
        for idx, tok in enumerate(mod.get("tokens") or [], 1):
            serial = tok.get("serial") or f"{mod_id}-{idx}"
            tok_id = f"pkcs11-{mod_id}-{serial.lower()}"
            if tok_id in seen_ids:
                continue
            seen_ids.add(tok_id)
            model = tok.get("model") or tok.get("label") or f"{vendor} PKCS#11"
            certs = (tok.get("certificates") or {}).get("items") or []
            pin_flags = tok.get("pin_flags") or []
            retired_ecp2 = vendor == "Rutoken" and _is_retired_ecp2(model)
            has_expired = any(c.get("expired") for c in certs)
            has_pin_warn = any(f in WARN_PIN_FLAGS for f in pin_flags)
            status = "WARNING" if (retired_ecp2 or has_expired or has_pin_warn) else "OK"
            fw = tok.get("firmware") or "—"
            hw = tok.get("hardware") or "—"
            info = {
                "module_id": mod_id,
                "vendor": vendor,
                "library": mod.get("library"),
                "cryptoki": mod.get("cryptoki"),
                "description": mod.get("description"),
                "reader": tok.get("reader") or "",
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
            }
            record = TokenRecord(
                id=tok_id,
                path=f"pkcs11://{mod_id}/{serial}",
                product_name=model,
                serial_number=serial,
                manufacturer=VENDOR_MANUFACTURERS.get(vendor, tok.get("manufacturer") or vendor),
                aaguid="00000000-0000-0000-0000-000000000000",
                fido2_versions=[f"PKCS#11 {mod.get('cryptoki') or '2.40'}"],
                extensions=["ГОСТ ТК 26"] if info["has_gost"] else ["PKI"],
                options={"pkcs11": True, "gost": info["has_gost"]},
                pin_protocols=[],
                max_cred_count=None,
                firmware_version_raw=None,
                firmware_version_str=f"{fw} (HW {hw})",
                first_seen=now,
                form_factor=VENDOR_FORM_FACTORS.get(vendor, "token-rutoken"),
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
