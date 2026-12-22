"""Experimental, read-only PKCS#11 inventory of vendor-installed middleware.

Native calls run in short-lived workers, not in the GUI process. No PIN, login,
private object enumeration, or token-changing operations are used. Sessions
are opened read-only solely to find public certificates.
"""
from __future__ import annotations

import ctypes as C
import json
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import threading
import unicodedata

MODULES = {
    "rutoken-ecp": ("Rutoken", "rtPKCS11ECP.dll", "librtpkcs11ecp.so", "librtpkcs11ecp.dylib"),
    "rutoken-legacy": ("Rutoken", "rtPKCS11.dll", "librtpkcs11.so", "librtpkcs11.dylib"),
    "jacarta": ("JaCarta", "jcPKCS11-2.dll", "libjcPKCS11-2.so", "jcPKCS11-2"),
}
MAX_ITEMS = 1024
MAX_RESULT = 2_000_000
TIMEOUT = 12
LOCK = threading.Lock()
U = C.c_ulong
B = C.c_ubyte
UNAVAILABLE = U(-1).value
PIN_FLAGS = {
    0x00000002: "CKF_WRITE_PROTECTED", 0x00000004: "CKF_LOGIN_REQUIRED",
    0x00000008: "CKF_USER_PIN_INITIALIZED", 0x00000100: "CKF_PROTECTED_AUTHENTICATION_PATH",
    0x00000400: "CKF_TOKEN_INITIALIZED", 0x00010000: "CKF_USER_PIN_COUNT_LOW",
    0x00020000: "CKF_USER_PIN_FINAL_TRY", 0x00040000: "CKF_USER_PIN_LOCKED",
    0x00080000: "CKF_USER_PIN_TO_BE_CHANGED", 0x00100000: "CKF_SO_PIN_COUNT_LOW",
    0x00200000: "CKF_SO_PIN_FINAL_TRY", 0x00400000: "CKF_SO_PIN_LOCKED",
    0x00800000: "CKF_SO_PIN_TO_BE_CHANGED",
}


class Struct(C.Structure):
    if sys.platform == "win32":
        _pack_ = 1


class Version(Struct):
    _fields_ = [("major", B), ("minor", B)]


class Info(Struct):
    _fields_ = [("cryptoki", Version), ("manufacturer", B * 32), ("flags", U),
                ("description", B * 32), ("library", Version)]


class SlotInfo(Struct):
    _fields_ = [("description", B * 64), ("manufacturer", B * 32), ("flags", U),
                ("hardware", Version), ("firmware", Version)]


class TokenInfo(Struct):
    _fields_ = [("label", B * 32), ("manufacturer", B * 32), ("model", B * 16),
                ("serial", B * 16), ("flags", U),
                *[(name, U) for name in (
                    "max_sessions", "sessions", "max_rw_sessions", "rw_sessions",
                    "max_pin", "min_pin", "total_public", "free_public",
                    "total_private", "free_private")],
                ("hardware", Version), ("firmware", Version), ("utc", B * 16)]


# The initial fields of the standard CK_FUNCTION_LIST (PKCS#11 v2.x/3.x).
# Use the table rather than assume the individual C_* exports exist.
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


def _bind(table, name, *args):
    address = getattr(table, name)
    if not address:
        raise ProbeError("missing_function")
    return C.CFUNCTYPE(U, *args)(address)


def _attribute(get_attr, session, obj, kind, limit):
    attr = Attribute(kind, None, 0)
    _check(get_attr(session, obj, C.byref(attr), 1))
    if not 0 < attr.length <= limit:
        raise ProbeError("attribute_limit")
    size = attr.length
    buf = (B * size)()
    attr.value = C.cast(buf, C.c_void_p)
    _check(get_attr(session, obj, C.byref(attr), 1))
    if attr.length > size:
        raise ProbeError("attribute_changed")
    return bytes(buf[:attr.length])


def _public_certificates(funcs, slot):
    """Public X.509 certificate metadata only; no login or private objects."""
    from hashlib import sha256
    from cryptography import x509

    open_session = _bind(funcs, "OpenSession", U, U, C.c_void_p, C.c_void_p, C.POINTER(U))
    close_session = _bind(funcs, "CloseSession", U)
    find_init = _bind(funcs, "FindObjectsInit", U, C.POINTER(Attribute), U)
    find = _bind(funcs, "FindObjects", U, C.POINTER(U), U, C.POINTER(U))
    find_final = _bind(funcs, "FindObjectsFinal", U)
    get_attr = _bind(funcs, "GetAttributeValue", U, U, C.POINTER(Attribute), U)
    session = U()
    _check(open_session(slot, 4, None, None, C.byref(session)))  # CKF_SERIAL_SESSION, read only
    try:
        # CKA_CLASS = CKO_CERTIFICATE and CKA_PRIVATE = CK_FALSE.
        kind, private = U(1), B(0)
        attrs = (Attribute * 2)(Attribute(0, C.cast(C.byref(kind), C.c_void_p), C.sizeof(kind)),
                                Attribute(2, C.cast(C.byref(private), C.c_void_p), C.sizeof(private)))
        _check(find_init(session, attrs, 2))
        try:
            certs = []
            unreadable = 0
            for _ in range(128):
                obj, count = U(), U()
                _check(find(session, C.byref(obj), 1, C.byref(count)))
                if not count.value:
                    return {"items": certs, "unreadable": unreadable, "limited": False}
                if count.value != 1:
                    raise ProbeError("object_count")
                try:
                    # Reconfirm class/private attributes before accessing public certificate DER.
                    objclass = _attribute(get_attr, session, obj, 0, C.sizeof(U))
                    objprivate = _attribute(get_attr, session, obj, 2, 1)
                    if len(objclass) != C.sizeof(U) or int.from_bytes(objclass, sys.byteorder) != 1 or objprivate != b"\0":
                        raise ProbeError("not_public_certificate")
                    der = _attribute(get_attr, session, obj, 0x11, 65536)
                    cert = x509.load_der_x509_certificate(der)
                    certs.append({
                        "sha256": sha256(der).hexdigest(),
                        "not_before": cert.not_valid_before_utc.isoformat(),
                        "not_after": cert.not_valid_after_utc.isoformat(),
                    })
                except (ProbeError, ValueError):
                    unreadable += 1
            return {"items": certs, "unreadable": unreadable, "limited": True}
        finally:
            find_final(session)
    finally:
        close_session(session)


def inspect_module(path: Path):
    # Windows PKCS#11 uses the C calling convention and packed structures.
    # Absolute load and restricted dependent-DLL search: never use PATH or CWD.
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
        result = {"status": "ok", "library": _version(info.library),
                  "cryptoki": _version(info.cryptoki), "description": _string(info.description),
                  "tokens": [], "errors": 0}
        for slot in _list(slots, 1):
            try:
                reader, token = SlotInfo(), TokenInfo()
                _check(slotinfo(slot, C.byref(reader)))
                _check(tokeninfo(slot, C.byref(token)))
                entry = {k: _string(getattr(token, k)) for k in ("label", "manufacturer", "model", "serial")}
                entry.update(reader=_string(reader.description), firmware=_version(token.firmware),
                             hardware=_version(token.hardware), flags=f"0x{token.flags:08X}",
                             pin_flags=[name for flag, name in PIN_FLAGS.items() if token.flags & flag],
                             min_pin=_number(token.min_pin), max_pin=_number(token.max_pin),
                             free_public=_number(token.free_public), total_public=_number(token.total_public),
                             free_private=_number(token.free_private), total_private=_number(token.total_private))
                try:
                    entry["mechanisms"] = [f"0x{x:08X}" for x in _list(mechanisms, slot)]
                except ProbeError:
                    entry["mechanisms"] = None
                try:
                    entry["certificates"] = _public_certificates(funcs, slot)
                except Exception:
                    # Optional read-only metadata: old SDKs and unsupported
                    # certificate encodings must not hide an otherwise readable token.
                    entry["certificates"] = None
                result["tokens"].append(entry)
            except ProbeError:
                result["errors"] += 1  # e.g. token removed while reading
        return result
    finally:
        if rv == 0:
            finalize(None)


def _protected_unix(path):
    try:
        # Validate resolved file and every ancestor, not writable by users.
        resolved = path.resolve(strict=True)
        for part in (resolved, *resolved.parents, *path.parents):
            st = part.stat()
            if st.st_uid != 0 or st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
                return None
        return resolved if resolved.is_file() else None
    except (OSError, RuntimeError):
        return None


def module_path(module):
    _, windows, linux, mac = MODULES[module]
    if sys.platform == "win32":
        buf = C.create_unicode_buffer(32768)
        size = C.windll.kernel32.GetSystemDirectoryW(buf, len(buf))
        if not 0 < size < len(buf):
            return None
        root = Path(buf.value)
        path = root / windows
        try:
            # No redirected module outside the OS-owned system directory.
            return path if path.is_file() and path.resolve(strict=True).parent == root.resolve(strict=True) and not path.is_symlink() else None
        except OSError:
            return None
    if sys.platform == "darwin":
        candidates = [Path("/usr/local/lib") / mac]
        if module == "rutoken-ecp":
            candidates += [Path("/Library/rtpkcs11ecp") / mac,
                           Path("/Library/Frameworks/rtpkcs11ecp.framework/Versions/Current/rtpkcs11ecp")]
        elif module == "jacarta":
            candidates += [Path("/usr/local/lib/libjcPKCS11-2.dylib"),
                           Path("/Library/Frameworks/jcPKCS11-2.framework/Versions/Current/jcPKCS11-2")]
    elif sys.platform.startswith("linux"):
        import platform
        arch = {"x86_64": "x86_64-linux-gnu", "aarch64": "aarch64-linux-gnu",
                "i686": "i386-linux-gnu"}.get(platform.machine())
        roots = ["/usr/lib", "/usr/lib64", "/usr/local/lib"]
        if arch:
            roots.append("/usr/lib/" + arch)
        candidates = [Path(root) / linux for root in roots]
    else:
        return None
    for candidate in candidates:
        safe = _protected_unix(candidate)
        if safe is not None:
            return safe
    return None


def worker(module, result_file):
    result = {"status": "error"}
    if module in MODULES:
        try:
            path = module_path(module)
            result = inspect_module(path) if path else {"status": "not_found"}
        except (OSError, ProbeError, ValueError, AttributeError):
            pass
    raw = json.dumps(result, ensure_ascii=True)
    Path(result_file).write_text(raw if len(raw) <= MAX_RESULT else '{"status":"error"}', encoding="utf-8")


def _command(module, result):
    if getattr(sys, "frozen", False):
        return [sys.executable, "--vendor-token-probe", module, str(result)]
    return [sys.executable, str(Path(__file__).resolve().parent.parent / "app.py"),
            "--vendor-token-probe", module, str(result)]


def inventory():
    if not LOCK.acquire(blocking=False):
        return {"busy": True, "modules": []}
    try:
        out = []
        # Explicit user-triggered operation. Temporary JSON never enters history,
        # diagnostics, network services or exported inventory.
        with tempfile.TemporaryDirectory(prefix="keymelier-pkcs11-") as directory:
            for module, (vendor, *_) in MODULES.items():
                target = Path(directory) / (module + ".json")
                result = {"status": "error"}
                try:
                    subprocess.run(_command(module, target), timeout=TIMEOUT, check=True,
                                   stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                   stderr=subprocess.DEVNULL, cwd=directory,
                                   **({"creationflags": subprocess.CREATE_NO_WINDOW} if sys.platform == "win32" else {}))
                    if target.stat().st_size <= MAX_RESULT:
                        result = json.loads(target.read_text(encoding="utf-8"))
                except subprocess.TimeoutExpired:
                    result = {"status": "timeout"}
                except (OSError, ValueError, subprocess.CalledProcessError):
                    pass
                out.append({"id": module, "vendor": vendor, **result})
        return {"busy": False, "modules": out}
    finally:
        LOCK.release()
