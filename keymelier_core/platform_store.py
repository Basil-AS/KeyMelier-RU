"""Read-only inspection of OS platform authenticators, credential stores and
personal X.509 certificates (Windows Hello / CertStore, macOS Keychain / Touch ID,
Linux Secret Service).

Never writes to the OS keychain, certificate store or Windows Hello, never
prompts for a PIN or Touch ID, and never reads or retains passwords or private
key material.
"""

from __future__ import annotations

import csv
import ctypes
import hashlib
import io
import json
import logging
import platform
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, rsa

from keymelier_core import storage, sync
from keymelier_core.scanner import TokenRecord

logger = logging.getLogger(__name__)

PLATFORM_META = {
    "win32": {
        "token_id": "platform-windows",
        "product_name": "Windows Hello",
        "manufacturer": "Microsoft",
        "aaguid": "08987058-cadc-4b81-b6e1-30de50dcbe96",
        "form_factor": "platform-windows",
        "authenticator": "windows_hello",
        "store_label": "Windows Credential Manager & CertStore",
    },
    "darwin": {
        "token_id": "platform-macos",
        "product_name": "macOS Keychain & Touch ID",
        "manufacturer": "Apple",
        "aaguid": "fbfc3007-154e-4ecc-8c0b-6e020557d7bd",
        "form_factor": "platform-macos",
        "authenticator": "macos_keychain",
        "store_label": "macOS Keychain & Secure Enclave",
    },
    "linux": {
        "token_id": "platform-linux",
        "product_name": "Linux Secret Service",
        "manufacturer": "Linux",
        "aaguid": "00000000-0000-0000-0000-000000000001",
        "form_factor": "platform-linux",
        "authenticator": "linux_secret_service",
        "store_label": "Linux Secret Service",
    },
}

MAX_IMPORT_BYTES = 5_000_000
MAX_IMPORT_ENTRIES = 2000
MAX_CERTIFICATES = 50
MAX_CERT_PEM_BYTES = 2 * 1024 * 1024
_DOMAIN_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$")
_CSV_URL_COLS = ("rp_id", "rpid", "url", "urls", "website", "domain", "login_uri", "origin")
_CSV_USER_COLS = ("user_name", "username", "login_username", "account", "user", "email")
_CSV_NAME_COLS = ("rp_name", "title", "name", "service", "website_name")
_CSV_DISPLAY_COLS = ("display_name", "display")


def _platform_key(plat: str | None = None) -> str:
    p = plat or sys.platform
    if p == "win32":
        return "win32"
    if p == "darwin":
        return "darwin"
    return "linux"


def platform_token_id(plat: str | None = None) -> str:
    return PLATFORM_META[_platform_key(plat)]["token_id"]


def _machine_serial(plat: str) -> str:
    raw = sync.machine_id(lambda: "local")
    return hashlib.sha256(f"platform|{plat}|{raw}".encode("utf-8")).hexdigest()[:8]


def _inspect_keyring() -> tuple[bool, str | None]:
    try:
        backend = storage._native_keyring()
        return True, type(backend).__module__
    except Exception:
        try:
            import keyring
            return False, type(keyring.get_keyring()).__module__
        except Exception:
            return False, None


def _inspect_smartcards() -> int:
    try:
        from smartcard.System import readers
        return len(readers())
    except Exception:
        return 0


def _cert_algorithm(cert: x509.Certificate) -> str:
    pub = cert.public_key()
    if isinstance(pub, rsa.RSAPublicKey):
        return f"RSA {pub.key_size}"
    if isinstance(pub, ec.EllipticCurvePublicKey):
        name = pub.curve.name.upper()
        if "256" in name:
            return "ECC P-256"
        if "384" in name:
            return "ECC P-384"
        if "521" in name:
            return "ECC P-521"
        return f"ECC {pub.curve.name}"
    if isinstance(pub, ed25519.Ed25519PublicKey):
        return "Ed25519"
    if isinstance(pub, ed448.Ed448PublicKey):
        return "Ed448"
    return type(pub).__name__


def _is_end_entity(cert: x509.Certificate) -> bool:
    try:
        bc = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
        return not bc.ca
    except x509.ExtensionNotFound:
        return True
    except Exception:
        return False


def _parse_x509_cert(cert: x509.Certificate, pem_text: str, *, slot_id: str,
                     has_private_key: bool | None = None, provider: str | None = None) -> dict:
    now = datetime.now(timezone.utc)
    not_before = cert.not_valid_before_utc
    not_after = cert.not_valid_after_utc
    expired = now > not_after
    expires_soon = (not expired) and (not_after - now).days <= 30
    return {
        "slot": slot_id,
        "subject": cert.subject.rfc4514_string(),
        "issuer": cert.issuer.rfc4514_string(),
        "self_signed": cert.subject == cert.issuer,
        "not_before": not_before.isoformat(),
        "not_after": not_after.isoformat(),
        "expired": expired,
        "expires_soon": expires_soon,
        "algorithm": _cert_algorithm(cert),
        "sha256": cert.fingerprint(hashes.SHA256()).hex()[:16].upper(),
        "has_private_key": has_private_key,
        "provider": provider,
        "pem": pem_text,
    }


# ── Windows (webauthn.dll + crypt32.dll) ─────────────────────────────────────

class _WebAuthnGetCredentialsOptions(ctypes.Structure):
    _fields_ = [
        ("dwVersion", ctypes.c_uint32),
        ("pwszRpId", ctypes.c_wchar_p),
        ("bBrowserInPrivateMode", ctypes.c_int32),
    ]


class _WebAuthnRpEntity(ctypes.Structure):
    _fields_ = [
        ("dwVersion", ctypes.c_uint32),
        ("pwszId", ctypes.c_wchar_p),
        ("pwszName", ctypes.c_wchar_p),
        ("pwszIcon", ctypes.c_wchar_p),
    ]


class _WebAuthnUserEntity(ctypes.Structure):
    _fields_ = [
        ("dwVersion", ctypes.c_uint32),
        ("cbId", ctypes.c_uint32),
        ("pbId", ctypes.POINTER(ctypes.c_ubyte)),
        ("pwszName", ctypes.c_wchar_p),
        ("pwszIcon", ctypes.c_wchar_p),
        ("pwszDisplayName", ctypes.c_wchar_p),
    ]


class _WebAuthnCredentialDetails(ctypes.Structure):
    _fields_ = [
        ("dwVersion", ctypes.c_uint32),
        ("cbCredentialID", ctypes.c_uint32),
        ("pbCredentialID", ctypes.POINTER(ctypes.c_ubyte)),
        ("pRpInformation", ctypes.POINTER(_WebAuthnRpEntity)),
        ("pUserInformation", ctypes.POINTER(_WebAuthnUserEntity)),
        ("bRemovable", ctypes.c_int32),
        ("bBackedUp", ctypes.c_int32),
    ]


class _WebAuthnCredentialDetailsList(ctypes.Structure):
    _fields_ = [
        ("cCredentialDetails", ctypes.c_uint32),
        ("ppCredentialDetails", ctypes.POINTER(ctypes.POINTER(_WebAuthnCredentialDetails))),
    ]


class _CertContext(ctypes.Structure):
    _fields_ = [
        ("dwCertEncodingType", ctypes.c_uint32),
        ("pbCertEncoded", ctypes.POINTER(ctypes.c_ubyte)),
        ("cbCertEncoded", ctypes.c_uint32),
        ("pCertInfo", ctypes.c_void_p),
        ("hCertStore", ctypes.c_void_p),
    ]


class _CryptKeyProvInfo(ctypes.Structure):
    _fields_ = [
        ("pwszContainerName", ctypes.c_wchar_p),
        ("pwszProvName", ctypes.c_wchar_p),
        ("dwProvType", ctypes.c_uint32),
        ("dwFlags", ctypes.c_uint32),
        ("cProvParam", ctypes.c_uint32),
        ("rgProvParam", ctypes.c_void_p),
        ("dwKeySpec", ctypes.c_uint32),
    ]


def _bind_cfunc(fn, argtypes, restype):
    if hasattr(fn, "argtypes"):
        fn.argtypes = argtypes
        fn.restype = restype
    return fn


def _inspect_windows_webauthn(dll=None) -> dict:
    info = {
        "available": False,
        "biometrics": False,
        "webauthn_api_version": 0,
        "passkey_list_api": False,
        "passkey_list_ok": False,
        "passkey_list_error": None,
        "credentials": [],
    }
    try:
        if dll is None:
            dll = ctypes.WinDLL("webauthn.dll")
        get_ver = _bind_cfunc(dll.WebAuthnGetApiVersionNumber, [], ctypes.c_uint32)
        api_version = int(get_ver())
        info["webauthn_api_version"] = api_version
        avail_fn = _bind_cfunc(dll.WebAuthnIsUserVerifyingPlatformAuthenticatorAvailable,
                               [ctypes.POINTER(ctypes.c_int32)], ctypes.c_long)
        avail = ctypes.c_int32(0)
        if avail_fn(ctypes.byref(avail)) == 0 and avail.value:
            info["available"] = True
            info["biometrics"] = True
        if api_version >= 4 and hasattr(dll, "WebAuthnGetPlatformCredentialList"):
            info["passkey_list_api"] = True
            get_list = _bind_cfunc(
                dll.WebAuthnGetPlatformCredentialList,
                [ctypes.POINTER(_WebAuthnGetCredentialsOptions), ctypes.POINTER(ctypes.POINTER(_WebAuthnCredentialDetailsList))],
                ctypes.c_long,
            )
            free_list = _bind_cfunc(
                dll.WebAuthnFreePlatformCredentialList,
                [ctypes.POINTER(_WebAuthnCredentialDetailsList)],
                None,
            )
            opts = _WebAuthnGetCredentialsOptions(1, None, 0)
            list_ptr = ctypes.POINTER(_WebAuthnCredentialDetailsList)()
            hr = int(get_list(ctypes.byref(opts), ctypes.byref(list_ptr)))
            try:
                if hr == 0 and list_ptr:
                    info["passkey_list_ok"] = True
                    details = list_ptr.contents
                    for idx in range(min(int(details.cCredentialDetails), MAX_IMPORT_ENTRIES)):
                        item_ptr = details.ppCredentialDetails[idx]
                        if not item_ptr:
                            continue
                        item = item_ptr.contents
                        rp = item.pRpInformation.contents if item.pRpInformation else None
                        user = item.pUserInformation.contents if item.pUserInformation else None
                        rp_id = (rp.pwszId or "").strip().lower() if rp else ""
                        if not rp_id:
                            continue
                        cred_bytes = ctypes.string_at(item.pbCredentialID, item.cbCredentialID) if item.pbCredentialID and item.cbCredentialID else b""
                        user_bytes = ctypes.string_at(user.pbId, user.cbId) if user and user.pbId and user.cbId else b""
                        info["credentials"].append({
                            "rp_id": rp_id,
                            "rp_name": (rp.pwszName or "").strip() if rp else "",
                            "user_name": (user.pwszName or "").strip() if user else "",
                            "display_name": (user.pwszDisplayName or "").strip() if user else "",
                            "credential_id": cred_bytes.hex(),
                            "user_id": user_bytes.hex(),
                            "removable": bool(item.bRemovable),
                            "backed_up": bool(item.bBackedUp),
                            "manual": False,
                        })
                elif (hr & 0xFFFFFFFF) == 0x80090011:  # NTE_NOT_FOUND
                    info["passkey_list_ok"] = True
                else:
                    info["passkey_list_error"] = "access_denied" if (hr & 0xFFFFFFFF) == 0x80070005 else "unavailable"
            finally:
                if list_ptr:
                    free_list(list_ptr)
    except Exception as e:
        logger.debug("Windows WebAuthn inspection skipped: %s", type(e).__name__)
    return info


def _inspect_windows_certs(dll=None) -> tuple[bool, list[dict]]:
    certs: list[dict] = []
    try:
        if dll is None:
            dll = ctypes.WinDLL("crypt32.dll")
        open_store = _bind_cfunc(dll.CertOpenSystemStoreW, [ctypes.c_void_p, ctypes.c_wchar_p], ctypes.c_void_p)
        enum_certs = _bind_cfunc(dll.CertEnumCertificatesInStore,
                                 [ctypes.c_void_p, ctypes.POINTER(_CertContext)], ctypes.POINTER(_CertContext))
        close_store = _bind_cfunc(dll.CertCloseStore, [ctypes.c_void_p, ctypes.c_uint32], ctypes.c_int32)
        get_prop = getattr(dll, "CertGetCertificateContextProperty", None)
        if get_prop is not None:
            _bind_cfunc(get_prop, [ctypes.POINTER(_CertContext), ctypes.c_uint32, ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint32)], ctypes.c_int32)

        store = open_store(None, "MY")
        if not store:
            return False, []
        try:
            prev = ctypes.POINTER(_CertContext)()
            seen = 0
            while seen < 80:
                ctx = enum_certs(store, prev)
                if not ctx:
                    break
                prev = ctx
                seen += 1
                try:
                    der = ctypes.string_at(ctx.contents.pbCertEncoded, ctx.contents.cbCertEncoded)
                    cert = x509.load_der_x509_certificate(der)
                    if not _is_end_entity(cert):
                        continue
                    has_key = None
                    provider = None
                    if get_prop is not None:
                        cb = ctypes.c_uint32(0)
                        if get_prop(ctx, 2, None, ctypes.byref(cb)) and cb.value > 0:
                            has_key = True
                            if cb.value <= 4096:
                                buf = ctypes.create_string_buffer(cb.value)
                                if get_prop(ctx, 2, buf, ctypes.byref(cb)):
                                    prov_info = ctypes.cast(buf, ctypes.POINTER(_CryptKeyProvInfo)).contents
                                    if prov_info.pwszProvName:
                                        provider = str(prov_info.pwszProvName)[:120]
                        else:
                            has_key = False
                    pem_text = cert.public_bytes(serialization.Encoding.PEM).decode("ascii")
                    certs.append(_parse_x509_cert(
                        cert, pem_text, slot_id=f"win-{len(certs) + 1}",
                        has_private_key=has_key, provider=provider,
                    ))
                    if len(certs) >= MAX_CERTIFICATES:
                        break
                except Exception:
                    continue
        finally:
            close_store(store, 0)
        certs.sort(key=lambda c: c["not_after"], reverse=True)
        return True, certs
    except Exception as e:
        logger.debug("Windows certificate store inspection skipped: %s", type(e).__name__)
        return False, []


def _inspect_windows() -> dict:
    wa = _inspect_windows_webauthn()
    certs_ok, certs = _inspect_windows_certs()
    return {
        "available": wa["available"],
        "biometrics": wa["biometrics"],
        "webauthn_api_version": wa["webauthn_api_version"],
        "passkey_list_api": wa["passkey_list_api"],
        "passkey_list_ok": wa["passkey_list_ok"],
        "passkey_list_error": wa["passkey_list_error"],
        "credentials": wa["credentials"],
        "certificates_readable": certs_ok,
        "certificates": certs,
        "firmware_str": f"API v{wa['webauthn_api_version']}" if wa["webauthn_api_version"] else platform.release(),
    }


# ── macOS (Keychain, Touch ID / Secure Enclave, CryptoTokenKit) ──────────────

def _run_cmd(args: list[str], timeout: float = 3.0) -> str | None:
    try:
        proc = subprocess.run(args, capture_output=True, text=True, timeout=timeout, check=False)
        return proc.stdout if proc.returncode == 0 else None
    except Exception:
        return None


def _inspect_macos() -> dict:
    biometrics = False
    bio_out = _run_cmd(["/usr/bin/bioutil", "-r"], timeout=3.0)
    if bio_out and re.search(r"(touch id|biometrics).*(1|enabled|true)", bio_out, re.IGNORECASE):
        biometrics = True

    secure_enclave = platform.machine().lower() in ("arm64", "aarch64")
    if not secure_enclave:
        sep_out = _run_cmd(["/usr/sbin/ioreg", "-rd1", "-c", "AppleSEPManager"], timeout=3.0)
        secure_enclave = bool(sep_out and "AppleSEPManager" in sep_out)

    keychains_out = _run_cmd(["/usr/bin/security", "list-keychains"], timeout=3.0)
    keychain_count = len([line for line in (keychains_out or "").splitlines() if line.strip()])

    smartcards_out = _run_cmd(["/usr/bin/security", "list-smartcards"], timeout=3.0)
    ctk_tokens = len([line for line in (smartcards_out or "").splitlines() if line.strip()])

    certs: list[dict] = []
    certs_ok = False
    pem_out = _run_cmd(["/usr/bin/security", "find-certificate", "-a", "-p"], timeout=5.0)
    if pem_out is not None:
        certs_ok = True
        raw_pem = pem_out[:MAX_CERT_PEM_BYTES].encode("utf-8", "ignore")
        try:
            parsed = x509.load_pem_x509_certificates(raw_pem)
        except Exception:
            parsed = []
        seen_fp: set[str] = set()
        for cert in parsed:
            if not _is_end_entity(cert):
                continue
            fp = cert.fingerprint(hashes.SHA256()).hex()
            if fp in seen_fp:
                continue
            seen_fp.add(fp)
            pem_text = cert.public_bytes(serialization.Encoding.PEM).decode("ascii")
            certs.append(_parse_x509_cert(cert, pem_text, slot_id=f"mac-{len(certs) + 1}"))
            if len(certs) >= MAX_CERTIFICATES:
                break
        certs.sort(key=lambda c: c["not_after"], reverse=True)

    mac_ver = platform.mac_ver()[0] or platform.release()
    return {
        "available": bool(keychain_count > 0 or secure_enclave or biometrics),
        "biometrics": biometrics,
        "secure_enclave": secure_enclave,
        "keychain_count": keychain_count,
        "ctk_tokens": ctk_tokens,
        "webauthn_api_version": 0,
        "passkey_list_api": False,
        "passkey_list_ok": False,
        "passkey_list_error": None,
        "credentials": [],
        "certificates_readable": certs_ok,
        "certificates": certs,
        "firmware_str": f"macOS {mac_ver}" if mac_ver else "macOS",
    }


# ── Linux (Secret Service + udev + pcscd) ────────────────────────────────────

def _inspect_linux() -> dict:
    udev_ready = False
    for folder in ("/etc/udev/rules.d", "/lib/udev/rules.d", "/usr/lib/udev/rules.d"):
        p = Path(folder)
        if not p.is_dir():
            continue
        if any(p.glob(pat) for pat in ("*fido*", "*keymelier*", "*u2f*")):
            udev_ready = True
            break
    return {
        "available": False,
        "biometrics": False,
        "udev_ready": udev_ready,
        "webauthn_api_version": 0,
        "passkey_list_api": False,
        "passkey_list_ok": False,
        "passkey_list_error": None,
        "credentials": [],
        "certificates_readable": False,
        "certificates": [],
        "firmware_str": platform.release().split("-")[0],
    }


# ── Public inspection + TokenRecord builder ──────────────────────────────────

def inspect_platform(plat: str | None = None) -> dict:
    """Inspect the current OS platform store without modifying system state."""
    key = _platform_key(plat)
    meta = PLATFORM_META[key]
    keyring_ready, keyring_backend = _inspect_keyring()
    readers = _inspect_smartcards()

    if key == "win32":
        raw = _inspect_windows()
    elif key == "darwin":
        raw = _inspect_macos()
    else:
        raw = _inspect_linux()
        raw["available"] = keyring_ready

    certs = raw["certificates"]
    expired = sum(1 for c in certs if c["expired"])
    expiring = sum(1 for c in certs if c["expires_soon"])
    info = {
        "platform": key,
        "authenticator": meta["authenticator"],
        "store_label": meta["store_label"],
        "available": bool(raw["available"]),
        "biometrics": bool(raw["biometrics"]),
        "keyring_ready": keyring_ready,
        "keyring_backend": keyring_backend,
        "webauthn_api_version": int(raw.get("webauthn_api_version") or 0),
        "passkey_list_api": bool(raw.get("passkey_list_api")),
        "passkey_list_ok": bool(raw.get("passkey_list_ok")),
        "passkey_list_error": raw.get("passkey_list_error"),
        "certificates_readable": bool(raw.get("certificates_readable")),
        "certificate_count": len(certs),
        "expired_certificates": expired,
        "expiring_certificates": expiring,
        "smartcard_readers": readers,
        "keychain_count": raw.get("keychain_count"),
        "ctk_tokens": raw.get("ctk_tokens"),
        "secure_enclave": raw.get("secure_enclave"),
        "udev_ready": raw.get("udev_ready"),
    }
    return {
        "platform": key,
        "meta": meta,
        "serial": _machine_serial(key),
        "firmware_str": raw.get("firmware_str") or "",
        "info": info,
        "credentials": raw.get("credentials") or [],
        "certificates": certs,
    }


def build_record(snapshot: dict) -> TokenRecord:
    meta = snapshot["meta"]
    info = snapshot["info"]
    now_iso = datetime.now(timezone.utc).isoformat(timespec="seconds")
    status = "OK" if (info["keyring_ready"] and info["available"] and info["expired_certificates"] == 0) else "WARNING"
    return TokenRecord(
        id=meta["token_id"],
        path=f"platform://{snapshot['platform']}",
        product_name=meta["product_name"],
        serial_number=snapshot["serial"],
        manufacturer=meta["manufacturer"],
        aaguid=meta["aaguid"],
        fido2_versions=["WEBAUTHN", "FIDO_2_0", "FIDO_2_1"],
        extensions=["credProtect"],
        options={
            "rk": True,
            "up": True,
            "plat": True,
            "uv": bool(info["biometrics"] or info["available"]),
            "credMgmt": bool(info["passkey_list_ok"]),
        },
        pin_protocols=[2],
        max_cred_count=None,
        firmware_version_raw=None,
        firmware_version_str=snapshot.get("firmware_str") or "",
        first_seen=now_iso,
        form_factor=meta["form_factor"],
        security_status=status,
        algorithms=[-7, -257],
        serial_source="platform",
        is_platform=True,
        platform_info=info,
    )


# ── Passkey merging & CSV/JSON import (zero secrets retained) ────────────────

def normalize_rp_id(raw: str) -> str:
    value = str(raw or "").strip().lower()
    if not value:
        return ""
    if "://" in value:
        host = urlparse(value).hostname or ""
    else:
        host = value.split("/", 1)[0].split(":", 1)[0]
    host = host.strip(".")
    if host.startswith("www.") and host.count(".") >= 2:
        host = host[4:]
    if len(host) > 253 or not _DOMAIN_RE.fullmatch(host):
        return ""
    return host


def merge_rps(discovered_creds: list[dict], manual_sites: list[dict]) -> list[dict]:
    """Merge live OS credentials with manually tracked/imported history sites."""
    groups: dict[str, dict] = {}
    seen: set[tuple[str, str]] = set()

    def ensure_group(rp_id: str, rp_name: str) -> dict:
        g = groups.get(rp_id)
        if g is None:
            g = {
                "rp_id": rp_id,
                "rp_name": rp_name or rp_id,
                "rp_id_hash": hashlib.sha256(rp_id.encode("utf-8")).hexdigest(),
                "credentials": [],
            }
            groups[rp_id] = g
        elif rp_name and g["rp_name"] == rp_id:
            g["rp_name"] = rp_name
        return g

    for cred in discovered_creds or []:
        rp_id = normalize_rp_id(cred.get("rp_id", ""))
        if not rp_id:
            continue
        user_name = str(cred.get("user_name") or "").strip()[:200]
        display_name = str(cred.get("display_name") or "").strip()[:200]
        key = (rp_id, (user_name or display_name).lower())
        seen.add(key)
        g = ensure_group(rp_id, str(cred.get("rp_name") or "").strip()[:120])
        g["credentials"].append({
            "credential_id": str(cred.get("credential_id") or "")[:256],
            "user_id": str(cred.get("user_id") or "")[:256],
            "user_name": user_name,
            "display_name": display_name,
            "manual": False,
            "backed_up": bool(cred.get("backed_up")),
            "removable": bool(cred.get("removable")),
        })

    for site in manual_sites or []:
        rp_id = normalize_rp_id(site.get("rp_id", ""))
        if not rp_id:
            continue
        rp_name = str(site.get("name") or "").strip()[:120]
        users = site.get("users") or [{"name": "", "display": ""}]
        for u in users:
            user_name = str(u.get("name") or "").strip()[:200]
            display_name = str(u.get("display") or "").strip()[:200]
            key = (rp_id, (user_name or display_name).lower())
            if key in seen:
                continue
            seen.add(key)
            g = ensure_group(rp_id, rp_name)
            g["credentials"].append({
                "credential_id": f"manual:{rp_id}:{user_name}",
                "user_id": "",
                "user_name": user_name,
                "display_name": display_name,
                "manual": True,
            })

    return sorted(groups.values(), key=lambda item: item["rp_id"])


def parse_passkey_import(text: str) -> list[dict]:
    """Parse passkey/account lists from CSV or JSON exports.

    Extracts ONLY domain (`rp_id`), display title (`name`), and account name.
    Passwords, TOTP secrets and notes are never read, stored or returned.
    """
    if not isinstance(text, str):
        raise ValueError("Expected text")
    if len(text) > MAX_IMPORT_BYTES:
        raise ValueError("Import text is too large")
    stripped = text.lstrip("\ufeff").strip()
    if not stripped:
        return []

    raw_items: list[tuple[str, str, str, str]] = []  # (rp_id, rp_name, user_name, display_name)

    if stripped[0] in ("{", "["):
        data = json.loads(stripped)
        if isinstance(data, dict):
            if isinstance(data.get("items"), list):
                # Bitwarden JSON export (fido2Credentials first, then login uris)
                for item in data["items"][:MAX_IMPORT_ENTRIES]:
                    if not isinstance(item, dict):
                        continue
                    login = item.get("login")
                    if not isinstance(login, dict):
                        continue
                    fido_list = login.get("fido2Credentials") or []
                    if isinstance(fido_list, list) and fido_list:
                        for f in fido_list:
                            if not isinstance(f, dict):
                                continue
                            rp = normalize_rp_id(f.get("rpId") or f.get("rp_id") or "")
                            if rp:
                                raw_items.append((
                                    rp,
                                    str(f.get("rpName") or item.get("name") or "")[:120],
                                    str(f.get("userName") or login.get("username") or "")[:200],
                                    str(f.get("userDisplayName") or "")[:200],
                                ))
                    else:
                        uris = login.get("uris") or []
                        first_uri = uris[0].get("uri", "") if uris and isinstance(uris[0], dict) else ""
                        rp = normalize_rp_id(first_uri)
                        if rp:
                            raw_items.append((
                                rp,
                                str(item.get("name") or "")[:120],
                                str(login.get("username") or "")[:200],
                                "",
                            ))
            elif isinstance(data.get("accounts"), list):
                # KeyMelier inventory JSON export
                for acc in data["accounts"][:MAX_IMPORT_ENTRIES]:
                    if not isinstance(acc, dict):
                        continue
                    rp = normalize_rp_id(acc.get("rp_id") or acc.get("domain") or "")
                    if rp:
                        raw_items.append((
                            rp,
                            str(acc.get("service") or "")[:120],
                            str(acc.get("account") or "")[:200],
                            "",
                        ))
        elif isinstance(data, list):
            for entry in data[:MAX_IMPORT_ENTRIES]:
                if not isinstance(entry, dict):
                    continue
                rp = normalize_rp_id(entry.get("rp_id") or entry.get("rpId") or entry.get("domain") or entry.get("url") or "")
                if rp:
                    raw_items.append((
                        rp,
                        str(entry.get("rp_name") or entry.get("name") or entry.get("title") or "")[:120],
                        str(entry.get("user_name") or entry.get("username") or entry.get("account") or "")[:200],
                        str(entry.get("display_name") or entry.get("display") or "")[:200],
                    ))
    else:
        reader = csv.DictReader(io.StringIO(stripped))
        if not reader.fieldnames:
            return []
        norm_fields = {f.strip().lower(): f for f in reader.fieldnames if isinstance(f, str)}
        url_col = next((norm_fields[c] for c in _CSV_URL_COLS if c in norm_fields), None)
        if not url_col:
            raise ValueError("CSV has no URL or domain column")
        user_col = next((norm_fields[c] for c in _CSV_USER_COLS if c in norm_fields), None)
        name_col = next((norm_fields[c] for c in _CSV_NAME_COLS if c in norm_fields), None)
        disp_col = next((norm_fields[c] for c in _CSV_DISPLAY_COLS if c in norm_fields), None)
        for idx, row in enumerate(reader):
            if idx >= MAX_IMPORT_ENTRIES:
                break
            if not isinstance(row, dict):
                continue
            rp = normalize_rp_id(row.get(url_col) or "")
            if not rp:
                continue
            raw_items.append((
                rp,
                str(row.get(name_col) or "").strip()[:120] if name_col else "",
                str(row.get(user_col) or "").strip()[:200] if user_col else "",
                str(row.get(disp_col) or "").strip()[:200] if disp_col else "",
            ))

    grouped: dict[str, dict] = {}
    seen_users: dict[str, set[str]] = {}
    for rp_id, rp_name, user_name, display_name in raw_items:
        site = grouped.setdefault(rp_id, {"rp_id": rp_id, "name": rp_name or rp_id, "users": []})
        if rp_name and site["name"] == rp_id:
            site["name"] = rp_name
        key = (user_name or display_name).lower()
        bucket = seen_users.setdefault(rp_id, set())
        if key not in bucket:
            bucket.add(key)
            site["users"].append({"name": user_name, "display": display_name})

    return [
        {"rp_id": s["rp_id"], "name": s["name"], "count": max(1, len(s["users"])), "users": s["users"]}
        for s in sorted(grouped.values(), key=lambda x: x["rp_id"])
    ]
