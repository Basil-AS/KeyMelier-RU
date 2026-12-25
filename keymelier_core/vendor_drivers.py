"""Automatic driver/middleware installer with strict HTTPS allowlist and signature verification.

Supports:
- Rutoken Drivers on Windows (official rtDrivers.exe from download.rutoken.ru,
  verified via Windows Authenticode before launching the official installer).
- OpenSC on Windows (winget or official GitHub Releases MSI), Linux (pkexec +
  apt-get/dnf/pacman), and macOS (Homebrew cask or official GitHub Releases DMG).
- JaCarta & ESMART direct users to official vendor download pages (plus OpenSC).
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tempfile
from urllib.parse import urljoin, urlparse

from keymelier_core.network import DOWNLOAD_TIMEOUT, TOTAL_TIMEOUT, bounded_get, read_limited
from keymelier_core.pin import PinError

ALLOWED_DRIVER_HOSTS = {
    "download.rutoken.ru",
    "api.github.com",
    "github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
}
MAX_DRIVER_BYTES = 160 * 1024 * 1024
MAX_REDIRECTS = 5
RUTOKEN_WIN_URL = "https://download.rutoken.ru/Rutoken/Drivers/Current/rtDrivers.exe"
OPENSC_RELEASE_API = "https://api.github.com/repos/OpenSC/OpenSC/releases/latest"


def _linux_pkg_manager() -> tuple[str, list[str]] | None:
    if not shutil.which("pkexec"):
        return None
    if shutil.which("apt-get"):
        return "apt-get", ["pkexec", "apt-get", "install", "-y", "opensc", "pcscd"]
    if shutil.which("dnf"):
        return "dnf", ["pkexec", "dnf", "install", "-y", "opensc", "pcsc-lite"]
    if shutil.which("pacman"):
        return "pacman", ["pkexec", "pacman", "-S", "--noconfirm", "opensc", "pcsclite"]
    return None


def driver_capabilities() -> dict:
    """Describe automatic installation support for the current operating system."""
    plat = sys.platform
    if plat == "win32":
        opensc_method = "winget" if shutil.which("winget") else "msi"
        return {
            "platform": "windows",
            "rutoken": {
                "auto": True,
                "method": "authenticode-exe",
                "url": "https://www.rutoken.ru/support/download/stable/",
            },
            "opensc": {
                "auto": True,
                "method": opensc_method,
                "url": "https://github.com/OpenSC/OpenSC/releases",
            },
            "jacarta": {
                "auto": False,
                "method": "manual",
                "url": "https://www.aladdin-rd.ru/support/downloads/jacarta/",
            },
            "esmart": {
                "auto": False,
                "method": "manual",
                "url": "https://esmart.ru/",
            },
        }
    if plat == "darwin":
        opensc_method = "brew" if shutil.which("brew") else "dmg"
        return {
            "platform": "macos",
            "rutoken": {"auto": False, "method": "manual", "url": "https://www.rutoken.ru/support/download/stable/"},
            "opensc": {"auto": True, "method": opensc_method, "url": "https://github.com/OpenSC/OpenSC/releases"},
            "jacarta": {"auto": False, "method": "manual", "url": "https://www.aladdin-rd.ru/support/downloads/jacarta/"},
            "esmart": {"auto": False, "method": "manual", "url": "https://esmart.ru/"},
        }
    if plat.startswith("linux"):
        pm = _linux_pkg_manager()
        return {
            "platform": "linux",
            "rutoken": {"auto": False, "method": "manual", "url": "https://www.rutoken.ru/support/download/stable/"},
            "opensc": {
                "auto": pm is not None,
                "method": pm[0] if pm else "manual",
                "url": "https://github.com/OpenSC/OpenSC/releases",
            },
            "jacarta": {"auto": False, "method": "manual", "url": "https://www.aladdin-rd.ru/support/downloads/jacarta/"},
            "esmart": {"auto": False, "method": "manual", "url": "https://esmart.ru/"},
        }
    return {
        "platform": plat,
        "rutoken": {"auto": False, "method": "manual", "url": "https://www.rutoken.ru/support/download/stable/"},
        "opensc": {"auto": False, "method": "manual", "url": "https://github.com/OpenSC/OpenSC/releases"},
        "jacarta": {"auto": False, "method": "manual", "url": "https://www.aladdin-rd.ru/support/downloads/jacarta/"},
        "esmart": {"auto": False, "method": "manual", "url": "https://esmart.ru/"},
    }


def _check_url(url: str) -> str:
    parsed = urlparse(url)
    if parsed.scheme != "https" or parsed.hostname not in ALLOWED_DRIVER_HOSTS:
        raise PinError("Загрузка заблокирована политикой доверенных доменов.", "driver_host_blocked", status=400)
    return parsed.geturl()


def _download_verified(url: str, dest: Path, max_bytes: int = MAX_DRIVER_BYTES) -> str:
    """Download an installer over HTTPS with strict per-hop redirect host allowlisting."""
    current = _check_url(url)
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_name(dest.name + ".part")
    for _ in range(MAX_REDIRECTS + 1):
        with bounded_get(current, timeout=DOWNLOAD_TIMEOUT, allow_redirects=False, stream=True) as resp:
            if resp.status_code in (301, 302, 303, 307, 308):
                loc = resp.headers.get("Location")
                if not loc:
                    raise PinError("Некорректный редирект при загрузке драйвера.", "driver_download_failed", status=502)
                current = _check_url(urljoin(current, loc))
                continue
            if resp.status_code != 200:
                raise PinError(f"Сервер загрузки вернул HTTP {resp.status_code}.", "driver_download_failed", status=502)
            cl = resp.headers.get("Content-Length")
            if cl and cl.isdigit() and int(cl) > max_bytes:
                raise PinError("Файл установщика превышает допустимый размер.", "driver_too_large", status=400)
            digest = hashlib.sha256()
            total = 0
            try:
                with open(tmp, "wb") as fh:
                    for chunk in resp.iter_content(chunk_size=64 * 1024):
                        if not chunk:
                            continue
                        total += len(chunk)
                        if total > max_bytes:
                            raise PinError("Файл установщика превышает допустимый размер.", "driver_too_large", status=400)
                        digest.update(chunk)
                        fh.write(chunk)
                if total == 0:
                    raise PinError("Получен пустой файл установщика.", "driver_download_failed", status=502)
                tmp.replace(dest)
                return digest.hexdigest()
            except Exception:
                tmp.unlink(missing_ok=True)
                raise
    raise PinError("Слишком много перенаправлений при загрузке драйвера.", "driver_download_failed", status=502)


def _verify_windows_authenticode(
    path: Path,
    expected_subject_substrings: tuple[str, ...] = (),
    require_signed: bool = True,
) -> dict:
    """Verify Windows Authenticode signature via PowerShell Get-AuthenticodeSignature."""
    cmd = [
        "powershell", "-NoProfile", "-Command",
        "(Get-AuthenticodeSignature -LiteralPath $env:KM_DRV_PATH) | "
        "Select-Object Status, @{N='Subject';E={$_.SignerCertificate.Subject}} | ConvertTo-Json -Compress",
    ]
    env = {**os.environ, "KM_DRV_PATH": str(path)}
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=30,
            env=env,
            **({"creationflags": getattr(subprocess, "CREATE_NO_WINDOW", 0)} if sys.platform == "win32" else {}),
        )
        data = json.loads((proc.stdout or "").strip() or "{}")
    except Exception:
        path.unlink(missing_ok=True)
        raise PinError("Не удалось проверить цифровую подпись установщика.", "driver_signature_invalid", status=400) from None

    status = str(data.get("Status") or "")
    subject = str(data.get("Subject") or "")
    if status == "Valid":
        if expected_subject_substrings and not any(s.lower() in subject.lower() for s in expected_subject_substrings):
            path.unlink(missing_ok=True)
            raise PinError("Цифровая подпись установщика не соответствует издателю.", "driver_signature_invalid", status=400)
        return {"status": status, "subject": subject}
    if not require_signed and status == "NotSigned":
        return {"status": status, "subject": ""}
    path.unlink(missing_ok=True)
    raise PinError("Цифровая подпись установщика не прошла проверку.", "driver_signature_invalid", status=400)


def _opensc_release_asset(ext: str, arch_tokens: tuple[str, ...] = ()) -> tuple[str, str]:
    url = _check_url(OPENSC_RELEASE_API)
    with bounded_get(url, timeout=TOTAL_TIMEOUT, allow_redirects=False, stream=True) as resp:
        if resp.status_code != 200:
            raise PinError("Не удалось получить список релизов OpenSC.", "driver_download_failed", status=502)
        raw = read_limited(resp, 512 * 1024)
    release = json.loads(raw.decode("utf-8"))
    for asset in release.get("assets") or []:
        name = str(asset.get("name") or "")
        low = name.lower()
        if not low.endswith(ext) or "light" in low or "dbg" in low:
            continue
        if arch_tokens and not any(tok in low for tok in arch_tokens):
            continue
        dl = str(asset.get("browser_download_url") or "")
        if dl:
            return name, _check_url(dl)
    raise PinError("Подходящий установщик OpenSC не найден в последнем релизе.", "driver_download_failed", status=404)


def _driver_dir() -> Path:
    return Path(tempfile.gettempdir()) / "KeyMelier-Drivers"


def install_driver(target: str) -> dict:
    """Download/verify or invoke system package manager to install a driver/middleware."""
    target = str(target or "").strip().lower()
    if target not in {"rutoken", "opensc"}:
        raise PinError(
            "Автоматическая установка для этого производителя недоступна — откройте официальную страницу загрузки.",
            "unsupported",
            status=400,
        )

    if sys.platform == "win32":
        if target == "rutoken":
            dest = _driver_dir() / "rtDrivers.exe"
            sha = _download_verified(RUTOKEN_WIN_URL, dest)
            sig = _verify_windows_authenticode(dest, ("aktiv", "актив"), require_signed=True)
            subprocess.Popen([str(dest)])
            return {
                "status": "launched",
                "target": "rutoken",
                "path": str(dest),
                "sha256": sha,
                "signer": sig.get("subject") or "",
                "message": "Установщик драйверов Рутокен проверен и запущен. Завершите установку и нажмите «Повторить проверку».",
            }
        # target == "opensc" on Windows
        if shutil.which("winget"):
            proc = subprocess.run(
                [
                    "winget", "install", "--id", "OpenSCProject.OpenSC", "--exact",
                    "--accept-package-agreements", "--accept-source-agreements",
                ],
                capture_output=True,
                text=True,
                timeout=300,
                **({"creationflags": getattr(subprocess, "CREATE_NO_WINDOW", 0)} if sys.platform == "win32" else {}),
            )
            if proc.returncode == 0:
                return {"status": "installed", "target": "opensc", "method": "winget", "message": "OpenSC установлен через winget."}
        arch = platform.machine().lower()
        tokens = ("arm64",) if "arm" in arch or "aarch" in arch else ("x64", "win64")
        name, url = _opensc_release_asset(".msi", tokens)
        dest = _driver_dir() / name
        sha = _download_verified(url, dest)
        _verify_windows_authenticode(dest, (), require_signed=False)
        subprocess.Popen(["msiexec", "/i", str(dest)])
        return {
            "status": "launched",
            "target": "opensc",
            "method": "msi",
            "path": str(dest),
            "sha256": sha,
            "message": "Установщик OpenSC запущен. Завершите установку и нажмите «Повторить проверку».",
        }

    if sys.platform.startswith("linux"):
        if target != "opensc":
            raise PinError("Автоматическая установка Рутокен на Linux недоступна — откройте официальную страницу.", "unsupported", status=400)
        pm = _linux_pkg_manager()
        if not pm:
            raise PinError("Не найден pkexec или поддерживаемый пакетный менеджер (apt/dnf/pacman).", "unsupported", status=400)
        pm_name, cmd = pm
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
        except subprocess.TimeoutExpired:
            raise PinError("Превышено время ожидания установки OpenSC.", "busy", status=409) from None
        if proc.returncode in (126, 127):
            raise PinError("Установка отменена пользователем.", "cancelled", status=409)
        if proc.returncode != 0:
            raise PinError(f"Установка OpenSC завершилась с кодом {proc.returncode}.", "error", status=500)
        return {"status": "installed", "target": "opensc", "method": pm_name, "message": f"OpenSC установлен ({pm_name})."}

    if sys.platform == "darwin":
        if target != "opensc":
            raise PinError("Автоматическая установка Рутокен на macOS недоступна — откройте официальную страницу.", "unsupported", status=400)
        if shutil.which("brew"):
            proc = subprocess.run(["brew", "install", "--cask", "opensc"], capture_output=True, text=True, timeout=300)
            if proc.returncode == 0:
                return {"status": "installed", "target": "opensc", "method": "brew", "message": "OpenSC установлен через Homebrew."}
        name, url = _opensc_release_asset(".dmg")
        dest = _driver_dir() / name
        sha = _download_verified(url, dest)
        subprocess.Popen(["open", str(dest)])
        return {
            "status": "launched",
            "target": "opensc",
            "method": "dmg",
            "path": str(dest),
            "sha256": sha,
            "message": "Образ OpenSC DMG открыт. Завершите установку и нажмите «Повторить проверку».",
        }

    raise PinError("Автоматическая установка не поддерживается на этой платформе.", "unsupported", status=400)
