"""Windows WebView2 profile selection before pywebview creates its window.

Over-the-shoulder UAC (a different administrator account) or Windows 11
Administrator Protection starts KeyMelier elevated while Microsoft Edge
WebView2 de-elevates its browser subprocesses to the interactive desktop shell
user (WebView2Feedback #4672 / #5077). A private administrator-profile folder
is then unreadable to msedgewebview2.exe.

This module detects cross-account elevation using pure ctypes Win32 APIs
(shell window token -> session desktop process token -> WTS fallback, with an
INTERACTIVE fail-safe when elevated) and atomically creates a random per-session
profile directory under %ProgramData%\\KeyMelier\\WebView2 with a protected
DACL restricted to SYSTEM, Administrators, the elevated process SID, the
interactive desktop user SID, and ALL APPLICATION PACKAGES (read/execute for
WebView2 AppContainer sandboxes). Everyone and BUILTIN\\Users are never granted
access.
"""
from __future__ import annotations

import ctypes
from ctypes import wintypes
import logging
import os
from pathlib import Path
import shutil
import sys
import time
import uuid

logger = logging.getLogger(__name__)
PROFILE_ENV = "WEBVIEW2_USER_DATA_FOLDER"
STRICT_ENV = "KEYMELIER_WEBVIEW2_STRICT"

_TOKEN_QUERY = 0x0008
_TOKEN_ADJUST_PRIVILEGES = 0x0020
_TOKEN_USER = 1
_TOKEN_ELEVATION = 20
_SE_PRIVILEGE_ENABLED = 0x00000002
_PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
_TH32CS_SNAPPROCESS = 0x00000002
_SDDL_REVISION_1 = 1
_WTS_USER_NAME = 5
_WTS_DOMAIN_NAME = 7
_INTERACTIVE_SID = "S-1-5-4"
_ALL_APP_PACKAGES_SID = "S-1-15-2-1"
_STALE_SESSION_AGE = 24 * 3600
_DESKTOP_PROCS = ("explorer.exe", "sihost.exe", "ctfmon.exe", "taskhostw.exe")


class ProfileError(RuntimeError):
    """The application cannot safely prepare its browser profile."""


class ProfileCancelled(ProfileError):
    """The user declined the compatibility mode."""


class _LUID(ctypes.Structure):
    _fields_ = [("LowPart", wintypes.DWORD), ("HighPart", wintypes.LONG)]


class _LUID_AND_ATTRIBUTES(ctypes.Structure):
    _fields_ = [("Luid", _LUID), ("Attributes", wintypes.DWORD)]


class _TOKEN_PRIVILEGES(ctypes.Structure):
    _fields_ = [("PrivilegeCount", wintypes.DWORD), ("Privileges", _LUID_AND_ATTRIBUTES * 1)]


class _SECURITY_ATTRIBUTES(ctypes.Structure):
    _fields_ = [
        ("nLength", wintypes.DWORD),
        ("lpSecurityDescriptor", ctypes.c_void_p),
        ("bInheritHandle", wintypes.BOOL),
    ]


class _PROCESSENTRY32W(ctypes.Structure):
    _fields_ = [
        ("dwSize", wintypes.DWORD),
        ("cntUsage", wintypes.DWORD),
        ("th32ProcessID", wintypes.DWORD),
        ("th32DefaultHeapID", ctypes.c_void_p),
        ("th32ModuleID", wintypes.DWORD),
        ("cntThreads", wintypes.DWORD),
        ("th32ParentProcessID", wintypes.DWORD),
        ("pcPriClassBase", wintypes.LONG),
        ("dwFlags", wintypes.DWORD),
        ("szExeFile", wintypes.WCHAR * 260),
    ]


class _GUID(ctypes.Structure):
    _fields_ = [
        ("Data1", wintypes.DWORD),
        ("Data2", wintypes.WORD),
        ("Data3", wintypes.WORD),
        ("Data4", ctypes.c_ubyte * 8),
    ]


def _russian() -> bool:
    try:
        return (ctypes.windll.kernel32.GetUserDefaultUILanguage() & 0x3FF) == 0x19
    except Exception:
        return False


def _message(ru: str, en: str, flags: int) -> int:
    return ctypes.windll.user32.MessageBoxW(None, ru if _russian() else en, "KeyMelier", flags)


def _confirm() -> bool:
    # MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2: explicit consent in strict mode.
    return _message(
        "KeyMelier запущен под другой учётной записью. WebView2 может не иметь "
        "доступа к профилю администратора.\n\n"
        "Создать временный изолированный профиль только для этих двух учётных "
        "записей? Более безопасный вариант — войти в Windows непосредственно "
        "под административной учётной записью.",
        "KeyMelier is running as a different account. WebView2 may not be able "
        "to access the administrator's profile.\n\n"
        "Create a temporary isolated profile for these two accounts only? "
        "The safer option is to sign in as the administrator directly.",
        0x4 | 0x30 | 0x100,
    ) == 6


def show_error() -> None:
    _message(
        "Не удалось подготовить или открыть профиль WebView2. Проверьте "
        "установку Microsoft Edge WebView2 Runtime и доступ к каталогу. "
        "При запуске под другой учётной записью войдите в отдельный сеанс "
        "администратора либо задайте каталог WEBVIEW2_USER_DATA_FOLDER.",
        "Could not prepare or open the WebView2 profile. Check Microsoft Edge "
        "WebView2 Runtime and directory access. If using a different account, "
        "sign in as that administrator or configure WEBVIEW2_USER_DATA_FOLDER.",
        0x10,
    )


def _enable_debug_privilege() -> None:
    """Best-effort SeDebugPrivilege so elevated admin can inspect shell PID token."""
    try:
        kernel32 = ctypes.windll.kernel32
        advapi32 = ctypes.windll.advapi32
        token = wintypes.HANDLE()
        if not advapi32.OpenProcessToken(
            kernel32.GetCurrentProcess(), _TOKEN_ADJUST_PRIVILEGES | _TOKEN_QUERY, ctypes.byref(token)
        ):
            return
        try:
            luid = _LUID()
            if not advapi32.LookupPrivilegeValueW(None, "SeDebugPrivilege", ctypes.byref(luid)):
                return
            tp = _TOKEN_PRIVILEGES()
            tp.PrivilegeCount = 1
            tp.Privileges[0].Luid = luid
            tp.Privileges[0].Attributes = _SE_PRIVILEGE_ENABLED
            advapi32.AdjustTokenPrivileges(token, False, ctypes.byref(tp), 0, None, None)
        finally:
            kernel32.CloseHandle(token)
    except Exception:
        pass


def _is_elevated() -> bool:
    try:
        kernel32 = ctypes.windll.kernel32
        advapi32 = ctypes.windll.advapi32
        token = wintypes.HANDLE()
        if not advapi32.OpenProcessToken(kernel32.GetCurrentProcess(), _TOKEN_QUERY, ctypes.byref(token)):
            return False
        try:
            elev = wintypes.DWORD(0)
            ret = wintypes.DWORD(0)
            if advapi32.GetTokenInformation(
                token, _TOKEN_ELEVATION, ctypes.byref(elev), ctypes.sizeof(elev), ctypes.byref(ret)
            ):
                return bool(elev.value)
        finally:
            kernel32.CloseHandle(token)
    except Exception:
        pass
    return False


def _sid_ptr_to_str(sid_ptr: ctypes.c_void_p) -> str | None:
    if not sid_ptr:
        return None
    advapi32 = ctypes.windll.advapi32
    kernel32 = ctypes.windll.kernel32
    out = wintypes.LPWSTR()
    if not advapi32.ConvertSidToStringSidW(sid_ptr, ctypes.byref(out)):
        return None
    try:
        return out.value
    finally:
        kernel32.LocalFree(out)


def _token_user_sid(token_handle) -> str | None:
    advapi32 = ctypes.windll.advapi32
    needed = wintypes.DWORD(0)
    advapi32.GetTokenInformation(token_handle, _TOKEN_USER, None, 0, ctypes.byref(needed))
    if not needed.value:
        return None
    buf = ctypes.create_string_buffer(needed.value)
    if not advapi32.GetTokenInformation(token_handle, _TOKEN_USER, buf, needed.value, ctypes.byref(needed)):
        return None
    sid_ptr = ctypes.cast(buf, ctypes.POINTER(ctypes.c_void_p))[0]
    return _sid_ptr_to_str(sid_ptr)


def _process_sid(proc_handle) -> str | None:
    kernel32 = ctypes.windll.kernel32
    advapi32 = ctypes.windll.advapi32
    token = wintypes.HANDLE()
    if not advapi32.OpenProcessToken(proc_handle, _TOKEN_QUERY, ctypes.byref(token)):
        return None
    try:
        return _token_user_sid(token)
    finally:
        kernel32.CloseHandle(token)


def _pid_sid(pid: int) -> str | None:
    if not pid:
        return None
    kernel32 = ctypes.windll.kernel32
    proc = kernel32.OpenProcess(_PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not proc:
        return None
    try:
        return _process_sid(proc)
    finally:
        kernel32.CloseHandle(proc)


def _desktop_sid_from_shell() -> str | None:
    """Query the exact user SID of the desktop shell window (same token WebView2 de-elevates to)."""
    try:
        user32 = ctypes.windll.user32
        hwnd = user32.GetShellWindow() or user32.FindWindowW("Shell_TrayWnd", None)
        if not hwnd:
            return None
        pid = wintypes.DWORD(0)
        user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
        return _pid_sid(pid.value)
    except Exception:
        return None


def _desktop_sid_from_processes() -> str | None:
    """Fallback: inspect explorer.exe / sihost.exe / ctfmon.exe in the same WTS session."""
    try:
        kernel32 = ctypes.windll.kernel32
        cur_session = wintypes.DWORD(0)
        if not kernel32.ProcessIdToSessionId(os.getpid(), ctypes.byref(cur_session)):
            return None
        snap = kernel32.CreateToolhelp32Snapshot(_TH32CS_SNAPPROCESS, 0)
        if snap in (0, -1, wintypes.HANDLE(-1).value):
            return None
        try:
            entry = _PROCESSENTRY32W()
            entry.dwSize = ctypes.sizeof(_PROCESSENTRY32W)
            ok = kernel32.Process32FirstW(snap, ctypes.byref(entry))
            while ok:
                name = entry.szExeFile.lower()
                if name in _DESKTOP_PROCS:
                    sess = wintypes.DWORD(0)
                    if kernel32.ProcessIdToSessionId(entry.th32ProcessID, ctypes.byref(sess)) and sess.value == cur_session.value:
                        sid = _pid_sid(entry.th32ProcessID)
                        if sid:
                            return sid
                ok = kernel32.Process32NextW(snap, ctypes.byref(entry))
        finally:
            kernel32.CloseHandle(snap)
    except Exception:
        return None
    return None


def _desktop_sid_from_wts() -> str | None:
    """Last-resort WTSQuerySessionInformationW + LookupAccountNameW fallback."""
    try:
        kernel32 = ctypes.windll.kernel32
        wtsapi32 = ctypes.windll.wtsapi32
        advapi32 = ctypes.windll.advapi32
        session = wintypes.DWORD(0)
        if not kernel32.ProcessIdToSessionId(os.getpid(), ctypes.byref(session)):
            return None

        def _wts_str(info_class: int) -> str:
            ptr = wintypes.LPWSTR()
            size = wintypes.DWORD(0)
            if not wtsapi32.WTSQuerySessionInformationW(0, session.value, info_class, ctypes.byref(ptr), ctypes.byref(size)):
                return ""
            try:
                return ptr.value or ""
            finally:
                wtsapi32.WTSFreeMemory(ptr)

        user = _wts_str(_WTS_USER_NAME)
        if not user:
            return None
        domain = _wts_str(_WTS_DOMAIN_NAME)
        account = f"{domain}\\{user}" if domain else user
        sid_len = wintypes.DWORD(0)
        dom_len = wintypes.DWORD(0)
        use = wintypes.DWORD(0)
        advapi32.LookupAccountNameW(None, account, None, ctypes.byref(sid_len), None, ctypes.byref(dom_len), ctypes.byref(use))
        if not sid_len.value:
            return None
        sid_buf = ctypes.create_string_buffer(sid_len.value)
        dom_buf = ctypes.create_unicode_buffer(max(1, dom_len.value))
        if not advapi32.LookupAccountNameW(None, account, sid_buf, ctypes.byref(sid_len), dom_buf, ctypes.byref(dom_len), ctypes.byref(use)):
            return None
        return _sid_ptr_to_str(ctypes.cast(sid_buf, ctypes.c_void_p))
    except Exception:
        return None


def _desktop_sid() -> str | None:
    return _desktop_sid_from_shell() or _desktop_sid_from_processes() or _desktop_sid_from_wts()


def _identities() -> tuple[str, str] | None:
    """Return (process_sid, desktop_sid) strings, never raw account names."""
    _enable_debug_privilege()
    process_sid = _process_sid(ctypes.windll.kernel32.GetCurrentProcess())
    if not process_sid:
        return None
    desktop_sid = _desktop_sid()
    if desktop_sid:
        return (process_sid, desktop_sid)
    if _is_elevated():
        # Cross-account token inspection was denied by OS policy while elevated:
        # fail safe to INTERACTIVE (S-1-5-4) instead of crashing in admin AppData.
        return (process_sid, _INTERACTIVE_SID)
    return None


def _program_data_root() -> Path:
    base = (os.environ.get("ProgramData") or "").strip()
    if not base:
        try:
            # FOLDERID_ProgramData = {62AB5D82-FDC1-4DC3-A9DD-070D1D495D97}
            guid = _GUID(0x62AB5D82, 0xFDC1, 0x4DC3, (ctypes.c_ubyte * 8)(0xA9, 0xDD, 0x07, 0x0D, 0x1D, 0x49, 0x5D, 0x97))
            out = wintypes.LPWSTR()
            if ctypes.windll.shell32.SHGetKnownFolderPath(ctypes.byref(guid), 0, None, ctypes.byref(out)) == 0 and out.value:
                try:
                    base = out.value
                finally:
                    ctypes.windll.ole32.CoTaskMemFree(out)
        except Exception:
            pass
    root = Path(base or r"C:\ProgramData") / "KeyMelier" / "WebView2"
    root.mkdir(parents=True, exist_ok=True)
    _sweep_stale_sessions(root)
    return root


def _sweep_stale_sessions(root: Path) -> None:
    cutoff = time.time() - _STALE_SESSION_AGE
    try:
        for entry in root.iterdir():
            if entry.is_dir() and entry.name.startswith("session-"):
                try:
                    if entry.stat().st_mtime < cutoff:
                        shutil.rmtree(entry, ignore_errors=True)
                except OSError:
                    pass
    except OSError:
        pass


def _build_sddl(process_sid: str, desktop_sid: str) -> str:
    """Protected DACL for per-session WebView2 profile (no Everyone/Users)."""
    return (
        "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
        f"(A;OICI;FA;;;{process_sid})"
        f"(A;OICI;FA;;;{desktop_sid})"
        f"(A;OICI;0x1200a9;;;{_ALL_APP_PACKAGES_SID})"
    )


def _create_protected_dir(path: Path, sddl: str) -> None:
    advapi32 = ctypes.windll.advapi32
    kernel32 = ctypes.windll.kernel32
    sd = ctypes.c_void_p()
    if not advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW(
        sddl, _SDDL_REVISION_1, ctypes.byref(sd), None
    ):
        raise ctypes.WinError()
    try:
        sa = _SECURITY_ATTRIBUTES()
        sa.nLength = ctypes.sizeof(_SECURITY_ATTRIBUTES)
        sa.lpSecurityDescriptor = sd
        sa.bInheritHandle = False
        if not kernel32.CreateDirectoryW(str(path), ctypes.byref(sa)):
            raise ctypes.WinError()
    finally:
        kernel32.LocalFree(sd)


def _compat_profile(process_sid: str, desktop_sid: str):
    root = _program_data_root()
    profile = root / ("session-" + uuid.uuid4().hex)
    _create_protected_dir(profile, _build_sddl(process_sid, desktop_sid))

    def cleanup():
        # pywebview in private mode cleans the profile after disposing WebView2;
        # best-effort removal ensures no stale session folder remains.
        shutil.rmtree(profile, ignore_errors=True)

    return profile, cleanup


def _bind_profile(profile: Path, cleanup):
    # WebView2's environment override takes precedence over CreationProperties.
    # Both MUST point to the actual session directory, not the shared parent.
    previous = os.environ.get(PROFILE_ENV)
    os.environ[PROFILE_ENV] = str(profile)

    def finish():
        try:
            cleanup()
        finally:
            if previous is None:
                os.environ.pop(PROFILE_ENV, None)
            else:
                os.environ[PROFILE_ENV] = previous

    return str(profile), finish


def attach_init_guard(window) -> None:
    """On Windows, detect WebView2 initialization failure instead of leaving a blank window."""
    if sys.platform != "win32" or window is None:
        return

    def _on_before_show():
        try:
            from webview.platforms import winforms

            inst = winforms.BrowserView.instances.get(window.uid)
            browser = getattr(inst, "browser", None)
            wv = getattr(browser, "webview", None)
            if wv is None:
                return

            def _on_init(_sender, args):
                if not getattr(args, "IsSuccess", True):
                    logger.error("WebView2 initialization failed: %s", getattr(args, "InitializationException", "unknown"))
                    show_error()
                    try:
                        window.destroy()
                    except Exception:
                        pass

            wv.CoreWebView2InitializationCompleted += _on_init
        except Exception as error:
            logger.debug("Could not attach WebView2 init guard: %s", type(error).__name__)

    try:
        window.events.before_show += _on_before_show
    except Exception:
        pass


def prepare_profile():
    """Return (storage_path, cleanup) or raise before starting an empty window."""
    if sys.platform != "win32":
        return None, None

    explicit = (os.environ.get(PROFILE_ENV) or "").strip()
    if explicit:
        try:
            base = Path(explicit)
            if not base.is_absolute():
                raise ValueError("WebView2 profile path must be absolute")
            base.mkdir(parents=True, exist_ok=True)
            profile = base / ("session-" + uuid.uuid4().hex)
            profile.mkdir()
        except (OSError, ValueError) as error:
            raise ProfileError("Cannot use the configured WebView2 folder") from error
        return _bind_profile(profile, lambda: shutil.rmtree(profile, ignore_errors=True))

    try:
        identities = _identities()
    except Exception as error:
        logger.warning("Could not identify the Windows desktop session: %s", type(error).__name__)
        return None, None
    if not identities or identities[0] == identities[1]:
        return None, None

    strict = "--no-webview2-compat" in sys.argv or os.environ.get(STRICT_ENV) == "1"
    if strict and "--webview2-compat" not in sys.argv and not _confirm():
        raise ProfileCancelled("User declined the temporary WebView2 profile")
    try:
        profile, cleanup = _compat_profile(*identities)
    except Exception as error:
        raise ProfileError("Cannot create the temporary WebView2 profile") from error
    logger.info("Using isolated cross-account WebView2 session profile")
    return _bind_profile(profile, cleanup)
