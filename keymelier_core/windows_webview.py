"""Windows WebView2 profile selection before pywebview creates its window.

Over-the-shoulder UAC (a different administrator) can start the browser as
the desktop user. A private administrator-profile directory is then unusable.
Never share an existing administrator profile or grant access to all users.
"""
import ctypes
import logging
import os
from pathlib import Path
import shutil
import sys
import uuid

logger = logging.getLogger(__name__)
PROFILE_ENV = "WEBVIEW2_USER_DATA_FOLDER"


class ProfileError(RuntimeError):
    """The application cannot safely prepare its browser profile."""


class ProfileCancelled(ProfileError):
    """The user declined the compatibility mode."""


def _identities():
    """Return the process and interactive-session user SIDs, not account names."""
    import win32api
    import win32con
    import win32security
    import win32ts

    token = win32security.OpenProcessToken(win32api.GetCurrentProcess(), win32con.TOKEN_QUERY)
    try:
        process_sid = win32security.GetTokenInformation(token, win32security.TokenUser)[0]
    finally:
        token.Close()
    session = win32ts.ProcessIdToSessionId(os.getpid())
    user = win32ts.WTSQuerySessionInformation(0, session, win32ts.WTSUserName)
    domain = win32ts.WTSQuerySessionInformation(0, session, win32ts.WTSDomainName)
    if not user:
        return None
    desktop_sid = win32security.LookupAccountName(None, f"{domain}\\{user}" if domain else user)[0]
    return tuple(win32security.ConvertSidToStringSid(sid) for sid in (process_sid, desktop_sid))


def _russian():
    return ctypes.windll.kernel32.GetUserDefaultUILanguage() & 0x3ff == 0x19


def _message(ru, en, flags):
    return ctypes.windll.user32.MessageBoxW(None, ru if _russian() else en, "KeyMelier", flags)


def _confirm():
    # MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2: no sharing without consent.
    return _message(
        "KeyMelier запущен под другой учётной записью. WebView2 может не иметь "
        "доступа к профилю администратора.\n\n"
        "Создать временный профиль только для этих двух учётных записей? "
        "Обычный пользователь сможет изменять данные браузерного профиля этого "
        "сеанса; это ослабляет изоляцию. Более безопасный вариант — войти в "
        "Windows непосредственно под административной учётной записью.",
        "KeyMelier is running as a different account. WebView2 may not be able "
        "to access the administrator's profile.\n\n"
        "Create a temporary profile for these two accounts only? The normal "
        "desktop user can modify this session's browser profile, weakening "
        "isolation. The safer option is to sign in as the administrator directly.",
        0x4 | 0x30 | 0x100,
    ) == 6


def show_error():
    _message(
        "Не удалось подготовить или открыть профиль WebView2. Проверьте "
        "установку Microsoft Edge WebView2 Runtime и доступ к каталогу. "
        "При запуске под другой учётной записью войдите в отдельный сеанс "
        "администратора либо настройте отдельный WEBVIEW2_USER_DATA_FOLDER.",
        "Could not prepare or open the WebView2 profile. Check Microsoft Edge "
        "WebView2 Runtime and directory access. If using a different account, "
        "sign in as that administrator or configure a dedicated "
        "WEBVIEW2_USER_DATA_FOLDER.",
        0x10,
    )


def _compat_parent(process_sid, desktop_sid):
    """Atomically create a random, protected parent under the system ProgramData.

    Desktop user can traverse the parent, but not create/delete/rename entries
    there. Its Modify ACE is inherit-only so a new child can receive it. Do not
    change existing directories' ACLs, including WebView2-created files.
    """
    import pywintypes
    import win32file
    import win32security
    from win32com.shell import shell, shellcon

    base = Path(shell.SHGetFolderPath(0, shellcon.CSIDL_COMMON_APPDATA, None, 0))
    parent = base / ("KeyMelier-WebView2-" + uuid.uuid4().hex)
    sddl = (
        "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
        f"(A;OICI;FA;;;{process_sid})"
        f"(A;;0x1200a9;;;{desktop_sid})"
        f"(A;OICIIO;0x1301bf;;;{desktop_sid})"
    )
    sa = pywintypes.SECURITY_ATTRIBUTES()
    sa.SECURITY_DESCRIPTOR = win32security.ConvertStringSecurityDescriptorToSecurityDescriptor(sddl, 1)
    win32file.CreateDirectory(str(parent), sa)
    return parent


def _compat_profile(process_sid, desktop_sid):
    parent = _compat_parent(process_sid, desktop_sid)
    profile = parent / "profile"
    try:
        profile.mkdir()  # inherits the session-specific ACL atomically
    except OSError:
        parent.rmdir()
        raise

    def cleanup():
        # pywebview in private mode cleans the profile after disposing the
        # browser. Never recursively traverse a lower-privileged user's tree
        # again from our elevated cleanup; keep an orphan on a failed cleanup.
        for path in (profile, parent):
            try:
                path.rmdir()
            except OSError:
                pass

    return profile, cleanup


def _bind_profile(profile, cleanup):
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
            # mkdtemp uses mode 0700, which Python 3.13+ on Windows
            # translates to a restrictive ACL. Preserve the configured
            # parent's inherited access so the desktop browser can write.
            profile = base / ("session-" + uuid.uuid4().hex)
            profile.mkdir()
        except (OSError, ValueError) as error:
            # An explicit unusable override must not remain set while
            # pywebview silently falls back to its default storage path.
            raise ProfileError("Cannot use the configured WebView2 folder") from error
        return _bind_profile(profile, lambda: shutil.rmtree(profile, ignore_errors=True))

    try:
        identities = _identities()
    except Exception as error:
        # Unknown context is not permission to share a profile. The default
        # backend remains available (e.g. MSIX/session-less test environments).
        logger.warning("Could not identify the Windows desktop session: %s", type(error).__name__)
        return None, None
    if not identities or identities[0] == identities[1]:
        return None, None

    if "--webview2-compat" not in sys.argv and not _confirm():
        raise ProfileCancelled("User declined the temporary WebView2 profile")
    try:
        profile, cleanup = _compat_profile(*identities)
    except Exception as error:
        raise ProfileError("Cannot create the temporary WebView2 profile") from error
    return _bind_profile(profile, cleanup)
