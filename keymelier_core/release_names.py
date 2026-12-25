"""Canonical versioned filenames for KeyMelier-RU release assets.

Legacy unversioned filenames remain in every release so updaters installed
before 1.8.9-ru.6 continue to find and verify packages without breaking.
"""
from __future__ import annotations

ALIASES: dict[str, str] = {
    "KeyMelier-Windows-Setup.exe": "Windows-x64-Setup.exe",
    "KeyMelier-Windows.zip": "Windows-x64-Portable.zip",
    "KeyMelier-macOS.dmg": "macOS-arm64.dmg",
    "KeyMelier-macOS.zip": "macOS-arm64.zip",
    "KeyMelier-Linux-x86_64.AppImage": "Linux-x86_64.AppImage",
    "KeyMelier-Linux-aarch64.AppImage": "Linux-aarch64.AppImage",
}


def versioned(legacy: str, version: str) -> str:
    """Return the versioned asset filename for a legacy release asset name."""
    suffix = ALIASES.get(legacy)
    clean = version.removeprefix("v")
    if suffix is None or not clean:
        return legacy
    return f"KeyMelier-RU-{clean}-{suffix}"
