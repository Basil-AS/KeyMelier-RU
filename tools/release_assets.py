"""Create versioned release asset aliases and render Russian GitHub Release notes."""
from __future__ import annotations

import argparse
from pathlib import Path
import re
import shutil
import sys

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from keymelier_core import release_names  # noqa: E402
from keymelier_core.version import FULL_VERSION, __version__  # noqa: E402

REPOSITORY = "Basil-AS/KeyMelier-RU"

DOWNLOAD_ROWS = (
    ("Windows 10/11", "x64", "Установщик (рекомендуется)", "KeyMelier-Windows-Setup.exe"),
    ("Windows 10/11", "x64", "Портативная (ZIP)", "KeyMelier-Windows.zip"),
    ("macOS", "Apple Silicon (arm64)", "Образ диска (DMG)", "KeyMelier-macOS.dmg"),
    ("macOS", "Apple Silicon (arm64)", "Архив (ZIP)", "KeyMelier-macOS.zip"),
    ("Linux", "x86_64", "AppImage", "KeyMelier-Linux-x86_64.AppImage"),
    ("Linux", "aarch64 (ARM64)", "AppImage", "KeyMelier-Linux-aarch64.AppImage"),
)


def _format_size(num_bytes: int) -> str:
    mb = num_bytes / (1024 * 1024)
    if mb >= 10:
        return f"{mb:.1f} МБ"
    if mb >= 0.1:
        return f"{mb:.2f} МБ"
    return f"{max(1, num_bytes // 1024)} КБ"


def extract_changelog_section(version: str, changelog_path: Path | None = None) -> str:
    """Return the changelog body for a fork release, or empty string if absent."""
    path = changelog_path or (ROOT / "CHANGELOG.md")
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return ""
    header_re = re.compile(r"^\*\*Русская редакция\s+" + re.escape(version) + r"(?:\b|\s|—)")
    start = None
    for idx, line in enumerate(lines):
        if header_re.match(line.strip()):
            start = idx + 1
            break
    if start is None:
        return ""
    body: list[str] = []
    for line in lines[start:]:
        stripped = line.strip()
        if stripped.startswith("**Русская редакция") or stripped.startswith("## "):
            break
        body.append(line)
    return "\n".join(body).strip()


def alias_assets(folder: Path, tag: str) -> list[Path]:
    """Copy existing legacy release assets to their versioned filenames."""
    expected_tag = f"v{FULL_VERSION}"
    if tag != expected_tag:
        raise ValueError(f"Release tag {tag!r} does not match expected {expected_tag!r}")
    version = tag.removeprefix("v")
    created: list[Path] = []
    for legacy in release_names.ALIASES:
        src = folder / legacy
        if src.is_file():
            dst = folder / release_names.versioned(legacy, version)
            shutil.copy2(src, dst)
            created.append(dst)
    return created


def render_notes(folder: Path, tag: str, commit: str, changelog_path: Path | None = None) -> str:
    """Render formatted Russian GitHub Release notes with a download table."""
    version = tag.removeprefix("v")
    base_url = f"https://github.com/{REPOSITORY}/releases/download/{tag}"
    section = extract_changelog_section(version, changelog_path)

    out: list[str] = [
        f"## KeyMelier-RU {tag} (базовая версия {__version__})",
        "",
        "Русскоязычная сборка форка [KeyMelier](https://github.com/FiraSenax/KeyMelier) от **Basil-AS** для Windows, macOS и Linux.",
        "",
    ]

    if section:
        out.extend(["### Что нового", "", section, ""])

    rows: list[str] = []
    for os_name, arch, variant, legacy in DOWNLOAD_ROWS:
        vname = release_names.versioned(legacy, version)
        target = folder / vname
        if not target.is_file():
            continue
        size = _format_size(target.stat().st_size)
        rows.append(f"| {os_name} | {arch} | {variant} | [`{vname}`]({base_url}/{vname}) | {size} |")

    if rows:
        out.extend([
            "### Загрузка",
            "",
            "| ОС | Архитектура | Вариант | Файл | Размер |",
            "|---|---|---|---|---|",
            *rows,
            "",
        ])

    out.extend([
        "### Проверка целостности",
        "",
        "Контрольные суммы всех файлов опубликованы в `SHA256SUMS.txt` и подписаны Ed25519-ключом форка (`SHA256SUMS.txt.sig`).",
        "",
        "- **Windows (PowerShell):**",
        "  ```powershell",
        f"  Get-FileHash -Algorithm SHA256 KeyMelier-RU-{version}-Windows-x64-Setup.exe",
        "  ```",
        "- **macOS:**",
        "  ```bash",
        "  shasum -a 256 -c SHA256SUMS.txt --ignore-missing",
        "  ```",
        "- **Linux:**",
        "  ```bash",
        "  sha256sum -c SHA256SUMS.txt --ignore-missing",
        "  ```",
        "",
        "### Состояние подписей",
        "",
        "- **Обновления приложения:** `SHA256SUMS.txt` подписан Ed25519-ключом форка (`SHA256SUMS.txt.sig`).",
        "- **Windows:** без подписи Authenticode. Для ZIP-версии перед запуском снимите блокировку Mark of the Web (`Get-ChildItem -Recurse -File | Unblock-File`).",
        "- **macOS:** локальная ad-hoc подпись, без нотаризации Apple.",
        "- **Linux:** AppImage без подписи (`x86_64` и `aarch64`).",
        "",
        "<details>",
        "<summary>Служебные файлы и совместимость обновлений</summary>",
        "",
        "- **Совместимость автообновления:** файлы без номера версии (`KeyMelier-Windows-Setup.exe`, `KeyMelier-Windows.zip`, `KeyMelier-macOS.dmg`, `KeyMelier-macOS.zip`, `KeyMelier-Linux-*.AppImage`) побайтно идентичны версионным файлам в таблице выше и сохраняются для автоматического обновления версий до `1.8.9-ru.5`.",
        "- **SBOM (CycloneDX):** `KeyMelier-*.cdx.json`.",
        "- **Лицензии сторонних компонентов:** `THIRD_PARTY_LICENSES-*.txt`.",
        "- **Архивы соответствующих исходников (LGPL/MPL/GPL):** `KeyMelier-Sources-*.tar`.",
        "- **Фиксация зависимостей и исходного коммита:** `uv.lock`, `requirements.txt`, `requirements-build.txt`, `SOURCE_COMMIT.txt`.",
        "",
        "</details>",
        "",
        f"Коммит исходников: `{commit}`.",
        "",
    ])
    return "\n".join(out)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Versioned release assets and Russian release notes.")
    sub = parser.add_subparsers(dest="command", required=True)

    p_alias = sub.add_parser("alias", help="Copy legacy release assets to versioned filenames.")
    p_alias.add_argument("folder", type=Path)
    p_alias.add_argument("--tag", required=True)

    p_notes = sub.add_parser("notes", help="Render Russian GitHub Release notes.")
    p_notes.add_argument("folder", type=Path)
    p_notes.add_argument("--tag", required=True)
    p_notes.add_argument("--commit", required=True)

    args = parser.parse_args(argv)
    if args.command == "alias":
        try:
            created = alias_assets(args.folder, args.tag)
        except ValueError as err:
            print(err, file=sys.stderr)
            return 1
        for path in created:
            print(path.name)
        return 0
    if args.command == "notes":
        print(render_notes(args.folder, args.tag, args.commit), end="")
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
