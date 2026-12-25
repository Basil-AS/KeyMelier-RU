# KeyMelier-RU

*Сомелье для ваших аппаратных ключей безопасности — русскоязычный форк [KeyMelier](https://github.com/FiraSenax/KeyMelier) от [Basil-AS](https://github.com/Basil-AS).*

[![Build](https://github.com/Basil-AS/KeyMelier-RU/actions/workflows/build.yml/badge.svg)](https://github.com/Basil-AS/KeyMelier-RU/actions/workflows/build.yml)
[![Fork Release (RU)](https://github.com/Basil-AS/KeyMelier-RU/actions/workflows/fork-release.yml/badge.svg)](https://github.com/Basil-AS/KeyMelier-RU/actions/workflows/fork-release.yml)
[![Релиз](https://img.shields.io/github/v/release/Basil-AS/KeyMelier-RU?include_prereleases&label=%D0%A0%D0%B5%D0%BB%D0%B8%D0%B7)](https://github.com/Basil-AS/KeyMelier-RU/releases)
[![Платформы](https://img.shields.io/badge/Платформы-Windows%20%7C%20macOS%20%7C%20Linux-2f5fe0.svg)](#скачивание-и-запуск)
[![Лицензия: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**KeyMelier** — настольное приложение для **Windows, macOS и Linux**, которое проверяет, оценивает и помогает вести учёт FIDO2-ключей любых производителей (YubiKey, Nitrokey, Token2, SoloKey, Feitian и других CTAP2-устройств):

- **Подлинность и безопасность:** проверка аттестации до корневого сертификата FIDO Alliance MDS3, проверка отзыва и сверка с подписанной базой уязвимостей (включая EUCLEAK).
- **Учёт и резервные копии:** история подключённых ключей и сохранённых учётных записей, подсветка сервисов без резервного ключа и пошаговый помощник при потере устройства.
- **Полное управление ключом:** PIN, passkeys, отпечатки пальцев, коды аутентификатора (OATH TOTP/HOTP с локальным импортом QR), OpenPGP, сертификаты PIV, слоты YubiKey OTP, интерфейсы USB/NFC и тест функций FIDO2 (включая постквантовые алгоритмы ML-DSA).

---

## Что добавлено в KeyMelier-RU

- **Рутокен, JaCarta и ESMART по открытым стандартам (PKCS#11 + ТК 26 + PC/SC):** безопасная read-only инвентаризация подключённых токенов через установленные системные модули (`rtPKCS11ECP`, `rtPKCS11`, `jcPKCS11-2`, `isbc_pkcs11_main`) в изолированном процессе, декодирование механизмов `OASIS PKCS#11 v2.40` и `ТК 26` (ГОСТ Р 34.10-2012, Стрибог, Магма, Кузнечик), просмотр и PEM-экспорт публичных сертификатов X.509/КЭП, обнаружение USB CCID / PC/SC считывателей и отображение в боковой панели и матрице резервирования (см. [docs/vendor-tokens.md](docs/vendor-tokens.md)).
- **Системные хранилища macOS и Windows в списке устройств и матрице:** отображение **Windows Hello / CertStore (`CurrentUser\My`)** и **macOS Keychain / Touch ID / Secure Enclave** рядом с аппаратными ключами, прямое чтение passkeys Windows Hello (`webauthn.dll`), ручной учёт и импорт CSV/JSON (Пароли Apple, Chrome, Bitwarden — без сохранения паролей), просмотр личных сертификатов X.509 (только чтение) и панель диагностики хранилища ОС в настройках.
- **Полная русская локализация (`ru`) и компактный интерфейс:** переведены все строки интерфейса, системные диалоги подтверждения (`data/native-ui.json`), установщик Windows и локаль Qt WebEngine для Linux AppImage; уплотнена сетка таблиц и матрицы резервирования (все 11 исходных языков сохранены).
- **Переключатель темы оформления (Системная / День / Ночь):** автоматическое следование системной теме по умолчанию, быстрое переключение одной кнопкой в нижней панели и наглядный выбор в разделе «Настройки».
- **Подписанный встроенный обновлятор:** проверка релизов `Basil-AS/KeyMelier-RU` (`vX.Y.Z-ru.N`), криптографическая проверка подписи `SHA256SUMS.txt.sig` (Ed25519), индикатор загрузки, просмотр заметок о релизе и центр обновлений в «Настройках».
- **Надёжный запуск на Windows при UAC под другой учётной записью (WebView2 #4672):** автоматическая изоляция профиля сеанса в `%ProgramData%\KeyMelier\WebView2\session-<id>` с защищённым SDDL (без доступа для `Everyone`/`BUILTIN\Users`), автоматическая очистка сессий старше 24 часов и защита от пустого окна.
- **CI/CD и готовые сборки форка:** автоматическое тестирование и публикация сборок для Windows, macOS и Linux с контрольными суммами `SHA256SUMS.txt`, подписью `SHA256SUMS.txt.sig` и SBOM.

---

## Сравнение возможностей

| Возможность | KeyMelier | Браузер (Chromium) | Утилиты производителей |
|---|:---:|:---:|:---:|
| Ключи разных производителей | ✓ | ✓ | обычно только свои |
| Проверка уязвимостей по подписанной базе | ✓ | — | — |
| Проверка аттестации до корня FIDO MDS3 | ✓ | — | — |
| Учёт ключей, матрица резервирования, помощник при потере | ✓ | — | — |
| PIN, passkeys, биометрия, сброс | ✓ | ✓ | ✓ |
| OATH (TOTP/HOTP), OpenPGP, PIV, слоты OTP | ✓ | — | ✓ (свои ключи) |
| Инвентаризация Рутокен / JaCarta / ESMART (PKCS#11, ГОСТ ТК 26) | ✓ (read-only) | — | ✓ (свои токены) |

---

## Скачивание и запуск

Готовые сборки публикуются на странице [Релизы](https://github.com/Basil-AS/KeyMelier-RU/releases) — там доступны как постоянные имена (`latest/download`), так и файлы с номером версии (`KeyMelier-RU-<версия>-*`).

| ОС | Архитектура | Вариант | Прямая ссылка (последний релиз) |
|---|---|---|---|
| Windows 10/11 | x64 | Установщик (Setup) | [`KeyMelier-Windows-Setup.exe`](https://github.com/Basil-AS/KeyMelier-RU/releases/latest/download/KeyMelier-Windows-Setup.exe) |
| Windows 10/11 | x64 | Портативная версия (ZIP) | [`KeyMelier-Windows.zip`](https://github.com/Basil-AS/KeyMelier-RU/releases/latest/download/KeyMelier-Windows.zip) |
| macOS | Apple Silicon (arm64) | Образ диска (DMG) | [`KeyMelier-macOS.dmg`](https://github.com/Basil-AS/KeyMelier-RU/releases/latest/download/KeyMelier-macOS.dmg) |
| macOS | Apple Silicon (arm64) | Архив (ZIP) | [`KeyMelier-macOS.zip`](https://github.com/Basil-AS/KeyMelier-RU/releases/latest/download/KeyMelier-macOS.zip) |
| Linux | x86_64 | AppImage | [`KeyMelier-Linux-x86_64.AppImage`](https://github.com/Basil-AS/KeyMelier-RU/releases/latest/download/KeyMelier-Linux-x86_64.AppImage) |
| Linux | ARM64 (aarch64) | AppImage | [`KeyMelier-Linux-aarch64.AppImage`](https://github.com/Basil-AS/KeyMelier-RU/releases/latest/download/KeyMelier-Linux-aarch64.AppImage) |

> **Подпись сборок:** исполняемые файлы форка `KeyMelier-RU` публикуются без коммерческого сертификата подписи кода (macOS — ad-hoc, Windows и Linux — без Authenticode), но контрольные суммы `SHA256SUMS.txt` подписываются ключом Ed25519 (`SHA256SUMS.txt.sig`) и автоматически проверяются встроенным обновлятором.

### Windows (10 / 11 x64)

- Установщик: `KeyMelier-RU-<версия>-Windows-x64-Setup.exe` (также `KeyMelier-Windows-Setup.exe`)
- Портативная версия: `KeyMelier-RU-<версия>-Windows-x64-Portable.zip` (также `KeyMelier-Windows.zip`)

Требуются [Microsoft Visual C++ Redistributable (x64)](https://learn.microsoft.com/en-us/cpp/windows/latest-supported-vc-redist) и [Microsoft Edge WebView2 Runtime](https://developer.microsoft.com/en-us/microsoft-edge/webview2/).
Для прямого доступа к FIDO2 в Windows 10 (1903+) и Windows 11 требуются права администратора (**Запуск от имени администратора**).

<details>
<summary><b>Решение частых проблем запуска на Windows</b></summary>

1. **Ошибка загрузки `Python.Runtime.dll` (`HRESULT: 0x80131515`) после распаковки ZIP-архива:**
   Windows помечает файлы из интернета меткой *Mark of the Web* (`Zone.Identifier`), из-за чего .NET Framework блокирует загрузку DLL.
   Проверьте происхождение файла и SHA-256 релиза. Если локальная политика разрешает, снимите блокировку в свойствах `.zip` до распаковки или выполните в PowerShell внутри папки распакованного приложения:
   ```powershell
   Get-ChildItem -Recurse -File | Unblock-File
   ```

2. **Ошибка WebView2 «Microsoft Edge не может выполнять чтение и запись в своём каталоге данных» при UAC под другой учётной записью администратора (#4672 / #5077):**
   Когда пользователь работает в обычном сеансе Windows, а приложение повышается через UAC под другой учётной записью администратора, KeyMelier **автоматически** создаёт изолированный одноразовый каталог профиля `%ProgramData%\KeyMelier\WebView2\session-<id>` с защищённым SDDL (доступ только для `SYSTEM`, `BUILTIN\Administrators`, учётной записи процесса, пользователя текущего рабочего стола или `INTERACTIVE` и AppContainer; `Everyone` и `BUILTIN\Users` исключены) и предварительно проверяет доступность записи.
   - Старые сеансы старше 24 часов удаляются автоматически.
   - При необходимости строгого подтверждения перед созданием профиля совместимости передайте `--no-webview2-compat` или задайте `KEYMELIER_WEBVIEW2_STRICT=1`.
   - Ручной обходной путь через PowerShell (если системная политика блокирует автоматический каталог):
     ```powershell
     $env:WEBVIEW2_USER_DATA_FOLDER = "$env:ProgramData\KeyMelier\WebView2"
     New-Item -ItemType Directory -Force -Path $env:WEBVIEW2_USER_DATA_FOLDER | Out-Null
     & "$env:ProgramFiles\KeyMelier\KeyMelier.exe"
     ```
   - Связанная проблема Microsoft: [WebView2Feedback #4672](https://github.com/MicrosoftEdge/WebView2Feedback/issues/4672).

3. **Предупреждение SmartScreen для неподписанной сборки:**
   Проверьте источник и контрольную сумму по `SHA256SUMS.txt`. Не отключайте SmartScreen или другие системные средства защиты.

</details>

### macOS

- Образ диска: `KeyMelier-macOS.dmg` (перетащите `KeyMelier.app` в `Applications`) или архив `KeyMelier-macOS.zip`.
- Для неподписанной сборки при первом запуске откройте **Системные настройки → Конфиденциальность и безопасность → Всё равно открыть** (или выполните `xattr -dr com.apple.quarantine /Applications/KeyMelier.app` после проверки `SHA256SUMS.txt`).
- Для работы со слотами YubiKey OTP требуется разрешение **Мониторинг ввода** (*Input Monitoring*).

### Linux (x86_64 / ARM64)

- `KeyMelier-Linux-x86_64.AppImage` или `KeyMelier-Linux-aarch64.AppImage` (требуется glibc 2.39+: Ubuntu 24.04, Debian 13, Fedora 40+).
- Сделайте файл исполняемым и запустите:
  ```bash
  chmod +x KeyMelier-Linux-*.AppImage
  ./KeyMelier-Linux-*.AppImage
  ```
- Для доступа к ключам без `root` установите правила udev из [`packaging/linux/70-keymelier.rules`](packaging/linux/70-keymelier.rules); для OATH/PIV/OpenPGP требуется служба `pcscd`.

---

## Приватность и безопасность

- **Без локального веб-сервера:** интерфейс работает в нативном окне `pywebview` и общается с Python напрямую — открытых сетевых портов нет.
- **Шифрование истории:** локальная история (`~/keymelier/history.encrypted`) шифруется по умолчанию ключом из системного хранилища учётных данных (Windows Credential Manager, macOS Keychain, Linux Secret Service).
- **Режим без сохранения состояния:** запуск с флагом `--stateless` или переменной `KEYMELIER_STATELESS=1` отключает запись истории, настроек, кэша и экспортов на диск.
- **Подтверждение опасных действий:** операции изменения и удаления на ключе требуют отдельного системного диалога с кнопкой **Отмена** по умолчанию.
- **Сетевые запросы:** приложение обращается только к FIDO Alliance MDS3, CRL GlobalSign и GitHub (подписанная база уязвимостей) и никогда не отправляет данные о ваших ключах.

---

## Запуск из исходников и тесты

Требуется Python 3.11–3.14 (на Linux также `libpcsclite-dev`, `swig` и библиотеки Qt/XCB из [`.github/workflows/build.yml`](.github/workflows/build.yml)).

```bash
git clone https://github.com/Basil-AS/KeyMelier-RU.git
cd KeyMelier-RU
python3 -m venv .venv
.venv/bin/python -m pip install --require-hashes -r requirements.txt
.venv/bin/python app.py
```

Проверка тестов и линтеров:

```bash
.venv/bin/python -m pip install --require-hashes --only-binary=:all: -r requirements-quality.txt
.venv/bin/python -m unittest discover -s tests
.venv/bin/ruff check app.py keymelier_core tools
node tools/export_native_text.cjs --check
node tests/ui_security.cjs
node tests/accounts_model.cjs
```

Подробнее о тестировании, корпоративных политиках и безопасности: [TESTING.md](TESTING.md), [SECURITY.md](SECURITY.md), [ENTERPRISE.md](ENTERPRISE.md), [ARCHITECTURE.md](ARCHITECTURE.md).

---

## Авторство и лицензия

- **Форк KeyMelier-RU:** [Basil-AS](https://github.com/Basil-AS) — русская локализация, переключатель темы «Системная / День / Ночь», проверка обновлений из форка, исправления для Windows (Edge WebView2) и автоматизация сборок/релизов.
- **Оригинальный проект KeyMelier:** Sven Frank ([FiraSenax/KeyMelier](https://github.com/FiraSenax/KeyMelier)).

Проект распространяется под лицензией [MIT](LICENSE). Полные тексты лицензий сторонних библиотек и SBOM включены в сборки (**О программе → Лицензии и уведомления**).
