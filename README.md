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

- **Системные хранилища macOS и Windows в списке устройств и матрице:** отображение **Windows Hello / CertStore (`CurrentUser\My`)** и **macOS Keychain / Touch ID / Secure Enclave** рядом с аппаратными ключами, прямое чтение passkeys Windows Hello (`webauthn.dll`), ручной учёт и импорт CSV/JSON (Пароли Apple, Chrome, Bitwarden — без сохранения паролей), просмотр личных сертификатов X.509 (только чтение) и панель диагностики хранилища ОС в настройках.
- **Полная русская локализация (`ru`):** переведены все строки интерфейса, системные диалоги подтверждения (`data/native-ui.json`), установщик Windows и локаль Qt WebEngine для Linux AppImage с автоматическим выбором русского языка по настройкам ОС (все 11 исходных языков сохранены).
- **Переключатель темы оформления (Системная / День / Ночь):** автоматическое следование системной теме по умолчанию, быстрое переключение одной кнопкой в нижней панели и наглядный выбор в разделе «Настройки».
- **Проверка обновлений форка:** встроенная проверка новых версий обращается к релизам `Basil-AS/KeyMelier-RU` и корректно распознаёт теги сборок форка (`vX.Y.Z-ru.N`).
- **Исправление пустого окна на Windows (Edge WebView2):** дедупликация ключей локализации в `static/i18n.js` удерживает встроенный HTML-документ значительно ниже лимита WebView2 `NavigateToString` (2 МиБ).
- **Поддержка `WEBVIEW2_USER_DATA_FOLDER` на Windows:** при запуске из-под другой учётной записи KeyMelier предлагает временный профиль с ограниченными правами. Явно заданный каталог также используется через отдельный подкаталог сеанса.
- **CI/CD и готовые сборки форка:** автоматическое тестирование и публикация сборок для Windows, macOS и Linux с контрольными суммами `SHA256SUMS.txt` и SBOM.

---

> Экспериментально: [инвентаризация Рутокен и JaCarta через PKCS#11](docs/vendor-tokens.md) — только чтение, без управления PIN и ключами. Совместимость с физическими токенами ещё не подтверждена.

## Сравнение возможностей

| Возможность | KeyMelier | Браузер (Chromium) | Утилиты производителей |
|---|:---:|:---:|:---:|
| Ключи разных производителей | ✓ | ✓ | обычно только свои |
| Проверка уязвимостей по подписанной базе | ✓ | — | — |
| Проверка аттестации до корня FIDO MDS3 | ✓ | — | — |
| Учёт ключей, матрица резервирования, помощник при потере | ✓ | — | — |
| PIN, passkeys, биометрия, сброс | ✓ | ✓ | ✓ |
| OATH (TOTP/HOTP), OpenPGP, PIV, слоты OTP | ✓ | — | ✓ (свои ключи) |

---

## Скачивание и запуск

Готовые сборки публикуются на странице [Релизы](https://github.com/Basil-AS/KeyMelier-RU/releases).

> **Подпись сборок:** сборки форка `KeyMelier-RU` публикуются **без коммерческой подписи кода** (macOS — ad-hoc, Windows и Linux — без подписи). Перед запуском проверяйте целостность файлов по `SHA256SUMS.txt` из соответствующего релиза.

### Windows (10 / 11 x64)

- Установщик: `KeyMelier-Windows-Setup.exe`
- Портативная версия: `KeyMelier-Windows.zip`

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

2. **Ошибка каталога данных Edge WebView2 при запуске через UAC от отдельной учётной записи администратора:**
   Когда пользователь работает в обычном сеансе Windows, а приложение повышается через UAC под другой учётной записью администратора, дочерним процессам WebView2 может не хватать прав на временный каталог профиля администратора.
   - **Предпочтительно:** запускайте KeyMelier в собственном интерактивном сеансе администратора.
   - **Режим совместимости:** при обнаружении разных учётных записей приложение предложит создать одноразовый каталог под `%ProgramData%` с доступом только для этих учётных записей, SYSTEM и администраторов. Для явного выбора при запуске через ярлык добавьте `--webview2-compat` к аргументам. Общий постоянный профиль и изменение глобальных разрешений не требуются.
   - Обычная учётная запись может изменять браузерный профиль текущего сеанса. Это ослабляет изоляцию, поэтому режим требует согласия. Защита WebView2 и CSP не отключаются. Если настроен `WEBVIEW2_USER_DATA_FOLDER`, используется указанный каталог через отдельный подкаталог; убедитесь, что его разрешения подходят вашему сценарию.
   - Связанная проблема Microsoft: [WebView2Feedback #4672](https://github.com/MicrosoftEdge/WebView2Feedback/issues/4672).
   - CI запускает настоящий portable EXE и установленный Setup на Windows Server 2022. Интерактивный запуск под двумя разными учётными записями на Windows 10/11 требует отдельной проверки.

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
