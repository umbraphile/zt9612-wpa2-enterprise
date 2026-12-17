# VERIFY.md — WAVE E: установщик ZT9612-WPA2E, подготовка к аттестационной подписи Microsoft, релизная сборка

Дата: 2026-12-17 (RTZ, UTC+2). Хост: `DESKTOP-2KT8AHN`, Windows 11 x64 (10.0.26100), git-bash (MSYS),
PowerShell 7.5.0 (Core) и Windows PowerShell 5.1.26100.2161 (Desktop).
Python: `python` (3.11.15, stdlib; сторонние пакеты не нужны). Все команды ниже выполнены воркером
**без прав администратора**. Воркер НЕ выполнял `pnputil /add-driver`, `pnputil /delete-driver`,
`bcdedit /set`, импорт/удаление сертификатов, установку/удаление драйвера, перезагрузку; в `dist\`
ничего не писал; `cabs\`, `out\wave-a..c`, `skill\`, `docs\01-inzhenernaya-istoriya.md` не трогал.

Содержание: §1 ограничения и что записано · §2 снимок хоста до/после · §3 парсер PS 7 и 5.1 ·
§4 установщик `-WhatIf` (релизная раскладка, PS 5.1/7, `-AllowTestSigning`, репозиторий без files\) ·
§5 без администратора (код 2) и `install.cmd`/`uninstall.cmd` без самоповышения · §6 `Uninstall -WhatIf` ·
§7 `build_release.py` и финальная сборка `--attestation` · §8 аудит zip (python zipfile) ·
§9 `build_attestation.py` + `expand -D` + CFFILE · §10 `sign_cab_ev.ps1 -WhatIf` (сертификата нет, код 0) ·
§11 подписи вендора (факты для docs\02) · §12 что НЕ проверено вживую · §13 замечания и отклонения ·
§14 контрольные суммы артефактов.

---

## 1. Ограничения и что записано

Правила контракта: только `installer\`, `tools\`, `docs\`, `out\wave-e\`, `dist-release\`, `dist-ms\`;
никаких системных изменений; `-WhatIf` ничего не трогает; скрипты — на русском для пользователя, имена
файлов ASCII, парсятся в PowerShell 5.1 и 7.

Что записано в этой волне:

- `installer\Install-ZT9612-WPA2E.ps1`, `installer\Uninstall-ZT9612-WPA2E.ps1`, `installer\install.cmd`,
  `installer\uninstall.cmd`, `installer\README-RU.txt`;
- `tools\build_release.py`, `tools\build_attestation.py`, `tools\sign_cab_ev.ps1`;
- `docs\02-podpis-MS-attestation.md`;
- `dist-release\ZT9612-WPA2E-1.0.0.zip` (+ `.zip.sha256`), `dist-release\RELEASE-NOTES.md`,
  `dist-release\ZT9612-WPA2E-attestation.cab`, `dist-release\ATTESTATION-README.txt`;
- `dist-ms\ZT9612-WPA2E\usbwifi_ndis650.inf|.sys|usbwifi_ndis650_patched.cat`;
- `out\wave-e\VERIFY.md` (этот файл), логи `out\wave-e\*.log`, аудит-скрипты
  `out\wave-e\verify_release_zip.py`, `out\wave-e\make_verify.py`, снимки состояния хоста
  `out\wave-e\_host_state_before_*.txt`.

Временные файлы прогонов: распакованный релиз в `%LOCALAPPDATA%\hermes\cache\scratch\wave-e-test\`
(вне репозитория и вне системных каталогов), временные каталоги сборки — в `%TEMP%` (удаляются сборщиками
через `tempfile`/`shutil.rmtree`). `dist\` не использовался как источник: чистые файлы пересобраны из
`cabs\cab1` (см. §7–§9), потому что в `dist\` лежат тестово подписанные владельцем файлы
(`dist\usbwifi_ndis650.sys` sha256 `8e9e7393…`, подпись `CN=ZT9612 Test Patch`).

---

## 2. Снимок хоста до/после (система не изменена)

ДО (снято до начала работ, `out\wave-e\_host_state_before_*.txt`):

```
0cbfebc6c84fd271b821e001524c44e0cf062c7fccb6be88ad707b12eac596ad *dist/PATCH-NOTES.md
25494d5184527e3552f5d958b3f56d1c4954ec15b72bd5dd7ecd54255a160f9c *dist/README-RU.md
f7a76fce4eb1aee41c6e6eac5c6bbe306645c623f89ccb1b32f81d91f0216487 *dist/uninstall_patched.ps1
eca79bc7405c0ac09f0e9e74556e180dad39c95ccd62d78b1da6521c190915c9 *dist/usbwifi_ndis650.inf
8e9e7393afa1c8f4a9a3d39d77d326a630d719e9f988ba9a2b7a8fe0676b254e *dist/usbwifi_ndis650.sys
98e1d22e92fcc2d850133cafab227f396bd66b472e667e0de5c15bf6c0e2022c *dist/usbwifi_ndis650_patched.cat
57bbe654bd2be2ac1a8225ce687a27a2c00c92431f766a67006bfbdf6c0e602d *dist/ZT9612-Test-Patch.cer
```

ProgramData: `ls: cannot access '/c/ProgramData/ZT9612-WPA2E': No such file or directory` (каталога не было).

Счётчики сертификатов ДО (`out\wave-e\_host_state_before_certcounts.txt`):

```
CurrentUser\My: 13
LocalMachine\My: 1
LocalMachine\Root: 89
LocalMachine\TrustedPublisher: 12
```

ПОСЛЕ всех прогонов (`out\wave-e\host_state_after.log`):

```
=== dist/ sha256 (after) ===
0cbfebc6c84fd271b821e001524c44e0cf062c7fccb6be88ad707b12eac596ad *dist/PATCH-NOTES.md
25494d5184527e3552f5d958b3f56d1c4954ec15b72bd5dd7ecd54255a160f9c *dist/README-RU.md
f7a76fce4eb1aee41c6e6eac5c6bbe306645c623f89ccb1b32f81d91f0216487 *dist/uninstall_patched.ps1
eca79bc7405c0ac09f0e9e74556e180dad39c95ccd62d78b1da6521c190915c9 *dist/usbwifi_ndis650.inf
8e9e7393afa1c8f4a9a3d39d77d326a630d719e9f988ba9a2b7a8fe0676b254e *dist/usbwifi_ndis650.sys
98e1d22e92fcc2d850133cafab227f396bd66b472e667e0de5c15bf6c0e2022c *dist/usbwifi_ndis650_patched.cat
57bbe654bd2be2ac1a8225ce687a27a2c00c92431f766a67006bfbdf6c0e602d *dist/ZT9612-Test-Patch.cer

=== ProgramData ===
ls: cannot access '/c/ProgramData/ZT9612-WPA2E': No such file or directory

=== cert counts (after) ===
CurrentUser\My: 13
LocalMachine\My: 1
LocalMachine\Root: 89
LocalMachine\TrustedPublisher: 12

=== git status ===
?? WAVE-E-CONTRACT.md
?? dist-ms/
?? dist-release/
?? docs/02-podpis-MS-attestation.md
?? docs/03-obraschenie-v-vendor.md
?? installer/
?? out/vendor-request/
?? out/wave-e/
?? tools/build_attestation.py
?? tools/build_release.py
?? tools/sign_cab_ev.ps1
```

Сверка: `dist\*` — те же 7 файлов и те же sha256, что ДО (в т.ч. `dist\usbwifi_ndis650.sys` =
`8e9e7393…` — тестовая подпись владельца не тронута; `dist\usbwifi_ndis650.inf` = `eca79bc7…`
совпадает с INF, который пересобирает `build_release.py`); ProgramData\ZT9612-WPA2E **отсутствует**
(ни один `-WhatIf`/неадминский запуск его не создал); счётчики хранилищ сертификатов
`CurrentUser\My 13 / LocalMachine\My 1 / LocalMachine\Root 89 / LocalMachine\TrustedPublisher 12` —
как ДО. В `git status` изменились только файлы этой волны (плюс файлы другой параллельной волны:
`docs/03-obraschenie-v-vendor.md`, `out/vendor-request/` — их писал не воркер WAVE E).

---

## 3. Парсер PowerShell: PS 7.5.0 и Windows PowerShell 5.1 — 0 ошибок

Команда: `[System.Management.Automation.Language.Parser]::ParseFile(path, [ref]$tokens, [ref]$errs)` для
`installer\Install-ZT9612-WPA2E.ps1`, `installer\Uninstall-ZT9612-WPA2E.ps1`, `tools\sign_cab_ev.ps1`,
`tools\sign_install.ps1` (старый скрипт — для полноты, 4-й ps1). Лог: `out\wave-e\ps_parser.log`.

```
=== PowerShell 7.5.0 (Core)
installer\Install-ZT9612-WPA2E.ps1         tokens= 6402 errors=0
installer\Uninstall-ZT9612-WPA2E.ps1       tokens= 2727 errors=0
tools\sign_cab_ev.ps1                      tokens= 1418 errors=0
tools\sign_install.ps1                     tokens= 5205 errors=0
TOTAL ERRORS: 0
=== PowerShell 5.1.26100.2161 (Desktop)
installer\Install-ZT9612-WPA2E.ps1         tokens= 6402 errors=0
installer\Uninstall-ZT9612-WPA2E.ps1       tokens= 2727 errors=0
tools\sign_cab_ev.ps1                      tokens= 1418 errors=0
tools\sign_install.ps1                     tokens= 5205 errors=0
TOTAL ERRORS: 0
```

Все 4 файла: `errors=0` и в PowerShell 7.5.0 (Core), и в Windows PowerShell 5.1.26100.2161 (Desktop).
Файлы `installer\*.ps1`, `tools\sign_cab_ev.ps1` — UTF-8 с BOM, CRLF (проверено `file`); `*.cmd` — ASCII, CRLF.

---

## 4. Установщик `Install-ZT9612-WPA2E.ps1 -WhatIf` (без администратора, код 0)

Тестовый стенд: релизный zip распакован в `C:\Users\osakadrift\AppData\Local\hermes\cache\scratch\wave-e-test\ZT9612-WPA2E-1.0.0`
(байты `Install-ZT9612-WPA2E.ps1`, `Uninstall-ZT9612-WPA2E.ps1`, `*.cmd`, `README-RU.txt`,
`files/usbwifi_ndis650.sys`, `files/usbwifi_ndis650.inf` в распакованной копии **идентичны** финальному zip;
`files/usbwifi_ndis650_patched.cat` и `SHA256SUMS.txt` в финальном zip пересобраны makecat при последней
сборке — каталог несёт метку времени makecat, см. §13).

### 4.1 PS 5.1, `-WhatIf` (каталог не подписан Microsoft, `-AllowTestSigning` не указан) — exit 0

Команда: `powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "[Console]::OutputEncoding=[Text.Encoding]::UTF8; & '<...>\Install-ZT9612-WPA2E.ps1' -WhatIf; ..."`
Реальный вывод (`out\wave-e\install_whatif_ps51.log`):

```
[2026-12-17 22:42:57] INFO  ==============================================================================
[2026-12-17 22:42:57] INFO  Install-ZT9612-WPA2E.ps1  WhatIf=True AllowTestSigning=False Force=False
[2026-12-17 22:42:57] INFO  Хост: DESKTOP-2KT8AHN / osakadrift   PowerShell 5.1.26100.2161 (Desktop)
[2026-12-17 22:42:57] INFO  ОС x64: True; папка скрипта: C:\Users\osakadrift\AppData\Local\hermes\cache\scratch\wave-e-test\ZT9612-WPA2E-1.0.0
[2026-12-17 22:43:59] INFO  ==================== ПЛАН УСТАНОВКИ (-WhatIf). Ничего не выполняется. ====================
[2026-12-17 22:43:59] INFO  Скрипт               : C:\Users\osakadrift\AppData\Local\hermes\cache\scratch\wave-e-test\ZT9612-WPA2E-1.0.0\Install-ZT9612-WPA2E.ps1
[2026-12-17 22:43:59] INFO  Параметры            : AllowTestSigning=False; Force=False
[2026-12-17 22:43:59] INFO  Папка files\         : C:\Users\osakadrift\AppData\Local\hermes\cache\scratch\wave-e-test\ZT9612-WPA2E-1.0.0\files
[2026-12-17 22:43:59] INFO  Каталог данных       : C:\ProgramData\ZT9612-WPA2E (в -WhatIf не создаётся)
[2026-12-17 22:43:59] INFO  Права администратора : нет
[2026-12-17 22:43:59] INFO  ОС x64               : да
[2026-12-17 22:43:59] INFO  Файлы пакета         : sys=True; inf=True; cat 'usbwifi_ndis650_patched.cat'=True
[2026-12-17 22:43:59] INFO  sha256(sys)          : e539ccf59fa336ef4db86b334a14198b5656bf1a95b5d419b39ace78bedc3b6d
[2026-12-17 22:43:59] INFO                         совпадает с эталоном тестовой сборки (e539ccf5...b3b6d)
[2026-12-17 22:43:59] INFO  INF                  : DriverVer='12/17/2026,22.52.6.816' (ожидается '12/17/2026,22.52.6.816': True); CatalogFile='usbwifi_ndis650_patched.cat' (ожидается 'usbwifi_ndis650_patched.cat': True)
[2026-12-17 22:43:59] INFO  Каталог 'usbwifi_ndis650_patched.cat': Status=NotSigned; Signer=''
[2026-12-17 22:43:59] INFO  Режим                : ТЕСТОВЫЙ (каталог не подписан Microsoft) -> нужен -AllowTestSigning, тестовый режим подписи и перезагрузка
[2026-12-17 22:43:59] INFO  Secure Boot          : UEFISecureBootEnabled=0
[2026-12-17 22:43:59] INFO  Адаптер: 'USB 802.11AX Wireless Adapter' | Status=OK | Class=Net | Problem=CM_PROB_NONE | InstanceId=USB\VID_350B&PID_9612\B40418000012
[2026-12-17 22:43:59] INFO    драйвер сейчас: Version=22.52.6.816; InfPath=oem150.inf; Provider='ZTOP Microelectronics Corporation'
[2026-12-17 22:43:59] INFO  В хранилище драйверов: пакет вендора usbwifi_ndis650.inf не найден (или версия не распознана)
[2026-12-17 22:43:59] INFO  В хранилище драйверов: НАШ пакет уже установлен: oem150.inf 22.52.6.816
[2026-12-17 22:43:59] INFO  
[2026-12-17 22:43:59] INFO  Шаги (каталог НЕ подписан Microsoft, -AllowTestSigning НЕ указан):
[2026-12-17 22:43:59] INFO    1. Будет ОТКАЗ с кодом 2: установка недоверенного пакета без -AllowTestSigning запрещена.
[2026-12-17 22:43:59] INFO    2. Чтобы поставить тестовую сборку: запустите с параметром -AllowTestSigning (перезагрузка, водяной знак тестового режима).
[2026-12-17 22:43:59] INFO    3. Для обычной установки без тестового режима нужен пакет с каталогом, подписанным Microsoft (docs/02-podpis-MS-attestation.md).
[2026-12-17 22:43:59] INFO  РЕЖИМ -WhatIf: никаких изменений не внесено. Код выхода: 0
EXITCODE=0
```

### 4.2 PS 5.1, `-WhatIf -AllowTestSigning` — план тестового режима, exit 0

`out\wave-e\install_whatif_allow_ps51.log`:

```
[2026-12-17 22:44:00] INFO  ==============================================================================
[2026-12-17 22:44:00] INFO  Install-ZT9612-WPA2E.ps1  WhatIf=True AllowTestSigning=True Force=False
[2026-12-17 22:44:00] INFO  Хост: DESKTOP-2KT8AHN / osakadrift   PowerShell 5.1.26100.2161 (Desktop)
[2026-12-17 22:44:00] INFO  ОС x64: True; папка скрипта: C:\Users\osakadrift\AppData\Local\hermes\cache\scratch\wave-e-test\ZT9612-WPA2E-1.0.0
[2026-12-17 22:45:06] INFO  ==================== ПЛАН УСТАНОВКИ (-WhatIf). Ничего не выполняется. ====================
[2026-12-17 22:45:06] INFO  Скрипт               : C:\Users\osakadrift\AppData\Local\hermes\cache\scratch\wave-e-test\ZT9612-WPA2E-1.0.0\Install-ZT9612-WPA2E.ps1
[2026-12-17 22:45:06] INFO  Параметры            : AllowTestSigning=True; Force=False
[2026-12-17 22:45:06] INFO  Папка files\         : C:\Users\osakadrift\AppData\Local\hermes\cache\scratch\wave-e-test\ZT9612-WPA2E-1.0.0\files
[2026-12-17 22:45:06] INFO  Каталог данных       : C:\ProgramData\ZT9612-WPA2E (в -WhatIf не создаётся)
[2026-12-17 22:45:06] INFO  Права администратора : нет
[2026-12-17 22:45:06] INFO  ОС x64               : да
[2026-12-17 22:45:06] INFO  Файлы пакета         : sys=True; inf=True; cat 'usbwifi_ndis650_patched.cat'=True
[2026-12-17 22:45:06] INFO  sha256(sys)          : e539ccf59fa336ef4db86b334a14198b5656bf1a95b5d419b39ace78bedc3b6d
[2026-12-17 22:45:06] INFO                         совпадает с эталоном тестовой сборки (e539ccf5...b3b6d)
[2026-12-17 22:45:06] INFO  INF                  : DriverVer='12/17/2026,22.52.6.816' (ожидается '12/17/2026,22.52.6.816': True); CatalogFile='usbwifi_ndis650_patched.cat' (ожидается 'usbwifi_ndis650_patched.cat': True)
[2026-12-17 22:45:06] INFO  Каталог 'usbwifi_ndis650_patched.cat': Status=NotSigned; Signer=''
[2026-12-17 22:45:06] INFO  Режим                : ТЕСТОВЫЙ (каталог не подписан Microsoft) -> нужен -AllowTestSigning, тестовый режим подписи и перезагрузка
[2026-12-17 22:45:06] INFO  Secure Boot          : UEFISecureBootEnabled=0
[2026-12-17 22:45:06] INFO  Адаптер: 'USB 802.11AX Wireless Adapter' | Status=OK | Class=Net | Problem=CM_PROB_NONE | InstanceId=USB\VID_350B&PID_9612\B40418000012
[2026-12-17 22:45:06] INFO    драйвер сейчас: Version=22.52.6.816; InfPath=oem150.inf; Provider='ZTOP Microelectronics Corporation'
[2026-12-17 22:45:06] INFO  В хранилище драйверов: пакет вендора usbwifi_ndis650.inf не найден (или версия не распознана)
[2026-12-17 22:45:06] INFO  В хранилище драйверов: НАШ пакет уже установлен: oem150.inf 22.52.6.816
[2026-12-17 22:45:06] INFO  
[2026-12-17 22:45:06] INFO  Шаги (ТЕСТОВЫЙ РЕЖИМ, -AllowTestSigning указан):
[2026-12-17 22:45:06] INFO    1. Проверки: администратор; ОС x64; Secure Boot выключен (иначе код 3); файлы files\; INF DriverVer=12/17/2026,22.52.6.816
[2026-12-17 22:45:06] INFO    2. sha256(sys) должен быть e539ccf59fa336ef4db86b334a14198b5656bf1a95b5d419b39ace78bedc3b6d (иначе код 2)
[2026-12-17 22:45:06] INFO    3. Предупреждение о тестовом режиме (водяной знак, снижение защиты ядра) + подтверждение (обходится -Force)
[2026-12-17 22:45:06] INFO    4. Сертификат кода подписи 'CN=ZT9612 Test Patch' в Cert:\CurrentUser\My (создать или переиспользовать)
[2026-12-17 22:45:06] INFO       открытая часть -> C:\ProgramData\ZT9612-WPA2E\ZT9612-Test-Patch.cer; импорт в Cert:\LocalMachine\Root и Cert:\LocalMachine\TrustedPublisher
[2026-12-17 22:45:06] INFO    5. КОПИИ файлов в C:\ProgramData\ZT9612-WPA2E\work подписываются signtool /fd sha256 (временный PFX удаляется; файлы в files\ не меняются)
[2026-12-17 22:45:06] INFO       повторный запуск переиспользует уже подписанные копии (без повторной подписи)
[2026-12-17 22:45:06] INFO    6. C:\ProgramData\ZT9612-WPA2E\prior_state.json сохраняется (если ещё нет): исходное testsigning, отпечаток сертификата, версия пакета
[2026-12-17 22:45:06] INFO    7. bcdedit /set testsigning on; если тестовый режим не активен в текущей загрузке -> "ТРЕБУЕТСЯ ПЕРЕЗАГРУЗКА", код 10 (этап 1/2)
[2026-12-17 22:45:06] INFO    8. (после перезагрузки, этап 2/2) pnputil /add-driver C:\ProgramData\ZT9612-WPA2E\work\usbwifi_ndis650.inf /install
[2026-12-17 22:45:06] INFO    9. проверка: пакет usbwifi_ndis650.inf 22.52.6.816 в хранилище; версия драйвера устройства = 22.52.6.816; итог, код 0 (или 5)
[2026-12-17 22:45:06] INFO  РЕЖИМ -WhatIf: никаких изменений не внесено. Код выхода: 0
EXITCODE=0
```

### 4.3 PowerShell 7.5.0, `-WhatIf` — exit 0 (обрезаны только строки шагов 2–3, совпадающие с 4.1)

`out\wave-e\install_whatif_ps7.log`, первые 25 строк:

```
[2026-12-17 22:45:06] INFO  ==============================================================================
[2026-12-17 22:45:06] INFO  Install-ZT9612-WPA2E.ps1  WhatIf=True AllowTestSigning=False Force=False
[2026-12-17 22:45:06] INFO  Хост: DESKTOP-2KT8AHN / osakadrift   PowerShell 7.5.0 (Core)
[2026-12-17 22:45:06] INFO  ОС x64: True; папка скрипта: C:\Users\osakadrift\AppData\Local\hermes\cache\scratch\wave-e-test\ZT9612-WPA2E-1.0.0
[2026-12-17 22:45:10] INFO  ==================== ПЛАН УСТАНОВКИ (-WhatIf). Ничего не выполняется. ====================
[2026-12-17 22:45:10] INFO  Скрипт               : C:\Users\osakadrift\AppData\Local\hermes\cache\scratch\wave-e-test\ZT9612-WPA2E-1.0.0\Install-ZT9612-WPA2E.ps1
[2026-12-17 22:45:10] INFO  Параметры            : AllowTestSigning=False; Force=False
[2026-12-17 22:45:10] INFO  Папка files\         : C:\Users\osakadrift\AppData\Local\hermes\cache\scratch\wave-e-test\ZT9612-WPA2E-1.0.0\files
[2026-12-17 22:45:10] INFO  Каталог данных       : C:\ProgramData\ZT9612-WPA2E (в -WhatIf не создаётся)
[2026-12-17 22:45:10] INFO  Права администратора : нет
[2026-12-17 22:45:10] INFO  ОС x64               : да
[2026-12-17 22:45:10] INFO  Файлы пакета         : sys=True; inf=True; cat 'usbwifi_ndis650_patched.cat'=True
[2026-12-17 22:45:10] INFO  sha256(sys)          : e539ccf59fa336ef4db86b334a14198b5656bf1a95b5d419b39ace78bedc3b6d
[2026-12-17 22:45:10] INFO                         совпадает с эталоном тестовой сборки (e539ccf5...b3b6d)
[2026-12-17 22:45:10] INFO  INF                  : DriverVer='12/17/2026,22.52.6.816' (ожидается '12/17/2026,22.52.6.816': True); CatalogFile='usbwifi_ndis650_patched.cat' (ожидается 'usbwifi_ndis650_patched.cat': True)
[2026-12-17 22:45:10] INFO  Каталог 'usbwifi_ndis650_patched.cat': Status=NotSigned; Signer=''
[2026-12-17 22:45:10] INFO  Режим                : ТЕСТОВЫЙ (каталог не подписан Microsoft) -> нужен -AllowTestSigning, тестовый режим подписи и перезагрузка
[2026-12-17 22:45:10] INFO  Secure Boot          : UEFISecureBootEnabled=0
[2026-12-17 22:45:10] INFO  Адаптер: 'USB 802.11AX Wireless Adapter' | Status=OK | Class=Net | Problem=CM_PROB_NONE | InstanceId=USB\VID_350B&PID_9612\B40418000012
[2026-12-17 22:45:10] INFO    драйвер сейчас: Version=22.52.6.816; InfPath=oem150.inf; Provider='ZTOP Microelectronics Corporation'
[2026-12-17 22:45:10] INFO  В хранилище драйверов: пакет вендора usbwifi_ndis650.inf не найден (или версия не распознана)
[2026-12-17 22:45:10] INFO  В хранилище драйверов: НАШ пакет уже установлен: oem150.inf 22.52.6.816
[2026-12-17 22:45:10] INFO  
[2026-12-17 22:45:10] INFO  Шаги (каталог НЕ подписан Microsoft, -AllowTestSigning НЕ указан):
[2026-12-17 22:45:10] INFO    1. Будет ОТКАЗ с кодом 2: установка недоверенного пакета без -AllowTestSigning запрещена.
```

### 4.4 Запуск из репозитория `installer\` (папки `files\` рядом нет) — `-WhatIf` не падает, exit 0

`out\wave-e\install_whatif_repo_ps51.log`:

```
[2026-12-17 22:45:47] INFO  ==============================================================================
[2026-12-17 22:45:47] INFO  Install-ZT9612-WPA2E.ps1  WhatIf=True AllowTestSigning=False Force=False
[2026-12-17 22:45:47] INFO  Хост: DESKTOP-2KT8AHN / osakadrift   PowerShell 5.1.26100.2161 (Desktop)
[2026-12-17 22:45:47] INFO  ОС x64: True; папка скрипта: C:\Users\osakadrift\wifi6-re\installer
[2026-12-17 22:46:54] INFO  ==================== ПЛАН УСТАНОВКИ (-WhatIf). Ничего не выполняется. ====================
[2026-12-17 22:46:54] INFO  Скрипт               : C:\Users\osakadrift\wifi6-re\installer\Install-ZT9612-WPA2E.ps1
[2026-12-17 22:46:54] INFO  Параметры            : AllowTestSigning=False; Force=False
[2026-12-17 22:46:54] INFO  Папка files\         : C:\Users\osakadrift\wifi6-re\installer\files
[2026-12-17 22:46:54] INFO  Каталог данных       : C:\ProgramData\ZT9612-WPA2E (в -WhatIf не создаётся)
[2026-12-17 22:46:54] INFO  Права администратора : нет
[2026-12-17 22:46:54] INFO  ОС x64               : да
[2026-12-17 22:46:54] INFO  Файлы пакета         : sys=False; inf=False; cat 'usbwifi_ndis650_patched.cat'=False
[2026-12-17 22:46:54] INFO  INF                  : DriverVer='' (ожидается '12/17/2026,22.52.6.816': False); CatalogFile='' (ожидается 'usbwifi_ndis650_patched.cat': False)
[2026-12-17 22:46:54] INFO  Каталог 'usbwifi_ndis650_patched.cat': Status=<нет файла>; Signer=''
[2026-12-17 22:46:54] INFO  Режим                : ТЕСТОВЫЙ (каталог не подписан Microsoft) -> нужен -AllowTestSigning, тестовый режим подписи и перезагрузка
[2026-12-17 22:46:54] INFO  Secure Boot          : UEFISecureBootEnabled=0
[2026-12-17 22:46:54] INFO  Адаптер: 'USB 802.11AX Wireless Adapter' | Status=OK | Class=Net | Problem=CM_PROB_NONE | InstanceId=USB\VID_350B&PID_9612\B40418000012
[2026-12-17 22:46:54] INFO    драйвер сейчас: Version=22.52.6.816; InfPath=oem150.inf; Provider='ZTOP Microelectronics Corporation'
[2026-12-17 22:46:54] INFO  В хранилище драйверов: пакет вендора usbwifi_ndis650.inf не найден (или версия не распознана)
[2026-12-17 22:46:54] INFO  В хранилище драйверов: НАШ пакет уже установлен: oem150.inf 22.52.6.816
[2026-12-17 22:46:54] INFO  
[2026-12-17 22:46:54] INFO  Шаги (каталог НЕ подписан Microsoft, -AllowTestSigning НЕ указан):
[2026-12-17 22:46:54] INFO    1. Будет ОТКАЗ с кодом 2: установка недоверенного пакета без -AllowTestSigning запрещена.
[2026-12-17 22:46:54] INFO    2. Чтобы поставить тестовую сборку: запустите с параметром -AllowTestSigning (перезагрузка, водяной знак тестового режима).
[2026-12-17 22:46:54] INFO    3. Для обычной установки без тестового режима нужен пакет с каталогом, подписанным Microsoft (docs/02-podpis-MS-attestation.md).
[2026-12-17 22:46:54] INFO  РЕЖИМ -WhatIf: никаких изменений не внесено. Код выхода: 0
EXITCODE=0
```

(В `-WhatIf` отсутствие файлов — не ошибка: печатается состояние `sys=False; inf=False; cat=False` и план;
в реальном режиме это было бы код 2 «нет файлов пакета».)

---

## 5. Без администратора: `exit 2`; `install.cmd`/`uninstall.cmd` без самоповышения прав

### 5.1 `Install-ZT9612-WPA2E.ps1` без `-WhatIf` от обычного пользователя — exit 2

`out\wave-e\install_nonadmin_ps51.log`:

```
[2026-12-17 22:45:10] INFO  ==============================================================================
[2026-12-17 22:45:10] INFO  Install-ZT9612-WPA2E.ps1  WhatIf=False AllowTestSigning=False Force=False
[2026-12-17 22:45:10] INFO  Хост: DESKTOP-2KT8AHN / osakadrift   PowerShell 5.1.26100.2161 (Desktop)
[2026-12-17 22:45:10] INFO  ОС x64: True; папка скрипта: C:\Users\osakadrift\AppData\Local\hermes\cache\scratch\wave-e-test\ZT9612-WPA2E-1.0.0
[2026-12-17 22:45:10] ERROR ОШИБКА: требуются права администратора. Нажмите правой кнопкой на install.cmd -> «Запуск от имени администратора» (или запустите PowerShell от имени администратора) и повторите. Код выхода: 2
EXITCODE=2
```

### 5.2 `Uninstall-ZT9612-WPA2E.ps1` без `-WhatIf` от обычного пользователя — exit 2

`out\wave-e\uninstall_nonadmin_ps51.log`:

```
[2026-12-17 22:45:29] INFO  ==============================================================================
[2026-12-17 22:45:29] INFO  Uninstall-ZT9612-WPA2E.ps1  WhatIf=False
[2026-12-17 22:45:29] INFO  Хост: DESKTOP-2KT8AHN / osakadrift   PowerShell 5.1.26100.2161 (Desktop)
[2026-12-17 22:45:46] ERROR ОШИБКА: требуются права администратора. Нажмите правой кнопкой на uninstall.cmd -> «Запуск от имени администратора» и повторите. Код выхода: 2
EXITCODE=2
```

### 5.3 `install.cmd` и `uninstall.cmd` от обычного пользователя

`cmd.exe /c ...\install.cmd` (stdin — перевод строки, чтобы `pause` завершился). Реальный вывод
(`out\wave-e\install_cmd_nonadmin.log`, `out\wave-e\uninstall_cmd_nonadmin.log`; русская строка
`pause` в консоли cp866 в UTF-8-лог попала как «кракозябры» — это артефакт перенаправления в pipe,
в реальной консоли Windows отображается нормально):

```
Run this file as Administrator: right-click -> Run as administrator 
��� �த������� ������ ���� ������� . . . 
CMD_EXIT=1
```

```
Run this file as Administrator: right-click -> Run as administrator 
��� �த������� ������ ���� ������� . . . 
CMD_EXIT=1
```

Оба: `net session` не прошёл → напечатано сообщение → `pause` → `exit /b 1`; **самоповышения прав нет**
(`grep -niE 'runas|start-process|verb' installer/*.cmd` → `no elevation constructs`).

---

## 6. `Uninstall-ZT9612-WPA2E.ps1 -WhatIf` (без администратора) — exit 0

Команда: `powershell.exe ... & '<...>\Uninstall-ZT9612-WPA2E.ps1' -WhatIf`. Реальный вывод
(`out\wave-e\uninstall_whatif_ps51.log`):

```
[2026-12-17 22:45:11] INFO  ==============================================================================
[2026-12-17 22:45:11] INFO  Uninstall-ZT9612-WPA2E.ps1  WhatIf=True
[2026-12-17 22:45:11] INFO  Хост: DESKTOP-2KT8AHN / osakadrift   PowerShell 5.1.26100.2161 (Desktop)
[2026-12-17 22:45:28] INFO  ==================== ПЛАН УДАЛЕНИЯ (-WhatIf). Ничего не выполняется. ====================
[2026-12-17 22:45:28] INFO  Права администратора : нет (реальное удаление требует администратора)
[2026-12-17 22:45:28] INFO  Каталог данных       : C:\ProgramData\ZT9612-WPA2E (в -WhatIf не создаётся)
[2026-12-17 22:45:28] INFO  Найти в хранилище    : пакет(ы) oem150.inf (usbwifi_ndis650.inf 22.52.6.816) -> pnputil /delete-driver <oemNNN.inf> /uninstall /force
[2026-12-17 22:45:28] INFO  prior_state.json     : есть=False (C:\ProgramData\ZT9612-WPA2E\prior_state.json)
[2026-12-17 22:45:28] INFO    testsigning не меняется (prior_state.json отсутствует — установщик не сохранял исходное состояние)
[2026-12-17 22:45:28] INFO  Сертификаты 'CN=ZT9612 Test Patch' : найдены в LocalMachine\Root (B8F5E92A157B806DE6442F1C5FCA3A0CBED80E0F); LocalMachine\TrustedPublisher (B8F5E92A157B806DE6442F1C5FCA3A0CBED80E0F)
[2026-12-17 22:45:28] INFO  Подписанные копии    : work\=False; stage\=False
[2026-12-17 22:45:28] INFO  Адаптер ZT9612       : найден (1 шт.)
[2026-12-17 22:45:28] INFO  Шаги удаления:
[2026-12-17 22:45:28] INFO    1. для каждого пакета usbwifi_ndis650.inf версии 22.52.6.816: pnputil /delete-driver <oemNNN.inf> /uninstall /force
[2026-12-17 22:45:28] INFO    2. если prior_state.json есть: bcdedit /set testsigning on|off (значение ДО установки)
[2026-12-17 22:45:28] INFO    3. удалить сертификат 'CN=ZT9612 Test Patch' по отпечатку из Cert:\LocalMachine\Root, Cert:\LocalMachine\TrustedPublisher, Cert:\CurrentUser\My
[2026-12-17 22:45:28] INFO    4. удалить подписанные копии в %ProgramData%\ZT9612-WPA2E\work\ и stage\ (prior_state.json и журналы остаются)
[2026-12-17 22:45:28] INFO    5. итог + «перезагрузите ПК»; код выхода 0 (6 при ошибке любого шага)
[2026-12-17 22:45:28] INFO  РЕЖИМ -WhatIf: никаких изменений не внесено. Код выхода: 0
EXITCODE=0
```

Видно фактическое состояние хоста на момент прогона (только чтение): в хранилище драйверов есть наш
пакет `oem150.inf` (`usbwifi_ndis650.inf` 22.52.6.816) от установки владельца; `prior_state.json`
отсутствует (в `%ProgramData%\ZT9612-WPA2E` ничего нет), поэтому bcdedit в плане не вызывается;
сертификаты `CN=ZT9612 Test Patch` (`B8F5E92A…`) найдены в `LocalMachine\Root` и
`LocalMachine\TrustedPublisher`; пакет вендора 22.52.6.815 не найден и не будет затронут.

---

## 7. `tools\build_release.py` — сборка релиза из чистых входов

### 7.1 `python tools\build_release.py --version 1.0.0` (промежуточный прогон; лог `out\wave-e\build_release.log`)

```
== build_release.py ==
root      : C:\Users\osakadrift\wifi6-re
version   : 1.0.0
out dir   : C:\Users\osakadrift\wifi6-re\dist-release
== pristine driver package build ==
build dir            : C:\Users\OSAKAD~1\AppData\Local\Temp\zt9612_release_nq2axv3w\pkg
vendor input sys     : C:\Users\osakadrift\wifi6-re\cabs\cab1\usbwifi_ndis650.sys (1091048 bytes, sha256 b2c49fb30abe84a59a0f8d04fab17d296a7ab7fce155870e5939872c210034f4)
patched sys          : C:\Users\OSAKAD~1\AppData\Local\Temp\zt9612_release_nq2axv3w\pkg\usbwifi_ndis650.sys (1091048 bytes, sha256 e539ccf59fa336ef4db86b334a14198b5656bf1a95b5d419b39ace78bedc3b6d) [OK]
sys PE security dir  : offset=0x106000 size=0x45E8 (stale embedded vendor signature block)
Get-AuthenticodeSignature(sys) : HashMismatch
built inf            : C:\Users\OSAKAD~1\AppData\Local\Temp\zt9612_release_nq2axv3w\pkg\usbwifi_ndis650.inf (6717 bytes, sha256 eca79bc7405c0ac09f0e9e74556e180dad39c95ccd62d78b1da6521c190915c9) [OK]
makecat              : C:\Program Files (x86)\Windows Kits\10\bin\10.0.26100.0\x64\makecat.exe
  makecat: opened:    usbwifi_ndis650_patched.cdf
  makecat:     attribute: OSAttr
  makecat: processing: <HASH>usbwifi_ndis650.inf
  makecat:     attribute: File
  makecat: processing: <HASH>usbwifi_ndis650.sys
  makecat:     attribute: File
  makecat: Succeeded
built cat            : C:\Users\OSAKAD~1\AppData\Local\Temp\zt9612_release_nq2axv3w\pkg\usbwifi_ndis650_patched.cat (716 bytes, sha256 88d474a02f44bf95eae5f8e034012b2b1c13259c5db18d925d5390c0f100e7ac)
  catalog check member usbwifi_ndis650.inf (UTF-16LE)                   : YES
  catalog check member usbwifi_ndis650.sys (UTF-16LE)                   : YES
  catalog check sha256(inf) = eca79bc7405c0ac0...                       : YES
  catalog check Authenticode PE sha256(sys) = 9db92f7bbd9d79d6...       : YES
  catalog check PE digest == expected 9db92f7bbd9d79d6...               : YES
Get-AuthenticodeSignature(cat) : NotSigned
zip written          : C:\Users\osakadrift\wifi6-re\dist-release\ZT9612-WPA2E-1.0.0.zip
zip size             : 522739 bytes
zip sha256           : 25c9ee66ec7a652ef5b5f0fe1fe9670ebdb50836acf186d4b974ebd00ed72238
sha256 file          : C:\Users\osakadrift\wifi6-re\dist-release\ZT9612-WPA2E-1.0.0.zip.sha256 (25c9ee66ec7a652ef5b5f0fe1fe9670ebdb50836acf186d4b974ebd00ed72238  ZT9612-WPA2E-1.0.0.zip)
release notes        : C:\Users\osakadrift\wifi6-re\dist-release\RELEASE-NOTES.md (9610 bytes)

== release summary ==
pristine sys sha256  : e539ccf59fa336ef4db86b334a14198b5656bf1a95b5d419b39ace78bedc3b6d
pristine inf sha256  : eca79bc7405c0ac09f0e9e74556e180dad39c95ccd62d78b1da6521c190915c9
pristine cat sha256  : 88d474a02f44bf95eae5f8e034012b2b1c13259c5db18d925d5390c0f100e7ac (makecat, unsigned, rebuilt each run)
  Install-ZT9612-WPA2E.ps1                             61013  c260a6dc77fb2d3801f8ea3d92730db93d47756e7f7c0082670d6b68a22a320d
  Uninstall-ZT9612-WPA2E.ps1                           22400  b8ce195fd4543b7a0edbf11cd2d465f4200197008b04446b01ea405c24c91505
  install.cmd                                            377  314fa5d932a5c348939278d825995733827a460323c26ef8745eb244ce46126f
  uninstall.cmd                                          379  7be5497f64046ab574ecf8bc0c8f4f8ea56f86fd82acebe9ec4e19711f4c62a0
  README-RU.txt                                        11021  d3519b9706962cece6325963695002096d7905262e5a171723722d793d11db10
  files/usbwifi_ndis650.sys                          1091048  e539ccf59fa336ef4db86b334a14198b5656bf1a95b5d419b39ace78bedc3b6d
  files/usbwifi_ndis650.inf                             6717  eca79bc7405c0ac09f0e9e74556e180dad39c95ccd62d78b1da6521c190915c9
  files/usbwifi_ndis650_patched.cat                      716  88d474a02f44bf95eae5f8e034012b2b1c13259c5db18d925d5390c0f100e7ac
  SHA256SUMS.txt                                         706  915804747826f1a14cb0ec44192f097b03a547359fa3e0af6b5d2b973a65a3a2
zip  : C:\Users\osakadrift\wifi6-re\dist-release\ZT9612-WPA2E-1.0.0.zip
size : 522739 bytes
sha256: 25c9ee66ec7a652ef5b5f0fe1fe9670ebdb50836acf186d4b974ebd00ed72238

BUILD RELEASE OK
```

### 7.2 Финальный прогон `python tools\build_release.py --version 1.0.0 --attestation` (zip + cab; лог `out\wave-e\build_release_attestation.log`)

```
== build_release.py ==
root      : C:\Users\osakadrift\wifi6-re
version   : 1.0.0
out dir   : C:\Users\osakadrift\wifi6-re\dist-release
== pristine driver package build ==
build dir            : C:\Users\OSAKAD~1\AppData\Local\Temp\zt9612_release_w1e2a7ob\pkg
vendor input sys     : C:\Users\osakadrift\wifi6-re\cabs\cab1\usbwifi_ndis650.sys (1091048 bytes, sha256 b2c49fb30abe84a59a0f8d04fab17d296a7ab7fce155870e5939872c210034f4)
patched sys          : C:\Users\OSAKAD~1\AppData\Local\Temp\zt9612_release_w1e2a7ob\pkg\usbwifi_ndis650.sys (1091048 bytes, sha256 e539ccf59fa336ef4db86b334a14198b5656bf1a95b5d419b39ace78bedc3b6d) [OK]
sys PE security dir  : offset=0x106000 size=0x45E8 (stale embedded vendor signature block)
Get-AuthenticodeSignature(sys) : HashMismatch
built inf            : C:\Users\OSAKAD~1\AppData\Local\Temp\zt9612_release_w1e2a7ob\pkg\usbwifi_ndis650.inf (6717 bytes, sha256 eca79bc7405c0ac09f0e9e74556e180dad39c95ccd62d78b1da6521c190915c9) [OK]
makecat              : C:\Program Files (x86)\Windows Kits\10\bin\10.0.26100.0\x64\makecat.exe
  makecat: opened:    usbwifi_ndis650_patched.cdf
  makecat:     attribute: OSAttr
  makecat: processing: <HASH>usbwifi_ndis650.inf
  makecat:     attribute: File
  makecat: processing: <HASH>usbwifi_ndis650.sys
  makecat:     attribute: File
  makecat: Succeeded
built cat            : C:\Users\OSAKAD~1\AppData\Local\Temp\zt9612_release_w1e2a7ob\pkg\usbwifi_ndis650_patched.cat (716 bytes, sha256 8a148180e1ab414f43711de39fb6df628823085d59762a8c3125014747d63e5c)
  catalog check member usbwifi_ndis650.inf (UTF-16LE)                   : YES
  catalog check member usbwifi_ndis650.sys (UTF-16LE)                   : YES
  catalog check sha256(inf) = eca79bc7405c0ac0...                       : YES
  catalog check Authenticode PE sha256(sys) = 9db92f7bbd9d79d6...       : YES
  catalog check PE digest == expected 9db92f7bbd9d79d6...               : YES
Get-AuthenticodeSignature(cat) : NotSigned
zip written          : C:\Users\osakadrift\wifi6-re\dist-release\ZT9612-WPA2E-1.0.0.zip
zip size             : 522736 bytes
zip sha256           : f3246bab26742d9933914c1a3fed70aae338ada7587ea6416717f3e698e44029
sha256 file          : C:\Users\osakadrift\wifi6-re\dist-release\ZT9612-WPA2E-1.0.0.zip.sha256 (f3246bab26742d9933914c1a3fed70aae338ada7587ea6416717f3e698e44029  ZT9612-WPA2E-1.0.0.zip)
release notes        : C:\Users\osakadrift\wifi6-re\dist-release\RELEASE-NOTES.md (9610 bytes)

== release summary ==
pristine sys sha256  : e539ccf59fa336ef4db86b334a14198b5656bf1a95b5d419b39ace78bedc3b6d
pristine inf sha256  : eca79bc7405c0ac09f0e9e74556e180dad39c95ccd62d78b1da6521c190915c9
pristine cat sha256  : 8a148180e1ab414f43711de39fb6df628823085d59762a8c3125014747d63e5c (makecat, unsigned, rebuilt each run)
  Install-ZT9612-WPA2E.ps1                             61013  c260a6dc77fb2d3801f8ea3d92730db93d47756e7f7c0082670d6b68a22a320d
  Uninstall-ZT9612-WPA2E.ps1                           22400  b8ce195fd4543b7a0edbf11cd2d465f4200197008b04446b01ea405c24c91505
  install.cmd                                            377  314fa5d932a5c348939278d825995733827a460323c26ef8745eb244ce46126f
  uninstall.cmd                                          379  7be5497f64046ab574ecf8bc0c8f4f8ea56f86fd82acebe9ec4e19711f4c62a0
  README-RU.txt                                        11021  d3519b9706962cece6325963695002096d7905262e5a171723722d793d11db10
  files/usbwifi_ndis650.sys                          1091048  e539ccf59fa336ef4db86b334a14198b5656bf1a95b5d419b39ace78bedc3b6d
  files/usbwifi_ndis650.inf                             6717  eca79bc7405c0ac09f0e9e74556e180dad39c95ccd62d78b1da6521c190915c9
  files/usbwifi_ndis650_patched.cat                      716  8a148180e1ab414f43711de39fb6df628823085d59762a8c3125014747d63e5c
  SHA256SUMS.txt                                         706  f1f3235218657e0fbda38c9aaa4d1d45065f4e647f7badb3d2b4ce878e953f66
zip  : C:\Users\osakadrift\wifi6-re\dist-release\ZT9612-WPA2E-1.0.0.zip
size : 522736 bytes
sha256: f3246bab26742d9933914c1a3fed70aae338ada7587ea6416717f3e698e44029

== --attestation: building Microsoft attestation CAB ==
== build_attestation.py ==
root      : C:\Users\osakadrift\wifi6-re
ms dir    : C:\Users\osakadrift\wifi6-re\dist-ms\ZT9612-WPA2E
out dir   : C:\Users\osakadrift\wifi6-re\dist-release
== pristine driver package build ==
build dir            : C:\Users\OSAKAD~1\AppData\Local\Temp\zt9612_attestation_n8e0mamd\pkg
vendor input sys     : C:\Users\osakadrift\wifi6-re\cabs\cab1\usbwifi_ndis650.sys (1091048 bytes, sha256 b2c49fb30abe84a59a0f8d04fab17d296a7ab7fce155870e5939872c210034f4)
patched sys          : C:\Users\OSAKAD~1\AppData\Local\Temp\zt9612_attestation_n8e0mamd\pkg\usbwifi_ndis650.sys (1091048 bytes, sha256 e539ccf59fa336ef4db86b334a14198b5656bf1a95b5d419b39ace78bedc3b6d) [OK]
sys PE security dir  : offset=0x106000 size=0x45E8 (stale embedded vendor signature block)
Get-AuthenticodeSignature(sys) : HashMismatch
built inf            : C:\Users\OSAKAD~1\AppData\Local\Temp\zt9612_attestation_n8e0mamd\pkg\usbwifi_ndis650.inf (6717 bytes, sha256 eca79bc7405c0ac09f0e9e74556e180dad39c95ccd62d78b1da6521c190915c9) [OK]
makecat              : C:\Program Files (x86)\Windows Kits\10\bin\10.0.26100.0\x64\makecat.exe
  makecat: opened:    usbwifi_ndis650_patched.cdf
  makecat:     attribute: OSAttr
  makecat: processing: <HASH>usbwifi_ndis650.inf
  makecat:     attribute: File
  makecat: processing: <HASH>usbwifi_ndis650.sys
  makecat:     attribute: File
  makecat: Succeeded
built cat            : C:\Users\OSAKAD~1\AppData\Local\Temp\zt9612_attestation_n8e0mamd\pkg\usbwifi_ndis650_patched.cat (716 bytes, sha256 21b532d312f572936330c693573553de3bce0dcecf2c04f93279de6d31eefd42)
  catalog check member usbwifi_ndis650.inf (UTF-16LE)                   : YES
  catalog check member usbwifi_ndis650.sys (UTF-16LE)                   : YES
  catalog check sha256(inf) = eca79bc7405c0ac0...                       : YES
  catalog check Authenticode PE sha256(sys) = 9db92f7bbd9d79d6...       : YES
  catalog check PE digest == expected 9db92f7bbd9d79d6...               : YES
Get-AuthenticodeSignature(cat) : NotSigned
ms payload: C:\Users\osakadrift\wifi6-re\dist-ms\ZT9612-WPA2E\usbwifi_ndis650.inf      6717  sha256 eca79bc7405c0ac09f0e9e74556e180dad39c95ccd62d78b1da6521c190915c9
ms payload: C:\Users\osakadrift\wifi6-re\dist-ms\ZT9612-WPA2E\usbwifi_ndis650.sys   1091048  sha256 e539ccf59fa336ef4db86b334a14198b5656bf1a95b5d419b39ace78bedc3b6d
ms payload: C:\Users\osakadrift\wifi6-re\dist-ms\ZT9612-WPA2E\usbwifi_ndis650_patched.cat       716  sha256 21b532d312f572936330c693573553de3bce0dcecf2c04f93279de6d31eefd42

[makecab]
ddf: C:\Users\OSAKAD~1\AppData\Local\Temp\zt9612_attestation_n8e0mamd\cab\ZT9612-WPA2E-attestation.ddf
  | ; DDF for makecab (generated by tools\build_attestation.py)
  | ; Microsoft attestation signing submission CAB: all payload files live in one subfolder,
  | ; no files at the cab root, absolute drive-letter paths only (no UNC).
  | .OPTION EXPLICIT
  | .Set Cabinet=on
  | .Set Compress=on
  | .Set CompressionType=MSZIP
  | .Set CabinetNameTemplate=ZT9612-WPA2E-attestation.cab
  | .Set MaxDiskSize=0
  | .Set DiskDirectory1=C:\Users\OSAKAD~1\AppData\Local\Temp\zt9612_attestation_n8e0mamd\cab
  | .Set DestinationDir=ZT9612WPA2E
  | C:\Users\osakadrift\wifi6-re\dist-ms\ZT9612-WPA2E\usbwifi_ndis650.inf
  | C:\Users\osakadrift\wifi6-re\dist-ms\ZT9612-WPA2E\usbwifi_ndis650.sys
  | C:\Users\osakadrift\wifi6-re\dist-ms\ZT9612-WPA2E\usbwifi_ndis650_patched.cat
  makecab: Cabinet Maker - Lossless Data Compression Tool
  makecab: 
  makecab: Parsing directives
  makecab: Parsing directives (ZT9612-WPA2E-attestation.ddf: 1 lines)
  makecab: Executing directives
  makecab: Total files:              3      
  makecab: Bytes before:     1,098,481
  makecab: Bytes after:        493,307
  makecab: After/Before:            44.91% compression
  makecab: Time:                     0.12 seconds ( 0 hr  0 min  0.12 sec)
  makecab: Throughput:            8939.46 Kb/second
cab: C:\Users\osakadrift\wifi6-re\dist-release\ZT9612-WPA2E-attestation.cab (493775 bytes, sha256 cbae3d8829c30d4c60b7163e8905f060ed514462eb76f0396d32245ea62f627a)

[cab stored paths (CFFILE names, parsed from the CAB itself)]
  stored path: ZT9612WPA2E\usbwifi_ndis650.inf
  stored path: ZT9612WPA2E\usbwifi_ndis650.sys
  stored path: ZT9612WPA2E\usbwifi_ndis650_patched.cat
  check usbwifi_ndis650.inf                           in subfolder ZT9612WPA2E\ : YES
  check usbwifi_ndis650.sys                           in subfolder ZT9612WPA2E\ : YES
  check usbwifi_ndis650_patched.cat                   in subfolder ZT9612WPA2E\ : YES

[expand -D (listing; expand prints base names only, paths are verified above and by extraction)]
Служебная программа распаковки файлов Microsoft (R)
(c) Корпорация Майкрософт (Microsoft Corporation). Все права защищены.

c:\users\osakadrift\wifi6-re\dist-release\zt9612-wpa2e-attestation.cab: usbwifi_ndis650.inf
c:\users\osakadrift\wifi6-re\dist-release\zt9612-wpa2e-attestation.cab: usbwifi_ndis650.sys
c:\users\osakadrift\wifi6-re\dist-release\zt9612-wpa2e-attestation.cab: usbwifi_ndis650_patched.cat

всего файлов 3 .
  expand -D lists usbwifi_ndis650.inf            : YES
  expand -D lists usbwifi_ndis650.sys            : YES
  expand -D lists usbwifi_ndis650_patched.cat    : YES
cab paths OK: 3 files, all under ZT9612WPA2E\, none at root

[expand -F:* sha256 cross-check]
  ZT9612WPA2E\usbwifi_ndis650.inf                    6717  sha256 eca79bc7405c0ac09f0e9e74556e180dad39c95ccd62d78b1da6521c190915c9  == dist-ms (OK)
  ZT9612WPA2E\usbwifi_ndis650.sys                 1091048  sha256 e539ccf59fa336ef4db86b334a14198b5656bf1a95b5d419b39ace78bedc3b6d  == dist-ms (OK)
  ZT9612WPA2E\usbwifi_ndis650_patched.cat             716  sha256 21b532d312f572936330c693573553de3bce0dcecf2c04f93279de6d31eefd42  == dist-ms (OK)
  payload files at cab root: none (OK)

readme: C:\Users\osakadrift\wifi6-re\dist-release\ATTESTATION-README.txt (8163 bytes)

== attestation summary ==
ms dir : C:\Users\osakadrift\wifi6-re\dist-ms\ZT9612-WPA2E (3 files)
cab    : C:\Users\osakadrift\wifi6-re\dist-release\ZT9612-WPA2E-attestation.cab
size   : 493775 bytes
sha256 : cbae3d8829c30d4c60b7163e8905f060ed514462eb76f0396d32245ea62f627a
BUILD ATTESTATION OK

BUILD RELEASE OK
```

Примечание: sha256 zip в 7.1 и 7.2 различается, потому что `makecat` в каждом прогоне встраивает в
`.cat` текущую метку времени (`.sys` и `.inf` байт-в-байт идентичны: `e539ccf5…`, `eca79bc7…`).
Финальный релизный артефакт — zip с sha256 `f3246bab26742d9933914c1a3fed70aae338ada7587ea6416717f3e698e44029`
(эта же сумма в `dist-release\ZT9612-WPA2E-1.0.0.zip.sha256` и в `dist-release\RELEASE-NOTES.md`).

---

## 8. Аудит релизного zip (python zipfile) — `out\wave-e\zip_verify.log`

Команда: `python out\wave-e\verify_release_zip.py --version 1.0.0` (exit 0). Скрипт только читает zip:
листинг, размеры, даты, sha256 каждого файла, содержимое `SHA256SUMS.txt`, сверка сумм, сверка
`files/usbwifi_ndis650.sys` с `e539ccf5…b3b6d`, `Get-AuthenticodeSignature` для `.sys` и `.cat`.

```
== verify_release_zip.py ==
zip    : C:\Users\osakadrift\wifi6-re\dist-release\ZT9612-WPA2E-1.0.0.zip
size   : 522736 bytes
sha256 : f3246bab26742d9933914c1a3fed70aae338ada7587ea6416717f3e698e44029
sha256 file: f3246bab26742d9933914c1a3fed70aae338ada7587ea6416717f3e698e44029  ZT9612-WPA2E-1.0.0.zip
sha256 file matches zip: YES

-- entries --
name                                                             size  date_time           sha256
ZT9612-WPA2E-1.0.0/Install-ZT9612-WPA2E.ps1                     61013  2026-12-17-00-00-00 c260a6dc77fb2d3801f8ea3d92730db93d47756e7f7c0082670d6b68a22a320d
ZT9612-WPA2E-1.0.0/Uninstall-ZT9612-WPA2E.ps1                   22400  2026-12-17-00-00-00 b8ce195fd4543b7a0edbf11cd2d465f4200197008b04446b01ea405c24c91505
ZT9612-WPA2E-1.0.0/install.cmd                                    377  2026-12-17-00-00-00 314fa5d932a5c348939278d825995733827a460323c26ef8745eb244ce46126f
ZT9612-WPA2E-1.0.0/uninstall.cmd                                  379  2026-12-17-00-00-00 7be5497f64046ab574ecf8bc0c8f4f8ea56f86fd82acebe9ec4e19711f4c62a0
ZT9612-WPA2E-1.0.0/README-RU.txt                                11021  2026-12-17-00-00-00 d3519b9706962cece6325963695002096d7905262e5a171723722d793d11db10
ZT9612-WPA2E-1.0.0/files/usbwifi_ndis650.sys                  1091048  2026-12-17-00-00-00 e539ccf59fa336ef4db86b334a14198b5656bf1a95b5d419b39ace78bedc3b6d
ZT9612-WPA2E-1.0.0/files/usbwifi_ndis650.inf                     6717  2026-12-17-00-00-00 eca79bc7405c0ac09f0e9e74556e180dad39c95ccd62d78b1da6521c190915c9
ZT9612-WPA2E-1.0.0/files/usbwifi_ndis650_patched.cat              716  2026-12-17-00-00-00 8a148180e1ab414f43711de39fb6df628823085d59762a8c3125014747d63e5c
ZT9612-WPA2E-1.0.0/SHA256SUMS.txt                                 706  2026-12-17-00-00-00 f1f3235218657e0fbda38c9aaa4d1d45065f4e647f7badb3d2b4ce878e953f66
entries: 9 (directories: 0)

layout check: missing=[] extra=[] -> OK

-- SHA256SUMS.txt content --
c260a6dc77fb2d3801f8ea3d92730db93d47756e7f7c0082670d6b68a22a320d  Install-ZT9612-WPA2E.ps1
b8ce195fd4543b7a0edbf11cd2d465f4200197008b04446b01ea405c24c91505  Uninstall-ZT9612-WPA2E.ps1
314fa5d932a5c348939278d825995733827a460323c26ef8745eb244ce46126f  install.cmd
7be5497f64046ab574ecf8bc0c8f4f8ea56f86fd82acebe9ec4e19711f4c62a0  uninstall.cmd
d3519b9706962cece6325963695002096d7905262e5a171723722d793d11db10  README-RU.txt
e539ccf59fa336ef4db86b334a14198b5656bf1a95b5d419b39ace78bedc3b6d  files/usbwifi_ndis650.sys
eca79bc7405c0ac09f0e9e74556e180dad39c95ccd62d78b1da6521c190915c9  files/usbwifi_ndis650.inf
8a148180e1ab414f43711de39fb6df628823085d59762a8c3125014747d63e5c  files/usbwifi_ndis650_patched.cat
-- end SHA256SUMS.txt --
  sums check Install-ZT9612-WPA2E.ps1                 OK
  sums check Uninstall-ZT9612-WPA2E.ps1               OK
  sums check install.cmd                              OK
  sums check uninstall.cmd                            OK
  sums check README-RU.txt                            OK
  sums check files/usbwifi_ndis650.sys                OK
  sums check files/usbwifi_ndis650.inf                OK
  sums check files/usbwifi_ndis650_patched.cat        OK
SHA256SUMS.txt covers 8 files; all match archive: YES
SHA256SUMS.txt coverage complete: YES

-- payload checks --
sys sha256 = e539ccf59fa336ef4db86b334a14198b5656bf1a95b5d419b39ace78bedc3b6d  == e539ccf5...b3b6d: YES
inf sha256 = eca79bc7405c0ac09f0e9e74556e180dad39c95ccd62d78b1da6521c190915c9  == eca79bc7...915c9: YES
cat size   = 716 bytes (makecat, sha256 8a148180e1ab414f43711de39fb6df628823085d59762a8c3125014747d63e5c)
inf DriverVer 12/17/2026,22.52.6.816 in inf: True
inf CatalogFile = usbwifi_ndis650_patched.cat in inf: True
Get-AuthenticodeSignature(sys) = HashMismatch | signer=CN=Microsoft Windows Hardware Compatibility Publisher, O=Microsoft Corporation, L=Redmond, S=Washington, C=US
Get-AuthenticodeSignature(cat) = NotSigned | signer=<none>

RESULT: OK
```

Итог: 9 записей (каталогов-записей нет), раскладка `ZT9612-WPA2E-1.0.0/…` + `files/…` + `SHA256SUMS.txt`
совпадает с контрактом (missing=[], extra=[]); `SHA256SUMS.txt` покрывает 8 файлов, все суммы сходятся;
`files/usbwifi_ndis650.sys` = `e539ccf59fa336ef4db86b334a14198b5656bf1a95b5d419b39ace78bedc3b6d`
(чистый патч; встроенная подпись вендора Microsoft недействительна → `HashMismatch`, тестовой подписи
`ZT9612 Test Patch` внутри нет); `files/usbwifi_ndis650_patched.cat` = `NotSigned` (свежий makecat).
`files/usbwifi_ndis650.inf` = `eca79bc7…`, `DriverVer = 12/17/2026,22.52.6.816`,
`CatalogFile = usbwifi_ndis650_patched.cat`.

---

## 9. `tools\build_attestation.py` + `expand -D` — `out\wave-e\build_attestation.log`, `out\wave-e\cab_listing.log`

Команда: `python tools\build_attestation.py` (exit 0; лог `out\wave-e\build_attestation.log`; прогресс-строки
makecab `NN.NN% …` и `flushing current folder` отфильтрованы):

```
== build_attestation.py ==
root      : C:\Users\osakadrift\wifi6-re
ms dir    : C:\Users\osakadrift\wifi6-re\dist-ms\ZT9612-WPA2E
out dir   : C:\Users\osakadrift\wifi6-re\dist-release
== pristine driver package build ==
build dir            : C:\Users\OSAKAD~1\AppData\Local\Temp\zt9612_attestation_c9ng6i1o\pkg
vendor input sys     : C:\Users\osakadrift\wifi6-re\cabs\cab1\usbwifi_ndis650.sys (1091048 bytes, sha256 b2c49fb30abe84a59a0f8d04fab17d296a7ab7fce155870e5939872c210034f4)
patched sys          : C:\Users\OSAKAD~1\AppData\Local\Temp\zt9612_attestation_c9ng6i1o\pkg\usbwifi_ndis650.sys (1091048 bytes, sha256 e539ccf59fa336ef4db86b334a14198b5656bf1a95b5d419b39ace78bedc3b6d) [OK]
sys PE security dir  : offset=0x106000 size=0x45E8 (stale embedded vendor signature block)
Get-AuthenticodeSignature(sys) : HashMismatch
built inf            : C:\Users\OSAKAD~1\AppData\Local\Temp\zt9612_attestation_c9ng6i1o\pkg\usbwifi_ndis650.inf (6717 bytes, sha256 eca79bc7405c0ac09f0e9e74556e180dad39c95ccd62d78b1da6521c190915c9) [OK]
makecat              : C:\Program Files (x86)\Windows Kits\10\bin\10.0.26100.0\x64\makecat.exe
  makecat: opened:    usbwifi_ndis650_patched.cdf
  makecat:     attribute: OSAttr
  makecat: processing: <HASH>usbwifi_ndis650.inf
  makecat:     attribute: File
  makecat: processing: <HASH>usbwifi_ndis650.sys
  makecat:     attribute: File
  makecat: Succeeded
built cat            : C:\Users\OSAKAD~1\AppData\Local\Temp\zt9612_attestation_c9ng6i1o\pkg\usbwifi_ndis650_patched.cat (716 bytes, sha256 3764fe14b432451ea1c3a46ec786452199959107a21880884cf2dee01773d64f)
  catalog check member usbwifi_ndis650.inf (UTF-16LE)                   : YES
  catalog check member usbwifi_ndis650.sys (UTF-16LE)                   : YES
  catalog check sha256(inf) = eca79bc7405c0ac0...                       : YES
  catalog check Authenticode PE sha256(sys) = 9db92f7bbd9d79d6...       : YES
  catalog check PE digest == expected 9db92f7bbd9d79d6...               : YES
Get-AuthenticodeSignature(cat) : NotSigned
ms payload: C:\Users\osakadrift\wifi6-re\dist-ms\ZT9612-WPA2E\usbwifi_ndis650.inf      6717  sha256 eca79bc7405c0ac09f0e9e74556e180dad39c95ccd62d78b1da6521c190915c9
ms payload: C:\Users\osakadrift\wifi6-re\dist-ms\ZT9612-WPA2E\usbwifi_ndis650.sys   1091048  sha256 e539ccf59fa336ef4db86b334a14198b5656bf1a95b5d419b39ace78bedc3b6d
ms payload: C:\Users\osakadrift\wifi6-re\dist-ms\ZT9612-WPA2E\usbwifi_ndis650_patched.cat       716  sha256 3764fe14b432451ea1c3a46ec786452199959107a21880884cf2dee01773d64f

[makecab]
ddf: C:\Users\OSAKAD~1\AppData\Local\Temp\zt9612_attestation_c9ng6i1o\cab\ZT9612-WPA2E-attestation.ddf
  | ; DDF for makecab (generated by tools\build_attestation.py)
  | ; Microsoft attestation signing submission CAB: all payload files live in one subfolder,
  | ; no files at the cab root, absolute drive-letter paths only (no UNC).
  | .OPTION EXPLICIT
  | .Set Cabinet=on
  | .Set Compress=on
  | .Set CompressionType=MSZIP
  | .Set CabinetNameTemplate=ZT9612-WPA2E-attestation.cab
  | .Set MaxDiskSize=0
  | .Set DiskDirectory1=C:\Users\OSAKAD~1\AppData\Local\Temp\zt9612_attestation_c9ng6i1o\cab
  | .Set DestinationDir=ZT9612WPA2E
  | C:\Users\osakadrift\wifi6-re\dist-ms\ZT9612-WPA2E\usbwifi_ndis650.inf
  | C:\Users\osakadrift\wifi6-re\dist-ms\ZT9612-WPA2E\usbwifi_ndis650.sys
  | C:\Users\osakadrift\wifi6-re\dist-ms\ZT9612-WPA2E\usbwifi_ndis650_patched.cat
  makecab: Cabinet Maker - Lossless Data Compression Tool
  makecab: 
  makecab: Parsing directives
  makecab: Parsing directives (ZT9612-WPA2E-attestation.ddf: 1 lines)
  makecab: Executing directives
  makecab: Total files:              3      
  makecab: Bytes before:     1,098,481
  makecab: Bytes after:        493,309
  makecab: After/Before:            44.91% compression
  makecab: Time:                     0.12 seconds ( 0 hr  0 min  0.12 sec)
  makecab: Throughput:            8721.43 Kb/second
cab: C:\Users\osakadrift\wifi6-re\dist-release\ZT9612-WPA2E-attestation.cab (493777 bytes, sha256 59a60615af0fbd571baa11de114c83f5de6adfa4de2821b343910f744aa53e4f)

[cab stored paths (CFFILE names, parsed from the CAB itself)]
  stored path: ZT9612WPA2E\usbwifi_ndis650.inf
  stored path: ZT9612WPA2E\usbwifi_ndis650.sys
  stored path: ZT9612WPA2E\usbwifi_ndis650_patched.cat
  check usbwifi_ndis650.inf                           in subfolder ZT9612WPA2E\ : YES
  check usbwifi_ndis650.sys                           in subfolder ZT9612WPA2E\ : YES
  check usbwifi_ndis650_patched.cat                   in subfolder ZT9612WPA2E\ : YES

[expand -D (listing; expand prints base names only, paths are verified above and by extraction)]
Служебная программа распаковки файлов Microsoft (R)
(c) Корпорация Майкрософт (Microsoft Corporation). Все права защищены.

c:\users\osakadrift\wifi6-re\dist-release\zt9612-wpa2e-attestation.cab: usbwifi_ndis650.inf
c:\users\osakadrift\wifi6-re\dist-release\zt9612-wpa2e-attestation.cab: usbwifi_ndis650.sys
c:\users\osakadrift\wifi6-re\dist-release\zt9612-wpa2e-attestation.cab: usbwifi_ndis650_patched.cat

всего файлов 3 .
  expand -D lists usbwifi_ndis650.inf            : YES
  expand -D lists usbwifi_ndis650.sys            : YES
  expand -D lists usbwifi_ndis650_patched.cat    : YES
cab paths OK: 3 files, all under ZT9612WPA2E\, none at root

[expand -F:* sha256 cross-check]
  ZT9612WPA2E\usbwifi_ndis650.inf                    6717  sha256 eca79bc7405c0ac09f0e9e74556e180dad39c95ccd62d78b1da6521c190915c9  == dist-ms (OK)
  ZT9612WPA2E\usbwifi_ndis650.sys                 1091048  sha256 e539ccf59fa336ef4db86b334a14198b5656bf1a95b5d419b39ace78bedc3b6d  == dist-ms (OK)
  ZT9612WPA2E\usbwifi_ndis650_patched.cat             716  sha256 3764fe14b432451ea1c3a46ec786452199959107a21880884cf2dee01773d64f  == dist-ms (OK)
  payload files at cab root: none (OK)

readme: C:\Users\osakadrift\wifi6-re\dist-release\ATTESTATION-README.txt (8163 bytes)

== attestation summary ==
ms dir : C:\Users\osakadrift\wifi6-re\dist-ms\ZT9612-WPA2E (3 files)
cab    : C:\Users\osakadrift\wifi6-re\dist-release\ZT9612-WPA2E-attestation.cab
size   : 493777 bytes
sha256 : 59a60615af0fbd571baa11de114c83f5de6adfa4de2821b343910f744aa53e4f
BUILD ATTESTATION OK
```

`expand -D` отдельно (`out\wave-e\cab_listing.log`) и разбор CFFILE-имён из самого CAB:

```
$ expand.exe -D dist-release\ZT9612-WPA2E-attestation.cab
Служебная программа распаковки файлов Microsoft (R)
(c) Корпорация Майкрософт (Microsoft Corporation). Все права защищены.

dist-release/zt9612-wpa2e-attestation.cab: usbwifi_ndis650.inf
dist-release/zt9612-wpa2e-attestation.cab: usbwifi_ndis650.sys
dist-release/zt9612-wpa2e-attestation.cab: usbwifi_ndis650_patched.cat

всего файлов 3 .
expand -D exit=0

$ python -c "parse CFFILE names"
size 493775 sig b'MSCF'
sha256 cbae3d8829c30d4c60b7163e8905f060ed514462eb76f0396d32245ea62f627a
CFFILE: ZT9612WPA2E\usbwifi_ndis650.inf size 6717 folders_idx 0
CFFILE: ZT9612WPA2E\usbwifi_ndis650.sys size 1091048 folders_idx 0
CFFILE: ZT9612WPA2E\usbwifi_ndis650_patched.cat size 716 folders_idx 0
```

Лог `build_attestation.log` выше — отдельный прогон `python tools\build_attestation.py` (до финального
`--attestation`); в нём CAB получил 493 777 Б и sha256 `59a60615…` — `.cat` пересобирается makecat с
меткой времени, поэтому CAB и его размер меняются на несколько байт между прогонами. Финальный CAB
(после `build_release.py --version 1.0.0 --attestation`, §7.2) — 493 775 Б, sha256
`cbae3d8829c30d4c60b7163e8905f060ed514462eb76f0396d32245ea62f627a`; именно он проверен в `cab_listing.log` ниже.

Итог: CAB `dist-release\ZT9612-WPA2E-attestation.cab` (493 775 Б, sha256 `cbae3d8829c30d4c60b7163e8905f060ed514462eb76f0396d32245ea62f627a`)
содержит 3 файла **только** в подпапке `ZT9612WPA2E\` (`CFFILE: ZT9612WPA2E\usbwifi_ndis650.inf|.sys|usbwifi_ndis650_patched.cat`),
в корне файлов нет; распаковка `expand -F:*` даёт те же sha256, что и `dist-ms\ZT9612-WPA2E\`.
`dist-ms\ZT9612-WPA2E\` = `.inf` (`eca79bc7…`), `.sys` (`e539ccf5…`), `usbwifi_ndis650_patched.cat` (makecat, `NotSigned`).
`expand -D` печатает только базовые имена (формат утилиты), поэтому пути проверяются ещё и разбором
CFFILE-имён и распаковкой в подпапку — оба показывают `ZT9612WPA2E\`.
`dist-release\ATTESTATION-README.txt` (8 163 Б) — памятка по сабмиту, PDB-риск, шаблон команды signtool, ссылки.

---

## 10. `tools\sign_cab_ev.ps1 -WhatIf` — exit 0, явное сообщение «сертификат не найден»

Сертификата кода подписи с закрытым ключом на хосте нет (EV-токен не подключён), поэтому проверяется
ветка «сертификат не найден»: она должна напечатать сообщение и выйти с кодом 0 в `-WhatIf`.

### 10.1 Windows PowerShell 5.1 — `& tools\sign_cab_ev.ps1 -WhatIf -CertSubject 'Example Company LLC'` (`out\wave-e\sign_cab_ev_whatif_ps51.log`)

```
[2026-12-17 22:55:57] INFO  ==============================================================================
[2026-12-17 22:55:57] INFO  sign_cab_ev.ps1  WhatIf=True
[2026-12-17 22:55:57] INFO  Хост: DESKTOP-2KT8AHN / osakadrift   PowerShell 5.1.26100.2161 (Desktop)
[2026-12-17 22:55:57] INFO  CAB: C:\Users\osakadrift\wifi6-re\dist-release\ZT9612-WPA2E-attestation.cab (493775 байт)
[2026-12-17 22:55:57] INFO  sha256(CAB до подписи): cbae3d8829c30d4c60b7163e8905f060ed514462eb76f0396d32245ea62f627a
[2026-12-17 22:55:57] INFO  signtool: C:\Program Files (x86)\Windows Kits\10\bin\10.0.26100.0\x64\signtool.exe
[2026-12-17 22:55:57] ERROR СЕРТИФИКАТ НЕ НАЙДЕН: в Cert:\CurrentUser\My и Cert:\LocalMachine\My нет сертификата с закрытым ключом по запросу -CertSubject "Example Company LLC".
[2026-12-17 22:55:57] WARN  Это ожидаемо на машине без сертификата кода подписи (EV-токен/сертификат не установлен).
[2026-12-17 22:55:57] WARN  Для подписи нужен держатель EV-сертификата: вставьте токен, установите сертификат в личное хранилище и повторите.
[2026-12-17 22:55:57] INFO  Ожидаемая команда: "C:\Program Files (x86)\Windows Kits\10\bin\10.0.26100.0\x64\signtool.exe" sign /s MY /n "Example Company LLC" /fd sha256 /tr http://timestamp.digicert.com /td sha256 /v "C:\Users\osakadrift\wifi6-re\dist-release\ZT9612-WPA2E-attestation.cab"
[2026-12-17 22:55:57] INFO  РЕЖИМ -WhatIf: подпись не выполнялась (сертификата нет). Код выхода: 0
EXITCODE=0
```

### 10.2 PowerShell 7.5.0 — то же (`out\wave-e\sign_cab_ev_whatif_ps7.log`)

```
[2026-12-17 22:55:58] INFO  ==============================================================================
[2026-12-17 22:55:58] INFO  sign_cab_ev.ps1  WhatIf=True
[2026-12-17 22:55:58] INFO  Хост: DESKTOP-2KT8AHN / osakadrift   PowerShell 7.5.0 (Core)
[2026-12-17 22:55:58] INFO  CAB: C:\Users\osakadrift\wifi6-re\dist-release\ZT9612-WPA2E-attestation.cab (493775 байт)
[2026-12-17 22:55:58] INFO  sha256(CAB до подписи): cbae3d8829c30d4c60b7163e8905f060ed514462eb76f0396d32245ea62f627a
[2026-12-17 22:55:58] INFO  signtool: C:\Program Files (x86)\Windows Kits\10\bin\10.0.26100.0\x64\signtool.exe
[2026-12-17 22:55:58] ERROR СЕРТИФИКАТ НЕ НАЙДЕН: в Cert:\CurrentUser\My и Cert:\LocalMachine\My нет сертификата с закрытым ключом по запросу -CertSubject "Example Company LLC".
[2026-12-17 22:55:58] WARN  Это ожидаемо на машине без сертификата кода подписи (EV-токен/сертификат не установлен).
[2026-12-17 22:55:58] WARN  Для подписи нужен держатель EV-сертификата: вставьте токен, установите сертификат в личное хранилище и повторите.
[2026-12-17 22:55:58] INFO  Ожидаемая команда: "C:\Program Files (x86)\Windows Kits\10\bin\10.0.26100.0\x64\signtool.exe" sign /s MY /n "Example Company LLC" /fd sha256 /tr http://timestamp.digicert.com /td sha256 /v "C:\Users\osakadrift\wifi6-re\dist-release\ZT9612-WPA2E-attestation.cab"
[2026-12-17 22:55:58] INFO  РЕЖИМ -WhatIf: подпись не выполнялась (сертификата нет). Код выхода: 0
EXITCODE=0
```

Оба: exit 0, напечатана ожидаемая команда `signtool sign /s MY /n "Example Company LLC" /fd sha256 /tr
http://timestamp.digicert.com /td sha256 /v <cab>`, подпись не выполнялась, файл не изменён.
Отсутствие сертификата в `-WhatIf` — не ошибка (код 0); без `-WhatIf` — код 4; без `-CertSubject`/`-CertThumbprint`
или без CAB — код 2 — эти ветки проверены вживую, см. §10.3.

### 10.3 Отрицательные ветки `sign_cab_ev.ps1` (PS 5.1; реальные хвосты логов)

- без `-CertSubject`/`-CertThumbprint` (`sign_cab_ev_no_params.log`, exit 2):

```
[2026-12-17 22:55:58] INFO  ==============================================================================
[2026-12-17 22:55:58] INFO  sign_cab_ev.ps1  WhatIf=True
[2026-12-17 22:55:58] INFO  Хост: DESKTOP-2KT8AHN / osakadrift   PowerShell 5.1.26100.2161 (Desktop)
[2026-12-17 22:55:58] ERROR ОШИБКА: укажите сертификат: -CertSubject "Company Name" или -CertThumbprint <hex>.
[2026-12-17 22:55:58] INFO  Код выхода: 2
EXITCODE=2
```

- несуществующий `-Cab` (`sign_cab_ev_missing_cab.log`, exit 2):

```
[2026-12-17 22:55:59] INFO  ==============================================================================
[2026-12-17 22:55:59] INFO  sign_cab_ev.ps1  WhatIf=True
[2026-12-17 22:55:59] INFO  Хост: DESKTOP-2KT8AHN / osakadrift   PowerShell 5.1.26100.2161 (Desktop)
[2026-12-17 22:55:59] ERROR ОШИБКА: CAB не найден: dist-release\nope.cab
[2026-12-17 22:55:59] ERROR Сначала соберите пакет: python tools\build_attestation.py
[2026-12-17 22:55:59] INFO  Код выхода: 2
EXITCODE=2
```

- без `-WhatIf` и без сертификата на хосте (`sign_cab_ev_real_no_cert.log`, exit 4; подпись не выполнялась):

```
[2026-12-17 22:55:59] INFO  ==============================================================================
[2026-12-17 22:55:59] INFO  sign_cab_ev.ps1  WhatIf=False
[2026-12-17 22:55:59] INFO  Хост: DESKTOP-2KT8AHN / osakadrift   PowerShell 5.1.26100.2161 (Desktop)
[2026-12-17 22:55:59] INFO  CAB: C:\Users\osakadrift\wifi6-re\dist-release\ZT9612-WPA2E-attestation.cab (493775 байт)
[2026-12-17 22:55:59] INFO  sha256(CAB до подписи): cbae3d8829c30d4c60b7163e8905f060ed514462eb76f0396d32245ea62f627a
[2026-12-17 22:55:59] INFO  signtool: C:\Program Files (x86)\Windows Kits\10\bin\10.0.26100.0\x64\signtool.exe
[2026-12-17 22:55:59] ERROR СЕРТИФИКАТ НЕ НАЙДЕН: в Cert:\CurrentUser\My и Cert:\LocalMachine\My нет сертификата с закрытым ключом по запросу -CertSubject "Example Company LLC".
[2026-12-17 22:55:59] WARN  Это ожидаемо на машине без сертификата кода подписи (EV-токен/сертификат не установлен).
[2026-12-17 22:55:59] WARN  Для подписи нужен держатель EV-сертификата: вставьте токен, установите сертификат в личное хранилище и повторите.
[2026-12-17 22:55:59] INFO  Ожидаемая команда: "C:\Program Files (x86)\Windows Kits\10\bin\10.0.26100.0\x64\signtool.exe" sign /s MY /n "Example Company LLC" /fd sha256 /tr http://timestamp.digicert.com /td sha256 /v "C:\Users\osakadrift\wifi6-re\dist-release\ZT9612-WPA2E-attestation.cab"
[2026-12-17 22:55:59] INFO  Код выхода: 4
EXITCODE=4
```

### 10.4 `-Rollback` в установщике — явный отказ, exit 2 (`install_rollback_param.log`)

```
[2026-12-17 22:56:00] INFO  ==============================================================================
[2026-12-17 22:56:00] INFO  Install-ZT9612-WPA2E.ps1  WhatIf=False AllowTestSigning=False Force=False
[2026-12-17 22:56:00] INFO  Хост: DESKTOP-2KT8AHN / osakadrift   PowerShell 5.1.26100.2161 (Desktop)
[2026-12-17 22:56:00] INFO  ОС x64: True; папка скрипта: C:\Users\osakadrift\AppData\Local\hermes\cache\scratch\wave-e-test\ZT9612-WPA2E-1.0.0
[2026-12-17 22:56:00] ERROR ОШИБКА: параметр -Rollback этим скриптом не поддерживается. Для удаления запустите uninstall.cmd (Uninstall-ZT9612-WPA2E.ps1). Код выхода: 2
EXITCODE=2
```

---

## 11. Подписи вендора: цепочка и статус (факты для `docs\02-podpis-MS-attestation.md`)

Команда: `Get-AuthenticodeSignature` + `X509Chain.Build` для `cabs\cab1\usbwifi_ndis650.cat` и `.sys`
(`out\wave-e\vendor_signatures.log`):

```
=== cabs\cab1\usbwifi_ndis650.cat Status=Valid
  chain[1]: CN=Microsoft Windows Hardware Compatibility Publisher, O=Microsoft Corporation, L=Redmond, S=Washington, C=US  | Issuer: CN=Microsoft Windows Third Party Component CA 2012, O=Microsoft Corporation, L=Redmond, S=Washington, C=US
  chain[2]: CN=Microsoft Windows Third Party Component CA 2012, O=Microsoft Corporation, L=Redmond, S=Washington, C=US  | Issuer: CN=Microsoft Root Certificate Authority 2010, O=Microsoft Corporation, L=Redmond, S=Washington, C=US
  chain[3]: CN=Microsoft Root Certificate Authority 2010, O=Microsoft Corporation, L=Redmond, S=Washington, C=US  | Issuer: CN=Microsoft Root Certificate Authority 2010, O=Microsoft Corporation, L=Redmond, S=Washington, C=US
  timestamp: CN=Microsoft Time-Stamp Service, OU=nShield TSS ESN:401A-05E0-D947, OU=Microsoft Ireland Operations Limited, O=Microsoft Corporation, L=Redmond, S=Washington, C=US
=== cabs\cab1\usbwifi_ndis650.sys Status=Valid
  chain[1]: CN=Microsoft Windows Hardware Compatibility Publisher, O=Microsoft Corporation, L=Redmond, S=Washington, C=US  | Issuer: CN=Microsoft Windows Third Party Component CA 2012, O=Microsoft Corporation, L=Redmond, S=Washington, C=US
  chain[2]: CN=Microsoft Windows Third Party Component CA 2012, O=Microsoft Corporation, L=Redmond, S=Washington, C=US  | Issuer: CN=Microsoft Root Certificate Authority 2010, O=Microsoft Corporation, L=Redmond, S=Washington, C=US
  chain[3]: CN=Microsoft Root Certificate Authority 2010, O=Microsoft Corporation, L=Redmond, S=Washington, C=US  | Issuer: CN=Microsoft Root Certificate Authority 2010, O=Microsoft Corporation, L=Redmond, S=Washington, C=US
  timestamp: CN=Microsoft Time-Stamp Service, OU=nShield TSS ESN:6B05-05E0-D947, OU=Microsoft Ireland Operations Limited, O=Microsoft Corporation, L=Redmond, S=Washington, C=US
cat signer notBefore=11/13/2025 21:59:40 notAfter=11/10/2026 21:59:40 thumbprint=32B4E7CE92A59C722B8BDF7AE3E66520CFB9DE21
```

Плюс: пропатченный `usbwifi_ndis650.sys` (sha256 `e539ccf5…`) — `Get-AuthenticodeSignature` = `HashMismatch`,
подписант всё ещё показан как `CN=Microsoft Windows Hardware Compatibility Publisher` (то есть вендорский
`.sys` из `cab1` действительно несёт встроенную подпись Microsoft; наш патч её сломал — это и есть
доказательство «взять подпись вендора нельзя»); вендорский PE digest
`0d4fd355670f7be87a8227b5162bca012b43e8078acb1322043f7b3ef23ebf8c` найден как member-хеш
вендорского каталога (`tools\build_dist.py`), наш PE digest `9db92f7bbd9d79d6dd4e3066731a3ae06bcede4468619e7ee24b1fdcca15c2dc`.

---

## 12. Что НЕ проверено вживую (и почему)

Воркер не имеет прав администратора и не имеет EV-сертификата; контракт запрещает системные изменения.
Поэтому остаётся на владельца / держателя сертификата:

1. **Доверенный режим установки (Trusted) вживую** — нужен каталог, подписанный Microsoft (аттестационный
   или вендорский). Проверено только чтением кода (ветка `Invoke-TrustedMode`: нет bcdedit, нет
   `New-SelfSignedCertificate`, нет `testsigning`, нет жёсткой проверки sha256, вызывается
   `pnputil /add-driver <inf> /install`) и планом `-WhatIf`. Логика детекта
   (`Get-AuthenticodeSignature` = `Valid` + `Microsoft` в Subject) видна в §4.1: `Status=NotSigned`
   → выбран «ТЕСТОВЫЙ», т.е. детект реально отработал на настоящем файле.
2. **Тестовый режим: фазы 1/2 и 2/2** (`New-SelfSignedCertificate`, импорт в `LocalMachine\Root`/`TrustedPublisher`,
   `signtool sign`, `bcdedit /set testsigning on`, код 10 → перезагрузка → `pnputil … /install` →
   проверка версии) — требует администратора; по контракту не выполнялось (аналогичный код уже
   прогонялся владельцем в `tools\sign_install.ps1`, см. `out\wave-c\VERIFY.md` и
   `out\wave-c\sign_install.log`). Логика перенесена из `tools\sign_install.ps1` (двухфазность,
   идемпотентность: подписанные копии в `%ProgramData%\ZT9612-WPA2E\work\` переиспользуются по
   отпечатку сертификата; повторная подпись не выполняется).
3. **Реальное удаление** (`pnputil /delete-driver … /uninstall /force`, `bcdedit /set testsigning …`,
   удаление сертификата) — не выполнялось; проверен только план `-WhatIf` (§6) и коды для неадмина (§5.2).
4. **Аттестационный сабмит Microsoft** — невозможен без EV-сертификата; см. `docs\02-podpis-MS-attestation.md`
   и `out\vendor-request/` (письмо вендору — параллельная волна).
5. **Поведение `Install` при расхождении sha256(sys) в тестовом режиме (код 2), при Secure Boot=1 (код 3),
   «не тот INF» (код 2), `-Force`, отмене пользователем (код 2), отсутствии signtool (код 4)** — эти ветки
   идут после проверки администратора (кроме отсутствия файлов, которое видно в §4.4), поэтому без
   админских прав не запускались; проверены чтением кода (строки с `exit 2/3/4/10` в скрипте).

---

## 13. Замечания и отклонения от буквы контракта

1. **Имя каталога в zip/описании.** Контракт пишет раскладку `files/usbwifi_ndis650.sys|.inf|.cat`.
   В релизе каталог назван `files/usbwifi_ndis650_patched.cat` — ровно как `CatalogFile` в INF: если
   положить его как `usbwifi_ndis650.cat`, PnP/pnputil не найдёт каталог, указанный в INF, и установка
   сломается. Установщик берёт имя каталога из `CatalogFile` INF (и поддерживает запасное имя
   `files\usbwifi_ndis650.cat`, если его кто-то переименует: тогда в доверенном режиме он делает
   staging-копию с правильным именем). `build_attestation.py` и `dist-ms` используют то же имя.
2. **«sys без встроенной подписи» — уточнение факта.** Вендорский `cabs\cab1\usbwifi_ndis650.sys`
   подписан Microsoft (WHCP), и эта подпись остаётся в файле после нашего патча, но становится
   недействительной: `Get-AuthenticodeSignature` = `HashMismatch` (не `NotSigned`). Хеш при этом
   ровно `e539ccf5…` (контрактный эталон). `build_release.py`/`build_attestation.py` проверяют строго:
   статус не `Valid` (принимается `HashMismatch`/`NotSigned`), и печатают PE Security directory
   (`offset=0x106000 size=0x45E8`). В текстах релиза/README это описано честно.
3. **Недетерминированность zip по каталогу.** `makecat` встраивает метку времени в `.cat`, поэтому его
   sha256 (и, как следствие, `SHA256SUMS.txt` и sha256 zip) меняется между прогонами; `.sys`/`.inf` —
   байт-в-байт одинаковы. Структура zip детерминирована: фиксированный порядок, дата `2026-12-17 00:00:00`,
   `ZIP_DEFLATED`, `external_attr 0644`. Эталон релиза — `f3246bab…` (см. `.sha256`).
4. **`install.cmd`/`uninstall.cmd`: сообщение на английском ASCII** (`Run this file as Administrator: right-click -^> Run as administrator`)
   — это буквальная строка из контракта («ASCII messages only»), т.к. в `cmd` с cp866/UTF-8 русский
   `echo` ненадёжен. Русские инструкции — в `installer\README-RU.txt` и в сообщениях `.ps1`.
   Самоповышения прав нет (проверено §5.3).
5. **`install.cmd` передаёт `%*`** в установщик, поэтому работают `install.cmd -AllowTestSigning`
   (и `install.cmd -WhatIf` из обычной консоли); для `-WhatIf` из-под неадмина нужен запуск
   `.ps1 -WhatIf` напрямую (как в §4), т.к. `install.cmd` сначала проверяет `net session`.
6. **`-Rollback` в установщике** не реализован (контракт: «-Rollback optional (or separate script)»);
   при `-Rollback` скрипт печатает пояснение и выходит с кодом 2, откат — `Uninstall-ZT9612-WPA2E.ps1`.
7. **`docs\02` переработан по указанию оркестратора (вне рамок исходного текста контракта):** главный
   раздел — «Почему нельзя переиспользовать сертификаты вендора» (каталог Microsoft WHCP, только
   открытые ключи, хеши файлов, закрытого ключа нет); зафиксировано, что attestation без EV-сертификата
   недоступен; альтернативы: (a) официальный свежий WHQL-драйвер вендора — **проверено, не решает**
   (v590: 22.52.11.979 и ndis620 22.56.53.541 содержат тот же баг, данные оркестратора 2026-12-17),
   (b) письмо вендору `ztop2022@ztopmicro.com` с точным багом/фиксом, (c) сторонний держатель
   EV/Partner Center аккаунта делает attestation-сабмит нашего CAB, (d) тестовый режим — крайний
   вариант; отмечено, что Azure Artifact Signing (ex-Trusted Signing) не подходит (только user-mode,
   не подписывает kernel-драйверы, не даёт EV). Установщик при этом не менялся.
8. **Лишние (не перечисленные в контракте) файлы в `out\wave-e\`**: логи `*.log`, снимки
   `_host_state_before_*.txt`, аудит-скрипты `verify_release_zip.py` и `make_verify.py`. Это
   доказательная база и воспроизводимость проверок; код продукта они не меняют.
9. **Проверка отрицательных веток `sign_cab_ev.ps1`**: вживую проверены «сертификата нет» в `-WhatIf`
   (код 0, §10.1–10.2), отсутствие `-CertSubject`/`-CertThumbprint` (код 2), несуществующий CAB (код 2),
   «сертификата нет» без `-WhatIf` (код 4) — см. §10.3. Не проверялись вживую: реальная подпись
   EV-сертификатом и успешный `signtool verify /pa /v` после неё (нужен сертификат с закрытым ключом),
   а также ветки «нет signtool» и «ошибка подписи/проверки» (заданы в коде: коды 2 и 4).
10. **Chcp/кодировка при перенаправлении вывода.** В логах §4–§6 русский текст читается корректно
    (перед запуском задаётся `[Console]::OutputEncoding=UTF8`); для `cmd.exe`-заглушек (§5.3) строка
    `pause` в pipe отображается в cp866 — на реальный экран Windows это не влияет (`Write-Host` в
    консоли использует Unicode API). Замечено также, что язык вывода `pnputil /enum-drivers` зависит от
    кодовой страницы консоли (по-русски/по-английски), поэтому разбор в установщике и удалителе сделан
    **по структуре блока** (позиции строк + `oemNNN.inf` + дата/версия), а не по локализованным подписям.

---

## 14. Контрольные суммы артефактов (sha256 на момент генерации этого файла)

| Файл | Размер, Б | sha256 |
|---|---|---|
| `dist-release/ZT9612-WPA2E-1.0.0.zip` | 522736 | `f3246bab26742d9933914c1a3fed70aae338ada7587ea6416717f3e698e44029` |
| `dist-release/ZT9612-WPA2E-1.0.0.zip.sha256` | 89 | `da99b377141997a877ad4b6930e0fd61322293d126d60c7b270ffd27302b7ad5` |
| `dist-release/ZT9612-WPA2E-attestation.cab` | 493775 | `cbae3d8829c30d4c60b7163e8905f060ed514462eb76f0396d32245ea62f627a` |
| `dist-release/RELEASE-NOTES.md` | 9610 | `55a420e2356644a769d5611e10e1b19c34ae91d66036662a210ad8dc701483fc` |
| `dist-release/ATTESTATION-README.txt` | 8163 | `bdc0a130273073869fbff2d14c3866d6e4c29f7a6aa01a5551802582af53e471` |
| `dist-ms/ZT9612-WPA2E/usbwifi_ndis650.inf` | 6717 | `eca79bc7405c0ac09f0e9e74556e180dad39c95ccd62d78b1da6521c190915c9` |
| `dist-ms/ZT9612-WPA2E/usbwifi_ndis650.sys` | 1091048 | `e539ccf59fa336ef4db86b334a14198b5656bf1a95b5d419b39ace78bedc3b6d` |
| `dist-ms/ZT9612-WPA2E/usbwifi_ndis650_patched.cat` | 716 | `21b532d312f572936330c693573553de3bce0dcecf2c04f93279de6d31eefd42` |
| `installer/Install-ZT9612-WPA2E.ps1` | 61013 | `c260a6dc77fb2d3801f8ea3d92730db93d47756e7f7c0082670d6b68a22a320d` |
| `installer/Uninstall-ZT9612-WPA2E.ps1` | 22400 | `b8ce195fd4543b7a0edbf11cd2d465f4200197008b04446b01ea405c24c91505` |
| `installer/install.cmd` | 377 | `314fa5d932a5c348939278d825995733827a460323c26ef8745eb244ce46126f` |
| `installer/uninstall.cmd` | 379 | `7be5497f64046ab574ecf8bc0c8f4f8ea56f86fd82acebe9ec4e19711f4c62a0` |
| `installer/README-RU.txt` | 11021 | `d3519b9706962cece6325963695002096d7905262e5a171723722d793d11db10` |
| `tools/build_release.py` | 23900 | `5fa168c0c270deeac3655bf645babf7862c8a4cfcc3eef7ed6b4f1dd2bc9a11a` |
| `tools/build_attestation.py` | 19378 | `cff0d7adf6702583244fe5ad05aabd1779d02309dd13a788ee0505b7e9edbb92` |
| `tools/sign_cab_ev.ps1` | 13242 | `84efa71e95e7b05fb4032c8b8f662db3dfa8577dfae2da9fa0dc42ea0679830d` |
| `docs/02-podpis-MS-attestation.md` | 37304 | `064c04c3ffee4b440e9ae41d2c48e2b9d3a6e78501adf40a05b6a8c17577a1cc` |

Генерация этого файла: `python out\wave-e\make_verify.py` (читает логи из `out\wave-e\*.log` и
пересчитывает суммы артефактов; ничего не выдумывает).
