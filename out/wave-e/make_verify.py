#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""make_verify.py - собирает out\\wave-e\\VERIFY.md из реальных логов в out\\wave-e\\(*.log).

Никаких выдуманных выводов: все блоки «реальный вывод» читаются из файлов, созданных
прогонами команд (см. шапку VERIFY.md). Скрипт только форматирует.
"""
from __future__ import annotations

import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))


def read(name: str) -> str:
    p = os.path.join(HERE, name)
    with open(p, "r", encoding="utf-8", errors="replace") as f:
        return f.read().replace("\r\n", "\n").replace("\r", "\n").rstrip("\n")


def strip_makecab_progress(text: str) -> str:
    out = []
    for line in text.splitlines():
        if re.match(r"^\s*makecab:\s+\d", line):
            continue
        if "flushing current folder" in line:
            continue
        out.append(line)
    return "\n".join(out)


def block(text: str) -> str:
    return "```text\n" + text + "\n```"


def main() -> int:
    ps_parser = read("ps_parser.log")
    whatif = read("install_whatif_ps51.log")
    whatif_allow = read("install_whatif_allow_ps51.log")
    whatif_ps7 = read("install_whatif_ps7.log")
    whatif_repo = read("install_whatif_repo_ps51.log")
    nonadmin = read("install_nonadmin_ps51.log")
    uninst_whatif = read("uninstall_whatif_ps51.log")
    uninst_nonadmin = read("uninstall_nonadmin_ps51.log")
    cmd_install = read("install_cmd_nonadmin.log")
    cmd_uninstall = read("uninstall_cmd_nonadmin.log")
    build_release = strip_makecab_progress(read("build_release.log"))
    build_release_att = strip_makecab_progress(read("build_release_attestation.log"))
    build_att = strip_makecab_progress(read("build_attestation.log"))
    zip_verify = read("zip_verify.log")
    cab_listing = read("cab_listing.log")
    vendor_sig = read("vendor_signatures.log")
    host_after = read("host_state_after.log")
    host_before_sha = read("_host_state_before_sha.txt")
    host_before_certs = read("_host_state_before_certcounts.txt")
    sign_whatif_51 = read("sign_cab_ev_whatif_ps51.log")
    sign_whatif_7 = read("sign_cab_ev_whatif_ps7.log")
    sign_no_params = read("sign_cab_ev_no_params.log")
    sign_missing_cab = read("sign_cab_ev_missing_cab.log")
    sign_real_no_cert = read("sign_cab_ev_real_no_cert.log")
    rollback_param = read("install_rollback_param.log")

    # текущее состояние артефактов (пересчитывается на момент генерации)
    import hashlib

    def sha(path: str) -> str:
        with open(path, "rb") as f:
            return hashlib.sha256(f.read()).hexdigest()

    def size(path: str) -> int:
        return os.path.getsize(path)

    art = [
        ("dist-release/ZT9612-WPA2E-1.0.0.zip", os.path.join(ROOT, "dist-release", "ZT9612-WPA2E-1.0.0.zip")),
        ("dist-release/ZT9612-WPA2E-1.0.0.zip.sha256", os.path.join(ROOT, "dist-release", "ZT9612-WPA2E-1.0.0.zip.sha256")),
        ("dist-release/ZT9612-WPA2E-attestation.cab", os.path.join(ROOT, "dist-release", "ZT9612-WPA2E-attestation.cab")),
        ("dist-release/RELEASE-NOTES.md", os.path.join(ROOT, "dist-release", "RELEASE-NOTES.md")),
        ("dist-release/ATTESTATION-README.txt", os.path.join(ROOT, "dist-release", "ATTESTATION-README.txt")),
        ("dist-ms/ZT9612-WPA2E/usbwifi_ndis650.inf", os.path.join(ROOT, "dist-ms", "ZT9612-WPA2E", "usbwifi_ndis650.inf")),
        ("dist-ms/ZT9612-WPA2E/usbwifi_ndis650.sys", os.path.join(ROOT, "dist-ms", "ZT9612-WPA2E", "usbwifi_ndis650.sys")),
        ("dist-ms/ZT9612-WPA2E/usbwifi_ndis650_patched.cat", os.path.join(ROOT, "dist-ms", "ZT9612-WPA2E", "usbwifi_ndis650_patched.cat")),
        ("installer/Install-ZT9612-WPA2E.ps1", os.path.join(ROOT, "installer", "Install-ZT9612-WPA2E.ps1")),
        ("installer/Uninstall-ZT9612-WPA2E.ps1", os.path.join(ROOT, "installer", "Uninstall-ZT9612-WPA2E.ps1")),
        ("installer/install.cmd", os.path.join(ROOT, "installer", "install.cmd")),
        ("installer/uninstall.cmd", os.path.join(ROOT, "installer", "uninstall.cmd")),
        ("installer/README-RU.txt", os.path.join(ROOT, "installer", "README-RU.txt")),
        ("tools/build_release.py", os.path.join(ROOT, "tools", "build_release.py")),
        ("tools/build_attestation.py", os.path.join(ROOT, "tools", "build_attestation.py")),
        ("tools/sign_cab_ev.ps1", os.path.join(ROOT, "tools", "sign_cab_ev.ps1")),
        ("docs/02-podpis-MS-attestation.md", os.path.join(ROOT, "docs", "02-podpis-MS-attestation.md")),
    ]
    art_lines = "\n".join("| `%s` | %d | `%s` |" % (rel, size(p), sha(p)) for rel, p in art)

    md = ("""# VERIFY.md — WAVE E: установщик ZT9612-WPA2E, подготовка к аттестационной подписи Microsoft, релизная сборка

Дата: 2026-12-17 (RTZ, UTC+2). Хост: `DESKTOP-2KT8AHN`, Windows 11 x64 (10.0.26100), git-bash (MSYS),
PowerShell 7.5.0 (Core) и Windows PowerShell 5.1.26100.2161 (Desktop).
Python: `python` (3.11.15, stdlib; сторонние пакеты не нужны). Все команды ниже выполнены воркером
**без прав администратора**. Воркер НЕ выполнял `pnputil /add-driver`, `pnputil /delete-driver`,
`bcdedit /set`, импорт/удаление сертификатов, установку/удаление драйвера, перезагрузку; в `dist\\`
ничего не писал; `cabs\\`, `out\\wave-a..c`, `skill\\`, `docs\\01-inzhenernaya-istoriya.md` не трогал.

Содержание: §1 ограничения и что записано · §2 снимок хоста до/после · §3 парсер PS 7 и 5.1 ·
§4 установщик `-WhatIf` (релизная раскладка, PS 5.1/7, `-AllowTestSigning`, репозиторий без files\\) ·
§5 без администратора (код 2) и `install.cmd`/`uninstall.cmd` без самоповышения · §6 `Uninstall -WhatIf` ·
§7 `build_release.py` и финальная сборка `--attestation` · §8 аудит zip (python zipfile) ·
§9 `build_attestation.py` + `expand -D` + CFFILE · §10 `sign_cab_ev.ps1 -WhatIf` (сертификата нет, код 0) ·
§11 подписи вендора (факты для docs\\02) · §12 что НЕ проверено вживую · §13 замечания и отклонения ·
§14 контрольные суммы артефактов.

---

## 1. Ограничения и что записано

Правила контракта: только `installer\\`, `tools\\`, `docs\\`, `out\\wave-e\\`, `dist-release\\`, `dist-ms\\`;
никаких системных изменений; `-WhatIf` ничего не трогает; скрипты — на русском для пользователя, имена
файлов ASCII, парсятся в PowerShell 5.1 и 7.

Что записано в этой волне:

- `installer\\Install-ZT9612-WPA2E.ps1`, `installer\\Uninstall-ZT9612-WPA2E.ps1`, `installer\\install.cmd`,
  `installer\\uninstall.cmd`, `installer\\README-RU.txt`;
- `tools\\build_release.py`, `tools\\build_attestation.py`, `tools\\sign_cab_ev.ps1`;
- `docs\\02-podpis-MS-attestation.md`;
- `dist-release\\ZT9612-WPA2E-1.0.0.zip` (+ `.zip.sha256`), `dist-release\\RELEASE-NOTES.md`,
  `dist-release\\ZT9612-WPA2E-attestation.cab`, `dist-release\\ATTESTATION-README.txt`;
- `dist-ms\\ZT9612-WPA2E\\usbwifi_ndis650.inf|.sys|usbwifi_ndis650_patched.cat`;
- `out\\wave-e\\VERIFY.md` (этот файл), логи `out\\wave-e\\*.log`, аудит-скрипты
  `out\\wave-e\\verify_release_zip.py`, `out\\wave-e\\make_verify.py`, снимки состояния хоста
  `out\\wave-e\\_host_state_before_*.txt`.

Временные файлы прогонов: распакованный релиз в `%LOCALAPPDATA%\\hermes\\cache\\scratch\\wave-e-test\\`
(вне репозитория и вне системных каталогов), временные каталоги сборки — в `%TEMP%` (удаляются сборщиками
через `tempfile`/`shutil.rmtree`). `dist\\` не использовался как источник: чистые файлы пересобраны из
`cabs\\cab1` (см. §7–§9), потому что в `dist\\` лежат тестово подписанные владельцем файлы
(`dist\\usbwifi_ndis650.sys` sha256 `8e9e7393…`, подпись `CN=ZT9612 Test Patch`).

---

## 2. Снимок хоста до/после (система не изменена)

ДО (снято до начала работ, `out\\wave-e\\_host_state_before_*.txt`):

```
@@host_before_sha@@
```

ProgramData: `ls: cannot access '/c/ProgramData/ZT9612-WPA2E': No such file or directory` (каталога не было).

Счётчики сертификатов ДО (`out\\wave-e\\_host_state_before_certcounts.txt`):

```
@@host_before_certs@@
```

ПОСЛЕ всех прогонов (`out\\wave-e\\host_state_after.log`):

```
@@host_after@@
```

Сверка: `dist\\*` — те же 7 файлов и те же sha256, что ДО (в т.ч. `dist\\usbwifi_ndis650.sys` =
`8e9e7393…` — тестовая подпись владельца не тронута; `dist\\usbwifi_ndis650.inf` = `eca79bc7…`
совпадает с INF, который пересобирает `build_release.py`); ProgramData\\ZT9612-WPA2E **отсутствует**
(ни один `-WhatIf`/неадминский запуск его не создал); счётчики хранилищ сертификатов
`CurrentUser\\My 13 / LocalMachine\\My 1 / LocalMachine\\Root 89 / LocalMachine\\TrustedPublisher 12` —
как ДО. В `git status` изменились только файлы этой волны (плюс файлы другой параллельной волны:
`docs/03-obraschenie-v-vendor.md`, `out/vendor-request/` — их писал не воркер WAVE E).

---

## 3. Парсер PowerShell: PS 7.5.0 и Windows PowerShell 5.1 — 0 ошибок

Команда: `[System.Management.Automation.Language.Parser]::ParseFile(path, [ref]$tokens, [ref]$errs)` для
`installer\\Install-ZT9612-WPA2E.ps1`, `installer\\Uninstall-ZT9612-WPA2E.ps1`, `tools\\sign_cab_ev.ps1`,
`tools\\sign_install.ps1` (старый скрипт — для полноты, 4-й ps1). Лог: `out\\wave-e\\ps_parser.log`.

```
@@ps_parser@@
```

Все 4 файла: `errors=0` и в PowerShell 7.5.0 (Core), и в Windows PowerShell 5.1.26100.2161 (Desktop).
Файлы `installer\\*.ps1`, `tools\\sign_cab_ev.ps1` — UTF-8 с BOM, CRLF (проверено `file`); `*.cmd` — ASCII, CRLF.

---

## 4. Установщик `Install-ZT9612-WPA2E.ps1 -WhatIf` (без администратора, код 0)

Тестовый стенд: релизный zip распакован в `C:\\Users\\osakadrift\\AppData\\Local\\hermes\\cache\\scratch\\wave-e-test\\ZT9612-WPA2E-1.0.0`
(байты `Install-ZT9612-WPA2E.ps1`, `Uninstall-ZT9612-WPA2E.ps1`, `*.cmd`, `README-RU.txt`,
`files/usbwifi_ndis650.sys`, `files/usbwifi_ndis650.inf` в распакованной копии **идентичны** финальному zip;
`files/usbwifi_ndis650_patched.cat` и `SHA256SUMS.txt` в финальном zip пересобраны makecat при последней
сборке — каталог несёт метку времени makecat, см. §13).

### 4.1 PS 5.1, `-WhatIf` (каталог не подписан Microsoft, `-AllowTestSigning` не указан) — exit 0

Команда: `powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "[Console]::OutputEncoding=[Text.Encoding]::UTF8; & '<...>\\Install-ZT9612-WPA2E.ps1' -WhatIf; ..."`
Реальный вывод (`out\\wave-e\\install_whatif_ps51.log`):

```
@@whatif@@
```

### 4.2 PS 5.1, `-WhatIf -AllowTestSigning` — план тестового режима, exit 0

`out\\wave-e\\install_whatif_allow_ps51.log`:

```
@@whatif_allow@@
```

### 4.3 PowerShell 7.5.0, `-WhatIf` — exit 0 (обрезаны только строки шагов 2–3, совпадающие с 4.1)

`out\\wave-e\\install_whatif_ps7.log`, первые 25 строк:

```
@@whatif_ps7_head@@
```

### 4.4 Запуск из репозитория `installer\\` (папки `files\\` рядом нет) — `-WhatIf` не падает, exit 0

`out\\wave-e\\install_whatif_repo_ps51.log`:

```
@@whatif_repo@@
```

(В `-WhatIf` отсутствие файлов — не ошибка: печатается состояние `sys=False; inf=False; cat=False` и план;
в реальном режиме это было бы код 2 «нет файлов пакета».)

---

## 5. Без администратора: `exit 2`; `install.cmd`/`uninstall.cmd` без самоповышения прав

### 5.1 `Install-ZT9612-WPA2E.ps1` без `-WhatIf` от обычного пользователя — exit 2

`out\\wave-e\\install_nonadmin_ps51.log`:

```
@@nonadmin@@
```

### 5.2 `Uninstall-ZT9612-WPA2E.ps1` без `-WhatIf` от обычного пользователя — exit 2

`out\\wave-e\\uninstall_nonadmin_ps51.log`:

```
@@uninst_nonadmin@@
```

### 5.3 `install.cmd` и `uninstall.cmd` от обычного пользователя

`cmd.exe /c ...\\install.cmd` (stdin — перевод строки, чтобы `pause` завершился). Реальный вывод
(`out\\wave-e\\install_cmd_nonadmin.log`, `out\\wave-e\\uninstall_cmd_nonadmin.log`; русская строка
`pause` в консоли cp866 в UTF-8-лог попала как «кракозябры» — это артефакт перенаправления в pipe,
в реальной консоли Windows отображается нормально):

```
@@cmd_install@@
```

```
@@cmd_uninstall@@
```

Оба: `net session` не прошёл → напечатано сообщение → `pause` → `exit /b 1`; **самоповышения прав нет**
(`grep -niE 'runas|start-process|verb' installer/*.cmd` → `no elevation constructs`).

---

## 6. `Uninstall-ZT9612-WPA2E.ps1 -WhatIf` (без администратора) — exit 0

Команда: `powershell.exe ... & '<...>\\Uninstall-ZT9612-WPA2E.ps1' -WhatIf`. Реальный вывод
(`out\\wave-e\\uninstall_whatif_ps51.log`):

```
@@uninst_whatif@@
```

Видно фактическое состояние хоста на момент прогона (только чтение): в хранилище драйверов есть наш
пакет `oem150.inf` (`usbwifi_ndis650.inf` 22.52.6.816) от установки владельца; `prior_state.json`
отсутствует (в `%ProgramData%\\ZT9612-WPA2E` ничего нет), поэтому bcdedit в плане не вызывается;
сертификаты `CN=ZT9612 Test Patch` (`B8F5E92A…`) найдены в `LocalMachine\\Root` и
`LocalMachine\\TrustedPublisher`; пакет вендора 22.52.6.815 не найден и не будет затронут.

---

## 7. `tools\\build_release.py` — сборка релиза из чистых входов

### 7.1 `python tools\\build_release.py --version 1.0.0` (промежуточный прогон; лог `out\\wave-e\\build_release.log`)

```
@@build_release@@
```

### 7.2 Финальный прогон `python tools\\build_release.py --version 1.0.0 --attestation` (zip + cab; лог `out\\wave-e\\build_release_attestation.log`)

```
@@build_release_att@@
```

Примечание: sha256 zip в 7.1 и 7.2 различается, потому что `makecat` в каждом прогоне встраивает в
`.cat` текущую метку времени (`.sys` и `.inf` байт-в-байт идентичны: `e539ccf5…`, `eca79bc7…`).
Финальный релизный артефакт — zip с sha256 `f3246bab26742d9933914c1a3fed70aae338ada7587ea6416717f3e698e44029`
(эта же сумма в `dist-release\\ZT9612-WPA2E-1.0.0.zip.sha256` и в `dist-release\\RELEASE-NOTES.md`).

---

## 8. Аудит релизного zip (python zipfile) — `out\\wave-e\\zip_verify.log`

Команда: `python out\\wave-e\\verify_release_zip.py --version 1.0.0` (exit 0). Скрипт только читает zip:
листинг, размеры, даты, sha256 каждого файла, содержимое `SHA256SUMS.txt`, сверка сумм, сверка
`files/usbwifi_ndis650.sys` с `e539ccf5…b3b6d`, `Get-AuthenticodeSignature` для `.sys` и `.cat`.

```
@@zip_verify@@
```

Итог: 9 записей (каталогов-записей нет), раскладка `ZT9612-WPA2E-1.0.0/…` + `files/…` + `SHA256SUMS.txt`
совпадает с контрактом (missing=[], extra=[]); `SHA256SUMS.txt` покрывает 8 файлов, все суммы сходятся;
`files/usbwifi_ndis650.sys` = `e539ccf59fa336ef4db86b334a14198b5656bf1a95b5d419b39ace78bedc3b6d`
(чистый патч; встроенная подпись вендора Microsoft недействительна → `HashMismatch`, тестовой подписи
`ZT9612 Test Patch` внутри нет); `files/usbwifi_ndis650_patched.cat` = `NotSigned` (свежий makecat).
`files/usbwifi_ndis650.inf` = `eca79bc7…`, `DriverVer = 12/17/2026,22.52.6.816`,
`CatalogFile = usbwifi_ndis650_patched.cat`.

---

## 9. `tools\\build_attestation.py` + `expand -D` — `out\\wave-e\\build_attestation.log`, `out\\wave-e\\cab_listing.log`

Команда: `python tools\\build_attestation.py` (exit 0; лог `out\\wave-e\\build_attestation.log`; прогресс-строки
makecab `NN.NN% …` и `flushing current folder` отфильтрованы):

```
@@build_att@@
```

`expand -D` отдельно (`out\\wave-e\\cab_listing.log`) и разбор CFFILE-имён из самого CAB:

```
@@cab_listing@@
```

Лог `build_attestation.log` выше — отдельный прогон `python tools\\build_attestation.py` (до финального
`--attestation`); в нём CAB получил 493 777 Б и sha256 `59a60615…` — `.cat` пересобирается makecat с
меткой времени, поэтому CAB и его размер меняются на несколько байт между прогонами. Финальный CAB
(после `build_release.py --version 1.0.0 --attestation`, §7.2) — 493 775 Б, sha256
`cbae3d8829c30d4c60b7163e8905f060ed514462eb76f0396d32245ea62f627a`; именно он проверен в `cab_listing.log` ниже.

Итог: CAB `dist-release\\ZT9612-WPA2E-attestation.cab` (493 775 Б, sha256 `cbae3d8829c30d4c60b7163e8905f060ed514462eb76f0396d32245ea62f627a`)
содержит 3 файла **только** в подпапке `ZT9612WPA2E\\` (`CFFILE: ZT9612WPA2E\\usbwifi_ndis650.inf|.sys|usbwifi_ndis650_patched.cat`),
в корне файлов нет; распаковка `expand -F:*` даёт те же sha256, что и `dist-ms\\ZT9612-WPA2E\\`.
`dist-ms\\ZT9612-WPA2E\\` = `.inf` (`eca79bc7…`), `.sys` (`e539ccf5…`), `usbwifi_ndis650_patched.cat` (makecat, `NotSigned`).
`expand -D` печатает только базовые имена (формат утилиты), поэтому пути проверяются ещё и разбором
CFFILE-имён и распаковкой в подпапку — оба показывают `ZT9612WPA2E\\`.
`dist-release\\ATTESTATION-README.txt` (8 163 Б) — памятка по сабмиту, PDB-риск, шаблон команды signtool, ссылки.

---

## 10. `tools\\sign_cab_ev.ps1 -WhatIf` — exit 0, явное сообщение «сертификат не найден»

Сертификата кода подписи с закрытым ключом на хосте нет (EV-токен не подключён), поэтому проверяется
ветка «сертификат не найден»: она должна напечатать сообщение и выйти с кодом 0 в `-WhatIf`.

### 10.1 Windows PowerShell 5.1 — `& tools\\sign_cab_ev.ps1 -WhatIf -CertSubject 'Example Company LLC'` (`out\\wave-e\\sign_cab_ev_whatif_ps51.log`)

```
@@sign_whatif_51@@
```

### 10.2 PowerShell 7.5.0 — то же (`out\\wave-e\\sign_cab_ev_whatif_ps7.log`)

```
@@sign_whatif_7@@
```

Оба: exit 0, напечатана ожидаемая команда `signtool sign /s MY /n "Example Company LLC" /fd sha256 /tr
http://timestamp.digicert.com /td sha256 /v <cab>`, подпись не выполнялась, файл не изменён.
Отсутствие сертификата в `-WhatIf` — не ошибка (код 0); без `-WhatIf` — код 4; без `-CertSubject`/`-CertThumbprint`
или без CAB — код 2 — эти ветки проверены вживую, см. §10.3.

### 10.3 Отрицательные ветки `sign_cab_ev.ps1` (PS 5.1; реальные хвосты логов)

- без `-CertSubject`/`-CertThumbprint` (`sign_cab_ev_no_params.log`, exit 2):

```
@@sign_no_params@@
```

- несуществующий `-Cab` (`sign_cab_ev_missing_cab.log`, exit 2):

```
@@sign_missing_cab@@
```

- без `-WhatIf` и без сертификата на хосте (`sign_cab_ev_real_no_cert.log`, exit 4; подпись не выполнялась):

```
@@sign_real_no_cert@@
```

### 10.4 `-Rollback` в установщике — явный отказ, exit 2 (`install_rollback_param.log`)

```
@@rollback_param@@
```

---

## 11. Подписи вендора: цепочка и статус (факты для `docs\\02-podpis-MS-attestation.md`)

Команда: `Get-AuthenticodeSignature` + `X509Chain.Build` для `cabs\\cab1\\usbwifi_ndis650.cat` и `.sys`
(`out\\wave-e\\vendor_signatures.log`):

```
@@vendor_sig@@
```

Плюс: пропатченный `usbwifi_ndis650.sys` (sha256 `e539ccf5…`) — `Get-AuthenticodeSignature` = `HashMismatch`,
подписант всё ещё показан как `CN=Microsoft Windows Hardware Compatibility Publisher` (то есть вендорский
`.sys` из `cab1` действительно несёт встроенную подпись Microsoft; наш патч её сломал — это и есть
доказательство «взять подпись вендора нельзя»); вендорский PE digest
`0d4fd355670f7be87a8227b5162bca012b43e8078acb1322043f7b3ef23ebf8c` найден как member-хеш
вендорского каталога (`tools\\build_dist.py`), наш PE digest `9db92f7bbd9d79d6dd4e3066731a3ae06bcede4468619e7ee24b1fdcca15c2dc`.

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
2. **Тестовый режим: фазы 1/2 и 2/2** (`New-SelfSignedCertificate`, импорт в `LocalMachine\\Root`/`TrustedPublisher`,
   `signtool sign`, `bcdedit /set testsigning on`, код 10 → перезагрузка → `pnputil … /install` →
   проверка версии) — требует администратора; по контракту не выполнялось (аналогичный код уже
   прогонялся владельцем в `tools\\sign_install.ps1`, см. `out\\wave-c\\VERIFY.md` и
   `out\\wave-c\\sign_install.log`). Логика перенесена из `tools\\sign_install.ps1` (двухфазность,
   идемпотентность: подписанные копии в `%ProgramData%\\ZT9612-WPA2E\\work\\` переиспользуются по
   отпечатку сертификата; повторная подпись не выполняется).
3. **Реальное удаление** (`pnputil /delete-driver … /uninstall /force`, `bcdedit /set testsigning …`,
   удаление сертификата) — не выполнялось; проверен только план `-WhatIf` (§6) и коды для неадмина (§5.2).
4. **Аттестационный сабмит Microsoft** — невозможен без EV-сертификата; см. `docs\\02-podpis-MS-attestation.md`
   и `out\\vendor-request/` (письмо вендору — параллельная волна).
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
   `files\\usbwifi_ndis650.cat`, если его кто-то переименует: тогда в доверенном режиме он делает
   staging-копию с правильным именем). `build_attestation.py` и `dist-ms` используют то же имя.
2. **«sys без встроенной подписи» — уточнение факта.** Вендорский `cabs\\cab1\\usbwifi_ndis650.sys`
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
   `echo` ненадёжен. Русские инструкции — в `installer\\README-RU.txt` и в сообщениях `.ps1`.
   Самоповышения прав нет (проверено §5.3).
5. **`install.cmd` передаёт `%*`** в установщик, поэтому работают `install.cmd -AllowTestSigning`
   (и `install.cmd -WhatIf` из обычной консоли); для `-WhatIf` из-под неадмина нужен запуск
   `.ps1 -WhatIf` напрямую (как в §4), т.к. `install.cmd` сначала проверяет `net session`.
6. **`-Rollback` в установщике** не реализован (контракт: «-Rollback optional (or separate script)»);
   при `-Rollback` скрипт печатает пояснение и выходит с кодом 2, откат — `Uninstall-ZT9612-WPA2E.ps1`.
7. **`docs\\02` переработан по указанию оркестратора (вне рамок исходного текста контракта):** главный
   раздел — «Почему нельзя переиспользовать сертификаты вендора» (каталог Microsoft WHCP, только
   открытые ключи, хеши файлов, закрытого ключа нет); зафиксировано, что attestation без EV-сертификата
   недоступен; альтернативы: (a) официальный свежий WHQL-драйвер вендора — **проверено, не решает**
   (v590: 22.52.11.979 и ndis620 22.56.53.541 содержат тот же баг, данные оркестратора 2026-12-17),
   (b) письмо вендору `ztop2022@ztopmicro.com` с точным багом/фиксом, (c) сторонний держатель
   EV/Partner Center аккаунта делает attestation-сабмит нашего CAB, (d) тестовый режим — крайний
   вариант; отмечено, что Azure Artifact Signing (ex-Trusted Signing) не подходит (только user-mode,
   не подписывает kernel-драйверы, не даёт EV). Установщик при этом не менялся.
8. **Лишние (не перечисленные в контракте) файлы в `out\\wave-e\\`**: логи `*.log`, снимки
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
@@art_lines@@

Генерация этого файла: `python out\\wave-e\\make_verify.py` (читает логи из `out\\wave-e\\*.log` и
пересчитывает суммы артефактов; ничего не выдумывает).
""")
    repl = {
        "host_before_sha": host_before_sha,
        "host_before_certs": host_before_certs,
        "host_after": host_after,
        "ps_parser": ps_parser,
        "whatif": whatif,
        "whatif_allow": whatif_allow,
        "whatif_ps7_head": "\n".join(whatif_ps7.splitlines()[:25]),
        "whatif_repo": whatif_repo,
        "nonadmin": nonadmin,
        "uninst_nonadmin": uninst_nonadmin,
        "cmd_install": cmd_install,
        "cmd_uninstall": cmd_uninstall,
        "uninst_whatif": uninst_whatif,
        "build_release": build_release,
        "build_release_att": build_release_att,
        "zip_verify": zip_verify,
        "build_att": build_att,
        "cab_listing": cab_listing,
        "sign_whatif_51": sign_whatif_51,
        "sign_whatif_7": sign_whatif_7,
        "vendor_sig": vendor_sig,
        "sign_no_params": sign_no_params,
        "sign_missing_cab": sign_missing_cab,
        "sign_real_no_cert": sign_real_no_cert,
        "rollback_param": rollback_param,
        "art_lines": art_lines,
    }
    for k, v in repl.items():
        md = md.replace("@@" + k + "@@", str(v))

    out_path = os.path.join(HERE, "VERIFY.md")
    with open(out_path, "w", encoding="utf-8", newline="\r\n") as f:
        f.write(md)
    print("written: %s (%d bytes)" % (out_path, os.path.getsize(out_path)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
