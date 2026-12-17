# ZT9612: включение WPA2-Enterprise в USB Wi-Fi 6 адаптер (Windows)

Репозиторий одной работы: от разбора закрытого вендорского установщика до пропатченного, подписанного и работающего драйвера `usbwifi_ndis650.sys` для адаптера ZTOP ZT9612 (`USB\VID_350B&PID_9612`).

**Результат.** Адаптер подключается к сети университета `IKBFU-WiFi` (WPA2-Enterprise, PEAP+MSCHAPv2, CCMP), обычные сети (Open, WPA2-Personal) работают как раньше. Патч — две правки в драйвере (переход в code cave в int3-паддинге и 42 байта кода): включён внутренний тип авторизации `NETWORK_EAP` в CCMP-ветке connect и запись AKM 802.1X (`00-0F-AC:01`). Пропатченный бинарь: sha256 `e539ccf59fa336ef4db86b334a14198b5656bf1a95b5d419b39ace78bedc3b6d`.

## Релиз 1.0.0 — ТЕСТОВАЯ ПОДПИСЬ

> **Внимание: в релизе 1.0.0 драйвер не имеет действующей подписи Microsoft.** Установка возможна только в тестовом режиме подписи Windows: установщик требует явный флаг `-AllowTestSigning`, создаёт самоподписанный сертификат, включает `bcdedit /set testsigning on` (Secure Boot должен быть выключен), требуется перезагрузка; в углу появляется водяной знак «Тестовый режим», ядро перестаёт проверять подписи драйверов. После отката (`uninstall.cmd`) всё возвращается.
>
> Почему так: родной каталог вендора подписан Microsoft (Windows Hardware Compatibility Publisher) и привязан к хешам исходных файлов — после патча он недействителен; attestation-подпись Microsoft требует EV-сертификата (его нет); Azure Trusted Signing kernel-драйверы не подписывает. Подробно, с альтернативами: [`docs/02-podpis-MS-attestation.md`](docs/02-podpis-MS-attestation.md). Официальный свежий WHQL-драйвер вендора (пакет v590, `usbwifi_ndis650.sys` 22.52.11.979) баг не чинит — гейт на месте (RVA `0x75ee2`), проверено байтами. Вендору отправлено техническое обращение с просьбой выпустить подписанный фикс: [`docs/03-obraschenie-v-vendor.md`](docs/03-obraschenie-v-vendor.md).
>
> Релиз: GitHub Release `v1.0.0` → `ZT9612-WPA2E-1.0.0.zip` (522 736 Б, sha256 `f3246bab26742d9933914c1a3fed70aae338ada7587ea6416717f3e698e44029`); пересборка из исходников: `python tools\build_release.py --version 1.0.0`. Установка: распаковать архив → ПКМ по `install.cmd` → «Запуск от имени администратора» → `install.cmd -AllowTestSigning` (или `Install-ZT9612-WPA2E.ps1 -AllowTestSigning` из PowerShell от администратора); после перезагрузки — повторить для фазы 2/2. Когда в `files\` окажутся файлы с валидным Microsoft-подписанным каталогом (после attestation), установщик сам перейдёт в доверенный режим: без `bcdedit`, без сертификатов, без тестовой перезагрузки.

## Куда смотреть

| Что | Где |
|---|---|
| **Читать с нуля** (как устроен WDI-драйвер, как искали, что нашли, как подписали и поставили) | [`docs/01-inzhenernaya-istoriya.md`](docs/01-inzhenernaya-istoriya.md) |
| Подпись: почему тестовая и что нужно для настоящей (attestation, EV, альтернативы) | [`docs/02-podpis-MS-attestation.md`](docs/02-podpis-MS-attestation.md) |
| Обращение в вендор ZTOP (EN + 中文) с описанием бага и фикса | [`docs/03-obraschenie-v-vendor.md`](docs/03-obraschenie-v-vendor.md) |
| Скилл по реверс-инжинирингу драйверов и прошивок (тот же, что в Hermes) | [`skill/binary-driver-reverse-engineering/SKILL.md`](skill/binary-driver-reverse-engineering/SKILL.md) |
| **Установщик для пользователей** (Trusted/Test-режимы, откат) | [`installer/README-RU.txt`](installer/README-RU.txt), [`installer/Install-ZT9612-WPA2E.ps1`](installer/Install-ZT9612-WPA2E.ps1), [`installer/Uninstall-ZT9612-WPA2E.ps1`](installer/Uninstall-ZT9612-WPA2E.ps1) |
| Релизная сборка (zip для пользователей, CAB для attestation, RELEASE-NOTES) | [`dist-release/`](dist-release/), [`out/wave-e/VERIFY.md`](out/wave-e/VERIFY.md) |
| Пакет для установки (наша сборка 22.52.6.816) и инструкция владельцу | [`dist/README-RU.md`](dist/README-RU.md), [`dist/PATCH-NOTES.md`](dist/PATCH-NOTES.md) |
| Детерминированный патч + самопроверка | [`tools/apply_patch.py`](tools/apply_patch.py) (`--self-test`) |
| Установка/откат (запускает владелец от админа) | [`tools/sign_install.ps1`](tools/sign_install.ps1), [`dist/uninstall_patched.ps1`](dist/uninstall_patched.ps1) |
| Отчёт статического разбора (RVA, таблицы, гейты, патч-план) | [`out/wave-a/REPORT.md`](out/wave-a/REPORT.md), [`out/wave-a/patch_plan.md`](out/wave-a/patch_plan.md) |
| Живые факты до патча (`netsh`, журнал событий, базовые тесты) | [`out/wave-b/DYNAMIC-FACTS.md`](out/wave-b/DYNAMIC-FACTS.md) |
| Проверки сборки (self-test, sha256, makecat/signtool, дизасм) | [`out/wave-c/VERIFY.md`](out/wave-c/VERIFY.md) |
| Карта проекта (рамка, контракты волн, хеши входов) | [`FRAME.md`](FRAME.md), [`WAVE-A-CONTRACT.md`](WAVE-A-CONTRACT.md), [`WAVE-C-CONTRACT.md`](WAVE-C-CONTRACT.md), [`SHA256_IN.txt`](SHA256_IN.txt) |

## Что было и что нашли (коротко)

1. `auto_load.exe` — установщик ZTOPMICRO с пятью CAB. Внутри: драйвер `usbwifi_ndis650.sys` x64 (NDIS 6.50, WDI-минпорт, порт Linux mac80211/cfg80211 + интерфейс к прошивке RivieraWaves/rwnx), x86-версия, старые NDIS 6.20 Native 802.11 драйверы (`usbwifi_ndis620.sys`), прошивка `zt9612_fw.bin` (RISC-V rv32 контейнер `ZT`, XOR-маска `A9 9A 9C BE`) и пользовательский сервис.
2. Динамика: `netsh wlan show drivers` показывает у ZTOP **WPA2-Enterprise CCMP**, WPA-Enterprise, WPA3-Personal CCMP, 6 «Vendor defined»; **нет** WPA3-Enterprise 192-bit, OWE, GCMP-256, CCMP-256, BIP-GMAC-256. Open и WPA2-Personal подключаются. `IKBFU-WiFi` даёт в журнале AutoConfig `8000→11000→8002` «Драйвер отключен при согласовании параметров сети» через ~4 с, без событий начала подключения и 802.1X.
3. Статика: capability-списки (22/22/3 пары в `.data` по `0xfa690`/`0xfa740`/`0xfa7f0`) совпадают с `netsh`; отказ — в функции `IHV_Infra_Set_Connect` (`0x75968`): `0x75b92 test eax,0xfffffff3; jne 0x75cdb` пропускает в CCMP-ветке только внутренние auth `{0,4,8,12}`, а WDI RSNA (`6`) через маппинг `0x77044` даёт `3` (NETWORK_EAP) → reject. Плюс AKM `0xfac01` (802.1X) в crypto-setup не пишется вообще.
4. Патч: `0x74f97` `0f853e010000` → `0f85e9240300` (в кейв `0xa8086`) + 42 байта в int3-паддинге `0xa7486`: `cmp eax,3; jne reject; MFP-поле; [rbp-0x1c]=0xfac01; [rbp-0x20]=1; jmp 0x75bb2`. Все прочие auth по-прежнему отвергаются; рабочие пути (Open/PSK/SAE) не тронуты.
5. Пакет: INF с `DriverVer=12/17/2026,22.52.6.816` и новым `.cat` (makecat, CTL v2/SHA-256, Inf `SPC_CAB_DATA` + Sys `SPC_PE_IMAGE_DATA`); тестовая подпись самоподписанным CodeSigning-сертификатом, `bcdedit /set testsigning on` (Secure Boot у владельца выключен), `pnputil /add-driver … /install`; скрипт двухфазный (код 10 → перезагрузка → код 0), откат `uninstall_patched.ps1`.

## Что НЕ сделано и что не проверено

- **WPA3-Enterprise / 192-bit** — в бинаре отсутствует целиком (нет capability-пар с auth 8/10/11 и шифров GCMP-256/CCMP-256/BIP-GMAC-256, нет веток RSN IE с AKM 00-0F-AC:5/8/9, `0x77168` молча пропускает эти шифры). Это отдельная работа, требующая нового крипто-кода.
- **WPA3-Personal (SAE)** — capability и обработчик `0x90e80` есть, но H2E (тип запроса 4) отвергается, группы только 19/20/21; живой SAE-connect не проверялся.
- **WPA2-Enterprise с TKIP** — патч не покрывает (ветка `0x75c7a` по-прежнему деградирует в PSK).
- **Живое подключение после патча** подтверждено владельцем; отдельный лог событий успешного 802.1X на пропатченном драйвере в этой сессии не снимался.
- **Android OTG** — требует Linux-драйвера для Android (пользовательский `wpa_supplicant` не работает с WDI), публично есть `Spkicn/zt9612-linux` (350b:9612, Linux 6.12+, без SAE/AKM/MFP/GCMP); задача упирается в GKI/подпись модулей/vbmeta/прошивку и отказоустойчивость на конкретном устройстве — отдельный проект, не результат Windows-патча.

## Воспроизведение

```powershell
# 1. Проверить исходник и получить пропатченный бинарь
python tools\apply_patch.py --self-test
python tools\apply_patch.py --in cabs\cab1\usbwifi_ndis650.sys --out dist\usbwifi_ndis650.sys
#    -> sha256 должен быть e539ccf59fa336ef4db86b334a14198b5656bf1a95b5d419b39ace78bedc3b6d

# 2. Пересобрать пакет (патч sys, правка INF, новый .cat через makecat)
python tools\build_dist.py

# 3. Установка (PowerShell от имени администратора, из корня репозитория)
powershell -ExecutionPolicy Bypass -File tools\sign_install.ps1   # этап 1/2: код 10, перезагрузка
powershell -ExecutionPolicy Bypass -File tools\sign_install.ps1   # этап 2/2: код 0

# 4. Откат
powershell -ExecutionPolicy Bypass -File dist\uninstall_patched.ps1   # и перезагрузка
```

Требуется Windows 11 x64, `makecat.exe`/`signtool.exe` из Windows Kits 10 (`C:\Program Files (x86)\Windows Kits\10\bin\<ver>\x64\`), Secure Boot выключен (иначе тестовая подпись невозможна), права администратора для установки.

## Структура репозитория

```
docs/                       01 — инженерная история; 02 — подпись MS и альтернативы; 03 — обращение в вендор
skill/binary-driver-reverse-engineering/   скилл реверс-инжиниринга (SKILL.md + references/)
installer/                  Install/Uninstall-ZT9612-WPA2E.ps1, install.cmd/uninstall.cmd, README-RU.txt
dist-release/               ZT9612-WPA2E-1.0.0.zip (+.sha256), RELEASE-NOTES.md, attestation.cab, ATTESTATION-README.txt
dist/                       пакет драйвера: .sys, .inf, .cat, README-RU, PATCH-NOTES, uninstall_patched.ps1
tools/                      apply_patch.py, build_dist.py, sign_install.ps1, .cdf, orch_accept_a.py
cabs/                       распакованные CAB из auto_load.exe (входные вендорские файлы, только чтение)
out/wave-a/                 статический разбор: REPORT.md, S1..S5, cap_table.json, oid_map.json, patch_plan.md, evidence
out/wave-b/                 динамика: DYNAMIC-FACTS.md, сети/события/профили, логи
out/wave-c/                 проверки сборки: VERIFY.md, логи makecat/signtool/дизасм, sign_test
FRAME.md, WAVE-*-CONTRACT.md, SHA256_IN.txt   постановка и контракты волн
```

## Происхождение и правовой момент

Вендорские бинари в `cabs/` (установщик ZTOPMICRO, драйверы, прошивка) принадлежат их правообладателям; в репозитории они лежат как исходный материал для исследования и воспроизведения анализа. Патч и скрипты сборки в `tools/`/`dist/`/`out/` — результат этой работы. Тестовая подпись драйвера действует только в тестовом режиме Windows на конкретной машине владельца; распространять пропатченный драйвер как вендорский продукт нельзя.

## Окружение, в котором получены числа

Windows 11 x64, git-bash (MSYS), Python 3.14 + `.venv` (capstone 5.0.9, pefile 2024.8.26), LLVM (`llvm-objdump`, `llvm-readobj`), PowerShell 7.5, Windows Kits 10 (`makecat`, `signtool` 10.0.26100.0), `expand` для CAB. Все URL рисёрча — в `skill/binary-driver-reverse-engineering/references/sources.md`.
