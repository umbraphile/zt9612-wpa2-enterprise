# Патч, подпись, установка, откат (Windows, тестовый режим)

## Выбор точки патча

- Сначала найди минимальное вмешательство: ветка/флаг (test/jne/cmp), а не «переписать функцию». У нас: 6 байт `jne` + 42 байта в int3-паддинге.
- Code cave: int3-паддинг (`0xCC`) после безусловного `jmp`-функции (stub) или в конце `.text`; проверить, что все байты кейва — `0xCC`, и что после него начинается следующая функция (из `.pdata`).
- Новый переход: `rel32 = target − (next_insn_rva)`; проверить дизассемблером. Сохранить в кейве регистры/флаги, которые использует продолжение (у нас `eax` — заново загружается в `0x75b8f`? нет — используем только то, что допустимо: `cmp eax,3` сразу после `test/jne`, `al` перезаписывается по найденной инструкции ниже; `ecx` — MFP-поле в `[rbp-0x44]`).
- В схеме структуры: описать каждое поле, которое пишется (смещение от базы, как в стеке `[rbp-…]`, откуда взято). Сверять с ранним кодом той же функции для аналогичных веток (PSK), но помечать как «по аналогии», пока не подтверждено живым тестом.
- Обеспечить, чтобы новые значения не ломали прочие: все прочие auth — в reject; рабочие пути (Open/WPA2-PSK/SAE) — не тронуты. Оракул — self-test.
- Порядок проверки: сырые байты на обоих местах → дизасм до → применить на копии → дизасм после → sha256 эталон → записать в отчёт (orig_hex, new_hex, file_offset, RVA, len, что делает, риски, зависимости).

## INF / CAT / подпись

- `DriverVer` поднять (дата больше + версия); `CatalogFile` — в новый `.cat`. HWID/Provider/`PnpLockdown` не менять без причины (если PnpLockdown мешает установке тест-пакета — удалить строку, пересоздать cat, переподписать; это документировать).
- **makecat**: CDF-файл (`.cdf`) с секцией `[CatalogHeader]` (`Name=`, `ResultDir=`, `CatalogVersion=2`, `HashAlgorithms=SHA256`, `PublicVersion=0.1`, `EncodingType=0x00010001`, `CATATTR1=0x10010001:OSAttr:2:10.0`) и секцией `[CatalogFiles]`: строки `<HASH>имя.inf=путь` и `<HASH>имя.infATTR1=0x11010001:File:имя.inf` (то же для `.sys`) — префикс `<HASH>` и `ATTR1 File=` обязательны для членов v2. Готовый CDF — `tools\usbwifi_ndis650_patched.cdf`; запуск `makecat -v <cdf>` из корня репо → `.cat` (CTL 1.3.6.1.4.1.311.12.1.3, v2/SHA-256, ~700 Б, члены Inf `SPC_CAB_DATA` + Sys `SPC_PE_IMAGE_DATA`). Проверка: в каталоге имена и хеши; PE-хеш в каталоге = Authenticode digest `.sys` (`signtool` выводит его) — у оригинального vendor-файла это совпало.
- Без `inf2cat`: makecat и signtool лежат в `C:\Program Files (x86)\Windows Kits\10\bin\<ver>\x64\` (у нас работали 10.0.26100.0; есть и 10.0.22621.0); искать среди всем версиям каталога, а PATH-зависимости нет.
- `inf2cat` без WDK нет; `makecat` и `signtool` лежат в `C:\Program Files (x86)\Windows Kits\10\bin\<ver>\x64\` (10.0.26100.0/10.0.22621.0 — проверять).
- **Тестовый сертификат**: `New-SelfSignedCertificate -Type CodeSigningCert -Subject "CN=<имя> Test Patch" -FriendlyName "…" -KeyUsage DigitalSignature -CertStoreLocation 'Cert:\CurrentUser\My' -NotAfter (Get-Date).AddYears(2)`; `.cer` в `Cert:\LocalMachine\Root` и `Cert:\LocalMachine\TrustedPublisher`; PFX во временный файл, удалить после подписи.
- **Подпись**: `signtool sign /fd sha256 /f pfx /p pw /d "…" file` (без метки времени — офлайн работает), затем `signtool verify /pa /v`. Без установленного доверия `verify /pa` даёт `CERT_E_UNTRUSTEDROOT`, но `SignedCms.CheckSignature(verifySignatureOnly=true)` и PE-хеш подтверждают криптографию. После импорта корня владельцем `/pa` проходит.
- **Тестовый режим**: проверить `HKLM\SYSTEM\CurrentControlSet\Control\SecureBoot\State\UEFISecureBootEnabled` = 0 (фактическое имя значения; при 1 — тестовая подпись не работает, скрипт должен остановиться с кодом 3). `bcdedit /set testsigning on` — действует после перезагрузки. Активность сейчас читается из `CodeIntegrityOptions` (`HKLM\…\Control\CI\Config`: `0x2001` → не активен) или `bcdedit /enum {current}` (строка `testsigning`/`hypervisor`).
- **Двухфазный скрипт**: (1) проверки/подпись/сохранение состояния «до» в `prior_state.json`/`bcdedit testsigning on`; если режим не активен в текущей загрузке — выход с кодом 10 «требуется перезагрузка»; (2) после перезагрузки — если файлы уже подписаны, не подписывать заново; `pnputil /add-driver <dist>\<inf> /install`; отчёты (`pnputil /enum-drivers`, `Get-PnpDevice`, `netsh wlan show drivers`) → `after_install_*.txt`; выход 0.
- **Установка/удаление**: `pnputil /add-driver <inf> /install`; `pnputil /delete-driver <oemNNN.inf> /uninstall /force`. В откате находить пакет только по паре «исходное имя INF + наша версия» из `pnputil /enum-drivers` (парсер с regex `^oem\d+\.inf$`), никогда не удалять чужие пакеты. После отката — вернуть testsigning по `prior_state.json` и перезагрузка. Удалить сертификат по отпечатку из Root/TrustedPublisher/CurrentUser\My.
- **Проверка без админа**: PowerShell parser (`[System.Management.Automation.Language.Parser]::ParseFile`) в PS 7 и 5; `-WhatIf` должен работать без админа (exit 0, план) и не трогать систему; без админа — exit 2.
- **Запрет** на установку драйвера агентом без прав; всё привилегированное — владелец запускает сам.

## Риски и слова для README владельца

- Водяной знак «Тестовый режим» и сниженная защита ядра (любой драйвер с тестовым сертификатом, чей корень в доверенных). Включать на время, выключать откатом.
- Windows Update может подсунуть вендорский драйвер новее — патч перестанет действовать; версии: наш пакет 22.52.6.816, родной 22.52.6.815 (`oem150.inf` остаётся в DriverStore).
- Secure Boot/HVCI: при включённом Secure Boot тестовая подпись не работает; HVCI тоже может блокировать.
- Подпись без метки времени, срок 2 года; при истечении — пересоздать сертификат и переподписать.
- Родные пакеты `cab1`… не править; оригинал в `cabs\` только для чтения.
- В README отдельно: «что патч НЕ делает» (TKIP-Enterprise, WPA3-Enterprise/192-bit, SAE не изменён; capabilities не меняются).
