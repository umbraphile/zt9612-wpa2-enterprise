# Патч ZT9612: WPA2-Enterprise (802.1X) для `usbwifi_ndis650.sys` (Windows 11 x64)

Пакет в `C:\Users\osakadrift\wifi6-re\dist\` — пропатченный драйвер ZT9612 (сборка 22.52.6.815 → 22.52.6.816) с тестовой подписью.
Установку выполняет сам владелец, от имени администратора, скриптом `tools\sign_install.ps1`.

## Что пропатчено

Патч меняет два места в `usbwifi_ndis650.sys` (x64, NDIS 6.50) — подробности с байтами и дизассемблером в `PATCH-NOTES.md`:
в функции `IHV_Infra_Set_Connect` (RVA `0x75968`) ветка unicast-Cipher=CCMP содержала фильтр
`0x75b92 test eax,0xfffffff3; 0x75b97 jne 0x75cdb`, который отбрасывал внутренний тип авторизации
`3` (`NETWORK_EAP`), получаемый из WDI `WDI_AUTH_ALGO_RSNA = 6` (маппинг `0x77044`). Из-за этого
connect уходил в reject-ветку `0x75cdb` с пустой крипто-частью, и 802.1X не запускался.
**T1** перенаправляет этот `jne` в кейв (`0xa8086`), **T2** — 42 байта кода в int3-паддинге: для `auth == 3`
выставляются MFP-поле `[rbp-0x44]` (0 или 2, как в PSK-ветке), AKM `00-0F-AC:1` (`0xfac01`, 802.1X) и
`n_akm = 1`, после чего управление возвращается в CCMP-ветку (`0x75bb2`). Все остальные значения auth
(1,2,5,6,7,…) по-прежнему уходят в reject-ветку, `{0,4,8}` (Open/WPA2-PSK/WPA3-Personal) идут прежним путём.

## Что это добавляет и чего НЕ добавляет

- **Добавляет:** подключение к WPA2-Enterprise с парным шифром **CCMP** (802.1X/EAP — PEAP/MSCHAPv2,
  EAP-TLS и т.п.; EAPOL ведёт сама Windows). Типовой случай сети университета (WPA2-Enterprise, CCMP).
- **НЕ добавляет:**
  - WPA2-Enterprise с **TKIP** — не покрыт (ветка `0x75c7a` по-прежнему деградирует в PSK);
  - **WPA3-Enterprise** и **WPA3-Enterprise 192-bit** — в этот патч не входят (нужны новые capability-пары и крипто-ветки);
  - **WPA3-Personal (SAE)** — не изменялся, работает как раньше;
  - список `netsh wlan show drivers` (capabilities) **не изменится**: WPA2-Enterprise CCMP там уже был заявлен,
    меняется только поведение при connect.
- Обычные сети (WPA2-PSK, открытые) должны работать как раньше — это надо проверить после установки.

## Состав пакета

| Файл | Что это |
|---|---|
| `dist\usbwifi_ndis650.sys` | пропатченный драйвер, sha256 `e539ccf59fa336ef4db86b334a14198b5656bf1a95b5d419b39ace78bedc3b6d` (до подписи) |
| `dist\usbwifi_ndis650.inf` | INF из `cabs\cab1`: изменены только `DriverVer = 12/17/2026,22.52.6.816` и `CatalogFile = usbwifi_ndis650_patched.cat`; HWID, `Provider`, `[ZTOP.CopyFiles]`, KMDF 1.15, `PnpLockdown = 1` — без изменений |
| `dist\usbwifi_ndis650_patched.cat` | НОВЫЙ каталог (makecat, формат v2 / SHA-256, члены: INF + SYS). В dist лежит неподписанным — его подписывает скрипт |
| `dist\uninstall_patched.ps1` | обёртка отката: вызывает `tools\sign_install.ps1 -Rollback` |
| `tools\sign_install.ps1` | установка/откат (см. ниже) |
| `tools\apply_patch.py` | детерминированный патч + самопроверка (`--self-test`) |
| `tools\build_dist.py`, `tools\usbwifi_ndis650_patched.cdf` | пересборка dist (патч sys, правка INF, makecat) |
| `out\wave-c\` | журналы проверок воркера: `VERIFY.md`, `sign_install_dryrun.log`, `apply_patch_selftest.log`, `build_dist.log`, `disasm_*.txt`, `inf_diff.txt`, `sign_test\` |

## Требования

- Windows 11 x64 (хост `DESKTOP-2KT8AHN`), адаптер `USB\VID_350B&PID_9612` установлен с драйвером поставщика 22.52.6.815 (`oem150.inf`).
- **Secure Boot уже выключен** (`HKLM\SYSTEM\CurrentControlSet\Control\SecureBoot\State\UEFISecureBootEnabled = 0`); если станет `1` — скрипт остановится с кодом 3 (тестовый режим подписи при Secure Boot невозможен).
- Права администратора; `signtool.exe` из Windows Kits 10 (`C:\Program Files (x86)\Windows Kits\10\bin\10.0.26100.0\x64\`, скрипт ищет сам, включая 10.0.22621.0).
- PowerShell 7 или Windows PowerShell 5.1. Скрипт идемпотентен, все действия пишутся в `out\wave-c\sign_install.log`.
- Время: две загрузки (включение тестового режима подписи требует перезагрузки).

## Установка — по шагам

Все команды — из `C:\Users\osakadrift\wifi6-re`. **PowerShell открывать «от имени администратора».**

**Шаг 0 (необязательно, контроль целостности).**
```powershell
Get-FileHash -Algorithm SHA256 dist\usbwifi_ndis650.sys
# ожидается E539CCF59FA336EF4DB86B334A14198B5656BF1A95B5D419B39ACE78BEDC3B6D
```

**Шаг 1 — этап 1/2 (подготовка и включение тестового режима):**
```powershell
powershell -ExecutionPolicy Bypass -File tools\sign_install.ps1
```
Скрипт: проверит админа/Secure Boot/файлы; создаст (или переиспользует) самоподписанный сертификат кода подписи
`CN=ZT9612 Test Patch` (FriendlyName `ZT9612-Test-Patch`) в `Cert:\CurrentUser\My`; сохранит открытую часть в
`dist\ZT9612-Test-Patch.cer`; импортирует её в `Cert:\LocalMachine\Root` и `Cert:\LocalMachine\TrustedPublisher`;
подпишет `dist\usbwifi_ndis650.sys` и `dist\usbwifi_ndis650_patched.cat` (signtool, `/fd sha256`, без метки времени);
проверит подписи (`signtool verify /pa /v`); сохранит состояние «до» в `out\wave-c\prior_state.json`; выполнит
`bcdedit /set testsigning on`.
Так как тестовый режим ещё не активен в текущей загрузке, скрипт напечатает **«ТРЕБУЕТСЯ ПЕРЕЗАГРУЗКА»** и
завершится с **кодом 10** — это нормальный конец этапа 1.

**Шаг 2 — перезагрузка.** Перезагрузите ПК. В правом нижнем углу появится водяной знак «Тестовый режим».

**Шаг 3 — этап 2/2 (подпись уже сделана, идёт установка драйвера):**
```powershell
powershell -ExecutionPolicy Bypass -File tools\sign_install.ps1
```
Скрипт увидит, что testsigning активен; файлы уже подписаны нашим сертификатом (повторная подпись пропускается);
выполнит `pnputil /add-driver dist\usbwifi_ndis650.inf /install`; соберёт отчёты:
`pnputil /enum-drivers` → `out\wave-c\after_install_enum_drivers.txt`,
`Get-PnpDevice` по `USB\VID_350B&PID_9612*`, `netsh wlan show drivers` → `out\wave-c\after_install_show_drivers.txt`;
напечатает итог и выйдет с **кодом 0**.
(Повторные запуски безопасны: сертификат переиспользуется, уже подписанные файлы не подписываются заново,
`prior_state.json` не перезаписывается.)

**Шаг 4 — проверка.**
```powershell
netsh wlan show drivers
# ищем строку "Версия драйвера : 22.52.6.816" (было 22.52.6.815)
Get-PnpDevice -PresentOnly | Where-Object { $_.InstanceId -like 'USB\VID_350B&PID_9612*' } | Format-List Status,Class,FriendlyName,InstanceId,Problem
Get-PnpDeviceProperty -InstanceId 'USB\VID_350B&PID_9612\B40418000012' -KeyName 'DEVPKEY_Device_DriverVersion','DEVPKEY_Device_DriverInfPath','DEVPKEY_Device_DriverProvider'
# ожидается Version=22.52.6.816, InfPath=oemNNN.inf (новый, не oem150.inf), Provider=ZTOP Microelectronics Corporation
```
Если `netsh` всё ещё показывает 22.52.6.815 — переподключите адаптер (или перезагрузитесь) и проверьте снова;
смотрите `out\wave-c\sign_install.log`.
Подробные отчёты установки: `out\wave-c\after_install_show_drivers.txt`, `out\wave-c\after_install_enum_drivers.txt`.

**Шаг 5 — тест подключения.** Подключитесь к `IKBFU-WiFi` (WPA2-Enterprise, PEAP/MSCHAPv2, CCMP) — Windows должна
запросить логин/пароль и пройти 802.1X. Затем проверьте регресс: обычная WPA2-PSK сеть и открытая сеть подключаются как раньше.
Если подключение к Enterprise не идёт — снимите `netsh wlan show interfaces`, `netsh wlan show wlanreport` или ETW-лог
`Microsoft-Windows-WLAN-AutoConfig` и вернитесь к разбору (это Wave D; в логе драйвера должна исчезнуть строка
`===> Unknown UnicastAlgorithm = %d`).

## Откат

```powershell
# PowerShell от имени администратора, из C:\Users\osakadrift\wifi6-re
powershell -ExecutionPolicy Bypass -File dist\uninstall_patched.ps1
# или напрямую:
powershell -ExecutionPolicy Bypass -File tools\sign_install.ps1 -Rollback
```
Что делает откат (только наш пакет, пакет поставщика не трогает):
1. Находит в `pnputil /enum-drivers` пакеты с исходным именем `usbwifi_ndis650.inf` **и версией 22.52.6.816** и удаляет их:
   `pnputil /delete-driver oemNNN.inf /uninstall /force`. Пакет поставщика (`oem150.inf`, 22.52.6.815) не удаляется —
   Windows вернётся к нему. Скрипт никогда не вызывает `/delete-driver` для чужого имени/версии.
2. Возвращает `testsigning`: `bcdedit /set testsigning off` (или `on`, если в `prior_state.json` до установки было `on`).
3. Удаляет тестовый сертификат `CN=ZT9612 Test Patch` по отпечатку из `Cert:\LocalMachine\Root`,
   `Cert:\LocalMachine\TrustedPublisher`, `Cert:\CurrentUser\My`.
4. Печатает итог, код 0 (код 6 — если какой-то шаг не выполнился, см. строки ERROR в журнале).
После отката **перезагрузите ПК** — тестовый режим подписи и водяной знак исчезнут. `dist\ZT9612-Test-Patch.cer`
остаётся файлом в dist (на систему не влияет).

## Как выйти из тестового режима

- Штатно: откат (выше) + перезагрузка (он сам ставит `bcdedit /set testsigning off`).
- Вручную: `bcdedit /set testsigning off` от админа, затем перезагрузка; сертификат при желании удалить:
  `certutil -delstore Root <отпечаток>`, `certutil -delstore TrustedPublisher <отпечаток>`,
  `certutil -delstore -user My <отпечаток>`.
- Проверка: `bcdedit /enum {current}` — строки `testsigning` быть не должно; водяного знака нет.

## Если pnputil не ставит пакет (PnpLockdown)

В INF сохранён `PnpLockdown = 1` (как у поставщика). Если `pnputil /add-driver ... /install` вернёт ошибку,
связанную с `PnpLockdown` (текст ошибки — в `out\wave-c\sign_install.log`), нужно убрать эту директиву и пересобрать
каталог (в `VERIFY.md` это описано как возможная правка; воркер её не применял):
```powershell
# из C:\Users\osakadrift\wifi6-re
(Get-Content dist\usbwifi_ndis650.inf) | Where-Object { $_ -notmatch '^PnpLockdown\s*=' } | Set-Content dist\usbwifi_ndis650.inf -Encoding ASCII
& "C:\Program Files (x86)\Windows Kits\10\bin\10.0.26100.0\x64\makecat.exe" -v tools\usbwifi_ndis650_patched.cdf
powershell -ExecutionPolicy Bypass -File tools\sign_install.ps1
```
(После правки INF каталог нужно пересоздать и переподписать — скрипт подпишет новый неподписанный каталог сам.)

## Риски и ограничения

- **Тестовый режим подписи** (водяной знак «Тестовый режим») снижает защиту ядра: в этом режиме может загрузиться
  любой драйвер, подписанный тестовым сертификатом, который добавлен в доверенные. Включайте только на время эксперимента
  и выключайте после (откат). Пока тестовый режим выключен, наш драйвер загружаться не будет.
- **Windows Update / центр обновлений** может установить более новую версию драйвера поставщика — тогда патч перестанет
  действовать (у нас 22.52.6.816 и свой каталог). В этом случае установка повторно не подхватит наш пакет, пока его
  `DriverVer` не станет новее; исходники для пересборки: `tools\build_dist.py`.
- **Пакет поставщика остаётся в DriverStore** (`oem150.inf`, 22.52.6.815) — откат возвращает именно его; файлы в
  `C:\Windows\System32\drivers` и `cabs\cab1` скрипт не трогает, `cabs\` — только чтение.
- Подпись тестового сертификата не имеет метки времени (офлайн) и действует 2 года; после истечения — пересоздать (скрипт).
- Драйвер тест-подписан, а не WHQL: при включённом Secure Boot или с включённой проверкой целостности памяти (HVCI)
  он не загрузится — тестовый режим это обходит.
- **Не проверено воркером:** реальное подключение к IKBFU-WiFi и регресс WPA2-PSK с пропатченным драйвером,
  а также сам привилегированный запуск `sign_install.ps1` (воркер не имеет прав администратора: проверены синтаксис,
  `-WhatIf`, подпись/проверка подписи на копиях в `out\wave-c\sign_test\`). Это Wave D.
- Что именно проверить владельцу и чего ждать — см. `out\wave-c\VERIFY.md`, раздел «Что может проверить только
  привилегированный запуск владельца».
