# S4 — Статический разбор `Ztopusbswsrvc.exe` и `rwnx_settings.ini`

Дата разбора: 2026-12-17. Метод: **только статический анализ** (pefile 2024.8.26, capstone 5.0.7, llvm-readobj 21).
Ни один бинарник не запускался. Входные файлы не изменялись.

Артефакты и как воспроизвести (все пути относительно `C:/Users/osakadrift/wifi6-re`):

| Команда | Что даёт | Файл результата |
|---|---|---|
| `sha256sum cabs/cab0/rwnx_settings.ini cabs/cab0/Ztopusbswsrvc.exe cabs/cab0/Auto_eject.exe cabs/cab0/uninstall.exe` | хэши | см. ниже |
| `C:/Users/osakadrift/wifi6-re/.venv/Scripts/python.exe out/wave-a/S4/evidence/pe_dump.py` | PE-заголовки, секции, энтропия, импорт/экспорт/ресурсы/подпись, все строки | `evidence/pe_dump.log`, `evidence/ztopusb_strings.txt`, `evidence/Auto_eject_strings.txt`, `evidence/uninstall_strings.txt` |
| `python evidence/xref_imports.py` | перекрёстные ссылки на импорты из `.text` (capstone) | `evidence/xref_imports.log` |
| `python evidence/filter_strings.py ztopusb_strings.txt 0x16600` | фильтр осмысленных строк | stdout (см. §3) |
| `python evidence/disasm_range.py 0x401000 0x401250` | аннотированный дизасм (строки/импорты рядом) | `evidence/dis_*.txt` |
| `python evidence/find_tokens.py` / `find_tokens_wide.py` | точные offset'ы ключевых токенов (ASCII / UTF-16LE) | `evidence/find_tokens*.log` |
| `"C:/Program Files/LLVM/bin/llvm-readobj.exe" --file-headers --coff-imports cabs/cab0/Ztopusbswsrvc.exe` | независимая сверка заголовка/импортов | `evidence/llvm_readobj_ztopusb.log` |

---

## 1. `rwnx_settings.ini`

- Размер: **1453 байта**; `sha256 = 7d3b5dbc2ca43e63cfcffa8613b1af7e09c7a9e8542230abbe9cda63d20ed4bc`
- Кодировка: ASCII/UTF-8 без BOM; переводы строк: **CRLF** (50 окончаний `\r\n`, 50 строк); последний байт — `\n` (0x0a).
  Проверено: `python -c "d=open('cabs/cab0/rwnx_settings.ini','rb').read(); print(len(d), d.count(b'\r\n'), d[:3])"` → `1453 50 b'; ='`.
- Комментарии: и `;` (заголовки-разделители), и `#` (закомментированные ключи).
- **Активен ровно один ключ: `gpio_led_mode = 1` в `[platform]`.** Все остальные ключи закомментированы `#`.

### 1.1 Полное содержимое (как в файле, 50 строк)

```ini
; ===============================
; Common Configuration
; ===============================
[common]
#MAC_ADDR               = e0:3f:49:62:66:f1
#USB3_0                 = 0
; ===============================
; Global System Configuration
; ===============================
[platform]
# gpio_led_mode vlaue: 0 disable; 1 blink; 2 keep
gpio_led_mode          = 1
# cldo_vout_mode vlaue: 0 def; 1,2,3,4->plus1,2,3,4; 5,6,7,8->minus1,2,3,4
#cldo_vout_norm_mode    = 0
#cldo_vout_high_mode    = 0
# u3_tx_deemph value: 0x118 default
#u3_tx_deemph = 0x118
#disable hif speed down feature
#dis_hif_speed_down     = 0
; ===============================
; Debug Configuration
; ===============================
[debug]
#dbg_log_on             = 0
#trace_switch           = 0
#edca_bk                = 0
#edca_be                = 0
#edca_vi                = 0
#edca_vo                = 0
#trace_server_ip        = 255.255.255.255

; ===============================
; WIFI Configuration
; ===============================
[business_wifi]
#test_wifi              = 0
#country_code           = 00
#fair_trx               = 1
# narrow_band_support vlaue: 0 disable; 1 10MHz; 2 5MHz
#narrow_band_support    = 0

#default tpc code is 40, arrange is [0,75]
# max is 0, min is 75
#tpc_code    = 40

; ===============================
; Bluetooth Configuration
; ===============================
[business_bt]
#test_bt        = 0
```

### 1.2 Секции

| Секция | Строки | Ключей (всего / активно) | Назначение (по комментариям в файле) |
|---|---|---|---|
| `[common]` | 4–6 | 2 / 0 | общие параметры: `MAC_ADDR` — переопределение MAC; `USB3_0` — выбор USB3.0-режима |
| `[platform]` | 10–19 | 5 / **1** | системные: `gpio_led_mode` (0 disable / 1 blink / 2 keep), `cldo_vout_norm_mode` и `cldo_vout_high_mode` (подстройка LDO: 1..4 «+1..4», 5..8 «−1..4»), `u3_tx_deemph` (USB3 TX de-emphasis, умолчание 0x118), `dis_hif_speed_down` (отключить HIF speed-down) |
| `[debug]` | 23–30 | 7 / 0 | отладка: `dbg_log_on`, `trace_switch`, `edca_bk/be/vi/vo` (параметры EDCA), `trace_server_ip` |
| `[business_wifi]` | 35–44 | 5 / 0 | Wi-Fi: `test_wifi`, `country_code` (00), `fair_trx` (1), `narrow_band_support` (0 disable / 1 → 10 MHz / 2 → 5 MHz), `tpc_code` (40, диапазон [0,75]) |
| `[business_bt]` | 49–50 | 1 / 0 | Bluetooth: `test_bt` |

### 1.3 Ключи (offset в файле → строка)

| Offset | Строка | Секция | Статус | Ключ = значение |
|---|---|---|---|---|
| 0x0068 | 5 | common | закомментирован | `#MAC_ADDR = e0:3f:49:62:66:f1` |
| 0x0095 | 6 | common | закомментирован | `#USB3_0 = 0` |
| **0x0125** | 12 | platform | **АКТИВЕН** | `gpio_led_mode = 1` |
| 0x01BE | 14 | platform | закомментирован | `#cldo_vout_norm_mode = 0` |
| 0x01DB | 15 | platform | закомментирован | `#cldo_vout_high_mode = 0` |
| 0x021D | 17 | platform | закомментирован | `#u3_tx_deemph = 0x118` |
| 0x0255 | 19 | platform | закомментирован | `#dis_hif_speed_down = 0` |
| 0x02D8 | 24 | debug | закомментирован | `#dbg_log_on = 0` |
| 0x02F5 | 25 | debug | закомментирован | `#trace_switch = 0` |
| 0x0312 | 26 | debug | закомментирован | `#edca_bk = 0` |
| 0x032F | 27 | debug | закомментирован | `#edca_be = 0` |
| 0x034C | 28 | debug | закомментирован | `#edca_vi = 0` |
| 0x0369 | 29 | debug | закомментирован | `#edca_vo = 0` |
| 0x0386 | 30 | debug | закомментирован | `#trace_server_ip = 255.255.255.255` |
| 0x0420 | 36 | business_wifi | закомментирован | `#test_wifi = 0` |
| 0x043D | 37 | business_wifi | закомментирован | `#country_code = 00` |
| 0x045B | 38 | business_wifi | закомментирован | `#fair_trx = 1` |
| 0x04B1 | 40 | business_wifi | закомментирован | `#narrow_band_support = 0` |
| 0x0513 | 44 | business_wifi | закомментирован | `#tpc_code = 40` |
| 0x0598 | 50 | business_bt | закомментирован | `#test_bt = 0` |

(Offset'ы — позиция первого байта ключа/`#` в файле, проверка: `python -c "d=open('cabs/cab0/rwnx_settings.ini','rb').read(); print(hex(d.find(b'gpio_led_mode')))"` → `0x125`; пересчёт линейным разбором CRLF-строк даёт те же значения.)

### 1.4 Проверка параметров безопасности (SAE / 802.1X / WPA3 / auth / cipher / enterprise)

Регистронезависимый поиск по файлу (`re.search(w, txt, re.I)`):

| Термин | Найдено |
|---|---|
| `SAE` | **не найдено** |
| `WPA` / `WPA3` | **не найдено** |
| `802` / `802.1X` | **не найдено** |
| `auth` | **не найдено** |
| `cipher` | **не найдено** |
| `enterprise` | **не найдено** |
| `eap` | **не найдено** |
| `security` | **не найдено** |
| `ssid` | **не найдено** |
| `passw` | **не найдено** |
| `key` | **не найдено** |

Вывод: **в `rwnx_settings.ini` нет ни одного параметра, связанного с SAE/WPA3/802.1X/шифрованием/аутентификацией** — файл содержит только платформенные/отладочные/радио-настройки (LED, LDO, USB3 TX, EDCA, country code, TPC, narrow band).

### 1.5 Связь ini с `Ztopusbswsrvc.exe`

- В `Ztopusbswsrvc.exe` подстроки `rwnx`, `.ini`, `settings` **не найдены** (`python evidence/find_tokens.py`-производная проверка: `b'rwnx' NOT_FOUND`, `b'.ini' NOT_FOUND`, `b'settings' NOT_FOUND`).
- Вывод: сервис **не читает** `rwnx_settings.ini` (по крайней мере по имени файла/строке). Файл, по гипотезе, читает драйвер/прошивка радиомодуля (префикс `rwnx` — RivieraWaves), но это **гипотеза**, статически в этом кабе подтверждение — только само имя файла и каталог `cabs/cab0/` рядом с `zt9612_fw.bin`.

---

## 2. `Ztopusbswsrvc.exe` — PE-разбор

Файл: `cabs/cab0/Ztopusbswsrvc.exe`, 138 704 байта, `sha256 = a6dadcdcc8c7db7ee1313cc39518d8ff6ea48d3e40714c2e878045ec9a2761ab` (совпадает с ожидаемым).

### 2.1 PE-заголовок (pefile `FILE_HEADER`/`OPTIONAL_HEADER`; сверено `llvm-readobj --file-headers`)

| Поле | Значение | Источник |
|---|---|---|
| Machine | `0x014c` (I386) | pefile + llvm-readobj `IMAGE_FILE_MACHINE_I386 (0x14C)` |
| NumberOfSections | 5 | pefile / llvm-readobj `SectionCount: 5` |
| TimeDateStamp | `0x69f19e40` = **2026-04-29 05:59:28 UTC** | pefile |
| Characteristics | `0x0102` = `EXECUTABLE_IMAGE` + `32BIT_MACHINE` (не DLL) | pefile |
| Magic | `0x010b` (PE32) | pefile |
| Subsystem | `3` = `WINDOWS_CUI` (консольная подсистема для службы — норма для native-службы) | pefile + llvm-readobj `IMAGE_SUBSYSTEM_WINDOWS_CUI (0x3)` |
| DllCharacteristics | `0x8140` = `DYNAMIC_BASE`, `NX_COMPAT`, `TERMINAL_SERVER_AWARE` (без `FORCE_INTEGRITY`, без `GUARD_CF`) | pefile |
| ImageBase | `0x400000` | pefile |
| AddressOfEntryPoint | RVA `0x2a12` (VA `0x402a12`, файл 0x1e12) — CRT `mainCRTStartup`: `call 0x402ddc` (`__security_init_cookie`), `jmp 0x402890` (`__scrt_common_main_seh`) | `disasm_range.py 0x402a12 0x402a60` |
| SizeOfImage | `0x24000` | pefile |
| SizeOfHeaders | `0x400` | pefile |
| CheckSum | `0x2d506` | pefile |
| MajorSubsystemVersion | 5.1 | pefile |
| .NET CLR (каталог 14, COM Descriptor) | RVA `0x0`, Size `0x0` → **NATIVE**, не managed | pefile |
| Данные о CLR | строки `mscoree.dll` (0x1742c, UTF-16LE) и `CorExitProcess` (0x17444) есть в `.rdata`, но `mscoree.dll` **не в таблице импорта**, а CLR-заголовок отсутствует → это статически слинкованные CRT-заглушки C++/CLI, бинарь нативный (гипотеза: собрано MSVC с поддержкой /clr-стабов; факт — CLR-каталог пуст) | pefile + strings |
| Отладочные каталоги | DEBUG type=2 (CodeView): `D:\Code\bin\wifi_6\tools\windows-tools\udisk\usb_srvc\Release\Ztopusbswsrvc.pdb`, timestamp `0x69f19e40`; type=12 (20 байт); type=13 (680 байт) | pefile |
| PDB-путь в `.rdata` | 0x1c268 | strings |
| Rich-заголовок | не разобран pefile (`parse_rich_header` вернул пусто) → в логе отсутствует | — |

### 2.2 Секции (имя, VA, VSize, RawOffset, RawSize, энтропия)

| Секция | VA (RVA) | VSize | RawOffset | RawSize | Энтропия | Флаги |
|---|---|---|---|---|---|---|
| `.text` | `0x00001000` | `0x000161af` | `0x00000400` | `0x00016200` | 6.6093 | CODE, EXECUTE, READ |
| `.rdata` | `0x00018000` | `0x00006d72` | `0x00016600` | `0x00006e00` | 5.2702 | IDATA, READ |
| `.data` | `0x0001f000` | `0x0000184c` | `0x0001d400` | `0x00000c00` | 2.9776 | IDATA, READ, WRITE |
| `.rsrc` | `0x00021000` | `0x000001e8` | `0x0001e000` | `0x00000200` | 4.7720 | IDATA, READ |
| `.reloc` | `0x00022000` | `0x000011b4` | `0x0001e200` | `0x00001200` | 6.5603 | IDATA, DISCARDABLE, READ |

- OVERLAY: **нет**.
- Энтропии умеренные (max 6.61 в `.text`) → признаков упаковки/шифрования нет (факт: ни одна секция не > 7.0). `.data` VSize (0x184c) > RawSize (0xc00) — обычный BSS-хвост.
- В `evidence/pe_dump.log` (строки 33–39) — та же таблица в исходном виде.

### 2.3 Импорт (по DLL; IAT RVA в скобках)

Всего 5 DLL, 100 функций. Импорт статический (Wlanapi.dll грузится загрузчиком при старте службы).

| DLL | Кол-во | IAT RVA | Функции |
|---|---|---|---|
| **KERNEL32.dll** | 78 | `0x1801c` | UnmapViewOfFile, lstrcpyA, lstrcatA, OpenFileMappingA, MapViewOfFile, GetWindowsDirectoryA, GetFullPathNameA, WideCharToMultiByte, WriteConsoleW, GetTickCount, GetLocalTime, CloseHandle, Sleep, GetLastError, ReadConsoleW, ReadFile, SetEndOfFile, SetFilePointerEx, HeapReAlloc, HeapSize, GetConsoleMode, GetConsoleCP, FlushFileBuffers, CreateFileW, GetProcessHeap, SetStdHandle, LCMapStringW, CompareStringW, SetEnvironmentVariableA, FreeEnvironmentStringsW, GetEnvironmentStringsW, GetCPInfo, GetOEMCP, UnhandledExceptionFilter, SetUnhandledExceptionFilter, GetCurrentProcess, TerminateProcess, IsProcessorFeaturePresent, QueryPerformanceCounter, GetCurrentProcessId, GetCurrentThreadId, GetSystemTimeAsFileTime, InitializeSListHead, IsDebuggerPresent, GetStartupInfoW, GetModuleHandleW, RtlUnwind, SetLastError, EnterCriticalSection, LeaveCriticalSection, DeleteCriticalSection, InitializeCriticalSectionAndSpinCount, TlsAlloc, TlsGetValue, TlsSetValue, TlsFree, FreeLibrary, GetProcAddress, LoadLibraryExW, RaiseException, GetStdHandle, WriteFile, GetModuleFileNameA, MultiByteToWideChar, ExitProcess, GetModuleHandleExW, GetCommandLineA, GetCommandLineW, GetACP, GetStringTypeW, HeapFree, HeapAlloc, GetFileType, FindClose, FindFirstFileExA, FindNextFileA, IsValidCodePage, DecodePointer |
| **ADVAPI32.dll** | 6 | `0x18000` | `SetServiceStatus`, `RegisterServiceCtrlHandlerA`, `RegQueryValueExW`, `RegOpenKeyExW`, `RegCloseKey`, `StartServiceCtrlDispatcherA` |
| **ole32.dll** | 1 | `0x1819c` | `StringFromGUID2` |
| **Wlanapi.dll** | 10 | `0x18170` | `WlanOpenHandle`, `WlanCloseHandle`, `WlanEnumInterfaces`, `WlanQueryInterface`, `WlanScan`, `WlanGetAvailableNetworkList`, `WlanConnect`, `WlanGetProfile`, `WlanGetProfileList`, `WlanFreeMemory` |
| **SETUPAPI.dll** | 5 | `0x18158` | `SetupGetStringFieldA`, `SetupFindNextLine`, `SetupFindFirstLineA`, `SetupCloseInfFile`, `SetupOpenInfFileA` |

Чего в импорте **НЕТ** (проверено grep по `evidence/pe_dump.log`, `pip`-независимо; `llvm-readobj --coff-imports` даёт те же 5 DLL):

| Проверяемая возможность | Результат |
|---|---|
| `advapi32!OpenSCManager*` / `CreateService*` / `DeleteService` (установка/удаление службы) | **не найдено** (в импорте ADVAPI32 только 6 функций выше) |
| `ntdll.dll` | **не найдено** (нет DLL и нет ни одной ntdll!-функции) |
| `winusb.dll` / `Winusb*` | **не найдено** |
| `cfgmgr32.dll` / `CM_*` | **не найдено** (в этом exe; в `Auto_eject.exe` есть — см. §5) |
| `wlanui.dll` | **не найдено** |
| `ndis*` / `ndis.sys` | **не найдено** (нет DLL `ndis`, нет `Ndis*`-функций) |
| `netapi32.dll` | **не найдено** |
| `iphlpapi.dll` | **не найдено** |
| `shell32.dll`, `wtsapi32.dll`, `crypt32.dll`, `bcrypt.dll`, `ws2_32.dll`, `winhttp.dll` | **не найдено** |
| `DeviceIoControl` | **не найдено** (в этом exe; в `Auto_eject.exe` есть) |
| `WlanSetProfile*`, `WlanSetInterface`, `WlanSetProfileEapXml`, `WlanSetProfileParameter`, `WlanRegisterNotification` | **не найдено** (WlanAPI используется только для чтения/сканирования/подключения) |

Динамически подгружаемые функции: `LoadLibraryExW` + `GetProcAddress` присутствуют (78 функций KERNEL32), используются CRT (напр. `FlsAlloc`, `InitializeCriticalSectionEx`, `CorExitProcess`). Вызовов `GetProcAddress("Wlan...")` в строках не найдено — Wlanapi импортируется статически.

### 2.4 Экспорты

**Нет.** pefile: `DIRECTORY_ENTRY_EXPORT` отсутствует (`EXPORTS: (none)` в `evidence/pe_dump.log`, стр. 148–149).

### 2.5 Ресурсы

- Единственный ресурс: **MANIFEST** (type 24), id=1, size=392, RVA `0x21060` (файл `0x1e060`).
- Содержимое манифеста (полностью в `evidence/pe_dump.log`, стр. 154–164): `requestedExecutionLevel level='requireAdministrator' uiAccess='false'` — служба/инсталлятор требуют прав администратора.
- **VERSIONINFO отсутствует** (нет ресурса type 16) → версия/издатель в PE-ресурсах не указаны; `CompanyName`-строк вида "Shandong ZTop Microelectronics" в ресурсах нет (они есть только внутри блоба подписи — см. 2.6).
- Иконок, строковых таблиц (type 6), RCDATA — **не найдено**.

### 2.6 Цифровая подпись (security directory, каталог 4)

| Поле | Значение |
|---|---|
| RVA (для security dir = файловый offset) | `0x1f400` |
| Size | `0x29d0` = **10 704 байта** |
| `WIN_CERTIFICATE.dwLength` | 10704 (совпадает) |
| `wRevision` | `0x0200` (WIN_CERT_REVISION_2_0) |
| `wCertificateType` | `0x0002` (WIN_CERT_TYPE_PKCS_SIGNED_DATA → Authenticode PKCS#7) |
| Конец | `0x1f400 + 0x29d0 = 0x21dd0 = 138704` = размер файла (подпись в конце файла, без overlay) |
| `sha256` блоба подписи | `7b18258a6ba70f8e2615adb671454fdb...` (первые 32 hex) |
| Внутри блоба встречаются строки | `Shandong` (rel 0x891), `ZTop` (rel 0x8f5), `GlobalSign` (rel 0xdd), `DigiCert` (rel 0x135d) |

**Проверка цепочки/валидности не выполнялась** — зафиксирован только факт наличия, тип и размер (как и требовалось). У `Auto_eject.exe` (`0x1d000`, 10704) и `uninstall.exe` (`0x1dc00`, 10704) размер и `dwLength` те же, но `sha256` блобов другие.

### 2.7 Быстрый обзор кода (для ответов §4; только статика)

- Точка входа `0x402a12` → CRT → `main`-обёртка `0x402480`: `StartServiceCtrlDispatcherA` с таблицей `{ "Ztopusbswsrvc" @0x41f2e8, ServiceMain 0x401b40 }` (файлы 0x189b–0x18d7, `dis_402400.txt`).
- `ServiceMain` (0x401b40): пишет лог `"starting"` (@0x41f214), заполняет `SERVICE_STATUS` (тип 0x10, состояние 2 START_PENDING, controls=5), `RegisterServiceCtrlHandlerA("Ztopusbswsrvc", 0x4024f0)` (0x0fbe), `SetServiceStatus` → RUNNING (4) (0x1001), лог `"start"` (@0x41f230, 0x101e), открывает `Global\ZTopProcMsg` через `OpenFileMappingA(0xF001F, FALSE, "Global\\ZTopProcMsg")` (0x1029) и `MapViewOfFile` (0x104b) → в цикле ждёт `[map]==1`, пишет в map `+8 = 1`, лог `"receive msg from install exe"` (@0x41f24c, 0x108c), `UnmapViewOfFile` + `CloseHandle`, лог `"wait finish"` (@0x41f2b0, 0x10e5), `Sleep(1000)` (0x10f2).
- Главный цикл (0x401ced–0x401e30): `GetTickCount`, при `0x41f020 != 0` периодически (каждые `0x7530` = 30000 мс) `SetServiceStatus`; затем `call 0x4020a0` — **проверка установленного INF-драйвера** (см. ниже), и если непустой флаг `[svc+0x20]` — `call 0x401000` — **WLAN-логика** (см. §4).
- `0x4020a0` (проверка драйвера): `GetWindowsDirectoryA` (0x1524), цикл `i = 0..0x257` (600), формат `"\\inf\\oem%d.inf"` (@0x41f1d4, 0x1569), `lstrcpyA`/`lstrcatA`, `call 0x4022f0` — открывает INF через `GetFullPathNameA` + `SetupOpenInfFileA` (0x1760) ищет в секции `"version"` (@0x41f1b0) ключи `"usbwifi_ndis"` (@0x41f1b8) и `"zt9101d_drv"` (@0x41f1c8) через `SetupFindFirstLineA` (0x1793), `SetupGetStringFieldA` (0x17be), `SetupFindNextLine` (0x1808), `SetupCloseInfFile` (0x1822). Если `oemNN.inf` содержит любую из этих строк — служба считает, что драйвер установлен (возвращает 1 и номер oemNN).
- `0x4024f0` — обработчик управления службой: код 1 (STOP) и 5 (SHUTDOWN) → состояние 3 (STOP_PENDING), waitHint 0xbb8, сброс флага `[svc+0x20]=0`; код 3 (INTERROGATE) → состояние 4 (RUNNING), `[svc+0x20]=1` (файл 0x1924: `mov dword ptr [edx+0x20], 1`). Т.е. **флаг, разрешающий WLAN-логику, поднимается при INTERROGATE**.

---

## 3. Строки `Ztopusbswsrvc.exe`

Полный дамп: **`out/wave-a/S4/evidence/ztopusb_strings.txt`** — 1041 строка, формат `0xOFFSET<TAB>ASCII|UTF-16LE<TAB>строка` (off'ы — файловые; ASCII ≥ 5 симв., UTF-16LE ≥ 4 симв.; извлекались `pe_dump.py`). Ниже — сгруппированно, с offset.

### 3.1 Идентификаторы службы и логов

| Offset | Тип | Строка | Где используется (call site, файловый offset) |
|---|---|---|---|
| 0x1d620 | ASCII | `Ztopusbswsrvc` | `RegisterServiceCtrlHandlerA` — 0x0fbe (push 0x41f220) |
| 0x1d6e8 | ASCII | `Ztopusbswsrvc` | `StartServiceCtrlDispatcherA` — 0x18d7 (таблица 0x402480, push 0x41f2e8) |
| 0x1d614 | ASCII | `starting` | лог, push @0x0f62 (`call 0x401ec0` @0x0f67) |
| 0x1d630 | ASCII | `start` | лог, push @0x1010 (`call` @0x1015) |
| 0x1d6d8 | ASCII | `stopped` | лог, push @0x1227 (`call 0x401ec0` @0x122c, в конце ServiceMain) |
| 0x1d6e0 | ASCII | `main` | лог, push @0x1886 (`call 0x401ec0` @0x188b, обёртка `main` 0x402480) |
| 0x1d42c | ASCII | `C:\Windows\Temp\service_log.txt` | путь лог-файла; VA 0x41f02c, ссылка @ файл 0x1a4b (логгер `0x401ec0` → `0x402630`) |
| 0x1d46f | ASCII | `[usbsrvc] ` (часть формат-строки `%04d-%02d-%02d %02d:%02d:%02d.%03d [usbsrvc] ` @0x1d44c) | префикс лог-строки |
| 0x1d66c | ASCII | `map view file failed! error=%x` | лог, 0x10b3 |
| 0x1d68c | ASCII | `open file mapping failed! error=%x` | лог, 0x10d3 |
| 0x1d6b0 | ASCII | `wait finish` | лог, 0x10e5 |
| 0x1d6bc | ASCII | `SetServiceStatus failed: %d` | лог, 0x113b |

Внимание: `[eject]` в этом exe **не найдено** (0 вхождений); `[eject] ` есть только в `Auto_eject.exe` (0x1b054).

### 3.2 Имена драйверов / INF / устройств (ASCII)

| Offset | Строка | Примечание |
|---|---|---|
| 0x1d5b8 | `usbwifi_ndis` | ищется в `\Windows\inf\oemNN.inf`, секция `version` (ref 0x14c3 → push 0x41f1b8 в 0x4020a0) |
| 0x1d5c8 | `zt9101d_drv` | там же (ref 0x14cd → 0x41f1c8) |
| 0x1d5d4 | `\inf\oem%d.inf` | формирование пути, ref 0x1569 (0x41f1d4) |
| 0x1d5e4 | `\inf\oem%d.inf` | дубль строки; прямых ссылок в `.text` не найдено |
| 0x1d5f4 | `VID_%04X&PID_%04X` | ASCII-копия; прямых imm-ссылок нет (используется wide-версия 0x1d4a8) |
| 0x1d5b0 | `version` | имя секции INF (ref 0x14b3 → 0x41f1b0) |
| 0x1d608 | `\\.\?:` | прямых ссылок в `.text` не найдено |
| 0x1d610 | `?:\` | прямых ссылок не найдено |
| 0x1d424 (данные, не строка) | `0b 35 12 96 0b 35 26 61` = слова `0x350B, 0x9612, 0x350B, 0x6126` | таблица VID/PID в `.data` (0x41f024): 2 пары — **VID 0x350B / PID 0x9612** и **VID 0x350B / PID 0x6126**; читается в цикле на 2 итерации при формировании `VID_%04X&PID_%04X` (0x4010e0–0x401116, файлы 0x4e0–0x516) |

### 3.3 Идентификаторы интерфейса / реестр (UTF-16LE)

| Offset | Тип | Строка | Где используется |
|---|---|---|---|
| 0x1d488 | UTF-16LE | `<name>` | разбор XML профиля WLAN (0x401a66, push 0x41f088) |
| 0x1d498 | UTF-16LE | `</name>` | там же (0x401a6d, push 0x41f098) |
| 0x1d4a8 | UTF-16LE | `VID_%04X&PID_%04X` | сопоставление WLAN-интерфейса с USB-устройством (ref 0x4ff, 0x41f0a8) |
| 0x1d4cc | UTF-16LE | `PnPInstanceId` | значение реестра, `RegQueryValueExW` (0x12e4, push 0x41f0cc) |
| 0x1d4e8 | UTF-16LE | `SYSTEM\CurrentControlSet\Control\Network\{4D36E972-E325-11CE-BFC1-08002BE10318}\{%s}\Connection` | `RegOpenKeyExW` (0x1287, push 0x41f0e8); GUID берётся `StringFromGUID2` (0x11a8) |
| 0x1d592 | UTF-16LE | `Connection` (подстрока пути) | часть строки выше (0x1d4e8…0x1d5a7) |
| 0x1d5a8 | UTF-16LE | `MI_` | проверка/вырезание суффикса `MI_` (ref 0x76e, push 0x41f1a8) |

Регистро-ориентированные пути `SOFTWARE\...`, `ImagePath`, `DisplayName`, `Start` в `Ztopusbswsrvc.exe` **не найдены** (0 вхождений; см. `find_tokens*.log`). Единственный реестровый путь — wide-строка `SYSTEM\CurrentControlSet\Control\Network\{4D36E972-…}\{%s}\Connection` и значение `PnPInstanceId` (чтение, `RegOpenKeyExW` + `RegQueryValueExW`).

### 3.4 IPC

| Offset | Строка | Где |
|---|---|---|
| 0x1d638 | `Global\ZTopProcMsg` | `OpenFileMappingA(0xF001F, FALSE, ...)` 0x1029 (push 0x41f238) |
| 0x1d64c | `receive msg from install exe` | лог 0x108c |

### 3.5 Строки WLAN/Wlanapi

| Offset | Тип | Строка |
|---|---|---|
| 0x1cd82 | ASCII | `WlanOpenHandle` |
| 0x1cd94 | ASCII | `WlanCloseHandle` |
| 0x1cda6 | ASCII | `WlanEnumInterfaces` |
| 0x1cdbc | ASCII | `WlanQueryInterface` |
| 0x1cdd2 | ASCII | `WlanScan` |
| 0x1cdde | ASCII | `WlanGetAvailableNetworkList` |
| 0x1cdfc | ASCII | `WlanConnect` |
| 0x1ce0a | ASCII | `WlanGetProfile` |
| 0x1ce1c | ASCII | `WlanGetProfileList` |
| 0x1ce32 | ASCII | `WlanFreeMemory` |
| 0x1ce42 | ASCII | `Wlanapi.dll` |
| 0x1cce4 | ASCII | `RegOpenKeyExW`, 0x1ccf4 `RegQueryValueExW`, 0x1ccd6 `RegCloseKey` (имена импортов в IAT-строке) |
| 0x1ce50 | ASCII | `SetupOpenInfFileA`, 0x1ce64 `SetupCloseInfFile`, 0x1ce78 `SetupFindFirstLineA`, 0x1ce8e `SetupFindNextLine`, 0x1cea2 `SetupGetStringFieldA`, 0x1ceb8 `SETUPAPI.dll` |

### 3.6 Чего в строках НЕТ (проверено grep по полному дампу)

| Термин | Результат |
|---|---|
| `SAE`, `WPA3`, `WPA`, `802.1X`, `Enterprise`, `EAP`, `cipher` | **не найдено** |
| `WDI`, `OID_WDI`, `OID_`, `NDIS` (как строка), `Wlanapi` в смысле WDI-логики | `WDI`/`OID_` — **не найдено**; `NDIS` отдельно — **не найдено** (`usbwifi_ndis` содержит `ndis` только внутри имени драйвера; проверка регистронезависимая `NDIS` дала только `usbwifi_ndis`) |
| `ZTopBT`, `Ztopbtswsrvc`, `Bluetooth`, `bt`, `BT` | **не найдено** (широкие и ASCII — 0 вхождений) |
| `ZTfilter`, `usbwifi_ndis650`, `usbwifi_ndis620` | **не найдено** (есть только в `uninstall.exe` — см. §5) |
| `ImagePath`, `DisplayName`, `SOFTWARE\`, `OpenSCManager`, `CreateService` | **не найдено** |
| `eject`, `Eject` | **не найдено** |
| `rwnx`, `.ini`, `settings` | **не найдено** |

---

## 4. Ответы на вопросы

**Вопрос 1. Это сервис управления радио/переключения режимов (USB mode switch, eject CD, BT/WiFi coexistence, драйвер-менеджмент) или в нём есть WDI/networking-логика?**

Ответ: **и то, и другое, но networking-логика есть и она реальная (user-mode WlanAPI), а не «только менеджмент драйвера»**. Доказано:

1. **Драйвер-менеджмент (проверка установки INF)** — да: `0x4020a0` перечисляет `C:\Windows\inf\oem0.inf…oem599.inf` (`GetWindowsDirectoryA` 0x1524, формат `\inf\oem%d.inf` @0x1d5d4/0x41f1d4, 0x1569) и через SetupAPI (`SetupOpenInfFileA` 0x1760, `SetupFindFirstLineA` 0x1793, `SetupGetStringFieldA` 0x17be, `SetupFindNextLine` 0x1808, `SetupCloseInfFile` 0x1822) ищет в секции `version` (@0x1d5b0) строки `usbwifi_ndis` (@0x1d5b8) или `zt9101d_drv` (@0x1d5c8).
2. **Eject CD / USB mode switch** — **в этом exe не найдено**: нет `DeviceIoControl` (нет в импорте KERNEL32, grep), нет строк `eject`/`[eject]`. Это в `Auto_eject.exe` (§5).
3. **BT/WiFi coexistence** — строк `BT`/`Bluetooth`/`ZTopBT`/`Ztopbtswsrvc` **не найдено**; BT-имёна (`Ztopbtswsrvc`) есть только в `uninstall.exe` (0x14924–0x14964) как цели `sc stop/delete` и `TASKKILL`.
4. **Networking-логика (WlanAPI)** — **да, есть**, реализована в функции `0x401000` (вызов из главного цикла `0x401d72`), при этом флаг-разрешение `[svc+0x20]` поднимается обработчиком службы при `SERVICE_CONTROL_INTERROGATE` (0x4024f0, файл 0x1924). Подробно:
   - `WlanOpenHandle(2, NULL, &h, &ver)` — call site файл **0x445** (VA 0x401045, thunk 0x402752, IAT 0x418190); результат в `[0x41fbdc]`;
   - `WlanEnumInterfaces(h, NULL, &list)` — **0x470** (thunk 0x40275e);
   - для каждого интерфейса: `StringFromGUID2` (**0x5a8**, ole32!StringFromGUID2), `RegOpenKeyExW(SYSTEM\CurrentControlSet\Control\Network\{4D36E972-…}\{GUID}\Connection)` (**0x687**), `RegQueryValueExW("PnPInstanceId")` (**0x6e4**), `RegCloseKey` (**0x6f7**), сравнение с `VID_%04X&PID_%04X` для пар VID `0x350B`/PID `0x9612` и `0x350B`/PID `0x6126` (таблица `.data` 0x41f024, цикл 2 итерации, 0x4010e0–0x401116); отбрасывание суффикса `MI_` (@0x1d5a8, 0x76e);
   - `WlanGetProfileList` (**0x7f9**), `WlanGetProfile` (**0x8d0**), разбор XML профиля (`<name>`/`</name>` @0x1d488/0x1d498, функция 0x401a60) и сравнение имени профиля с буфером `.data` 0x41fbf0 (функция 0x401e40 + 0x405ad0);
   - `WlanScan` (**0x976**), `WlanGetAvailableNetworkList` (**0x9a8**);
   - `WlanConnect` (**0xb19**) со структурой `WLAN_CONNECTION_PARAMETERS`: `wlanConnectionMode=0` (`wlan_connection_mode_profile`), `strProfile → [ebp-0x2a4]`, `pDot11Ssid=NULL`, `dot11BssType=3` (`dot11_BSS_type_any`), `dwFlags=0` (0x4016c4–0x4016f8, файлы 0xac4–0xaf8);
   - `WlanQueryInterface` (**0xba6**, **0xd0c**), `WlanFreeMemory` (**0x927, 0x935, 0xc86, 0xdec, 0xdf8, 0xe38**), `WlanCloseHandle` (**0x481**, **0xe2c**);
   - целевое имя профиля/SSID лежит в `.data` @0x41fbf0 (buf 256+), длина — 0x41fcf0/0x41fe10; **источник его первичного заполнения в коде статически не локализован (не найдено)** — гипотеза: приходит вместе с сообщением от install exe, но копирования `MapViewOfFile`-данных в 0x41fbf0 в коде не видно (там только запись `[map+8]=1`).
   - **WDI / OID-уровня нет**: строк `WDI`, `OID_WDI`, `OID_*`, `NDIS` (как API) не найдено; нет `ndis.sys`-импорта, нет `DeviceIoControl`, нет `Ndis*`. Всё сетевое — Win32 WlanAPI (wlanapi.dll), т.е. user-mode клиент WLAN, а не miniport/WDI-драйвер.

Итог: `Ztopusbswsrvc.exe` — **native-служба (CUI, x86, requireAdministrator) с именем `Ztopusbswsrvc`**, которая (а) ждёт сообщение от установщика через `Global\ZTopProcMsg` (`OpenFileMappingA` 0x1029, `MapViewOfFile` 0x104b), (б) проверяет наличие INF-драйвера (`usbwifi_ndis` / `zt9101d_drv`) в `%WinDir%\inf\oemNN.inf` (SetupAPI), (в) при `INTERROGATE` поднимает флаг и выполняет WLAN-логику: находит WLAN-интерфейс, соответствующий USB-устройству ZTop (VID 0x350B, PID 0x9612/0x6126) по `PnPInstanceId`, перебирает сохранённые профили, сканирует и подключается (`WlanConnect`) к профилю с целевым именем. BT/eject — не в этом exe.

**Вопрос 2. Есть ли вызовы WlanAPI (WlanOpenHandle, WlanSetProfile и т.п.)?**
**Да** (см. §4.1): `WlanOpenHandle` (call 0x445), `WlanCloseHandle` (0x481, 0xe2c), `WlanEnumInterfaces` (0x470), `WlanQueryInterface` (0xba6, 0xd0c), `WlanScan` (0x976), `WlanGetAvailableNetworkList` (0x9a8), `WlanConnect` (0xb19), `WlanGetProfile` (0x8d0), `WlanGetProfileList` (0x7f9), `WlanFreeMemory` (0x927, 0x935, 0xc86, 0xdec, 0xdf8, 0xe38). Импорт статический: `Wlanapi.dll` в таблице импорта (IAT RVA 0x18170), 10 функций, строки имён @0x1cd82–0x1ce42.
**`WlanSetProfile` и любых `WlanSet*` — не найдено** (ни в импорте, ни в строках): профили не создаются/не изменяются, только читаются (`WlanGetProfile*`) и выполняется `WlanConnect` к существующему профилю.

**Вопрос 3. Есть ли строки про `ZTopBT` / bluetooth?**
**Не найдено** — ни `ZTopBT`, ни `Bluetooth`, ни `bt`/`BT` (ASCII и UTF-16LE, регистронезависимо; `evidence/find_tokens.log` и `find_tokens_wide.log`: `b'ZTopBT' NOT_FOUND`, `b'Bluetooth' NOT_FOUND`, `'Bluetooth' wide NOT_FOUND`). `Ztopbtswsrvc` тоже не найдено. Имя `Ztopbtswsrvc` присутствует только в `uninstall.exe`: 0x14924 `TASKKILL /F /IM Ztopbtswsrvc.exe /T`, 0x14948 `sc stop Ztopbtswsrvc >nul`, 0x14964 `sc delete Ztopbtswsrvc >nul`. Секция `[business_bt]` в ini содержит лишь закомментированный `#test_bt = 0` (строка 50).

---

## 5. Контекст: `Auto_eject.exe` и `uninstall.exe` (кратко)

### 5.1 `Auto_eject.exe`

- 129 488 байт; `sha256 = b7f134f3c3d630c32beabe1092e1c0ef7592809793cb67bf219cecd1b2877664`.
- PE: I386, PE32, TimeDateStamp `0x696dcc86` = 2026-01-19 06:17:42 UTC, Subsystem 3 (CUI), Characteristics 0x0102, EP RVA 0x2167 (VA 0x402167), ImageBase 0x400000, SizeOfImage 0x21000, CheckSum 0x23eac. CLR: нет (native). Security dir: файл offset `0x1d000`, size `0x29d0` = 10 704 (WIN_CERTIFICATE dwLength 10704, rev 0x0200, type 0x0002); sha256 блоба `8572fd99c2f5dab4858a521352900c81…`; строки внутри — `Shandong`/`ZTop`/`GlobalSign`/`DigiCert` (как у сервиса). Цепочка не проверялась.
- PDB: `D:\0_Work\0_Project\1_List\2_Code\tools\windows-tools\udisk\Auto_eject\Release\Auto_eject.pdb` (и строка в `.rdata` @0x19e80).
- Секции (VA / VSize / RawOff / RawSize / энтропия): `.text` 0x1000/0x13e5f/0x400/0x14000/6.6048; `.rdata` 0x15000/0x6b36/0x14400/0x6c00/5.2526; `.data` 0x1c000/0x14dc/0x1b000/0xc00/2.7233; `.rsrc` 0x1e000/0x1e8/0x1bc00/0x200/4.7644; `.reloc` 0x1f000/0x10d4/0x1be00/0x1200/6.3879. Overlay нет.
- Импорт: KERNEL32 (80, в т.ч. `DeviceIoControl`, `CreateFileA`, `GetDriveTypeA`, `MapViewOfFile`, `OpenFileMappingA`), ADVAPI32 (3: `SetServiceStatus`, `RegisterServiceCtrlHandlerA`, `StartServiceCtrlDispatcherA`), SETUPAPI (13: `SetupDiGetClassDevsA`, `SetupDiEnumDeviceInterfaces`, `SetupDiGetDeviceInterfaceDetailA`, `SetupDiDestroyDeviceInfoList`, `CM_Get_Device_ID_ListA`, `CM_Get_Device_ID_List_SizeA`, `CM_Get_Child`, `CM_Locate_DevNodeA`, `SetupOpenInfFileA`, `SetupCloseInfFile`, `SetupFindFirstLineA`, `SetupFindNextLine`, `SetupGetStringFieldA`). Экспортов нет; ресурс — MANIFEST (1 шт., 392 байта, type 24; текст с `requireAdministrator` не разворачивался).
- Ключевые строки (offset):
  - 0x1b034 `C:\Windows\Temp\service_log.txt`; 0x1b054 `%04d-%02d-%02d %02d:%02d:%02d.%03d [eject] `; 0x1b0ec `eject path=%s`;
  - 0x1b094 `usbwifi_ndis`; 0x1b0e4/0x1b134 `\\.\?:`; 0x1b140/0x1b1f0 `Auto_eject`; 0x1b14c `service start`; 0x1b15c `Global\ZTopProcMsg`; 0x1b170 `receive msg from install exe`; 0x1b1e0 `drv installed`.
  - Для сравнения: у `Auto_eject` есть `DeviceIoControl` и `GetDriveTypeA` (у сервиса нет) → eject/CD-логика здесь; у сервиса нет.

### 5.2 `uninstall.exe`

- 132 560 байт; `sha256 = 7aaad06863af99bbd8b82ef32aa421e2267043e86cdcb325f84a7f8e8eddd9fe`.
- PE: I386, PE32, TimeDateStamp `0x69d5c2e3` = 2026-04-08 02:52:19 UTC, Subsystem **2 (WINDOWS_GUI)**, Characteristics 0x0102, EP RVA 0x2b07 (VA 0x402b07), ImageBase 0x400000, SizeOfImage 0x23000, CheckSum 0x20b00. CLR: нет. Security dir: offset `0x1dc00`, size `0x29d0` = 10 704 (dwLength 10704, rev 0x0200, type 0x0002); sha256 блоба `e548b327bbeef6c797cee2cab9bcf895…`. Цепочка не проверялась.
- PDB: `D:\Code\bin\wifi_6\tools\windows-tools\udisk\uninstall\Release\uninstall.pdb` (строка @0x1a6d0).
- Секции (6, есть `.msvcjmc`): `.text` 0x1000/0x13f2f/0x400/0x14000/6.6011; `.rdata` 0x15000/0x75f6/0x14400/0x7600/5.3731; `.data` 0x1d000/0x1c58/0x1ba00/0xa00/1.8932; `.msvcjmc` 0x1f000/0x2d/0x1c400/0x200/0.4294; `.rsrc` 0x20000/0x3a8/0x1c600/0x400/5.1407; `.reloc` 0x21000/0x11ec/0x1ca00/0x1200/6.6173. Overlay нет.
- Импорт: KERNEL32 (88, в т.ч. `CreateProcessA`, `CreateThread`, `WaitForSingleObject`, `DeleteFileA`, `RemoveDirectoryA`, `CreateFileMappingA`, `MapViewOfFile`, `GetTempPathA`), USER32 (14: `MessageBoxA`, `CreateWindowExA`, `GetMessageA`, …), GDI32 (4), ADVAPI32 (6: `RegOpenKeyExA`, `RegDeleteValueA`, `RegDeleteTreeW`, `SetSecurityDescriptorDacl`, `InitializeSecurityDescriptor`, `RegCloseKey`), SETUPAPI (11: `SetupDiRemoveDevice`, `SetupDiGetClassDevsA`, `SetupDiEnumDeviceInfo`, `SetupDiGetDeviceRegistryPropertyA`, `SetupDiDestroyDeviceInfoList`, `SetupUninstallOEMInfA`, `SetupOpenInfFileA`, `SetupCloseInfFile`, `SetupFindFirstLineA`, `SetupFindNextLine`, `SetupGetStringFieldA`). Экспортов нет; ресурс — MANIFEST (type 24, id=1, **833 байта**, с UTF-8 BOM, `requireAdministrator` присутствует; проверено `pefile`: `size 833 lvl True`).
- Ключевые строки (offset):
  - 0x148cc `TASKKILL /F /IM Auto_eject.exe /T`, 0x148f0 `sc stop Auto_eject >nul`, 0x14908 `sc delete Auto_eject >nul`;
  - 0x14924 `TASKKILL /F /IM Ztopbtswsrvc.exe /T`, 0x14948 `sc stop Ztopbtswsrvc >nul`, 0x14964 `sc delete Ztopbtswsrvc >nul`;
  - 0x14980 `TASKKILL /F /IM Ztopusbswsrvc.exe /T`, 0x149a8 `sc stop Ztopusbswsrvc >nul`, 0x149c4 `sc delete Ztopusbswsrvc >nul`;
  - 0x149e4 `Global\ZTopProcMsg`; 0x14a18 `uninstall_temp.bat`; 0x14af0 `WIFI6 USB 802.11AX Wireless Adapter Uninstall`;
  - 0x14b28/0x14b48/0x14b68/0x14b90 `USB\VID_%04X&PID_%04X&REV_0200` / `…REV_0300` / `…REV_0300&MI_00` / `…REV_0300&MI_02`; 0x14b90/0x14bf0 `CallClassInstaller(REMOVE)`; 0x14c44/0x14c54 `usbwifi_ndis650`/`usbwifi_ndis620`; 0x14c64 `ZTfilter`; 0x14c84/0x14cc0/0x14ce0 `Uninstall usbwifi_ndis650:%d` / `…620:%d` / `Uninstall ZTfilter:%d`; 0x14cf8 `SOFTWARE\Policies\Microsoft\Windows\WcmSvc\GroupPolicy`; 0x14d48 `SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\ZTOPMICRO9612` (UTF-16LE); 0x14de8 `SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\ZTOPMICRO9612` (UTF-16LE); 0x14890 `\service_log.txt`; 0x148a4 `\ZTOPMICRO`.
  - (часть дублируется в `evidence/uninstall_strings.txt`.)

---

## 6. Итоговые факты (кратко, всё с offset/командой)

1. `rwnx_settings.ini` (1453 B, sha256 `7d3b5dbc…d4bc`) — конфиг радио/платформы, активен только `gpio_led_mode = 1` (@0x125); параметров SAE/WPA3/802.1X/auth/cipher/enterprise **не найдено**. Сервис его не читает (строк `rwnx`/`.ini`/`settings` в exe нет).
2. `Ztopusbswsrvc.exe` (138 704 B, sha256 `a6dadcdc…761ab`) — PE32 native (CLR dir = 0), I386, TS 2026-04-29 05:59:28 UTC, CUI, 5 секций, импорт 5 DLL / 100 функций: KERNEL32 78, ADVAPI32 6, ole32 1, **Wlanapi 10**, SETUPAPI 5. Экспорт — нет. Ресурс — только MANIFEST (requireAdministrator, 392 B @0x1e060). Подпись — security dir @0x1f400, 0x29d0 = 10 704 B, PKCS#7 (type 2, rev 0x200); цепочка не проверялась.
3. Реестр: только чтение `SYSTEM\CurrentControlSet\Control\Network\{4D36E972-…}\{%s}\Connection` @0x1d4e8 (UTF-16LE) + `PnPInstanceId` @0x1d4cc; `SOFTWARE\*`/`ImagePath`/`DisplayName`/`Start` — не найдено.
4. Устройства/имена: `usbwifi_ndis` @0x1d5b8, `zt9101d_drv` @0x1d5c8, `\inf\oem%d.inf` @0x1d5d4, `VID_%04X&PID_%04X` @0x1d5f4/0x1d4a8, VID/PID-таблица `.data` @0x1d424 (0x350B/0x9612, 0x350B/0x6126), `\\.\?:` @0x1d608, `Global\ZTopProcMsg` @0x1d638.
5. WlanAPI-вызовы есть (`WlanOpenHandle` call @0x445 … `WlanConnect` @0xb19); `WlanSet*` — не найдено. WDI/OID/NDIS-API — не найдено, `DeviceIoControl` — не найдено, `OpenSCManager`/`CreateService` — не найдено, ntdll/winusb/cfgmgr32/wlanui/ndis/netapi32/iphlpapi — не найдено.
6. `ZTopBT`/bluetooth-строк — не найдено; `Ztopbtswsrvc` встречается только в `uninstall.exe` (@0x14924/0x14948/0x14964).
7. `Auto_eject.exe` — CUI-служба с `DeviceIoControl`/`GetDriveTypeA`/`CM_*`/`SetupDi*`, лог `[eject] ` @0x1b054, `Global\ZTopProcMsg` @0x1b15c, `usbwifi_ndis` @0x1b094. `uninstall.exe` — GUI-утилита: `sc stop/delete` + `TASKKILL` для `Auto_eject`, `Ztopbtswsrvc`, `Ztopusbswsrvc`, `SetupDiRemoveDevice`/`SetupUninstallOEMInfA`, `usbwifi_ndis650/620`, `ZTfilter`, ключи `Uninstall\ZTOPMICRO9612`.

Все артефакты — в `C:/Users/osakadrift/wifi6-re/out/wave-a/S4/` (`installer_notes.md`, `evidence/pe_dump.py`, `evidence/pe_dump.log`, `evidence/ztopusb_strings.txt`, `evidence/xref_imports.py|log`, `evidence/filter_strings.py`, `evidence/disasm_range.py`, `evidence/dis_*.txt`, `evidence/find_tokens.py|log`, `evidence/find_tokens_wide.py|log`, `evidence/llvm_readobj_ztopusb.log`, `evidence/Auto_eject_strings.txt`, `evidence/uninstall_strings.txt`). `cabs/` и `SHA256_IN.txt` не изменялись; бинарники не запускались.
