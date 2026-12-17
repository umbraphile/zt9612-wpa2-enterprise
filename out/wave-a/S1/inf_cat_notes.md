# W5 — INF и CAT (cab1) + сравнение INF cab1..cab4

Всё статически, только чтение `cabs/`, сеть и установка не использовались. Смещения — байтовые от начала файла (hex). Команды выполнялись из `C:/Users/osakadrift/wifi6-re`; артефакты — в `out/wave-a/S1/evidence/w5_infcat/` (см. `w5_checks.txt`).

## 0. Объекты и контрольные суммы

| Файл | Размер | SHA-256 |
|---|---|---|
| `cabs/cab1/usbwifi_ndis650.inf` | 6709 Б | `44b7d676b61d47c63a6b255ff634f61224d62d779e5c3b00e104b89ce56a46ea` |
| `cabs/cab1/usbwifi_ndis650.cat` | 11741 Б | `0c0ccd2d7604a2443e508ae800f364828ad9f31349456ef704a512a0245e5aa4` |
| `cabs/cab1/usbwifi_ndis650.sys` | 1091048 Б | `b2c49fb30abe84a59a0f8d04fab17d296a7ab7fce155870e5939872c210034f4` |
| `cabs/cab2/usbwifi_ndis650.inf` | 6708 Б | `d8b97d0d36d6113bce36ef07863691bae2a6ed29111885c8cafbf17f71f7111d` |
| `cabs/cab3/usbwifi_ndis620.inf` | 6412 Б | `73ea06c80522205a724f5280be2a2f4c30b70cd409f6196d6c879b7abca84773` |
| `cabs/cab4/usbwifi_ndis620.inf` | 6412 Б | `2d8680e382c8753b6ad0475b1dcf1646d585bd42e6668d1b82c94a59fc5b1bee` |

Команда: `sha256sum cabs/cab{1..4}/*.inf cabs/cab1/*.cat cabs/cab1/*.sys`. Значения совпали с заданием (cab1 INF/CAT). Все 4 INF — CRLF, без BOM (cab1/cab2: 201 строк; cab3/cab4: 194 строки; `file` → `Windows setup INFormation`; `file` для .cat → `DER Encoded PKCS#7 Signed Data`).

---

## 1. INF cab1 — `usbwifi_ndis650.inf` (SHA-256 `44b7d676…46ea`)

### 1.1 [Version] (таблица `inf_offsets.json`)

| Строка | Смещение | Дословно |
|---|---|---|
| L5 | `0x001f` | `[Version]` |
| L7 | `0x002c` | `Signature	= "$WINDOWS NT$"` |
| L8 | `0x0048` | `Class		= Net` |
| L9 | `0x0056` | `ClassGuid	= {4d36e972-e325-11ce-bfc1-08002be10318}` |
| L10 | `0x008a` | `Provider    = %ZTOP%` (→ `ZTOP Microelectronics Corporation`) |
| L11 | `0x00a0` | `PnpLockdown = 1` |
| L12 | `0x00b1` | `CatalogFile	= usbwifi_ndis650.cat` |
| L13 | `0x00d4` | `DriverVer = 06/11/2026,22.52.6.815` |

- **`DriverPackageDisplayName` в [Version] ОТСУТСТВУЕТ** (нет ни в одном из 4 INF). В [Version] есть только перечисленные 7 директив (+ пустая строка L14).
- `ClassGuid {4d36e972-e325-11ce-bfc1-08002be10318}` — стандартный GUID класса **Net** (сетевые адаптеры).
- `PnpLockdown = 1` — драйвер помечен как «PnP lockdown»: Windows запрещает сторонним приложениям изменять файлы/реестр драйвера после установки (защита от подмены; запись разрешена только установщику/обновлению драйвера). Это признак пакета, прошедшего WHQL/аттестацию, и одновременно барьер против ручной правки параметров адаптера в обход INF.
- `CatalogFile = usbwifi_ndis650.cat` — INF ссылается на каталог с ТЕМ ЖЕ именем, что лежит в cab1 (файл `.cat` 11741 Б).

### 1.2 [DestinationDirs], [Manufacturer], [Models]/HWID

- `0x00fa` `[DestinationDirs]`, `0x010d` `ZTOP.CopyFiles          = 12` (12 = `%SystemRoot%\System32\drivers`).
- `0x016f` `[Manufacturer]`, `0x017f` `%ZTOP%     = ZTOP, NTamd64, NTx86` — модели заданы для x64 и x86 (строки `[ZTOP.NTamd64]` и `[ZTOP.NTx86]`).
- `[ControlFlags]` закомментирован (L24–L25, `;ExcludeFromSelect = *` отсутствует как активная директива). CompatibleIDs (строка `... = ZTOP.ndi, ID1, ID2`) НЕ заданы — только HWID.

**HWID (идентичны в [ZTOP.NTx86] и [ZTOP.NTamd64], по 4 на каждую архитектуру):**

| HWID | Смещение (x86) | Смещение (amd64) |
|---|---|---|
| `USB\VID_350B&PID_9612&REV_0200` | `0x0255` L31 | `0x03f7` L38 |
| `USB\VID_350B&PID_9612&MI_02` | `0x029e` L32 | `0x0440` L39 |
| `USB\VID_350B&PID_6126&REV_0200` | `0x02e4` L33 | `0x0486` L40 |
| `USB\VID_350B&PID_6126&MI_02` | `0x032d` L34 | `0x04cf` L41 |

Все строки имеют вид `%ZTOP.DeviceDesc%           = ZTOP.ndi,  USB\VID_350B&PID_…` (одинаковая Install-section `ZTOP.ndi`, разные только DeviceID). `MI_02` — интерфейс USB-композита (устройство с несколькими интерфейсами, драйвер ставится на интерфейс 02); `REV_0200` — ревизия 2.00.

### 1.3 [DDInstall] секции

`[ZTOP.ndi.NTx86]` (`0x0517`) и `[ZTOP.ndi.NTAMD64]` (`0x0689`) — содержимое идентично:

| Директива | Смещение x86 / amd64 | Дословно |
|---|---|---|
| `Include` | `0x0529` / `0x069d` | `Include         = netvwifibus.inf` |
| `Needs` | `0x054c` / `0x06c0` | `Needs			= VWiFiBus.CopyFiles` |
| `Characteristics` | `0x056a` / `0x06de` | `Characteristics = 0x84` |
| `BusType` | `0x0582` / `0x06f6` | `BusType         = 15` |
| `AddReg` | `0x0598` / `0x070c` | `AddReg          = ZTOP.reg` |
| `CopyFiles` | `0x05b4` / `0x0728` | `CopyFiles       = ZTOP.CopyFiles` |
| `*IfType` | `0x05d6` / `0x074a` | `*IfType         = 71            ; IF_TYPE_IEEE80211` |
| `*MediaType` | `0x060b` / `0x077f` | `*MediaType      = 16            ; NdisMediumNative802_11` |
| `*PhysicalMediaType` | `0x0645` / `0x07b9` | `*PhysicalMediaType = 9          ; NdisPhysicalMediumNative802_11` |

- `DelReg` в INF отсутствует; `AddReg` — одна секция `ZTOP.reg` (0x0a0b…).
- `Characteristics = 0x84` = `NCF_PHYSICAL (0x04) | NCF_HAS_UI (0x80)`.
- `BusType = 15` = `BusTypeUsb`.
- `*IfType = 71` (`IF_TYPE_IEEE80211`), `*MediaType = 16` (`NdisMediumNative802_11`), `*PhysicalMediaType = 9` (`NdisPhysicalMediumNative802_11`) — безкавычковые числа → в реестре как **REG_DWORD** (см. §1.6).

Секции `.Services` (`[ZTOP.ndi.NTx86.Services]` L65–L68 `0x0818`; `[ZTOP.ndi.NTAMD64.Services]` L70–L73 `0x08b5`):

```
AddService = usbwifi_ndis650, 2, ZTOP.Service, ZTOP.EventLog
Include         = netvwifibus.inf
Needs			= VWiFiBus.Services
```
флаги `2` = `SPSVCINST_ASSOCSERVICE` (сервис — основной сервис функции устройства); EventLog-секция `ZTOP.EventLog`.

Секции `.HW` (`[ZTOP.ndi.NTx86.HW]` L75–L77 `0x094a`/`0x096d`; `[ZTOP.ndi.NTAMD64.HW]` L79–L81 `0x09b0`/`0x09d3`):
```
Include         = netvwifibus.inf
Needs			= VWiFiBus.PnPFilterRegistration
```
— регистрация драйвера как PnP-фильтра шины виртуального Wi-Fi (`netvwifibus`), т.е. схема «native Wi-Fi miniport»: INF использует `netvwifibus.inf` (Virtual WiFi Bus) и `VWiFiBus.CopyFiles/Services/PnPFilterRegistration`. Это стандартный шаблон для **native 802.11 NDIS-минпорта с WDI** (WLAN-драйверы на Windows 10+ используют netvwifibus + WDI; `LowerRange="wlan,ethernet,vwifi"`, `UpperRange="ndis5"`).

### 1.4 [ZTOP.Service] (L131–L137)

| Строка | Смещение | Дословно |
|---|---|---|
| L131 | `0x1294` | `[ZTOP.Service]` |
| L132 | `0x12a4` | `DisplayName     = %ZTOP.Service.DispName%` → `"ZTOP 802.11 Wireless Device Driver"` |
| L133 | `0x12cf` | `ServiceType     = 1             ;SERVICE_KERNEL_DRIVER` |
| L134 | `0x1307` | `StartType       = 3             ;SERVICE_DEMAND_START` |
| L135 | `0x133e` | `ErrorControl    = 1             ;SERVICE_ERROR_NORMAL` |
| L136 | `0x1375` | `ServiceBinary   = %12%\usbwifi_ndis650.sys` |
| L137 | `0x13a1` | `LoadOrderGroup  = NDIS` |

`ServiceInstall`-секции нет — используется `AddService` с `ServiceType/StartType/ErrorControl/ServiceBinary/LoadOrderGroup`. `LoadOrderGroup = NDIS`, `StartType = 3` (по требованию, не загружается при старте ОС), `ErrorControl = 1`.

### 1.5 EventLog, CopyFiles, SourceDisks, CoInstallers, Wdf

- `[ZTOP.EventLog]` L141 `0x13bf`: `AddReg = ZTOP.AddEventLog.reg`; `[ZTOP.AddEventLog.reg]` L144 `0x13f1`:
  - `0x1409` L145: `HKR, , EventMessageFile, 0x00020000, "%%SystemRoot%%\System32\netevent.dll"` → флаг `0x00020000` = `FLG_ADDREG_TYPE_EXPAND_SZ` → тип **REG_EXPAND_SZ**, значение `%SystemRoot%\System32\netevent.dll`;
  - `0x1456` L146: `HKR, , TypesSupported,   0x00010001, 7` → `0x00010001` = `REG_DWORD` → **REG_DWORD 7** (EVENTLOG_ERROR_TYPE|WARNING|INFORMATION).
- `[ZTOP.CopyFiles]` L149 `0x1482`: `usbwifi_ndis650.sys,,,2` (L150 `0x1494`; флаг `2` = копировать при установке, без перезагрузки не удалять).
- `[SourceDisksNames]` L152 `0x14af`: `1 = %DiskDescription%,usbwifi_ndis650.sys,,` (в cab3/cab4 перед этой строкой комментарий `;1 = %DiskDescription%,zt9101d_drv.sys,,` — см. §2).
- `[SourceDisksFiles]` L155 `0x14f2`: `usbwifi_ndis650.sys = 1,,`.
- **CoInstaller'ы выключены**: `[ZTOP.ndi.NTx86.CoInstallers]`/`[ZTOP.ndi.NTAMD64.CoInstallers]` (L164 `0x15b5`, L168 `0x1612`) ссылаются на пустые секции: `[CoInstaller_CopyFiles]` содержит только закомментированную строку `;wdfcoinstaller$KMDFCOINSTALLERVERSION$.dll` (L173 `0x168a`), `[CoInstaller_AddReg]` — закомментированный `;HKR,,CoInstallers32,0x00010000, "wdfcoinstaller01009.dll,WdfCoInstaller"` (L179 `0x174a`). Т.е. WDF-коинсталлер в пакет НЕ входит (современный подход: KMDF-версия объявляется директивой `KmdfService`/`KmdfLibraryVersion`, ОС использует встроенный).
- **WDF/KMDF**: `[ZTOP.ndi.NTx86.Wdf]` L181 `0x1797` и `[ZTOP.ndi.NTAMD64.Wdf]` L184 `0x17e1`: `KmdfService = usbwifi_ndis650, ztopmicro_wdfsect`; `[ztopmicro_wdfsect]` L187 `0x182d`: `KmdfLibraryVersion = 1.15` (L188 `0x1842`). → драйвер **KMDF 1.15** (требует Windows 10 1809+ / Win11).

### 1.6 Параметры реестра из [ZTOP.reg] (`0x0a0b` и далее, L83–L129)

Флаг `0` в AddReg = `FLG_ADDREG_TYPE_SZ` → **REG_SZ** (значения в кавычках — строки; NDI-параметры ниже — это строковые значения с NDI-UI-обёрткой `ParamDesc/default/type/enum`).

| Смещение | Строка (дословно, сжато) | Ключ / значение | Тип | Значение |
|---|---|---|---|---|
| `0x0a0b` L84 | `HKR, Ndi, Service, 0, "usbwifi_ndis650"` | `Ndi\Service` | REG_SZ | `usbwifi_ndis650` |
| `0x0a51` L86 | `HKR, Ndi\Interfaces, LowerRange, 0, "wlan,ethernet,vwifi"` | `Ndi\Interfaces\LowerRange` | REG_SZ | `wlan,ethernet,vwifi` |
| `0x0a92` L88 | `HKR, Ndi\Interfaces, UpperRange, 0, "ndis5"` | `Ndi\Interfaces\UpperRange` | REG_SZ | `ndis5` |
| `0x0b11` L91 | `HKR, Ndi\params\TraceSwitch, ParamDesc, 0, "%TraceSwitch%"` | `Ndi\params\TraceSwitch\ParamDesc` | REG_SZ | `"Trace Switch"` |
| `0x0b51` L92 | `default, 0, "0"` | `Ndi\params\TraceSwitch\default` | REG_SZ | `0` |
| `0x0b84` L93 | `type, 0, "enum"` | `Ndi\params\TraceSwitch\type` | REG_SZ | `enum` |
| `0x0bb8`/`0x0bf0` L94–L95 | `enum, "0", CLOSE / "1", OPEN` | `…\TraceSwitch\enum\0` / `\1` | REG_SZ | `CLOSE` / `OPEN` |
| `0x0c29` L97 | `Ndi\params\USBMode, ParamDesc, 0, "%USBMode%"` | `Ndi\params\USBMode\ParamDesc` | REG_SZ | `"USB Mode"` |
| `0x0c61` L98 | `default, 0, "2"` | `…\USBMode\default` | REG_SZ | `2` |
| `0x0c90` L99 | `type, 0, "enum"` | `…\USBMode\type` | REG_SZ | `enum` |
| `0x0cc0/0x0cf6/0xd2c` L100–L102 | `enum` | `…\USBMode\enum\{0,1,2}` | REG_SZ | `0`=`USB 2.0`, `1`=`USB 3.0`, `2`=`Auto` |
| `0x0d61` L104 | `Ndi\params\WirelessMode_24G, ParamDesc, 0, "%WirelessMode_24G%"` | …`\ParamDesc` | REG_SZ | `"2.4G Wireless Mode"` |
| `0x0daa` L105 | `default, 0, "2"` | …`\default` | REG_SZ | `2` |
| `0x0de0` L106 | `type, 0, "enum"` | …`\type` | REG_SZ | `enum` |
| `0x0e17/0x0e56/0x0e97` L107–L109 | `enum` | `…\WirelessMode_24G\enum\{0,1,2}` | REG_SZ | `0`=`802.11b/g`, `1`=`802.11b/g/n`, `2`=`802.11b/g/n/ax` |
| `0x0edd` L111 | `Ndi\params\WirelessMode_5G, ParamDesc, 0, "%WirelessMode_5G%"` | …`\ParamDesc` | REG_SZ | `"5G Wireless Mode"` |
| `0x0f24` L112 | `default, 0, "3"` | …`\default` | REG_SZ | `3` |
| `0x0f59` L113 | `type, 0, "enum"` | …`\type` | REG_SZ | `enum` |
| `0x0f8f/0x0fcb/0x1009/0x104a` L114–L117 | `enum` | `…\WirelessMode_5G\enum\{0,1,2,3}` | REG_SZ | `0`=`802.11a`, `1`=`802.11a/n`, `2`=`802.11a/n/ac`, `3`=`802.11a/n/ac/ax` |
| `0x1090` L119 | `Ndi\params\HeMcsMap, ParamDesc, 0, "%HeMcsMap%"` | …`\ParamDesc` | REG_SZ | `"HE Mcs Map"` |
| `0x10c9` L120 | `default, 0, "0"` | …`\default` | REG_SZ | `0` |
| `0x10f7` L121 | `type, 0, "enum"` | …`\type` | REG_SZ | `enum` |
| `0x1126/0x115c` L122–L123 | `enum` | `…\HeMcsMap\enum\{0,1}` | REG_SZ | `0`=`He Mcs11`, `1`=`He Mcs9` |
| `0x1193` L125 | `Ndi\params\Vht24gOn, ParamDesc, 0, "%Vht24gOn%"` | …`\ParamDesc` | REG_SZ | `"VHT 2.4G"` |
| `0x11cc` L126 | `default, 0, "1"` | …`\default` | REG_SZ | `1` |
| `0x11fa` L127 | `type, 0, "enum"` | …`\type` | REG_SZ | `enum` |
| `0x1229/0x125e` L128–L129 | `enum` | `…\Vht24gOn\enum\{0,1}` | REG_SZ | `0`=`Disable`, `1`=`Enable` |

Дополнительно (не AddReg, а директивы DDInstall → значения устройства):
- `*IfType` = **REG_DWORD 71** (`0x05d6`/`0x074a`);
- `*MediaType` = **REG_DWORD 16** (`0x060b`/`0x077f`);
- `*PhysicalMediaType` = **REG_DWORD 9** (`0x0645`/`0x07b9`);
- `Characteristics` = **REG_DWORD 0x84 (132)** (`0x056a`/`0x06de`); `BusType` = **REG_DWORD 15** (`0x0582`/`0x06f6`).

Итого параметров адаптера: `TraceSwitch` (0/1 → CLOSE/OPEN), `USBMode` (0=USB 2.0, 1=USB 3.0, 2=Auto), `WirelessMode_24G` (0=b/g, 1=b/g/n, 2=b/g/n/**ax**), `WirelessMode_5G` (0=a, 1=a/n, 2=a/n/ac, 3=a/n/ac/**ax**), `HeMcsMap` (0=He Mcs11, 1=He Mcs9), `Vht24gOn` (0=Disable, 1=Enable). Значения по умолчанию: TraceSwitch=`0`, USBMode=`2` (Auto), WirelessMode_24G=`2` (b/g/n/ax), WirelessMode_5G=`3` (a/n/ac/ax), HeMcsMap=`0` (MCS11), Vht24gOn=`1` (Enable). Комментариев/альтернативных имён (как `802.11ax`/`WiFi 6`) в INF нет — только строки выше.

### 1.7 [Strings] (L190–L201)

| Смещение | Строка |
|---|---|
| `0x185f` L190 | `[Strings]` |
| `0x186a` L191 | `ZTOP                          = "ZTOP Microelectronics Corporation"` |
| `0x18af` L192 | `ZTOP.DeviceDesc               = "USB 802.11AX Wireless Adapter"` |
| `0x18f0` L193 | `ZTOP.Service.DispName         = "ZTOP 802.11 Wireless Device Driver"` |
| `0x1936` L194 | `DiskDescription               = "ZTOP Driver Disk"` |
| `0x196c` L196 | `TraceSwitch					= "Trace Switch"` |
| `0x198e` L197 | `USBMode						= "USB Mode"` |
| `0x19a9` L198 | `WirelessMode_24G			= "2.4G Wireless Mode"` |
| `0x19d4` L199 | `WirelessMode_5G				= "5G Wireless Mode"` |
| `0x19fd` L200 | `HeMcsMap					= "HE Mcs Map"` |
| `0x1a1a` L201 | `Vht24gOn					= "VHT 2.4G"` |

### 1.8 Что INF говорит о драйвере (резюме)

- **Native Wi-Fi miniport (NDIS 802.11) с WDI**: `Include = netvwifibus.inf` + `Needs = VWiFiBus.CopyFiles / VWiFiBus.Services / VWiFiBus.PnPFilterRegistration` в DDInstall/.Services/.HW; `*IfType = 71` (IF_TYPE_IEEE80211), `*MediaType = 16` (`NdisMediumNative802_11`), `*PhysicalMediaType = 9` (`NdisPhysicalMediumNative802_11`), `Characteristics = 0x84`, `BusType = 15` (USB), `LoadOrderGroup = NDIS`, `Ndi\Interfaces\LowerRange="wlan,ethernet,vwifi"`, `UpperRange="ndis5"`, имя сервиса/бинary `usbwifi_ndis650`.
- Драйвер — **KMDF 1.15** (`KmdfLibraryVersion = 1.15`), WDF-коинсталлер не поставляется (секции закомментированы), `ServiceType=1` (kernel driver), `StartType=3` (demand), `ErrorControl=1`, `ServiceBinary=%12%\usbwifi_ndis650.sys`.
- **PnP**: device-install c AddReg/DelReg (DelReg нет), HWID матчатся по USB VID/PID (350B:9612 и 350B:6126) с вариантами `REV_0200` и `MI_02`; `PnpLockdown = 1` — пакет защищён от пост-установочной модификации; расширенные (админские) NDI-параметры `TraceSwitch` и `USBMode` (USB2/USB3/Auto) присутствуют только в ndis650-варианте (cab1/cab2), см. §2.
- Никаких `AddReg` для `CoInstallers32`, `Wdf`-коинсталлеров, `PowerManagement`, `*WakeUp` и т.п. нет; никаких `[ClassInstall32]`, `[ControlFlags]`, `DriverPackageDisplayName`, `ExcludeFromSelect` нет.

---

## 2. Сравнение INF cab1..cab4

`diff -u` (сохранено: `inf_cab1_vs_cab2.diff`, `inf_cab1_vs_cab3.diff`, `inf_cab3_vs_cab4.diff`, `inf_cab1_vs_cab4.diff`).

**cab1 (ndis650, 22.52.6.815) vs cab2 (ndis650, 22.54.0.65)** — ровно 1 отличающаяся строка:
- L13 `DriverVer`: `06/11/2026,22.52.6.815` → `06/11/2026,22.54.0.65` (смещение `0x00d4`). Всё остальное (HWID, CatalogFile `usbwifi_ndis650.cat`, параметры, KMDF 1.15, строки) — байт-в-байт идентично. Размер 6709 → 6708 (на 1 байт короче номер версии).

**cab3 (ndis620, 22.55.51.119) vs cab4 (ndis620, 22.57.28.461)** — ровно 1 строка:
- L13 `DriverVer`: `06/11/2026,22.55.51.119` → `06/11/2026,22.57.28.461`. Остальное идентично (6412 = 6412 Б).

**cab1/cab2 (ndis650) vs cab3/cab4 (ndis620)** — 110 строк diff, отличия:
1. Имя файла/пакета: `; usbwifi_ndis650.inf` → `; usbwifi_ndis620.inf` (L2); `CatalogFile = usbwifi_ndis650.cat` → `usbwifi_ndis620.cat` (L12); `AddService = usbwifi_ndis650,…` → `usbwifi_ndis620,…` в обеих `.Services` секциях; `HKR, Ndi, Service, … "usbwifi_ndis650"` → `"usbwifi_ndis620"`; `ServiceBinary = %12%\usbwifi_ndis650.sys` → `%12%\usbwifi_ndis620.sys`; `[ZTOP.CopyFiles]`/`[SourceDisksNames]`/`[SourceDisksFiles]` — `usbwifi_ndis650.sys` → `usbwifi_ndis620.sys`; `KmdfService = usbwifi_ndis650, ztopmicro_wdfsect` → `usbwifi_ndis620, …`.
2. **DriverVer**: 22.52.6.815 / 22.54.0.65 → 22.55.51.119 / 22.57.28.461 (дата та же 06/11/2026).
3. **Удалён параметр `USBMode`** в cab3/cab4: нет 6 строк `Ndi\params\USBMode` (ParamDesc/default/type + 3 enum: USB 2.0, USB 3.0, Auto) и нет строки `USBMode = "USB Mode"` в [Strings] (L197 cab1). Это единственное отличие в наборе реестровых параметров.
4. **KMDF**: `KmdfLibraryVersion = 1.15` → **`1.9`** (cab3/cab4).
5. В cab3/cab4 в `[SourceDisksNames]` добавлена закомментированная строка `;1 = %DiskDescription%,zt9101d_drv.sys,,` (след предыдущего имени файла драйвера — `zt9101d_drv.sys`, вероятно ZT9101D) перед рабочей строкой.
6. Длины: 6709/6708 → 6412/6412 Б; 201 → 194 строк (CRLF).

**Одинаково во всех четырёх**: `[Version]` кроме CatalogFile/DriverVer (Signature/Class/ClassGuid/Provider/PnpLockdown=1), `[DestinationDirs]`, `[Manufacturer]`, все 4 HWID (в обеих архитектурах), `Include=netvwifibus.inf`, `Needs=VWiFiBus.*`, `Characteristics=0x84`, `BusType=15`, `*IfType=71`, `*MediaType=16`, `*PhysicalMediaType=9`, `Ndi\Service`, `LowerRange/UpperRange`, параметры `TraceSwitch`, `WirelessMode_24G`, `WirelessMode_5G`, `HeMcsMap`, `Vht24gOn` (значения и enum идентичны), EventLog (`netevent.dll`, TypesSupported=7), `[ZTOP.Service]` (ServiceType=1/StartType=3/ErrorControl=1/LoadOrderGroup=NDIS), Wdf-секции, `[Strings]` (кроме USBMode), CoInstallers-заглушки. Т.е. cab1..cab4 — это 4 сборки одного и того же ZTOP-драйвера: два варианта ndis650 (новый, KMDF 1.15, USBMode) и два варианта ndis620 (старый, KMDF 1.9, без USBMode); различаются только номера версий и (между семействами) имя/каталог/сервис/USBMode/KMDF.

---

## 3. CAT cab1 — `usbwifi_ndis650.cat` (SHA-256 `0c0ccd2d…5aa4`, 11741 Б)

`file` → `DER Encoded PKCS#7 Signed Data`. Внешний `SEQUENCE` `0x0000` len 11737 (hl=4) покрывает файл целиком (4+11737 = 11741). Разбор: `openssl asn1parse -inform DER -i` (`cat1_asn1parse.txt`, 794 строки), `openssl pkcs7 -print` (`cat1_pkcs7_print.txt`), собственный walker `der_walk.py` (`cat1_der_walk.txt`, 795 строк с offset'ами) — три независимых разбора сходятся.

### 3.1 Структура (ContentInfo → SignedData)

| Смещение | Элемент | Значение |
|---|---|---|
| `0x0000` | `SEQUENCE` (ContentInfo) | len 11737 |
| `0x0004` | `OBJECT IDENTIFIER` | `1.2.840.113549.1.7.2` (`pkcs7-signedData`) |
| `0x000f` | `[0] EXPLICIT` | len 11722 |
| `0x0013` | `SEQUENCE` (SignedData) | len 11718 |
| `0x0017` | `INTEGER` | `01` → **SignedData version = 1** (одна подпись, нет countersignature-атрибута старого типа) |
| `0x001a` | `SET` (digestAlgorithms) | `sha256` (`2.16.840.1.101.3.4.2.1`) + NULL (`0x001e`…`0x0029`) |
| `0x002b` | `SEQUENCE` (encapContentInfo) | `contentType` = **`1.3.6.1.4.1.311.10.1`** (`szOID_CATALOG_LIST`) — нестандартный тип содержимого каталога (не pkcs7-data) |
| `0x003a` | `[0] EXPLICIT` (eContent) | len 1944, внутри — CTL-подобная структура (§3.2) |
| `0x07d6` | `[0] IMPLICIT` (certificates) | len 2920, 2 сертификата (§3.4): `0x07da` (len 1407) и `0x0d5d` (len 1505); `crls` отсутствует |
| `0x1342` | `SET` (signerInfos) | len 6807 → один SignerInfo `0x1346` (§3.5) |

### 3.2 Содержимое каталога (eContent, `0x003e` SEQUENCE len 1940)

| Смещение | Элемент | Значение |
|---|---|---|
| `0x0042` | `SEQUENCE` | `{ OID 1.3.6.1.4.1.311.12.1.1 }` — заголовок списка каталога (szOID_CATALOG_LIST_HEADER) |
| `0x0050` | `OCTET STRING` len 16 | `d2cb91447fe7db4babc342d4900169b1` (16-байтовый GUID/идентификатор каталога) |
| `0x0062` | `UTCTime` | `260624094007Z` = **2026-06-24 09:40:07 UTC** (время формирования каталога) |
| `0x0071` | `SEQUENCE` | `{ OID 1.3.6.1.4.1.311.12.1.3, NULL }` (признак формата v2/списка) |
| `0x0081` | `SEQUENCE` (список членов) | len 912 → 4 члена (§3.3) |
| `0x0415` | `[0] EXPLICIT` (атрибуты каталога) | len 957 → 11 атрибутов (§3.3.2) |

### 3.3 Члены каталога (MemberInfo) и хэши

Каждый член — `SEQUENCE { OCTET STRING(хэш), SET(атрибуты) }`; имя файла лежит в атрибуте `1.3.6.1.4.1.311.12.2.1` (CATALOG_LIST_MEMBER): `SEQUENCE { BMPString "File", INTEGER 0x10010001, OCTET STRING(UTF-16LE имя) }`; OS-тег — `BMPString "OSAttr"`, INTEGER `0x10010001`, OCTET STRING `"2:10.0"` (UTF-16LE).

| # | Смещение | Хэш члена (id) | Алгоритм | Файл (File) | OSAttr | Ссылка SPC (`1.3.6.1.4.1.311.2.1.4`) |
|---|---|---|---|---|---|---|
| 1 | `0x0085` | `0d4fd355670f7be87a8227b5162bca012b43e8078acb1322043f7b3ef23ebf8c` | SHA-256 (32 Б) | `usbwifi_ndis650.sys` (`0x0118`, UTF-16LE) | `2:10.0` | `1.3.6.1.4.1.311.2.1.15` (SPC_PE_IMAGE_DATA) + sha256 `0d4fd355…bf8c` (`0x017f`) |
| 2 | `0x01a5` | `44b7d676b61d47c63a6b255ff634f61224d62d779e5c3b00e104b89ce56a46ea` | SHA-256 | `usbwifi_ndis650.inf` (`0x0234`) | `2:10.0` | `1.3.6.1.4.1.311.2.1.25` (SPC_CAB_DATA) + sha256 `44b7d676…46ea` (`0x0293`) |
| 3 | `0x02b8` | `a15a4b22f2bfa841e5a2b9517755ad38b8d2c9ab` | SHA-1 (20 Б) | `usbwifi_ndis650.inf` (`0x033b`) | `2:10.0` | нет |
| 4 | `0x0368` | `cbd1bc3b4f9feb927a7186dde5502d7f623e51c3` | SHA-1 (20 Б) | `usbwifi_ndis650.sys` (`0x03eb`) | `2:10.0` | нет |

Атрибут `1.3.6.1.4.1.311.12.2.3` (CATALOG_LIST_MEMBER_V2) у членов 1–4: значения `[0]` (член 1), `[2]` (член 2), `[2]` (член 3), `[0]` (член 4) — пустые контекстные теги (флаги версии/платформы, декодируются как пустые).

**Сверка хэшей (перепроверено, см. `w5_checks.txt` §5):**
- `sha256(cabs/cab1/usbwifi_ndis650.inf)` = `44b7d676…46ea` = член 2 (и SHA-1 `a15a4b22…c9ab` = член 3);
- `sha256(cabs/cab1/usbwifi_ndis650.sys)` = `b2c49fb3…34f4`, **не равен** члену 1, потому что для PE-файлов в каталоге хранится Authenticode-хэш (SHA-256 по файлу без поля CheckSum, без Security Directory и без таблицы сертификатов). Пересчёт с этими исключениями (pefile/struct, `certoff=1073152`, `certlen=17896`) даёт `0d4fd355…bf8c` = член 1; SHA-1-вариант PE-хэша = `cbd1bc3b…51c3` = член 4. Каталог полностью покрывает оба файла, подмены нет.

### 3.3.2 Атрибуты каталога (`0x0415`, 11 шт., все с OID `1.3.6.1.4.1.311.12.2.1`; внутри `SEQUENCE { BMPString имя, INTEGER 0x10010001, OCTET STRING(UTF-16LE значение) }`)

| # | Смещение | Имя | Значение |
|---|---|---|---|
| 1 | `0x041d` | `Qualification Level` | `1000` |
| 2 | `0x0469` | `DTC` | `1` |
| 3 | `0x0490` | `Submission ID` | `80734740_14247494196853918_1152921505701292624` |
| 4 | `0x0526` | `BundleID` | `cf302950-426f-43b6-8635-89f32a2480e5` |
| 5 | `0x059c` | `Universal` | `False` |
| 6 | `0x05d6` | `Declarative` | `False` |
| 7 | `0x0614` | `OS` | `_v100_X64_25H2` (Windows 10/11 x64, 25H2) |
| 8 | `0x0652` | `HWID4` | `usb\vid_350b&pid_6126&mi_02` |
| 9 | `0x06b0` | `HWID3` | `usb\vid_350b&pid_6126&rev_0200` |
| 10 | `0x0714` | `HWID2` | `usb\vid_350b&pid_9612&mi_02` |
| 11 | `0x0772` | `HWID1` | `usb\vid_350b&pid_9612&rev_0200` |

(`Qualification Level 1000` + `DTC 1` + `Submission ID`/`BundleID` — признаки WHQL-сабмишена в Microsoft Hardware Dev Center; HWID1..4 совпадают с моделями INF; `OS = _v100_X64_25H2` — каталог заявлен под x64 Windows 10/11 25H2.)

### 3.4 Сертификаты (2 шт. в каталоге; `openssl x509 -text` → `signer_cert.txt`, `ca_cert.txt`)

**Сертификат подписанта (leaf, `0x07da`, 1407 Б):**
- Subject: `C=US, ST=Washington, L=Redmond, O=Microsoft Corporation, CN=Microsoft Windows Hardware Compatibility Publisher`
- Issuer: `C=US, ST=Washington, L=Redmond, O=Microsoft Corporation, CN=Microsoft Windows Third Party Component CA 2012`
- Serial: `0x330000013C4A61FB3578D2B6DD00000000013C`
- notBefore: `Nov 13 19:59:40 2025 GMT`; notAfter: `Nov 10 19:59:40 2026 GMT`
- SHA-256 отпечаток: `2E:80:72:DE:D0:75:C6:B6:C0:DF:8C:36:4E:9D:12:31:95:77:11:49:91:F2:45:5E:BC:4B:36:4B:36:7F:7D:BA`
- Ключ: **RSA 2048 бит**; подпись сертификата: `sha256WithRSAEncryption`
- Extensions: EKU = `1.3.6.1.4.1.311.10.3.39` (WHQL/Windows Hardware Driver Verification), `1.3.6.1.4.1.311.10.3.5` (Windows Hardware Driver), `Code Signing` (1.3.6.1.5.5.7.3.3); Basic Constraints `CA:FALSE`; SKI `FD:BF:20:3D:74:70:E8:99:80:2F:99:36:62:FE:57:FC:C5:4F:1B:36`; SAN `DirName:/OU=Microsoft Ireland Operations Limited/serialNumber=232825+506244`; AKI `61:71:A7:87:AF:FF:69:D5:21:76:4F:52:93:28:00:BE:79:12:AB:84`.

**Промежуточный CA (`0x0d5d`, 1505 Б):**
- Subject: `…, CN=Microsoft Windows Third Party Component CA 2012`; Issuer: `…, CN=Microsoft Root Certificate Authority 2010`
- Serial: `0x610BAAC1000000000009` (= 458284767138823343702025)
- notBefore: `Apr 18 23:48:38 2012 GMT`; notAfter: `Apr 18 23:58:38 2027 GMT`
- RSA 2048 бит, `sha256WithRSAEncryption`, `CA:TRUE` (critical); SHA-256 отпечаток `9D:08:97:3E:4D:10:8D:A4:0A:1A:0B:27:41:80:E1:73:71:13:4B:4D:D1:62:1F:A5:C1:F1:31:B7:39:B4:B8:23`.
- Корневой `Microsoft Root Certificate Authority 2010` в файл не включён (обычная практика — корень в хранилище ОС). На момент подписи (2026-06-24) leaf действителен (2025-11-13…2026-11-10), CA действителен (2012-04-18…2027-04-18).

### 3.5 SignerInfo (`0x1346`, len 6803) и алгоритмы

| Смещение | Поле | Значение |
|---|---|---|
| `0x134a` | version | `1` |
| `0x134d` | `issuerAndSerialNumber` | issuer = `CN=Microsoft Windows Third Party Component CA 2012, O=Microsoft Corporation, L=Redmond, ST=Washington, C=US`; serial = `0x330000013C4A61FB3578D2B6DD00000000013C` (совпадает с leaf-сертификатом) |
| `0x13f6` | `digestAlgorithm` | `sha256` (`2.16.840.1.101.3.4.2.1`) + NULL |
| `0x1405` | `[0] IMPLICIT signedAttrs` | len 272 (`0x1409`…`0x1519`) |
| `0x1519` | `signatureAlgorithm` | `rsaEncryption` (`1.2.840.113549.1.1.1`) + NULL → **RSASSA-PKCS1-v1_5** (хэш задан отдельно: SHA-256) ⇒ фактически `sha256WithRSAEncryption` (`1.2.840.113549.1.1.11`) |
| `0x1528` | `signature` | OCTET STRING 256 Б (`0x152c`…`0x162c`) — RSA-2048 |
| `0x162c` | `[1] IMPLICIT unsignedAttrs` | len 6061: **RFC3161 timestamp** (`0x1634` OID `1.3.6.1.4.1.311.3.3.1`) |

**signedAttrs (`0x1409`–`0x1519`), 4 атрибута:**
1. `contentType` (1.2.840.113549.1.9.3) = `1.3.6.1.4.1.311.10.1` (`0x140b`, `0x1418`);
2. `1.3.6.1.4.1.311.2.1.11` (SPC_STATEMENT_TYPE, `0x1425`) = `1.3.6.1.4.1.311.2.1.21` (`0x1435`) — «Microsoft Individual Code Signing» (statement type; `openssl pkcs7 -print` показывает имя `Microsoft Individual Code Signing`);
3. `messageDigest` (1.2.840.113549.1.9.4, `0x1443`) = `32837e3b8ae15b249ae45ccbbb3c786fdd7d723e3dd2fb842d7a6fe687b3e7f9` (`0x1450`) — совпадает с `sha256(raw[0x42:0x7d6])`, т.е. SHA-256 значения SEQUENCE содержимого каталога (перебор границ: единственное совпадение);
4. `1.3.6.1.4.1.311.2.1.12` (SPC_SP_OPUS_INFO, `0x1475`):
   - `programName` (`[0]` BMP UTF-16BE, `0x148b`, 98 Б) = **`Shenzhen Century Innovation Display Elect Co. Ltd`**;
   - `moreInfo` (`[1]` `[0]` IA5String, `0x14f1`) = **`https://www.microsoft.com/en-us/windows `** (с хвостовым пробелом, 40 символов).

**Проверка подписи (статически, без цепочки):** `signedAttrs` пере-тегирован `[0]`→`SET` (байты те же, `signedattrs.der`), подпись `sig.bin` = `raw[0x152c:0x152c+256]`; `openssl dgst -sha256 -verify signer_pub.pem -signature sig.bin signedattrs.der` → **`Verified OK`**. (`openssl cms -verify` на этом файле не работает: нестандартный eContentType `1.3.6.1.4.1.311.10.1`, см. `cat1_cms_verify.txt` — ошибка разбора CMS, а не подписи.)

### 3.6 Unsigned attribute: RFC3161 timestamp (`0x1634`, OID `1.3.6.1.4.1.311.3.3.1`)

Внутри — вложенный `ContentInfo` (`0x1648`, `pkcs7-signedData`, 6041 Б, вырезан в `ts_token.der`):
- SignedData version = `3`; digestAlg `sha256` (`0x1662`); eContentType = `1.2.840.113549.1.9.16.1.4` (`id-ct-TSTInfo`, `0x1673`); eContent — OCTET STRING 325 Б (`0x1684`), внутри TSTInfo: version 1, policy `1.3.6.1.4.1.601.10.3.1`, hashAlgorithm `sha256`, `hashedMessage` = `617bcba0680f54ec595f680f1206fe371f2d2ec7484a774e2fb492a2967d8df2`, `genTime` = **`20260625114219.904Z`** (2026-06-25 11:42:19.904 UTC), serial `0x6A354BC7CF84`.
  - `hashedMessage` совпал с `sha256(signature bytes raw[0x152c:…+256])` (`w5_checks.txt` §6) — timestamp привязан именно к подписи каталога.
- Сертификаты токена (`[0]` `0x0189` в `ts_token.der`, 2 шт.: `0x018d` 1832 Б и `0x08b9` 1905 Б):
  - TSA signer: Subject `C=US, ST=Washington, L=Redmond, O=Microsoft Ireland Operations Limited, OU=nShield TSS ESN:401A-05E0-D947, CN=Microsoft Time-Stamp Service`; Issuer `CN=Microsoft Time-Stamp PCA 2010`; serial `0x33000002195EB2D85475F4B18D000100000219`; valid `250814184826Z`–`261113184826Z` (2025-08-14…2026-11-13); подпись `sha256WithRSAEncryption`.
  - PCA: Subject `CN=Microsoft Time-Stamp PCA 2010`, Issuer `CN=Microsoft Root Certificate Authority 2010`, serial `0x3300000015C5E76B9E029B4999000000000015`, valid `210930182225Z`–`300930183225Z` (2021-09-30…2030-09-30).
  - В signedAttrs TSA-токена — `1.2.840.113549.1.9.16.2.47` (`id-aa-signingCertificateV2`, `0x148c`) с ESSCertIDv2 хэшем сертификата TSA `dc917eb7…ed86`; `messageDigest` (`0x145a`) = `0116ce333a956a18cb545abf0c8a03eaa8f062571e0872372b2c3b9ec83a05a1`.
- Классической counter-signature (`1.2.840.113549.1.9.6`) и вложенных подписей (`1.3.6.1.4.1.311.2.4.1`) в файле НЕТ (поиск DER-байтов OID: `2a864886f70d010906` → −1, `2b060104018237020401` → −1, `2b06010401823702040f` → −1). UAP/`1.3.6.1.4.1.311.2.4.1` отсутствует. Одна подпись SignerInfo (SignedData version 1) + один RFC3161-штамп.

### 3.7 Итог по CAT cab1

- Формат: PKCS#7 **SignedData v1**, eContentType `1.3.6.1.4.1.311.10.1` (каталог драйверов Windows, CTL-структура с 4 членами: 2 SHA-256 + 2 SHA-1 наследие; OS-тег `2:10.0`; 11 атрибутов сабмишена, `OS=_v100_X64_25H2`, HWID1..4).
- Подписант: **Microsoft Windows Hardware Compatibility Publisher** (WHQL-сертификат, RSA 2048) → цепочка `Microsoft Windows Third Party Component CA 2012` → `Microsoft Root Certificate Authority 2010` (корень не в файле).
- Алгоритмы: digest **SHA-256**, подпись **RSA-2048 PKCS#1 v1.5** (signatureAlgorithm `rsaEncryption` 1.2.840.113549.1.1.1 + digest sha256 2.16.840.1.101.3.4.2.1; эквивалент sha256WithRSAEncryption 1.2.840.113549.1.1.11 — им же подписаны оба сертификата). Подпись проверена (`Verified OK`).
- Время: каталог `2026-06-24 09:40:07Z`; timestamp `2026-06-25 11:42:19.904Z` (RFC3161, Microsoft Time-Stamp Service → PCA 2010 → Root 2010).
- Атрибут `1.3.6.1.4.1.311.2.1.12` (SPC_SP_OPUS_INFO): programName = `Shenzhen Century Innovation Display Elect Co. Ltd`, url = `https://www.microsoft.com/en-us/windows`.
- SHA-256 файла каталога перепроверен: `0c0ccd2d7604a2443e508ae800f364828ad9f31349456ef704a512a0245e5aa4` (11 741 Б) — совпало с заданием.

---

## 4. CAT cab2..cab4 (кратко, для контекста)

| Файл | SHA-256 | Члены | Ветка |
|---|---|---|---|
| `cabs/cab2/usbwifi_ndis650.cat` (11734 Б) | `abf94ab5167723f6607ceb0dd628a8d73a39b2146d1b89fa9c651f91951c823a` | 4 члена, OSAttr `2:10.0`: SHA-256 `b2c7ec385db6be6096a6d76fc47bf35b4f0d036565c3694742d5d11a30c940f4` (sys), `d8b97d0d36d6113bce36ef07863691bae2a6ed29111885c8cafbf17f71f7111d` (inf); SHA-1 `3f1bbfc0c33d368dc61abed0ca90285833b5f262` (sys PE), `261c846dea4932f61cadebb33fa024cf39660e8b` (inf) | как cab1: `311.12.1.3`, sha256+SHA1-наследие, 11 атрибутов; подписант тот же (Hardware Compatibility Publisher ← CA 2012 ← Root 2010), время каталога `260624094007Z`; дамп — `cat2_der_walk.txt` |
| `cabs/cab3/usbwifi_ndis620.cat` (11602 Б) | `801caf9bfd2cebccb9934dd4297e0b291e39bf7e4d4b090881c9b9adb580a13a` | 2 члена, SHA-1: `743db2b460bc6268e37754f26de15c659a3dfc5c` (`usbwifi_ndis620.sys`), `dabe16aa32f7a7ffadbf9e8236ec39e0c515f710` (`usbwifi_ndis620.inf`), OSAttr `2:6.1` | старая схема: `311.12.1.2` в заголовке, хэши SHA-1 (1.3.14.3.2.26), атрибуты-члены `311.12.2.2` с GUID `{C689AAB8-8E78-11D0-8C47-00C04FC295EE}` (sys, PE image) и `{DE351A42-8E59-11D0-8C47-00C04FC295EE}` (inf, cab data); подписант тот же |
| `cabs/cab4/usbwifi_ndis620.cat` (11602 Б) | `8732223a8955d6578f838eb792ad1900000b64057de70d4485348a7169c9cbd8` | 2 члена, SHA-1: `17619c73bd63f47f1e8bcc1707936770b774cc02` (sys), `a9f331a94eadc61abf4e956ea4c1b3b991807ba2` (inf), OSAttr `2:6.1` | как cab3 |

Хэши членов cab3/cab4 сверены с файлами (SHA-1 PE-хэш для .sys и SHA-1 файла для .inf — совпали, `w5_checks.txt` §5). Цепочка подписи и алгоритмы у cab2..cab4 те же (SHA-256 digest, RSA-2048, `sha256WithRSAEncryption`; `openssl pkcs7 -print_certs` / `asn1parse` — одинаковые subject/issuer, `cat3_der_walk.txt`). Все 4 каталога «родные» для своих `.inf`/`.sys`.

---

## 5. Наблюдения и ограничения

- В INF cab1 нет `DriverPackageDisplayName`, нет CompatibleIDs, нет `DelReg`, нет `ClassInstall32`, нет активных CoInstallers — перечисленные в задании поля присутствуют ровно в том объёме, что выше.
- Значения реестра в [ZTOP.reg] — строковые (REG_SZ), т.к. флаг `0`; «тип» enum в NDI-параметрах — это строка `"enum"` (описание UI для вкладки «Дополнительно»), реальное значение параметра — строка из `default`/`enum`.
- `DTC = 1` в атрибутах каталога и `OS = _v100_X64_25H2` — каталог оформлен под x64 Windows 10/11 25H2, при этом INF содержит и NTx86-ветку.
- Подпись каталога проверена только криптографически по ключу leaf-сертификата (без проверки цепочки/отзыва/корня) — корень в файл не входит, сеть не использовалась.
- `openssl cms -verify` неприменим (нестандартный eContentType) — использована ручная RSA-проверка по signedAttrs (`Verified OK`).

---

## 6. Файлы (все в `out/wave-a/S1/evidence/w5_infcat/`, кроме этого отчёта)

- `w5_checks.txt` — журнал команд и результатов (sha256/sha1, Verified OK, сверка хэшей, diff-статистика).
- `inf_offsets.py`, `inf_offsets.json` — оффсеты/номера строк ключевых строк всех 4 INF + sha256/CRLF/BOM.
- `der_walk.py` — минимальный ASN.1 DER-walker (TAG/LEN/OID/BMPString/UTCTime/OCTET STRING, печать offset'ов).
- `cat1_asn1parse.txt`, `cat1_pkcs7_print.txt`, `cat1_certs.txt`, `cat1_certs.pem`, `certpart01`, `certpart02` — вывод openssl по cab1.cat.
- `signer_cert.txt`, `ca_cert.txt`, `signer_pub.pem` — текстовые дампы сертификатов и публичный ключ подписанта.
- `cat1_der_walk.txt` — DER-дамп cab1.cat (795 строк, с offset'ами).
- `cat3_der_walk.txt` — DER-дамп cab3.cat (для сравнения форматов).
- `signedattrs.der`, `sig.bin` — входные данные для `openssl dgst -verify` (Verified OK).
- `cat1_cms_verify.txt` — неудачная попытка `openssl cms -verify` (нестандартный eContentType).
- `ts_token.der`, `ts_token_walk.txt` — вырезанный RFC3161-токен (6041 Б) и его дамп.
- `inf_cab1_vs_cab2.diff`, `inf_cab1_vs_cab3.diff`, `inf_cab1_vs_cab4.diff`, `inf_cab3_vs_cab4.diff` — diff -u.
- Отчёт: `out/wave-a/S1/inf_cat_notes.md` (этот файл).
