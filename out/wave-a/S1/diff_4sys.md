# W4. Сравнение 4 бинарей драйвера `usbwifi_ndis650/620` (x64/x86)

Дата прогона: 2026-12-17. Инструменты: `sha256sum`, `pefile 2024.8.26` (venv `C:/Users/osakadrift/wifi6-re/.venv`), `rg 15.1.0` (`rg -a -o PATTERN file | wc -l`), python-скрипты.
Все скрипты и логи: `out/wave-a/S1/evidence/w4_diff/` (`pe_facts.py/.json`, `counts.sh/counts.tsv`, `wdi_sets.py/.txt` + `wdi_strings.json`, `wdi_breakdown.py/.txt`, `imports.py/.txt`, `string_ctx.py/.txt`, `allsets.py/.txt`, `semantic_diff.py/.txt`, `sha256_all.txt`).

## 1. Перепроверка SHA256 (sha256sum)

| Файл | SHA256 (совпал с ТЗ) | Размер, Б |
|---|---|---|
| cab1/usbwifi_ndis650.sys | `b2c49fb30abe84a59a0f8d04fab17d296a7ab7fce155870e5939872c210034f4` | 1 091 048 |
| cab2/usbwifi_ndis650.sys | `12f89a032eaf294ad595681e3c779d4f8057aae4c3fc24b9e8b9f0d594b57cdf` | 1 011 208 |
| cab3/usbwifi_ndis620.sys | `f723a6a68c223bf23ca9337b500b42d6385aec19cb05745569068a2ea08753ba` | 919 584 |
| cab4/usbwifi_ndis620.sys | `7d25884b7ca30b85e7f30be124ffcb94745b6510764fe64a90a295ab41913d4f` | 875 552 |

Все 4 хеша совпали с ТЗ. `sha256sum` также по .cat/.inf — `sha256_all.txt`.

## 2. PE-факты

| Поле | cab1 ndis650 x64 | cab2 ndis650 x86 | cab3 ndis620 x64 | cab4 ndis620 x86 |
|---|---|---|---|---|
| Machine | 0x8664 (AMD64) | 0x14c (I386) | 0x8664 | 0x14c |
| TimeDateStamp (dec) | 1781189633 | 1781189739 | 1781189844 | 1781189933 |
| TimeDateStamp (UTC) | 2026-06-11T14:53:53Z | 2026-06-11T14:55:39Z | 2026-06-11T14:57:24Z | 2026-06-11T14:58:53Z |
| ImageBase | 0x140000000 | 0x400000 | 0x140000000 | 0x400000 |
| SizeOfImage | 2199552 | 1884160 | 2035712 | 1765376 |
| SizeOfHeaders | 1024 | 1024 | 1024 | 1024 |
| AddressOfEntryPoint (RVA) | 0xa7b00 | 0xa3d50 | 0x11a0 | 0x1140 |
| CheckSum | 0x110612 | 0x103038 | 0xee10c | 0xe005f |
| Subsystem | 1 (NATIVE) | 1 (NATIVE) | 1 (NATIVE) | 1 (NATIVE) |
| OS version | 10.0 | 10.0 | 10.0 | 10.0 |
| Subsystem version | **10.0** | **10.0** | **6.1** | **6.1** |
| DllCharacteristics | 0x4160 | 0x4140 | 0x4160 | 0x4540 |
| Security directory (cert table) | VA 0x106000, 17 896 Б | VA 0xf2a00, 17 416 Б | VA 0xdd000, 14 368 Б | VA 0xd2400, 14 368 Б |
| Load config size | 0x118 | 0xac | 0x118 | 0x40 |
| Uniq ASCII strings (len>=4) | 7182 | 7446 | 6104 | 6483 |
| Uniq «семантических» строк (len>=8) | 3967 | 3598 | 3190 | 3150 |

Времена UTC перепроверены независимо: `date -u -d @1781189633` → `2026-06-11T14:53:53Z` и т.д. Порядок марок = порядок сборки: 650x64 → 650x86 → 620x64 → 620x86 (все в один день, интервалы 106/105/89 с).

### 2.1 Секции (name, VirtualSize / SizeOfRawData)

| cab1 | cab2 | cab3 | cab4 |
|---|---|---|---|
| .text 856529/856576 | .text 813734/814080 | .text 730372/730624 | .text 705604/706048 |
| .rdata 69612/69632 | .rdata 30952/31232 | .rdata 36372/36864 | .rdata 16568/16896 |
| .data 1219508/106496 | .data 982324/99840 | .data 1221908/105984 | .data 983412/99328 |
| .pdata 26640/27136 | — | .pdata 21996/22016 | — |
| PAGE 3776/4096 | PAGE 3380/3584 | PAGE 1623/2048 | PAGE 1405/1536 |
| INIT 3418/3584 | INIT 3026/3072 | INIT 3266/3584 | INIT 2858/3072 |
| .reloc 4148/4608 | .reloc 40592/40960 | .reloc 2612/3072 | .reloc 32944/33280 |

Наборы секций совпадают с ожиданием arch: `.pdata` только у x64, `.reloc` у x86 в ~10 раз больше (32-битные релокации). `.data` хранит в основном неинициализированные данные (VSize >> RawSize).

### 2.2 Импорты (DLL и число функций)

| DLL | cab1 | cab2 | cab3 | cab4 |
|---|---|---|---|---|
| NDIS.SYS | 32 | 32 | 35 | 35 |
| ntoskrnl.exe | 58 | 57 | 53 | 54 |
| NETIO.SYS | 2 | 2 | — | — |
| HAL.dll | 1 | 6 | 1 | 4 |
| WDFLDR.SYS | 4 | 4 | 4 | 4 |
| **Всего DLL** | **5** | **5** | **4** | **4** |

Delay-import нет ни в одном файле. Версии DLL в PE не хранятся (только имена); номер NDIS определяется ниже по строкам/импортам.

Ключевые различия импортов NDIS.SYS:
- только в cab1/cab2 (ndis650): `NdisMRegisterWdiMiniportDriver`, `NdisMDeregisterWdiMiniportDriver`, `NdisAllocateMemoryWithTag`, `NdisWriteConfiguration`.
- только в cab3/cab4 (ndis620): `NdisMRegisterMiniportDriver`, `NdisMDeregisterMiniportDriver`, `NdisMSetMiniportAttributes`, `NdisMSendNetBufferListsComplete`, `NdisMNetPnPEvent`, `NdisMAllocatePort`, `NdisMFreePort`.
- только в cab1/cab2: NETIO.SYS `WskCaptureProviderNPI` / `WskReleaseProviderNPI` (Wsk-клиент).
- `NdisGetVersion` импортируется во всех 4 (используется для рантайм-проверки версии NDIS).

ntoskrnl/HAL отличия — arch-специфичные: x86 (cab2/cab4) тянет `KeGetCurrentIrql`, `KfAcquireSpinLock`, `KfReleaseSpinLock`, `KfLowerIrql`, `InterlockedPushEntrySList`, `KeQuerySystemTime`, `KeTickCount`, `RtlUnwind`; x64 (cab1/cab3) — `ExpInterlockedPushEntrySList`, `KeAcquireSpinLockRaiseToDpc`, `KfRaiseIrql`. Плюс `KeBugCheckEx` есть только в cab3/cab4.

### 2.3 PDB-пути (RSDS, debug directory type 2)

| Файл | PDB | GUID | Age |
|---|---|---|---|
| cab1 | `D:\jenkins\workspace\aceV100_win_daily_build\wifi_driver\src\os\windows\ndis\ndis650\usbwifi_ndis650\x64\Release\usbwifi_ndis650.pdb` | f3bb434fb715274ba1bdf381bd61fcd0 | 1 |
| cab2 | `D:\jenkins\workspace\aceV100_win_daily_build\wifi_driver\src\os\windows\ndis\ndis650\usbwifi_ndis650\Release\usbwifi_ndis650.pdb` | d0fc1266bac96b4eacc48aac694ed9fd | 1 |
| cab3 | `D:\jenkins\workspace\aceV100_win_daily_build\wifi_driver\src\os\windows\ndis\ndis620\usbwifi_ndis620\x64\Release\usbwifi_ndis620.pdb` | 5a8edfda9a61ee4e811774354ab4ceea | 1 |
| cab4 | `D:\jenkins\workspace\aceV100_win_daily_build\wifi_driver\src\os\windows\ndis\ndis620\usbwifi_ndis620\Release\usbwifi_ndis620.pdb` | 5fd74b241149ec42af587e254ec18d9d | 1 |

Все 4: один и тот же Jenkins-job и корень `...\wifi_driver\src\os\windows\ndis\`; разные только подкаталоги `ndis650`/`ndis620`, и у x64 в путь добавлен `\x64\`, у x86 — нет. Debug directory содержит также запись type 13 (ILTCG/repro), TimeDateStamp отладки совпадает с TimeDateStamp файла. `FileInfo`/version resource отсутствует во всех 4 (пустой словарь version_info).

### 2.4 Упоминания версии NDIS

Отдельной строки `NDIS 6.50` / `NDIS 6.20` или поля `NDIS_OBJECT_HEADER` в бинарях **нет** (rg-счётчики `NDIS 6\.50`, `NDIS 6\.20`, `NDIS_OBJECT_HEADER` = 0 во всех 4). Версия NDIS видна косвенно:
- cab1/cab2: строки `[%s][WDI], NDIS Version < NDIS_VERSION_BASE_6_50`, `[%s][WDI], NDIS Version >= NDIS_VERSION_BASE_6_50`, `Ndis 6.5 configuration`; импорт `NdisMRegisterWdiMiniportDriver`. Т.е. драйвер на старте сравнивает `NdisGetVersion()` с 6.50 и выбирает WDI-путь.
- cab3/cab4: строки `[%s]Allocate Ndis 6.2 ExtAPAttributes Fail`, `[%s]Allocate Ndis 6.30 WFDAttributes Fail`, `[%s]Allocate Ndis 6.30 pInterfaceAddressList Failure!`, `[%s][WARNING]NDIS6.0 ~ NDIS6.4 OID: Unsupport!!` (есть и в 650), импорт классического `NdisMRegisterMiniportDriver`.
- Дополнительно из INF (не часть .sys, для контекста): `DriverVer = 06/11/2026,22.52.6.815` (650) против `06/11/2026,22.55.51.119` (620).

## 3. Счётчики шаблонов (`rg -a -o PATTERN file | wc -l`)

Скрипт `counts.sh`, вывод `counts.tsv`. Порядок столбцов: cab1, cab2, cab3, cab4.

| Паттерн | cab1 | cab2 | cab3 | cab4 |
|---|---|---|---|---|
| `WDI_AUTH_ALGO` | 0 | 0 | 0 | 0 |
| `WPA3` | 1 | 1 | 1 | 1 |
| `SAE` | 30 | 17 | 4 | 4 |
| `802\.?1[Xx]` | 1 | 1 | 1 | 1 |
| `EAPOL` | 3 | 2 | 2 | 2 |
| `GCMP` | 3 | 1 | 1 | 1 |
| `CCMP` | 5 | 4 | 3 | 3 |
| `WDI_TLV` | 345 | 7 | 0 | 0 |
| `OID_WDI_` | 45 | 45 | 0 | 0 |
| `WDI_OID_` | 58 | 58 | 1 | 1 |
| `WDI_TASK` | 16 | 16 | 0 | 0 |
| `(?i)enterprise` | 0 | 0 | 0 | 0 |
| `AES` | 3 | 3 | 1 | 1 |
| `PMKID` | 1 | 0 | 1 | 1 |
| `OWE` | 18 | 10 | 11 | 11 |
| `(?i)RWNX` | 108 | 108 | 108 | 108 |
| `mac80211` | 63 | 63 | 63 | 63 |
| `wpa\.c` | 1 | 1 | 1 | 1 |
| `IHV_` | 39 | 34 | 22 | 22 |
| `WDI_` (всего) | 492 | 153 | 1 | 1 |
| `8.02.1`-варианты: `802\.11` | 0 | 0 | 0 | 0 |
| `NDIS 6\.50` | 0 | 0 | 0 | 0 |
| `NDIS 6\.20` | 0 | 0 | 0 | 0 |
| `NDIS_VERSION_BASE_6_50` | 2 | 2 | 0 | 0 |
| `NATIVE_OID_` | 0 | 0 | 45 | 45 |
| `N6_` | 43 | 43 | 33 | 33 |
| `NdisMRegisterWdiMiniportDriver` | 1 | 1 | 0 | 0 |
| `NdisMRegisterMiniportDriver` | 0 | 0 | 3 | 3 |
| `Wsk` | 5 | 5 | 0 | 0 |
| `DOT11_` | 48 | 47 | 69 | 69 |
| `OID_DOT11_` | 33 | 33 | 50 | 50 |

Расшифровка/оговорки по шаблонам:
- `OWE` как подстрока ловит `*_POWER_*` (напр. `DISASSOC_BAD_POWER`, `OID_WDI_SET_POWER_STATE`) — это НЕ OWE (Opportunistic Wireless Encryption) в чистом виде; единственное настоящее срабатывание — `WDI_TLV_OWE_DH_IE` в cab1 (1 шт.), в cab2/cab3/cab4 строки `OWE_DH_IE` нет.
- `AES` в cab1/cab2 = подстроки в `SAESemaphore`, `[SAE] ...`; в cab3/cab4 — только `SAESemaphore`.
- `802\.?1[Xx]` — единственное совпадение во всех 4 — идентификатор `IEEE8021X_FAILED` (регэксп на `802.11` даёт 0, т.к. строки вида `IEEE80211_*` не содержат точку; их много — 130-150 уникальных строк на файл, см. `string_ctx.txt`).
- `enterprise` (case-insensitive) — 0 во всех 4: enterprise-режимов (802.1X/EAP) в драйвере нет вообще.
- `WPA3` — 1 во всех 4, это одна и та же строка `===> WLAN_CIPHER_SUITE_CCMP with SAE (WPA3-Personal)`.
- `RWNX`/`mac80211`/`wpa.c` — одинаковые значения во всех 4 (108/63/1): общий код ядра rwnx/mac80211 не зависит от NDIS-варианта; `mac80211` — это в основном 35 путей исходников `...\src\mac80211\mac80211_windows\*.c`.
- Широких (UTF-16) вариантов этих строк нет: подсчёт utf-16le по `802.11, WPA3, SAE, EAPOL, GCMP, CCMP, OWE, WDI_TLV, enterprise, PMKID, WPA, PMF, WPA2` = 0 во всех 4 (`wdi_sets.txt`).

## 4. Уникальные строки с `WDI_` (python-множества)

Метод: все ASCII-строки длиной >=4 (`[\x20-\x7e]{4,}`), фильтр `'WDI_' in s`, множество, сравнение. Скрипт `wdi_sets.py`, данные `wdi_strings.json`.

| Метрика | cab1 | cab2 | cab3 | cab4 |
|---|---|---|---|---|
| Уникальных строк с `WDI_` | 486 | 151 | 1 | 1 |
| из них `WDI_TLV_*` | 340 | 5 | 0 | 0 |
| `OID_WDI_*` (TASK/GET/SET/прочие) | 43 | 43 | 0 | 0 |
| `WDI_OID_*` (все) | 49 | 49 | 0 | 0 |
| прочие `WDI_*` (имена функций/сообщения) | 32 | 32 | 1 | 1 |

Пересечения:
- cab1 ∩ cab2 = 151, только в cab1 = 335, только в cab2 = **0** → множество WDI-строк x86 (cab2) — строгое подмножество x64; вся разница 335 строк = `WDI_TLV_*`.
- cab1 ∩ cab3 = 1, только в cab1 = 485, только в cab3 = 0.
- cab1 ∩ cab4 = 1, только в cab1 = 485, только в cab4 = 0.
- cab2 ∩ cab3 = 1, только в cab2 = 150, только в cab3 = 0.
- cab3 == cab4 (множества WDI-строк идентичны; единственная строка `[%s]WDI_OID_TASK_DISCONNECT returns: 0x%08X`).

Единственная общая для всех строка — `[%s]WDI_OID_TASK_DISCONNECT returns: 0x%08X` (лог в общем коде).

Примеры строк, которые есть в cab1 (и cab2), но нет в cab3/cab4 (485 шт., 340 из них `WDI_TLV_*`):
- `D:\jenkins\workspace\aceV100_win_daily_build\wifi_driver\src\os\windows\ndis\ndis650\wdi\WDI_Extension.c`
- `OID_WDI_GET_ADAPTER_CAPABILITIES`, `OID_WDI_GET_BSS_ENTRY_LIST`, `OID_WDI_GET_STATISTICS`, `OID_WDI_GET_AUTO_POWER_SAVE`, `OID_WDI_GET_RECEIVE_COALESCING_MATCH_COUNT`, `OID_WDI_GET_NEXT_ACTION_FRAME_DIALOG_TOKEN`, `OID_WDI_SET_ADD_CIPHER_KEYS`, `OID_WDI_SET_DELETE_CIPHER_KEYS`, `OID_WDI_SET_DEFAULT_KEY_ID`, `OID_WDI_SET_SAE_AUTH_PARAMS`, `OID_WDI_SET_POWER_STATE`, `OID_WDI_SET_FAST_BSS_TRANSITION_PARAMETERS`, `OID_WDI_SET_ADD_PM_PROTOCOL_OFFLOAD`, `OID_WDI_SET_REMOVE_PM_PROTOCOL_OFFLOAD`, `OID_WDI_SET_PRIVACY_EXEMPTION_LIST`, `OID_WDI_SET_NETWORK_LIST_OFFLOAD`, `OID_WDI_SET_CONNECTION_QUALITY`, `OID_WDI_SET_RECEIVE_PACKET_FILTER`, `OID_WDI_SET_RECEIVE_COALESCING`, `OID_WDI_SET_MULTICAST_LIST`, `OID_WDI_SET_ADVERTISEMENT_INFORMATION`, `OID_WDI_SET_ADAPTER_CONFIGURATION`, `OID_WDI_SET_ADD_WOL_PATTERN`, `OID_WDI_SET_REMOVE_WOL_PATTERN`, `OID_WDI_SET_AUTO_POWER_SAVE`, `OID_WDI_IHV_REQUEST`, `OID_WDI_DEVICE_SERVICE_COMMAND`, `OID_WDI_ABORT_TASK`
- `OID_WDI_TASK_OPEN`, `OID_WDI_TASK_CLOSE`, `OID_WDI_TASK_CONNECT`, `OID_WDI_TASK_DISCONNECT`, `OID_WDI_TASK_SCAN`, `OID_WDI_TASK_ROAM`, `OID_WDI_TASK_CREATE_PORT`, `OID_WDI_TASK_DELETE_PORT`, `OID_WDI_TASK_START_AP`, `OID_WDI_TASK_STOP_AP`, `OID_WDI_TASK_SET_RADIO_STATE`, `OID_WDI_TASK_DOT11_RESET`, `OID_WDI_TASK_CHANGE_OPERATION_MODE`, `OID_WDI_TASK_SEND_AP_ASSOCIATION_RESPONSE`, `OID_WDI_TASK_SEND_REQUEST_ACTION_FRAME`, `OID_WDI_TASK_SEND_RESPONSE_ACTION_FRAME`
- `WDI_CIPHER_ALGO_*`, `WDI_CIPHER_KEY_TYPE_GROUP_KEY/IGTK/PAIRWISE_KEY`, `WDI_AddDatapathPeer/WDI_AddGroupPeer/WDI_DeleteDatapathPeer/WDI_DeleteGroupPeer`, `WDI_FreeRxFrame`, `WDI_NotifyDataInQueue`, `WDI_Initialize(), status 0x%x`, `[%s]====> WDI_SAE_REQUEST_TYPE_COMMIT_REQUEST`, `[%s]====> WDI_SAE_REQUEST_TYPE_CONFIRM_REQUEST`

Примеры строк, которых 335 и которые есть только в cab1 (x64 650), но НЕ в cab2 (x86 650) — все `WDI_TLV_*`:
`WDI_TLV_ACCESS_NETWORK_TYPE`, `WDI_TLV_ACTION_FRAME_BODY`, `WDI_TLV_AP_ATTRIBUTES`, `WDI_TLV_ASSOCIATION_REQUEST_FRAME`, `WDI_TLV_AUTH_ALGO_LIST`, `WDI_TLV_BSS_ENTRY`, `WDI_TLV_CIPHER_ALGORITHM`, `WDI_TLV_CIPHER_KEY_CCMP_KEY`(в cab2 есть), `WDI_TLV_CIPHER_KEY_GCMP_KEY`, `WDI_TLV_CIPHER_KEY_GCMP_256_KEY`, `WDI_TLV_CIPHER_KEY_BIP_GMAC_256_KEY`, `WDI_TLV_CONNECT_PARAMETERS`, `WDI_TLV_FT_PMKR0NAME`, `WDI_TLV_FTM_RESPONSE`, `WDI_TLV_PMKID`, `WDI_TLV_SAE_COMMIT_REQUEST`, `WDI_TLV_SAE_CONFIRM_REQUEST`, `WDI_TLV_SAE_SCALAR`, `WDI_TLV_SAE_STATUS`, `WDI_TLV_OWE_DH_IE`, `WDI_TLV_P2P_DEVICE_INFO`, `WDI_TLV_WAKE_PACKET_MAGIC_PACKET`, `WDI_TLV_TEST1`…`WDI_TLV_TEST24`, `WDI_TLV_VIRTUALIZATION_ATTRIBUTES`, `WDI_TLV_WFD_ASSOCIATION_STATUS`. Плюс строка `UNKNOWN_TLV` — только в cab1.
Полный список — в `wdi_sets.txt` (секции ONLY), воспроизводится `wdi_sets.py`.

В cab2 осталось ровно 7 строк `WDI_TLV*` (5 уникальных): `WDI_TLV_PEER_MAC_ADDRESS`, `WDI_TLV_CIPHER_KEY_WEP_KEY`, `WDI_TLV_CIPHER_KEY_TYPE_INFO`, `WDI_TLV_CIPHER_KEY_TKIP_KEY_INFO`, `WDI_TLV_CIPHER_KEY_ID`, `WDI_TLV_CIPHER_KEY_CCMP_KEY`, `WDI_TLV_CIPHER_KEY_BIP_KEY` (два повтора) — только таблица cipher-key TLV.

## 5. Функциональные различия по «семантическим» строкам

Фильтр: ASCII-строки len>=8, доля «печатных» символов >=92%, есть >=4 букв подряд (отсекает опкодный мусор). `semantic_diff.py/.txt`.

| Пара | Общих | Только в первом | Только во втором |
|---|---|---|---|
| cab1 vs cab2 (650 x64/x86) | 3580 | 387 (из них 335 `WDI_TLV_*` + 52 прочих: arch-хелперы и опкод-шум) | 18 |
| cab3 vs cab4 (620 x64/x86) | 3138 | 52 | 12 |
| cab1 vs cab3 (650 x64 / 620 x64) | 2944 | 1023 | 246 |

- **Одна и та же NDIS-версия, разные arch** (cab1↔cab2, cab3↔cab4): разница почти целиком техническая — arch-специфичные CRT/спинлок-хелперы (`ExpInterlockedPushEntrySList` vs `InterlockedPushEntrySList`, `KeAcquireSpinLockRaiseToDpc` vs `KfAcquireSpinLock`/`KeGetCurrentIrql`), `.rdata$sxdata`/`.rdata$voltmd`, и «шум» опкодов, прошедший фильтр (`SUVWATAUAVAWH`, `-fffffff`, `nShield TSS ESN:XXXX-05E0-D9471%0#` — строка-заглушка компилятора MSVC). Единственное содержательное отличие cab1→cab2: 335 имён `WDI_TLV_*` + `UNKNOWN_TLV` (см. §4), `WDI_TLV_PMKID`/`PMKID` в x86 650 отсутствует вовсе (`PMKID`=0 против 1), а `GCMP` = 1 против 3 (остался только `IEEE80211_GCMP_HDR_LEN`, исчезли `WDI_TLV_CIPHER_KEY_GCMP_KEY`, `WDI_TLV_CIPHER_KEY_GCMP_256_KEY`). Похоже на таблицу имён/WPP-дамп TLV, попавшую только в x64-сборку (гипотеза; код SAE/SAE-OID в x86 присутствует: `OID_WDI_SET_SAE_AUTH_PARAMS`, `[SAE] SAERequestType`, `SAESemaphore`).
- **NDIS 6.50 vs NDIS 6.20** (cab1↔cab3): разница принципиальная, не только arch:
  - cab1/cab2: WDI-модель миниюнипорта — `NdisMRegisterWdiMiniportDriver`, `WDI_Extension.c`, OID-набор `OID_WDI_*`/`WDI_OID_*`, WDI TLV-таблицы (340 имён), `WskCaptureProviderNPI/WskReleaseProviderNPI`, рантайм-проверка `NDIS_VERSION_BASE_6_50`, `Ndis 6.5 configuration`.
  - cab3/cab4: классический Native 802.11 NDIS 6.20 миниюнипорт — `NdisMRegisterMiniportDriver`, `NdisMSetMiniportAttributes`, `NdisMIndicateStatusEx`, `NdisMSendNetBufferListsComplete`, `NdisMNetPnPEvent`, `NdisMAllocatePort/NdisMFreePort`, 45 строк `NATIVE_OID_*` (`NATIVE_OID_QUERY_*`, `NATIVE_OID_SET_*`, `NATIVE_OID_METHOD_RESET_REQUEST`), обработчики `N6_*`/`N6C_*` (`N6C_AllocateAdapter`, `N6_CancelSend`, `N6_Fill80211ExtAPAttributes`, `N6_Fill80211ExtStaAttributes`, `N6_Fill80211PhyAttributes`, `N6_Fill80211VWiFiAttributes`, `N6_Fill80211WFDAttributes`, `N6_Initialize/Pause/Restart/Shutdown/ReturnPacket/PnPEventNotify`), 50 строк `OID_DOT11_*` (против 33 у 650), `KeBugCheckEx`, IHV-коллбэки `IHV_Indicate_Association_Result`, `IHV_Indicate_LinkStateChanged`, `IHV_Indicate_Sae_Auth_Params_Needed` (в 650 других набор: `IHV_Ap_Start_Ap`, `IHV_Ap_Stop_Ap`, `IHV_Indicate_Bss_List`, `IHV_Indicate_Disassociation_Result`, `IHV_Infra_Set_Connect`, `IHV_Infra_Set_Trigger_scan`, `IHV_Common_Set_Connect`, `IHV_Set_Resume`, `IHV_TX_DataSend`, `IHV_TX_Copy_NBL2BUFFER`, `IHV_connect_pick_bssid`).
  - Подписи: в cab3/cab4 в строках присутствует цепочка сертификатов `GlobalSign CodeSigning CA - G3` / `Shenzhen United Anxin Software Development Co., Ltd.` / `Microsoft Code Verification Root`; в cab1/cab2 этих строк нет (т.е. подписанты/цепочки разные; каталог .cat у каждого свой). Таблицы сертификатов есть у всех 4 (Security Directory 14-18 КБ).
- Общее для всех 4: ядро rwnx/mac80211/wpa.c идентично по строкам (`(?i)RWNX`=108, `mac80211`=63, `wpa\.c`=1 в каждом), WPA3-строка одна и та же, `WPA3`/`SAE` присутствуют во всех (SAE-код есть и в 620, но в 620 меньше SAE-строк: 4 против 30/17 — нет WDI SAE TLV/лог-строк, есть только `SAE: Unexpected auth transaction number`, `[%s]SAESemaphore released`, `[INFO]%s: SAE peer confirmed`, `WLAN_CIPHER_SUITE_CCMP with SAE (WPA3-Personal)`).

## 6. Вывод

1. Все 4 файла — сборки одного Jenkins-job `aceV100_win_daily_build` (`wifi_driver\src\os\windows\ndis\...`), собранные подряд 2026-06-11 14:53:53 → 14:58:53 UTC: `ndis650 x64` → `ndis650 x86` → `ndis620 x64` → `ndis620 x86`.
2. Различия между arch-парами одной NDIS-версии (cab1↔cab2, cab3↔cab4) — почти исключительно компиляторно-архитектурные (CRT/спинлоки, `.pdata`, размер `.reloc`, подписные цепочки, ~5% разницы в размере .text). Содержательное отличие только одно: в x64-сборке NDIS 6.50 присутствуют 340 имён `WDI_TLV_*` (в т.ч. `WDI_TLV_PMKID`, `WDI_TLV_FT_PMKR0NAME`, все `WDI_TLV_SAE_*`, `WDI_TLV_CIPHER_KEY_GCMP*`) + `UNKNOWN_TLV`, тогда как в x86 650 их 5 (только cipher-key) и `PMKID` не встречается вовсе. Публично наблюдаемая функциональность (OID_WDI_*, SAE-OID, WPA3-строка, rwnx/mac80211) в x86 650 сохранена; различие трактуем как «таблица имён/дампа TLV только в x64» — это гипотеза, требующая проверки в дизассемблере.
3. Различия между NDIS-версиями (cab1/2 ↔ cab3/4) — функциональные, а не только пересборка: 650-е — WDI-миниюнипорт (`NdisMRegisterWdiMiniportDriver`, `WDI_Extension.c`, WDI OID/TLV, Wsk-клиент, рантайм-проверка `NDIS_VERSION_BASE_6_50`), 620-е — классический Native 802.11 миниюнипорт (`NdisMRegisterMiniportDriver`, `NATIVE_OID_*`, `N6_*`/`N6C_*` обработчики, `OID_DOT11_*`, другой набор IHV-коллбэков, `KeBugCheckEx`). Сетевая крипто-функциональность (SAE/WPA3/CCMP/GCMP-константы) присутствует в обеих ветках, но в 650 она дополнительно обёрнута в WDI SAE/TLV-слой (30/17 SAE-строк против 4; 3/1 GCMP против 1; 5/4 CCMP против 3).
4. Явной строки `NDIS 6.50`/`NDIS 6.20` и `NDIS_OBJECT_HEADER` в бинарях нет; версия NDIS доказывается только импортами и строками `NDIS_VERSION_BASE_6_50` / `Ndis 6.5 configuration` (650) и `Ndis 6.2/6.30` (620), а также Subsystem Version 10.0 (650) против 6.1 (620).
