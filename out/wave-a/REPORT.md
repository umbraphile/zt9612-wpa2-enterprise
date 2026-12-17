# WAVE A — статический реверс-инжиниринг драйвера ZT9612 (`usbwifi_ndis650.sys`, x64) для WPA-Enterprise / WPA3

Дата: 2026-12-17. Фаза: Wave A (только чтение, никаких изменений системы). Владелец: osakadrift.
Исполнитель: воркер Wave A (уровень 1) + 5 субагентов (S1–S5) и их разнорабочие. Все ключевые числа перепроверены воркером по байтам (см. `evidence/worker_verification.json`).

## 0. Итог в одну таблицу

| Сценарий | Заявлен в capabilities (WDI) | Код connect/auth | Вердикт |
|---|---|---|---|
| WPA2-Enterprise (802.1X, RSNA=6, CCMP/TKIP) | **ДА** — пары (6,2),(6,4),(3,2),(3,4) в массиве `0xfc090`; `netsh` подтверждает | **ЗАБЛОКИРОВАН**: `0x75b92 test eax,0xfffffff3; jne 0x75cdb` в `0x75968` (internal auth 3/NETWORK_EAP → reject) + AKM `0xfac01` нигде не пишется | **partially coded but gated** (одно место + отсутствие AKM 802.1X) |
| WPA3-Enterprise (auth 11), WPA3-Enterprise 192-bit (auth 8) | **НЕТ**: нет пар с auth 8/10/11 и cipher 9/0x0A/0x0B/0x0C | 8→SAE, 11→AUTOMATIC→PSK; `0x756ec` не строит IE для 11; `0x77168` не ставит GCMP/GCMP-256/CCMP-256/BIP-GMAC-256 | **absent** (нужен новый код) |
| WPA3-Personal SAE (auth 9, CCMP) | **ДА** — пара (9,4); `SAEAuthenticationSupported=1` (`0x8d779 mov byte [rbx+0x4a],r12b`); MFP=1 | WDI 9 → internal 4 → AKM `0xfac08`; SAE-хендлер `0x90e80` (commit/confirm, группы 19/20/21) | **partially coded, capability present**; ограничения: нет H2E (тип 4 → `0xc000000d`), группы только 19/20/21; живой SAE-connect в Wave B не проверялся |
| OWE (auth 10) | НЕТ | 10 → AUTOMATIC (=8) | absent |
| CCMP-256 / GCMP-256 / BIP-GMAC-256 | НЕТ (ни в одном из 3 списков) | `0x77168` молча пропускает cipher 6/8/9/0xA/0xB/0xC/0xD с успехом | absent |

Главный вывод: **жалоба владельца на «нет WPA2-Enterprise» — не про capabilities, а про один код-гейт в `0x75968` + отсутствие записи AKM 802.1X**; WPA3-Enterprise отсутствует полностью (ни caps, ни код), WPA3-Personal заявлен и в WDI-трансляции не заблокирован, но имеет ограничения (H2E/группы) и не проверен живьём.

## 1. Входы, метод, иерархия

Входы (sha256 сверены воркером, совпадают с `SHA256_IN.txt`, файлы не изменялись):
- `cabs/cab1/usbwifi_ndis650.sys` x64 NDIS 6.50 — **b2c49fb30abe84a59a0f8d04fab17d296a7ab7fce155870e5939872c210034f4** (1 091 048 Б) — цель;
- `cabs/cab1/usbwifi_ndis650.inf` 44b7d676…, `.cat` 0c0ccd2d…;
- `cabs/cab2/usbwifi_ndis650.sys` x86 (12f89a03…), `cabs/cab3/usbwifi_ndis620.sys` x64 (f723a6a6…), `cabs/cab4/usbwifi_ndis620.sys` x86 (7d25884b…);
- `cabs/cab0/zt9612_fw.bin` (05215d6e…), `rwnx_settings.ini` (7d3b5dbc…), `Ztopusbswsrvc.exe` (a6dadcdc…).
- Динамика Wave B: `out/wave-b/DYNAMIC-FACTS.md` (установленный драйвер = тот же cab1-бинарь по sha256).

Метод: `llvm-objdump` (x86-64, Intel-синтаксис, `--adjust-vma=0x140000000`), `llvm-readobj`, Python venv `C:/Users/osakadrift/wifi6-re/.venv` (capstone 5.0.9, pefile 2024.8.26), `rg` для строк (утилиты `strings` нет). Пересчёт смещений: `.text` file = RVA − 0xC00; `.rdata`/`.data` file = RVA − 0x1A00.
Веб: только документация Microsoft Learn (WDI) и открытые исходники Linux (mac80211/rwnx) — URL в `S4/web_research.md` и `S2/evidence/docs_citations.md`.

Иерархия (как требовал владелец): воркер → 4 субагента параллельно (S1 инвентарь, S2 capabilities, S3 connect/auth, S4 прошивка/установщик/веб/OTG) → каждый делил задачу на 2–5 операций для разнорабочих через `delegate_task`; затем S3 продолжен с поправкой по динамике Wave B, и добавлен S5 — независимая перепроверка O4. Отчёт каждого субагента считался гипотезой, пока воркер не подтвердил байтами/скриптами. Что воркер перепроверил лично: массивы `0xfc090/0xfc140/0xfc1f0` (полный дамп, 22/22/3), кейс-инструкции `0x8d6a8`, таблицы диспетчера (43 записи: 16 TASK + 27 OID, id, имена, указатели), гейт `0x75b92`, маппинг `0x77044`, байты и дизассемблер патча (T1/T2), счёт строк WDI_ (489).

## 2. Архитектура драйвера (S1)

- PE32+ x64 (`0x8664`), MSVC 14.29, TimeDateStamp `0x6a2acc01` = 2026-06-11 14:53:53Z, ImageBase `0x140000000`, SizeOfImage `0x219000`, EntryRVA `0xa7b00`, CheckSum `0x110612` (совпадает с пересчётом), Subsystem NATIVE, DllCharacteristics `0x4160` (DYNAMIC_BASE, NX, GUARD_CF).
- Секции: `.text` RVA 0x1000/VSize 0xd11d1/raw 0x400/0xd1200; `.rdata` 0xd3000/0x10fec/0xd1600/0x11000; `.data` 0xe4000/0x129bb4/0xe2600/0x1a000; `.pdata` 0x20e000/0x6810/0xfc600; PAGE 0x215000/0xec0/0x103000; INIT 0x216000/0xd5a/0x104000; `.reloc` 0x217000/0x1034/0x104e00.
- Импорт: 5 DLL / 97 функций — NDIS.SYS 32, ntoskrnl.exe 58, NETIO.SYS 2, HAL.dll 1 (KeStallExecutionProcessor), WDFLDR.SYS 4 (KMDF 1.15). Экспортов и ресурсов нет: **VS_VERSIONINFO в PE отсутствует** (версия только из INF: `06/11/2026,22.52.6.815`).
- Debug dir: CodeView RSDS, GUID `{4F43BBF3-15B7-4B27-A1BD-F381BD61FCD0}`, PDB `D:\jenkins\workspace\aceV100_win_daily_build\wifi_driver\src\os\windows\ndis\ndis650\usbwifi_ndis650\x64\Release\usbwifi_ndis650.pdb` (единственная *.pdb); + POGO.
- Сборка: Jenkins job `aceV100_win_daily_build`, исходники — порт Linux mac80211/cfg80211 (`wifi_driver\src\mac80211\mac80211_windows\wpa.c`) + RWNX-интерфейс прошивки. Все 4 .sys — один job, подписаны WHQL-каталогами; Authenticode PE-хэш cab1 `.sys` = `0d4fd355…` = член каталога `.cat` (подмена не выявлена).
- 4 .sys: cab1/cab3 x64, cab2/cab4 x86; NDIS 6.50 (cab1/cab2) — **WDI-минпорт** (`NdisMRegisterWdiMiniportDriver`, 486/151 уникальных WDI-строк); NDIS 6.20 (cab3/cab4) — классический Native 802.11 (`NATIVE_OID_*`, `OID_DOT11_*`, 1 вхождение WDI). Т.е. WDI есть только в линии ndis650; патчить надо cab1.

### WDI-архитектура: где MLME
Драйвер — WDI-минпорт (UE = `WdiWiFi.sys` от Microsoft + LE = этот IHV-драйвер). По документации WDI: MLME (scan/auth/assoc/roam) — в минпорте; 802.1X/EAPOL, port authorization, SAE-криптография, PMK/PMKID и установка ключей — в ОС. Прошивка (`zt9612_fw.bin`) — RISC-V (rv32) образ RivieraWaves/Ceva rwnx LMAC в контейнере `ZT` (XOR-маска `A9 9A 9C BE`), без ELF; строк/логики SAE/WPA3/802.1X/GCMP/EAPOL/RSN/AKM нет — только имена команд `MM_KEY_ADD`/`MM_KEY_DEL`. Ключи уходят в прошивку через `rwnx_send_key_add` (0x56a0 → id 0x24) и `rwnx_send_key_del` (0x5860 → id 0x26). Т.е. вся auth/SAE-логика — в драйвере (порт mac80211 + WDI-обработчики), прошивка — MAC/PHY и ключи.

Обработчик `WDI_OID_SET_SAE_AUTH_PARAMS` (`0x90e80`) разбирает `WDI_TLV_SAE_*`, но прямых вызовов `rwnx_send_*` не имеет (только локальные 0x894cc, 0x897b8); SAE-логика — в портированном mac80211 (`0x58ba4` «SAE peer confirmed», `0x8520c` FSM).

## 3. Capability-таблица (S2 + O4 + воркер)

Обработчик `OID_WDI_GET_ADAPTER_CAPABILITIES`: id `0xe4400025`, запись OID-таблицы RVA `0xfd2b0` (имя `OID_WDI_GET_ADAPTER_CAPABILITIES` @file 0xfb8b8/RVA 0xfd2b8), указатель обработчика @RVA `0xfd328` = `0x14008e100` → **handler 0x8e100..0x8e2ba**.
Цепочка: `0x8e100` → `call 0x8d6a8` (заполняет 0x348-байтный агрегат на стеке) → `call 0xa2fc8` (сериализатор TLV по дескриптору `0x1400dae18`: 15 записей @`0xdacb0`, size 0x348; запись[2] = `WDI_TLV_STATION_ATTRIBUTES` 0x22, offset 0x80, субдескриптор `0x1400d8fc0` (записи @`0x1400d8f30`, 6 записей, size 0x88), где записи[3..5] = TLV 0x13/0x14/0x15 с offset 0x40/0x58/0x70).

Три статических массива в `.data` (элемент 8 байт: u32 auth, u32 cipher; в wire-формате TLV — пары UINT8×2 `WDI_ALGO_PAIRS`):

| TLV | TLV id | RVA | file offset | count | содержимое |
|---|---|---|---|---|---|
| `WDI_TLV_UNICAST_ALGORITHM_LIST` | 0x13 | `0xfc090` | `0xfa690` | **22** | см. таблицу ниже |
| `WDI_TLV_MULTICAST_DATA_ALGORITHM_LIST` | 0x14 | `0xfc140` | `0xfa740` | **22** | байт-в-байт копия unicast |
| `WDI_TLV_MULTICAST_MGMT_ALGORITHM_LIST` | 0x15 | `0xfc1f0` | `0xfa7f0` | **3** | (7,6) RSNA_PSK/BIP, (6,6) RSNA/BIP, (9,6) WPA3_SAE/BIP |

Счётчики задаются в `0x8d6a8`: `0x8d714 mov r12d,1`; `0x8d75a lea r8d,[r12+0x15]` = 0x16 = 22; `0x8d789 lea r11d,[r12+2]` = 3; записи `0x8d832 mov [rbx+0xc0],r8d` (unicast count), `0x8d839 mov [rbx+0xc8],rcx` (ptr 0xfc090), `0x8d840 mov [rbx+0xd8],r8d` (multicast data count), `0x8d7c8 mov [rbx+0xe0],rdx` (ptr 0xfc140), `0x8d847 mov [rbx+0xf0],r11d` (mgmt count), `0x8d7cf mov [rbx+0xf8],rax` (ptr 0xfc1f0).
Указатели на массивы в коде: `0x8d766 lea rcx,[rip+0x6e923]` → 0x1400fc090; `0x8d772 lea rdx,[rip+0x6e9c7]` → 0x1400fc140; `0x8d7ad lea rax,[rip+0x6ea3c]` → 0x1400fc1f0.

Полный список 22 пар (raw_hex массивов и построчный дамп — в `cap_table.json` и `evidence/worker_dump_arrays.py`), с декодированием через документацию Microsoft (`dot11wificxtypes.h`: `ne-dot11wificxtypes-wdi_auth_algorithm`, `ne-dot11wificxtypes-wdi_cipher_algorithm`; цитаты — `S2/evidence/docs_citations.md`):

| # | auth | cipher | смысл (и строка netsh Wave B) |
|---|---|---|---|
| 0 | 1 80211_OPEN | 0 NONE | Open None |
| 1 | 7 RSNA_PSK | 4 CCMP | WPA2-Personal CCMP |
| 2 | 1 80211_OPEN | 1 WEP40 | Open WEP-40bit |
| 3 | 2 80211_SHARED_KEY | 1 WEP40 | (shared, netsh не печатает) |
| 4 | 1 80211_OPEN | 5 WEP104 | Open WEP-104bit |
| 5 | 2 80211_SHARED_KEY | 5 WEP104 | — |
| 6 | 1 80211_OPEN | 0x101 WEP | Open WEP |
| 7 | 2 80211_SHARED_KEY | 0x101 WEP | — |
| 8 | 3 WPA | 2 TKIP | WPA-Enterprise TKIP |
| 9 | 4 WPA_PSK | 2 TKIP | WPA-Personal TKIP |
| 10 | 6 RSNA | 2 TKIP | **WPA2-Enterprise TKIP** |
| 11 | 7 RSNA_PSK | 2 TKIP | WPA2-Personal TKIP |
| 12 | 3 WPA | 4 CCMP | WPA-Enterprise CCMP |
| 13 | 4 WPA_PSK | 4 CCMP | WPA-Personal CCMP |
| 14 | 6 RSNA | 4 CCMP | **WPA2-Enterprise CCMP** |
| 15 | 0x80000001 IHV | 1 WEP40 | Vendor defined WEP-40bit |
| 16 | 0x80000001 IHV | 5 WEP104 | Vendor defined WEP-104bit |
| 17 | 0x80000001 IHV | 2 TKIP | Vendor defined TKIP |
| 18 | 0x80000001 IHV | 4 CCMP | Vendor defined CCMP |
| 19 | 0x80000010 IHV | 0x80000010 IHV | Vendor defined Vendor defined |
| 20 | 0x80000011 IHV | 0x80000010 IHV | Vendor defined Vendor defined |
| 21 | 9 WPA3_SAE | 4 CCMP | WPA3-Personal CCMP |

Ответы (совпадают между S2, независимым S5 и динамикой Wave B):
- WPA2-Enterprise — **заявлен** (пары (6,2),(6,4),(3,2),(3,4); mgmt (6,6)).
- WPA3-Enterprise (auth 11) и WPA3-Enterprise 192-bit (auth 8) — **НЕ заявлены**; OWE (10) — **НЕ заявлен**.
- SAE (auth 9) — **заявлен** (пара (9,4) в 22-списке и (9,6) в mgmt); `SAEAuthenticationSupported = 1` — `0x8d779 mov byte [rbx+0x4a],r12b` (r12=1). Поле `[rbx+0x47]` (`0x8d7bd mov byte [rbx+0x47],r14b`, r14=0) — это «cannot support Miracast Sink», не SAE (исправление ред.1 S3). MFP capable: `0x8d80e mov dword [rbx+0xa4],0x10100`.
- GCMP-256 (0x09), CCMP-256 (0x0A), BIP-GMAC-256 (0x0C), BIP-GMAC-128 (0x0B), GCMP (0x08), BIP-CMAC-256 (0x0D) — **НЕ заявлены** (в mgmt-списке cipher только BIP=6).
- Расхождение «статика vs netsh», поднятое в S3 ред.1, **снято**: 22 пары = 13 именованных строк netsh + 6 «Vendor defined» (4 пары с auth 0x80000001 × cipher 1/5/2/4 и пары 0x80000010/0x80000010, 0x80000011/0x80000010) + 3 пары Shared Key (auth 2), которых netsh не печатает. Это же — ответ на вопрос оркестратора «какой WDI auth algo даёт Vendor defined»: **IHV-значения 0x80000001, 0x80000010, 0x80000011** (диапазон `WDI_AUTH_ALGO_IHV_START..IHV_END = 0x80000000..0xffffffff`), а не SAE/OWE/WPA3-ENT.

O4 (независимая проверка S5): data-driven скан пар по всему файлу + резолв RIP-relative xref — найдены те же три массива с теми же RVA/счётчиками/hex/парами; других массивов, могущих быть источником capabilities, нет (все прочие серии пар — без кодовых ссылок). `S5/crosscheck.json` записан до открытия `S2/cap_table.json`; `S5/comparison.json` — расхождений 0.

## 4. Диспетчер WDI и карта обработчиков (S1, S3, проверено воркером)

Классической индексной таблицы нет — реестр дескрипторов в `.data`:
- **TASK**: база RVA `0xfc4b0` (file 0xfaab0), stride `0xa8`, 16 записей, class=1, id по +0x04, имя inline ASCII с +0x08, handler qword по **+0x80**;
- **OID (set/get)**: база RVA `0xfcf30` (file 0xfb530), stride `0x80`, 27 записей, class=2, id по +0x04, имя с +0x08, handler по **+0x78**.
- Диспетчер `0x93a08` (`N6WdiHandleOidRequestEx`) → look-up `0x95ab8` (линейный поиск с проверкой границ 16/27) → `0x95c14` → косвенный вызов `__guard_dispatch_icall`.

Ключевые обработчики (полный список 43 записей — `evidence/worker_verify_oidtable.log`, `oid_map.json`):

| id | запись RVA | handler RVA | имя |
|---|---|---|---|
| 0xe4400006 | 0xfc6a8 (TASK #3) | **0x914a0** | `OID_WDI_TASK_CONNECT` |
| 0xe4400007 | 0xfc750 | 0x91fe0 | `OID_WDI_TASK_DOT11_RESET` |
| 0xe4400008 | 0xfc7f8 | 0x91eb0 | `OID_WDI_TASK_DISCONNECT` |
| 0xe4400064 | 0xfcd38 | 0x92180 | `OID_WDI_TASK_ROAM` |
| 0xe440001d | 0xfcf30 (OID #0) | **0x8eb30** | `OID_WDI_SET_ADD_CIPHER_KEYS` |
| 0xe440001e | 0xfcfb0 | 0x901d0 | `OID_WDI_SET_DELETE_CIPHER_KEYS` (заглушка) |
| 0xe440001f | 0xfd030 | 0x90160 | `OID_WDI_SET_DEFAULT_KEY_ID` |
| 0xe4400025 | 0xfd2b0 | **0x8e100** | `OID_WDI_GET_ADAPTER_CAPABILITIES` |
| 0xe440004b | 0xfd530 | 0x8df50 | `OID_WDI_ABORT_TASK` |
| 0xe4400087 | 0xfdbb0 | **0x90e80** | `OID_WDI_SET_SAE_AUTH_PARAMS` |
| 0xe4400013 | 0xfd4b0 | 0x90490 | `OID_WDI_SET_POWER_STATE` |
| 0xe4400055 | 0xfd830 | 0x8ea80 | `OID_WDI_SET_ADAPTER_CONFIGURATION` |

Отсутствуют в бинаре: `OID_WDI_TASK_CONNECT_BY_BSS_ENTRY`, `OID_WDI_SET_ADD_PMKID_CACHE`, `OID_WDI_SET_CLEAR_PMKID_CACHE`, `OID_WDI_SET_PORT_AUTHORIZATION` (0 вхождений подстроки `CONNECT_BY_BSS`; PMKID-кэш OID в строках нет). `oid_map.json`: 524 строки (WDI_/OID_WDI_/WDI_TASK_/WDI_INDICATION_/WDI_TLV_/rwnx/fw), 50 обработчиков/диспетчеров, для каждой строки — file_offset, RVA, table_slots, code_xrefs (capstone, RIP-relative), role.

## 5. Путь connect → auth → ключи (S3, проверено воркером)

1. `OID_WDI_TASK_CONNECT` (0x914a0) берёт только первое значение auth (`[rdi+0x70]`) и первый unicast cipher (`[rdi+0xa0]`), сверки с capability-списком нет; multicast только логируется.
2. `0x77044` — маппинг `WDI_AUTH_ALGORITHM` → internal `auth_type` (проверено по байтам):
   `1→0 (OPEN)`, `2→1 (SHARED)`, `3→3 (NETWORK_EAP)`, `4→0`, `6→3 (EAP)`, `7→0`, `8→4 (SAE)`, `9→4 (SAE)`, `10→8 (AUTOMATIC)`, `11→8`, `>11→8`.
   Т.е. **WPA2-Enterprise (6) → internal 3**, WPA3-ENT_192 (8) ошибочно трактуется как SAE, WPA3-ENT (11) уходит в AUTOMATIC (в `0x75968` → PSK-путь).
3. `0x7708c` — маппинг cipher (`0xfac02`=TKIP, `0xfac04`=CCMP, `0xfac01` упоминается только в WEP/cipher-ветвях).
4. `0x76910` — извлечение RSN/WPA IE из BSS; `0x756ec` — построение IE: raw 3 (WPA) → WPA IE AKM1, raw 6 (RSNA) → RSN IE AKM1 (при MFP `[rbx+0x15c]==1` → AKM6 + caps 0xc0); для 8/9 → RSN IE с AKM 8 (SAE); для 0,1,2,5,10,11 — ранний выход с логом `"the auth algo no need fill ie, auth=%d"` (строка 0xc5c00) без IE.
5. **`0x75968` (IHV_Infra_Set_Connect) — решающий гейт.** Ветка unicast CCMP (`[rbx+0x3c]==0xfac04`): `0x75b8f mov eax,[rbx+0x38]` (internal auth) → `0x75b92 test eax,0xfffffff3; jne 0x75cdb` → `0x75b9d cmp eax,0xc; je 0x75cdb`. Пропускаются только `{0,4,8}`; **internal auth 3 (из WDI RSNA 6 / WPA 3) уходит на `0x75cdb`** — лог `"===> Unknown UnicastAlgorithm = %d"` (0xc5da0), обнуление `[rbp-0x38]` (n_pairwise), `[rbp-0x20]` (n_akm), `[rbp-0x48]` (privacy), `[rbp-0x58]`/`[rbp-0x50]` (IE), затем `0x75dde call 0x843e8` (cfg80211_connect) с пустой крипто-частью.
   Ветка TKIP (`0x75c7a`): auth не проверяется — Enterprise-TKIP молча деградирует в PSK (AKM `0xfac02`, IE `0xd74e8`).
   В «проходной» CCMP-ветке (`0x75bb2..0x75c1d`) AKM выбирается так: auth 0/8 → `0xfac02` (PSK), auth 4 → `0xfac08` (SAE); **AKM 802.1X `0xfac01` не пишется нигде**. 13 вхождений imm `0xfac01` в `.text` — только WEP/cipher-пути (`0x77160`, `0x77fe5`), mac80211-init (`0x38492`) и разбор cipher-suite.
6. `0x843e8` не валидирует `n_akm` (S+0x70) / `akm` (S+0x74): при пустой крипто-части запрос уходит вниз (ops `[adapter+0x48948]`/`0x1400d3338`) и рвётся асинхронно; WDI-статус `0xc0000001` формируется в `0x914a0` (`0x919c5` при ошибке `0x75968` или таймауте `0x8b260` 15 с) и отдаётся в `0x93bb8` (`0x91a80`).
7. Ключи: `OID_WDI_SET_ADD_CIPHER_KEYS` `0x8eb30` → `0x8f6d2 call 0x77168`: поддерживаются только cipher 1,2,4,5,0x101 (WEP40/TKIP/CCMP/WEP104/WEP); 6 (BIP), 8 (GCMP), 9 (GCMP-256), 0xA (CCMP-256), 0xB, 0xC, 0xD молча пропускаются с `STATUS_SUCCESS` без установки. `OID_WDI_SET_DELETE_CIPHER_KEYS` `0x901d0` — заглушка (два лога, `xor eax,eax; ret`), ключи не удаляет.
8. 802.1X/EAPOL в драйвере как протокол отсутствует (и по WDI не должен: EAPOL/port authorization ведёт ОС): строки `eapol_1_4..eapol_group_2_2` (`0xd5948..0xd5998`, 7 вхождений `eapol_`) — имена в таблице типов кадров статистики (`0xe4bc0`, пары {u64 value; u64 name_ptr}), rip-rel xref нет; port authorized реализован в `0x775ac..0x77664` (0xa0-байтный запрос, `[rsp+0x40]=2`, `[rsp+0x44]=authorized?2:0`, ops `[adapter+0x48948]+0x88`), вызовы из `0x8f6a8` (ADD_CIPHER_KEYS) и deauth/disassoc-путей (`0x7a5ed`, `0x7bb89`, `0x7bd58`, `0x7d19a`); `NdisRequest`/`OID_802_11_*` отсутствуют.
9. SAE: `OID_WDI_SET_SAE_AUTH_PARAMS` (0x87, `0x90e80..0x9128e`) — TLV-схема `0xdb7a8` (0x88 Б): REQUEST_TYPE 0x14f@+0xc, COMMIT_REQUEST 0x150 (GROUP 0x152, SCALAR 0x153, ELEMENT 0x154, ANTI_CLOGGING_TOKEN 0x155), CONFIRM_REQUEST 0x151 (SEND_CONFIRM 0x156, CONFIRM 0x157), STATUS 0x14c@+0x80. Принимает тип 0 (commit) и 1 (confirm); 2 → лог + `0xc0000001`; 3 → успех без буфера; >3, включая **H2E=4 → `0xc000000d`**; группы только 19/20/21 (иначе `"Unsupported GroupID"` 0xcea60). Входящие auth-кадры: `0x5b900` → (fc&0xf0)==0xb0 → `0x58ba4` («SAE peer confirmed» при alg==3, trans==2) → `0x7f85c` → `0x8520c` (FSM, «SAE: Unexpected auth transaction number: %u» 0xc91f0, индикация `0x75098`); `0x7e754` ждёт событие `0x8b260` (10 с) и отдаёт буфер в ops+0x138.
10. WDI_TLV_PMKID, WDI_TLV_OWE_DH_IE, WDI_TLV_CIPHER_KEY_GCMP_256_KEY, WDI_TLV_AUTH_ALGO_LIST/CONNECTION_SETTINGS адресуются только из мёртвого резолвера имён TLV `0xa54a0` (никем не вызывается) — т.е. реально не парсятся.

## 6. Вердикты по трём сценариям

### (a) WPA2-Enterprise 802.1X — **partially coded but gated**
- Заявлено: пары (3,2),(4,2),(6,2),(7,2),(3,4),(4,4),(6,4),(7,4) в unicast/multicast data + (6,6)/(7,6) в mgmt; IE с AKM1/AKM6 строится (`0x756ec`); CCMP-ключи ставятся (`0x77168`→`0x77e40`); port authorized есть (`0x775ac`); 802.1X-протокол в драйвере не нужен — его ведёт ОС.
- Гейт: `0x75968 @0x75b92` (файл `0x74f97`): `test eax,0xfffffff3; jne 0x75cdb` — internal auth 3 (NETWORK_EAP) отбрасывается, крипто-часть пустая, `0x843e8` вызывается и рвётся асинхронно.
- Второй пробел: AKM `0xfac01` (802.1X) в crypto-setup не пишется нигде.
- Динамика Wave B полностью согласуется: `8000 → 11000 → ~4 с → 8002 "Драйвер отключен при согласовании параметров сети"`, нет `11001/11010/12011`; при этом Open (IKBFU-Free) и WPA2-PSK (sugoma) подключаются — association/EAPOL-инфраструктура жива.

### (b) WPA3-Enterprise (auth 11) / 192-bit (auth 8) — **absent**
- Нет capability-пар с auth 8/11/10 и cipher 9/0x0A/0x0B/0x0C; netsh подтверждает отсутствие «WPA3-Enterprise 192 bits GCMP-256», OWE, CCMP-256, GCMP-256, BIP-GMAC-256.
- Код: 8→SAE (неверно), 11→AUTOMATIC→PSK-путь; `0x756ec` для 11 не строит IE; `0x77168` не устанавливает 256-битные ключи; `0x75968` не обрабатывает unicast ≠ CCMP/TKIP. AKM `00-0F-AC:5` (WPA3-ENT) и `00-0F-AC:12` (192-bit) полным поиском по `.text` не подтверждены (проверены только перечисленные функции).
- Итог: нужен новый код — capability-пары, AKM в `0x756ec`, ветки `0x75968` для GCMP/GCMP-256/CCMP-256, установка ключей в `0x77168`, TLV GCMP_256/BIP_GMAC_256. Это отдельная (большая) задача Wave C+.

### (c) WPA3-Personal SAE (auth 9, CCMP) — **partially coded, capability present**
- Capability есть: пара (9,4) (= netsh «WPA3-Personal CCMP»), mgmt (9,6), `SAEAuthenticationSupported=1`, MFP=1. Гейтов capability нет.
- Connect: WDI 9 → internal 4 → `0x756ec` RSN IE AKM 8; `0x75968` CCMP+auth4 → лог «CCMP with SAE (WPA3-Personal)» (0xc5d40), AKM `0xfac08`, `n_akm=1`, IE `0xd74c8` (AKM PSK+SAE, caps 0xc0) или BSS IE.
- Ограничения: SAE-хендлер отвергает H2E (тип 4) и группы вне {19,20,21}; живой SAE-connect в Wave B не выполнялся, поэтому жалоба владельца на WPA3 статикой не подтверждена; главный кандидат — H2E-only AP.

## 7. Сверка с динамикой Wave B (что подтверждено)

- Установленный драйвер sha256 = cab1-бинарь → вся статика применима к работающему драйверу.
- Список netsh (13 именованных + 6 Vendor defined) = ровно 22 пары `0xfc090` (см. §3) → **capabilities для WPA2-Enterprise заявлены, сбой поведенческий**.
- «Vendor defined» = IHV-auth 0x80000001/0x80000010/0x80000011 (4+1+1 строк) — ответ на вопрос оркестратора.
- Отказ на IKBFU-WiFi (PEAP/MSCHAPv2, CCMP) совпадает с reject-веткой `0x75cdb` (пустая крипто-часть → асинхронный обрыв до ассоциации).
- Более ранние «specified network unavailable» (до добавления профиля) — по DYNAMIC-FACTS профиль отсутствовал на интерфейсе ZTOP (команда connect падала до драйвера), это не код драйвера.
- Отсутствие `12011` (802.1X started) и `11001/11010` — согласуется с тем, что драйвер не доходит до ассоциации/EAPOL; 802.1X в WDI начинает ОС после успешной ассоциации.

## 8. Патч-план (кратко; полностью — `patch_plan.md`)

- **T1**: RVA `0x75b97` / file `0x74f97`: `0f 85 3e 01 00 00` → `0f 85 e9 24 03 00` (`jne 0x75cdb` → `jne 0xa8086`).
- **T2**: кейв в int3-паддинге RVA `0xa8086` / file `0xa7486` (58 Б `CC`, занято 42): `cmp eax,3; jne reject; MFP-поле; mov [rbp-0x1c],0xfac01 (AKM 802.1X); mov [rbp-0x20],1; jmp 0x75bb2`.
- Детерминизм: ожидаемый sha256 пропатченного файла `e539ccf59fa336ef4db86b334a14198b5656bf1a95b5d419b39ace78bedc3b6d` (проверено воркером на `evidence/patched_TEST_ONLY.sys`, дизассемблер корректен; в репозиторий не устанавливалось).
- `cap_table.json` не меняется; ожидаемое изменение — поведение (появление 11001/11010/12011 на Enterprise-сети), исчезновение лога «Unknown UnicastAlgorithm».
- Риски: подпись/`PnpLockdown=1` (нужен тестовый режим или свой каталог), TKIP-Enterprise не покрыт (T3 опционально), MFP-поле S+0x4c требует живой проверки, возможны дополнительные отказы ниже `0x843e8`.

## 9. Не проверено (с причинами) и открытые вопросы для Wave B/динамики

1. Точная раскладка `WDI_TLV_INTERFACE_CAPABILITIES` (SAE на caps+0x4a=1, Miracast на +0x47, BT coexist +0x40) выведена по документации Microsoft и трём записям `0x8d6a8`; сериализатором TLV 0x0F (дескриптор `0xd9240`/`0xdae18`) построчно не подтверждена. → проверить декодированием реального ответа capabilities (ETW/WDI-трасса) в Wave B.
2. Живой SAE-connect не выполнялся (в Wave B нет WPA3-сети) — причина жалобы владельца на WPA3 не воспроизведена. → Wave B: тест на WPA3-only/H2E AP, ETW-трасса.
3. Нижний слой (`0x848e4` → mac80211/прошивка) не разобран: на каком именно шаге рвётся connect с `n_akm=0`/IE=0 — статически не видно. → ETW `Microsoft-Windows-Kernel-WDI` / WPP-лог при подключении.
4. Точка отказа «в драйвере vs до вызова TASK_CONNECT» динамически не подтверждена (нет WDI-трассы) — вывод основан на коде + сигнатуре событий.
5. Семантика поля S+0x4c (MFP 0/2) в патче воспроизведена по PSK-ветке; требуется живой connect.
6. Полный поиск AKM `00-0F-AC:5` и `00-0F-AC:12` по всему `.text` не проводился (проверены `0x756ec`, `0x75968`, `0x77044`, capability-массивы) — для WPA3-Enterprise плана.
7. `WDI_TLV_PMKID`/`CONNECTION_SETTINGS` в TLV-схемах connect не подтверждены (найдены только в мёртвом резолвере `0xa54a0`); PMKID-кэш OID в бинаре отсутствуют — PMK-кэширование в драйвере, вероятно, не поддерживается.
8. `0x95ab8`/`0x95b14` — leaf-функции без записи в `.pdata` (end_rva взят как начало следующей функции, помечено в `oid_map.json`).
9. Числовые id команд `0xe44000XX` не сопоставлены с официальными константами WDI (в бинаре таблицы соответствия нет) — в отчёте используются имена из строк реестра.
10. Сертификат/подпись: Authenticode PE-хэш cab1 сверен с каталогом (совпал); полная проверка цепочки подписи и каталогов cab2..cab4 — не проводилась; `PnpLockdown=1` в INF означает, что после установки драйвер нельзя обновить в обход подписи.
11. Прошивка: формат контейнера `ZT` и XOR-слой разобраны, команд SAE/802.1X в ней нет; совместимость с внешним Linux-драйвером `Spkicn/zt9612-linux` (другая прошивка, sha256 `8562003c…`) не проверялась.
12. `rwnx_settings.ini` — только радио/платформа (активен один ключ `gpio_led_mode=1`), параметров SAE/802.1X/WPA3 нет; `Ztopusbswsrvc.exe` — user-mode сервис (WlanAPI-клиент), не WDI.

## 10. OTG / Android (кратко; подробно — `S4/otg_android.md`)

- В mainline `drivers/net/wireless` драйвера для `350b:9612` (ZTOP/aceV100/rwnx) нет; в usb.ids (2026.11.25) VID 350b отсутствует. WDI-драйвер на Android неприменим: Android Wi-Fi работает через nl80211, нужен cfg80211/mac80211-fullmac-драйвер (или vendor-реализация).
- Единственный публичный Linux-драйвер под 350b:9612 — `Spkicn/zt9612-linux` (GPL-2.0, mac80211, Linux 6.12+): WPA2-PSK, cipher map WEP40/TKIP/CCMP/WEP104/AES_CMAC; 0 упоминаний SAE/AKM/MFP/GCMP/802.1X. Прошивка в нём другая (sha256 отличается). Родословная — rwnx (AIC8800/OpenIPC): SAE делается через `NL80211_FEATURE_SAE` + external auth (SM_EXTERNAL_AUTH_REQUIRED_IND), cipher_suites без GCMP/256.
- Практически: нужен root/Magisk или custom kernel (GKI: неподписанные vendor-модули только через allowlist, CRC `module_layout`, `MODULE_SIG_FORCE`), доставка прошивки (/vendor/firmware), likely usb_modeswitch CD-ROM→Wi-Fi, интеграция с Wi-Fi HAL. Вендорский Android-пакет существует только по запросу (NDA). **Это отдельный проект: недели–месяцы при портировании Linux-драйвера; 1–2 недели только при наличии вендорского Android-пакета под ядро телефона.** WPA3-Enterprise на Android зависит уже от wpa_supplicant/Android-стека.

## 11. Доказательства и артефакты

Корень: `C:\Users\osakadrift\wifi6-re\out\wave-a\`
- `cap_table.json` — декодированные WDI capability TLV (3 массива + скалярные поля), ответы, worker_verification, ссылки на код (RVA) и документацию.
- `oid_map.json` — 524 строки WDI+ (file_offset/RVA/table_slots/code_xrefs/role), 50 обработчиков с entry/end RVA, dispatch-таблица.
- `patch_plan.md` — план T1/T2 с точными байтами, кейвом, sha256 и рисками.
- `REPORT.md` — этот файл.
- `evidence/` — `worker_verification.json` (все перепроверки воркера: 16 байтовых проверок кода, 3 массива с raw sha256, 43 записи таблиц), `worker_dump_arrays.py`, `worker_verify_oidtable.py/.log`, `worker_verify_patch.py`, `worker_d8d6a8.asm`, `worker_gate_75b92.asm`, `worker_authmap_77044.asm`, `patched_TEST_ONLY.sys` (только в evidence, в систему не ставился), `INDEX.md` (карта всех evidence-файлов S1–S5).
- `S1/` — `inventory.json`, `strings_wdi.tsv` (489 строк), `wdi_cmd_table_analysis.md`, `diff_4sys.md`, `inf_cat_notes.md`, `evidence/` (PE-хэш Authenticode, DER-разбор cat, скрипты, verify_report).
- `S2/` — `cap_table.json` (исходный), `gen_cap_table.py` (воспроизводимый, детерминированный), `notes.md`, `evidence/` (`cap_handler.asm`, `functions.tsv`, `docs_citations.md` с URL, `tlv_id_name_map.tsv`, `worker2_arrays.json` — 205 кандидатов, 16 tier-A).
- `S3/` — `oid_map.json`, `connect_path.md`, `gates.json` (14 гейтов с `dynamic_confirmation`/`patch_bytes`), `patch_targets.json`, `notes.md`, `evidence/` (`text_disasm.txt` 10 МБ, `functions.tsv`, скрипты `build_oid_map.py`/`build_gates2.py`, листинги subA–D).
- `S4/` — `fw_notes.md`, `rwnx_interface.md`, `installer_notes.md`, `web_research.md` (URL), `otg_android.md`, `evidence/`.
- `S5/` — `crosscheck.json` (независимые числа), `comparison.json` (сверка с S2, расхождений 0), `evidence/` (скрипты скана, objdump-дампы).
