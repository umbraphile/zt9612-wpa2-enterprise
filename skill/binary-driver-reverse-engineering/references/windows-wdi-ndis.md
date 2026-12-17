# WDI, NDIS, Native 802.11 — карта терминов и ролей

## Слои

- **NDIS**: интерфейс сетевых драйверов Windows. Wi-Fi драйвер — минпорт (импортирует `NDIS.SYS`, группа `NDIS`).
- **Native Wi-Fi**: тип драйвера (`*IfType=71`, `*MediaType=16`, `*PhysicalMediaType=9`). Включает старые «Native 802.11» (OID_DOT11_*/NATIVE_OID_*) и современные **WDI**-минпорты.
- **WDI**: UE (Microsoft `WdiWiFi.sys`) + LE (вендорский драйвер). Обмен: задачи (`WDI_TASK_*`), OID (`WDI_OID_*`/`OID_WDI_*`), индикации (`WDI_INDICATION_*`). Параметры — TLV (type/length/value).
- Модель WDI: MLME (scan/auth/assoc/roam) — в минпорте; 802.1X/EAPOL, 802.11i-криптография (включая SAE), PMK/PMKID, установка ключей — в ОС. Минпорт передаёт EAPOL как строку данных и умеет ставить ключи по OID; port-authorized — индикация/установка в драйвере.
- WDI-минпорт регистрируется через `NdisMRegisterWdiMiniportDriver`; таблицы задач/OID индексируются по `messageId` (у нас 16 TASK × 0xa8 и 27 SET/GET × 0x80, обработчик — указатель на `[rec+0x80]` / `[rec+0x78]`).

## Кто что делает

Если хочешь писать нестандартный протокол/драйвер — сначала проверить, кто это уже умеет: WDI-обязанности жёстко заданы Microsoft Cloud/UE; кастом — только в LE.

## Capabilities (OID_WDI_GET_ADAPTER_CAPABILITIES)

Ответ содержит `WDI_TLV_STATION_ATTRIBUTES` и (у нас) три списка пар `WDI_ALGO_PAIRS` (элемент — 2 байта в проводе; memset-структура 8 байт в памяти):

| TLV | id | назначение |
|---|---|---|
| `WDI_TLV_UNICAST_ALGORITHM_LIST` | 0x13 | unicast |
| `WDI_TLV_MULTICAST_DATA_ALGORITHM_LIST` | 0x14 | multicast data |
| `WDI_TLV_MULTICAST_MGMT_ALGORITHM_LIST` | 0x15 | multicast mgmt |

`netsh wlan show drivers` печатает именно их как «Поддерживаемые методы проверки подлинности и шифрования в режиме инфраструктуры». «Vendor defined» = auth значение ≥ 0x80000000 (IHV).

### WDI_AUTH_ALGORITHM (по документации WDI; проверять значения по dot11wificxtypes.h или по коду)

| Значение | Имя | Смысл |
|---|---|---|
| 1 | `WDI_AUTH_ALGO_80211_OPEN` | открытая |
| 2 | `WDI_AUTH_ALGO_80211_SHARED_KEY` | общий ключ WEP |
| 3 | `WDI_AUTH_ALGO_WPA` | WPA Enterprise |
| 4 | `WDI_AUTH_ALGO_WPA_PSK` | WPA Personal |
| 5 | `WDI_AUTH_ALGO_WPA_NONE` | WPA-сеть (ad-hoc) |
| 6 | `WDI_AUTH_ALGO_RSNA` | WPA2/RSN Enterprise (802.1X) |
| 7 | `WDI_AUTH_ALGO_RSNA_PSK` | WPA2 Personal |
| 8 | `WDI_AUTH_ALGO_WPA3_ENT_192_BASEBAND_RSNA` (=WPA3_ENT_192) | WPA3-Enterprise 192-bit (Suite-B) |
| 9 | `WDI_AUTH_ALGO_WPA3_SAE` | WPA3-Personal |
| 10 | `WDI_AUTH_ALGO_OWE` | OWE |
| 11 | `WDI_AUTH_ALGO_WPA3_ENT` | WPA3-Enterprise |

(В коде драйвера константы сравниваются как числа — выписывай все imm в switch/cmp иначе их толкование — гипотеза.)

### WDI_CIPHER_ALGORITHM

0 `NONE`, 1 `WEP40`, 2 `TKIP`, 4 `CCMP`, 5 `WEP104`, 6 `BIP`, 8 `GCMP`, 9 `GCMP_256`, 0xA `CCMP_256`, 0xB `BIP_GMAC_128`, 0xC `BIP_GMAC_256`, 0xD `BIP_CMAC_256`; 0x101 — vendor (WEP).

## Цепочка подключения (WPA2-Enterprise)

1. `WDI_TASK_CONNECT` (профиль): auth algo 6, cipher 4, SSID, BSS, RSN IE (или `WDI_TLV_CONNECTION_SETTINGS`).
2. Драйвер: внутренний маппинг auth (см. кейс) → выбор ветки auth/кифа → RSN IE (AKM 00-0F-AC:1 = 0xfac01) → ассоциация.
3. ОС запускает 802.1X (EAPOL, EtherType 0x888E) → PEAP/MSCHAPv2 → RADIUS → MSK → PMK.
4. 4-way handshake; ОС отдаёт ключи драйверу через `WDI_OID_SET_ADD_CIPHER_KEYS` → драйвер ставит PTK/GTK → `port authorized` (индикация/установка).
5. Если драйвер на шаге 2 вернул отказ/разрыв — в журнале AutoConfig видно 8000→11000→8002 «Драйвер отключен при согласовании параметров сети», без 11001/11010/12011.

Для PSK путь тот же, кроме шагов 3–4 (PMK из PSK, AKM 2 = 0xfac02). Для SAE (WPA3-Personal) — commit/confirm через `WDI_OID_SET_SAE_AUTH_PARAMS` + хендлер SAE; AKM 8 = 0xfac08.

## Полезные факты

- Сертификаты/учётные данные/EAP-методы драйвер не видит — 802.1X в драйвере писать не надо.
- 802.11w MFP — флаг в STATION_CAPABILITIES/INTERFACE_CAPABILITIES; в RSN IE — capabilities + AKM 6 (PSK-SHA256) для PMF-сетей.
- `WDI_TLV_PMKID`/PMKID cache OID может отсутствовать (в нашем кейсе — нет отдельного OID), кэширование PMK в таком случае ограничено.
- Значения TLV id (0x13 и т.п.) относятся к `void const *` дескрипторам wditypes; в бинаре сопоставлять с именами через их таблицу дескрипторов, а не угадывать.
- Ссылки: Microsoft Learn (WDI docs: `WDI_AUTH_ALGORITHM`, `WDI_CIPHER_ALGORITHM`, `WDI_TLV_AUTH_ALGORITHM_LIST`, `WDI_TLV_CIPHER_ALGORITHM_LIST`, `WDI_GET_ADAPTER_CAPABILITIES`/`OID_WDI_GET_ADAPTER_CAPABILITIES`, `WDI_TASK_CONNECT*`, `WDI_OID_SET_SAE_AUTH_PARAMS`, `WDI_OID_SET_ADD_CIPHER_KEYS`), dot11wificxtypes.h; полные цитаты с URL — `out/wave-a/S2/evidence/docs_citations.md` и `S4/web_research.md` рабочего каталога.
