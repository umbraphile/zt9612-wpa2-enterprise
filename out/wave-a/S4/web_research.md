# Веб-ресёрч S4: WDI (Microsoft) и Linux rwnx/mac80211 — WPA3-Enterprise, SAE, 802.1X, где живёт MLME

**Дата доступа ко всем источникам: 2026-12-17.**
Все URL ниже проверены извлечением (`web_extract`) в эту дату; для PDF (Wi-Fi Alliance WPA3 Spec v4.0) — извлечение PDF-текста тем же инструментом.
Проект: адаптер USB Wi-Fi 6 ZT9612 (VID 350B / PID 9612), Windows-драйвер `usbwifi_ndis650.sys` (WDI miniport, внутри — мак-стек в стиле RivieraWaves rwnx), прошивка `zt9612_fw.bin`.

Лог запросов/URL: `evidence/web_research_log.md`.

---

## (a) Microsoft WDI

> Общая рамка: WDI — модель драйвера Wi-Fi для Windows 10; в Windows 11 ей на смену пришёл WiFiCx. Страницы wditypes.h помечены «WDI driver model is in maintenance mode», страницы dot11wificxtypes.h — «WiFiCx», набор перечислителей у обоих одинаковый, но **числовые значения в рендере страницы wditypes.h не печатаются**, а на странице WiFiCx — печатаются. Поэтому имена взяты со страницы `wditypes.h`, числа — со страницы `dot11wificxtypes.h` (тот же перечислитель, что подтверждается совпадением имён и порядка), плюс сверено с реальным заголовком SDK 10.0.14393 (`wditypes.hpp`, где ещё нет WPA3-значений).
> Источники: <https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wditypes/ne-wditypes-_wdi_auth_algorithm> · <https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/dot11wificxtypes/ne-dot11wificxtypes-wdi_auth_algorithm> · <https://raw.githubusercontent.com/wmliang/wdk-10/master/Include/10.0.14393.0/km/wditypes.hpp>

### a.1 WDI_AUTH_ALGORITHM — полный список

Имена в заголовке — `WDI_AUTH_ALGO_*` (не `WDI_AUTH_ALGORITHM_*`, как иногда пишут). Значения (0..11, 0x80000000, 0xffffffff):

| Перечислитель | Значение | Комментарий (цитата/пересказ документации) |
|---|---|---|
| `WDI_AUTH_ALGO_UNKNOWN` | 0 | unknown authentication algorithm |
| `WDI_AUTH_ALGO_80211_OPEN` | 1 | IEEE 802.11 Open System |
| `WDI_AUTH_ALGO_80211_SHARED_KEY` | 2 | 802.11 Shared Key (требует WEP) |
| `WDI_AUTH_ALGO_WPA` | 3 | WPA; 802.1X port authorization performed by supplicant/authenticator/auth server |
| `WDI_AUTH_ALGO_WPA_PSK` | 4 | WPA-PSK |
| `WDI_AUTH_ALGO_WPA_NONE` | 5 | «This value is not supported» |
| `WDI_AUTH_ALGO_RSNA` | 6 | **WPA2-Enterprise (802.11i RSNA)**, 802.1X port authorization |
| `WDI_AUTH_ALGO_RSNA_PSK` | 7 | WPA2-Personal |
| `WDI_AUTH_ALGO_WPA3_ENT_192` | 8 | WPA3 192-bit enterprise (Suite B / CNSA) |
| `WDI_AUTH_ALGO_WPA3_SAE` | 9 | WPA3-SAE |
| `WDI_AUTH_ALGO_OWE` | 10 | Opportunistic Wireless Encryption |
| `WDI_AUTH_ALGO_WPA3_ENT` | 11 | WPA3-Enterprise (без 192-bit) |
| `WDI_AUTH_ALGO_IHV_START` | 0x80000000 | proprietary IHV range |
| `WDI_AUTH_ALGO_IHV_END` | 0xffffffff | — |

Проверки:
- `WDI_AUTH_ALGO_RSNA = 6` — подтверждено (числа: страница WiFiCx, «Value: 6»).
- `WDI_AUTH_ALGO_WPA3_SAE = 9`, `WDI_AUTH_ALGO_OWE = 10`, `WDI_AUTH_ALGO_WPA3_ENT_192 = 8`, `WDI_AUTH_ALGO_WPA3_ENT = 11`. В заголовке SDK 10.0.14393 (Windows 10 1607) их ещё нет: там только `80211_OPEN=1 … RSNA_PSK=7`, `IHV_START=0x80000000` (и **нет** `UNKNOWN` — он появился в документации позже, со значением 0). То есть в старом SDK нумерация уже была 1..7 — новые WPA3-значения просто продолжили её (8..11), никаких «сдвигов» нет.
- `DOT11_AUTH_ALGORITHM` (wlantypes.h, Win32) совпадает по числам: `80211_OPEN=1 … RSNA_PSK=7`, `WPA3=8` (= алиас `WPA3_ENT_192`), `WPA3_SAE=9`, `OWE=10`, `WPA3_ENT=11` — <https://learn.microsoft.com/en-us/windows/win32/nativewifi/dot11-auth-algorithm>

### a.2 WDI_CIPHER_ALGORITHM — полный список

Источник: <https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wditypes/ne-wditypes-_wdi_cipher_algorithm> (имена) + <https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/dot11wificxtypes/ne-dot11wificxtypes-wdi_cipher_algorithm> (числа). Сверено с `wditypes.hpp` 14393 (там значения до `GCMP` включительно).

| Перечислитель | Значение | Примечание |
|---|---|---|
| `WDI_CIPHER_ALGO_NONE` | 0x00 | |
| `WDI_CIPHER_ALGO_WEP40` | 0x01 | |
| `WDI_CIPHER_ALGO_TKIP` | 0x02 | |
| `WDI_CIPHER_ALGO_CCMP` | 0x04 | AES-CCMP (802.11i) |
| `WDI_CIPHER_ALGO_WEP104` | 0x05 | |
| `WDI_CIPHER_ALGO_BIP` | 0x06 | BIP (групповой management, CMAC-128) |
| `WDI_CIPHER_ALGO_GCMP` | 0x08 | добавлен в Win10 1607, WDI 1.0.21 |
| `WDI_CIPHER_ALGO_GCMP_256` | 0x09 | Win10 2004, WDI 1.1.9 |
| `WDI_CIPHER_ALGO_CCMP_256` | 0x0a | Win10 2004, WDI 1.1.9 |
| `WDI_CIPHER_ALGO_BIP_GMAC_128` | 0x0b | Win10 2004, WDI 1.1.9 |
| `WDI_CIPHER_ALGO_BIP_GMAC_256` | 0x0c | Win10 2004, WDI 1.1.9 |
| `WDI_CIPHER_ALGO_BIP_CMAC_256` | 0x0d | Win10 2004, WDI 1.1.9 |
| `WDI_CIPHER_ALGO_WPA_USE_GROUP` | 0x100 | Use Group Key (в документе WiFiCx — 0x100) |
| `WDI_CIPHER_ALGO_RSN_USE_GROUP` | 0x100 | Use Group Key (в документе WiFiCx — тоже 0x100) |
| `WDI_CIPHER_ALGO_WEP` | 0x101 | WEP любой длины ключа |
| `WDI_CIPHER_ALGO_IHV_START` | 0x80000000 | |
| `WDI_CIPHER_ALGO_IHV_END` | 0xffffffff | |

Замечание: в списке есть `CCMP_128/GCMP_256/BIP_GMAC_*` и **нет** отдельных имён для 128/256-вариаций, кроме перечисленных; в старом SDK 14393 были только NONE, WEP40, TKIP, CCMP, WEP104, BIP, GCMP, USE_GROUP×2, WEP.

### a.3 TLV/OID: что чем является (типы TLV — из полей «TLV Type» на страницах)

| Объект | TLV type | Что содержит / где используется | URL |
|---|---|---|---|
| `WDI_TLV_AUTH_ALGO_LIST` | 0x3C | массив `WDI_AUTH_ALGORITHM[]`; в `WDI_TLV_CONNECT_PARAMETERS` | <https://learn.microsoft.com/en-us/windows-hardware/drivers/network/wdi-tlv-auth-algo-list> |
| `WDI_TLV_UNICAST_CIPHER_ALGO_LIST` | 0x3E | массив `WDI_CIPHER_ALGORITHM[]` (unicast) | <https://learn.microsoft.com/en-us/windows-hardware/drivers/network/wdi-tlv-unicast-cipher-algo-list> |
| `WDI_TLV_UNICAST_ALGORITHM_LIST` | 0x13 | массив пар `{u8 auth, u8 cipher}` (`WDI_ALGO_PAIRS`): какие пары поддерживаются как unicast | <https://learn.microsoft.com/en-us/windows-hardware/drivers/network/wdi-tlv-unicast-algorithm-list> |
| `WDI_TLV_MULTICAST_DATA_ALGORITHM_LIST` | 0x14 | массив пар `{u8 auth, u8 cipher}` (multicast data) | <https://learn.microsoft.com/en-us/windows-hardware/drivers/network/wdi-tlv-multicast-data-algorithm-list> |
| `WDI_TLV_MULTICAST_MGMT_ALGORITHM_LIST` | 0x15 | массив пар `{u8 auth, u8 cipher}` (multicast management; сюда BIP_GMAC_256 для 192-bit) | <https://learn.microsoft.com/en-us/windows-hardware/drivers/network/wdi-tlv-multicast-mgmt-algorithm-list> |
| `WDI_TLV_AUTH_CIPHER_PAIR_LIST` | — | **не найдено** (страницы нет, в WDI нет такого TLV; пары — это `*_ALGORITHM_LIST` выше, 0x13/0x14/0x15) | — |
| `WDI_TLV_CONNECT_PARAMETERS` | 0x33 | параметры `OID_WDI_TASK_CONNECT`/`ROAM`: `CONNECTION_SETTINGS`, SSID-список, `AUTH_ALGO_LIST`, `MULTICAST_CIPHER_ALGO_LIST`, `UNICAST_CIPHER_ALGO_LIST`, `EXTRA_ASSOCIATION_REQUEST_IES`, PHY list, allowed/disallowed BSSID, `OWE_DH_IE` | <https://learn.microsoft.com/en-us/windows-hardware/drivers/network/wdi-tlv-connect-parameters> |
| `WDI_TLV_CONNECTION_SETTINGS` | 0x3F | 8 полей: first-time(0)/roam(1), hidden SSID, `dot11ExcludeUnencrypted`, **MFP enabled(1)/disabled(0)** («station must advertise its 802.11w capabilities… iff this value is set to 1»), host-FIPS, `WDI_ASSOC_STATUS` (roam reason), `WDI_ROAM_TRIGGER`, 802.11v BSS transition | <https://learn.microsoft.com/en-us/windows-hardware/drivers/network/wdi-tlv-connection-settings> |
| `WDI_TLV_CONNECT_BSS_ENTRY` | 0x34 | кандидат connect: BSSID, probe resp/beacon, signal, channel, `WDI_TLV_PMKID`, extra assoc IEs, FT параметры, BSS selection flags | <https://learn.microsoft.com/en-us/windows-hardware/drivers/network/wdi-tlv-connect-bss-entry> |
| `WDI_TLV_PMKID` | 0x9F | 16-байтный PMKID (в `CONNECT_BSS_ENTRY`, multiple allowed) | <https://learn.microsoft.com/en-us/windows-hardware/drivers/network/wdi-tlv-pmkid> |
| `WDI_TLV_PMKID_LIST` | — | **не найдено** (URL `/network/wdi-tlv-pmkid-list` → 404; отдельного TLV-списка PMKID в WDI нет — PMKID едет по одному на BSS-запись) | — |
| `WDI_TLV_OWE_DH_IE` | 0x16A | DH Extension IE blob для association request при OWE; Win10 2004; в `WDI_TLV_CONNECT_PARAMETERS` | <https://learn.microsoft.com/en-us/windows-hardware/drivers/network/wdi-tlv-owe-dh-ie> |
| `OID_WDI_SET_OWE_DH_IE` | — | есть только в WiFiCx (`dot11wificxintf.h`, Windows 11 / Server 2022); в WDI (Win10) DH IE передаётся в `WDI_TLV_CONNECT_PARAMETERS` | <https://learn.microsoft.com/en-us/windows-hardware/drivers/netcx/oid-wdi-set-owe-dh-ie> |
| `OID_WDI_TASK_CONNECT` | — | задача connect; в тексте: IHV «must synchronize with, authenticate to, and associate to the BSS»; `CONNECT_PARAMETERS` + список `CONNECT_BSS_ENTRY`; completion `NDIS_STATUS_WDI_INDICATION_CONNECT_COMPLETE`, unsolicited `ASSOCIATION_RESULT`, `SAE_AUTH_PARAMS_NEEDED` | <https://learn.microsoft.com/en-us/windows-hardware/drivers/network/oid-wdi-task-connect> |
| `OID_WDI_TASK_CONNECT_BY_BSS_ENTRY` | — | **не найдено** (в документации WDI такой OID не встречается; есть только `OID_WDI_TASK_CONNECT` с массивом BSS-записей) | — |
| `OID_WDI_GET_ADAPTER_CAPABILITIES` | — | read-only property на инициализации: `INTERFACE_ATTRIBUTES`, `STATION_ATTRIBUTES`, `AP_ATTRIBUTES`, `P2P_ATTRIBUTES`, `DATAPATH_ATTRIBUTES`, band/phy info и т.д. | <https://learn.microsoft.com/en-us/windows-hardware/drivers/network/oid-wdi-get-adapter-capabilities> |
| `WDI_TLV_STATION_ATTRIBUTES` | 0x22 | `STATION_CAPABILITIES` + `UNICAST_ALGORITHM_LIST` + `MULTICAST_DATA_ALGORITHM_LIST` + `MULTICAST_MGMT_ALGORITHM_LIST` | <https://learn.microsoft.com/en-us/windows-hardware/drivers/network/wdi-tlv-station-attributes> |
| `WDI_TLV_STATION_CAPABILITIES` | 0x11 | среди полей: «Specifies whether 802.11w MFP capability is supported (0/1)»; FIPS-поля; в конце — требование FIPS-режима: «indicate support for `WDI_AUTH_ALGO_WPA3` auth and `WDI_CIPHER_ALGO_GCMP_256` cipher pairs in the unicast and multicast algo pairs … also `WDI_AUTH_ALGO_WPA3` … with `WDI_CIPHER_ALGO_BIP_GMAC_256` in the Multicast Management algo pairs» | <https://learn.microsoft.com/en-us/windows-hardware/drivers/network/wdi-tlv-station-capabilities> |
| `WDI_TLV_INTERFACE_ATTRIBUTES` | 0x21 | `INTERFACE_CAPABILITIES` + `FIRMWARE_VERSION` + `IHV_NON_WDI_OIDS_LIST` | <https://learn.microsoft.com/en-us/windows-hardware/drivers/network/wdi-tlv-interface-attributes> |
| `WDI_TLV_INTERFACE_CAPABILITIES` | 0xF | среди полей: «Specifies if the device supports SAE authentication (0/1). Added in Windows 10, version 1903, WDI version 1.1.8» | <https://learn.microsoft.com/en-us/windows-hardware/drivers/network/wdi-tlv-interface-capabilities> |
| `OID_WDI_SET_ADD_CIPHER_KEYS` | — | set-only, port-scoped: добавляет/перезаписывает ключи в key table порта; параметр `WDI_TLV_SET_CIPHER_KEY_INFO`; статические ключи не чистятся при роуминге | <https://learn.microsoft.com/en-us/windows-hardware/drivers/network/oid-wdi-set-add-cipher-keys> |
| `OID_WDI_SET_SAE_AUTH_PARAMS` | — | Direct OID (ответ на indication): `BSSID`, `SAE_REQUEST_TYPE` (0x14F), `SAE_COMMIT_REQUEST` (0x150, opt), `SAE_CONFIRM_REQUEST` (0x151, opt), `SAE_STATUS` (0x14C, opt) | <https://learn.microsoft.com/en-us/windows-hardware/drivers/network/oid-wdi-set-sae-auth-params> |
| `WDI_TLV_SAE_COMMIT_REQUEST` | 0x150 | `SAE_FINITE_CYCLIC_GROUP` (u16), `SAE_SCALAR`, `SAE_ELEMENT`, `SAE_ANTI_CLOGGING_TOKEN` | <https://learn.microsoft.com/en-us/windows-hardware/drivers/network/wdi-tlv-sae-commit-request> |
| `WDI_TLV_SAE_CONFIRM_REQUEST` | 0x151 | `SAE_SEND_CONFIRM` (u16, anti-replay counter), `SAE_CONFIRM` | <https://learn.microsoft.com/en-us/windows-hardware/drivers/network/wdi-tlv-sae-confirm-request> |
| `WDI_TLV_SAE_COMMIT_RESPONSE` | 0x14D | сырой кадр SAE Commit Response (u8[]) | <https://learn.microsoft.com/en-us/windows-hardware/drivers/network/wdi-tlv-sae-commit-response> |
| `WDI_TLV_SAE_CONFIRM_RESPONSE` | 0x14E | сырой кадр SAE Confirm Response (u8[]) | <https://learn.microsoft.com/en-us/windows-hardware/drivers/network/wdi-tlv-sae-confirm-response> |
| `WDI_TLV_SAE_INDICATION_TYPE` | 0x14B | `WDI_SAE_INDICATION_TYPE` (u32) | <https://learn.microsoft.com/en-us/windows-hardware/drivers/network/wdi-tlv-sae-indication-type> |
| `WDI_TLV_SAE_STATUS` | 0x14C | `WDI_SAE_STATUS` (u32): код ошибки SAE; в indication и в `SET_SAE_AUTH_PARAMS` | <https://learn.microsoft.com/en-us/windows-hardware/drivers/network/wdi-tlv-sae-status> |
| `WDI_TLV_SAE_REQUEST_TYPE` | 0x14F | `WDI_SAE_REQUEST_TYPE` (u32) | <https://learn.microsoft.com/en-us/windows-hardware/drivers/network/wdi-tlv-sae-request-type> |
| `NDIS_STATUS_WDI_INDICATION_SAE_AUTH_PARAMS_NEEDED` | — | indication драйвера к ОС: `BSSID`, `SAE_INDICATION_TYPE`, (`SAE_COMMIT_RESPONSE`, `SAE_CONFIRM_RESPONSE`, `SAE_STATUS` — optional) | <https://learn.microsoft.com/en-us/windows-hardware/drivers/network/ndis-status-wdi-indication-sae-auth-params-needed> |

Перечисления SAE (числа — только там, где документ их печатает):

`WDI_SAE_REQUEST_TYPE` (wditypes.hpp, Win10 1903): `COMMIT_REQUEST=0`, `CONFIRM_REQUEST=1`, `FAILURE=2`, `SUCCESS=3`, `COMMIT_REQUEST_H2E=4` — <https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wditypes/ne-wditypes-_wdi_sae_request_type>

`WDI_SAE_INDICATION_TYPE` (имена без чисел): `COMMIT_REQUEST_PARAMS_NEEDED`, `COMMIT_RESPONSE`, `CONFIRM_RESPONSE`, `ERROR`, `CONFIRM_REQUEST_RESEND_REQUEST` — <https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wditypes/ne-wditypes-_wdi_sae_indication_type>

### a.4 Поток WPA3-SAE в WDI (Windows 10 1903, WDI 1.1.8)

Источник: <https://learn.microsoft.com/en-us/windows-hardware/drivers/network/wpa3-sae-authentication>

Цитата: «WPA3-SAE … is supported in Windows with WDI version 1.1.8 and later. **Frame content generation and parsing for SAE … is done within Windows**, but the OS requires driver support for sending and receiving WPA3-SAE authentication frames.»

Что должен объявить miniport при `OID_WDI_GET_ADAPTER_CAPABILITIES`:
1. `SAEAuthenticationSupported` в `WDI_TLV_INTERFACE_ATTRIBUTES` → фактически поле в `WDI_TLV_INTERFACE_CAPABILITIES` (0xF): «device supports SAE authentication», Win10 1903, WDI 1.1.8.
2. `MFPCapable` в `WDI_TLV_STATION_ATTRIBUTES` → фактически поле `WDI_TLV_STATION_CAPABILITIES` (0x11): «802.11w MFP capability is supported».
3. `WDI_AUTH_ALGO_WPA3_SAE` (9) в списках пар: `WDI_TLV_UNICAST_ALGORITHM_LIST` (0x13) и `WDI_TLV_MULTICAST_DATA_ALGORITHM_LIST` (0x14).

Поток:
- `OID_WDI_TASK_CONNECT`/`ROAM` с auth = `WDI_AUTH_ALGO_WPA3_SAE`. Если WDI уже дал PMKID в BSS-списке (`WDI_TLV_PMKID`), драйвер **пропускает SAE** и делает Open Auth + (re)association с PMKID.
- Иначе драйвер → `NDIS_STATUS_WDI_INDICATION_SAE_AUTH_PARAMS_NEEDED` (`COMMIT_REQUEST_PARAMS_NEEDED`) → ОС отвечает `OID_WDI_SET_SAE_AUTH_PARAMS` (`COMMIT_REQUEST` или `FAILURE`).
- Пришёл Commit Response → indication с `COMMIT_RESPONSE` → ОС отвечает `COMMIT_REQUEST` / `CONFIRM_REQUEST` / `FAILURE`.
- Пришёл Confirm Response → indication с `CONFIRM_RESPONSE` → ОС отвечает `SUCCESS`/`FAILURE` (поле SAE status). Ошибка/таймаут → indication `ERROR` + `WDI_TLV_SAE_STATUS`.
- **Таймауты и ретрансмиссии — на драйвере** («These are handled by the driver»); resend Confirm — запрос через indication `CONFIRM_REQUEST_RESEND_REQUEST`.
- Ассоциация: драйвер сам ставит SAE AKM в RSN IE; при провале PMKID-пути — откат к полному SAE.

### a.5 WPA3-Enterprise 192-bit и AKM 00-0F-AC:x

**Что реально в стандартах** (Wi-Fi Alliance WPA3 Specification v4.0, PDF, дата доступа 2026-12-17 — <https://www.wi-fi.org/system/files/WPA3%20Specification%20v4.0.pdf>):

WPA3-Enterprise 192-bit mode (раздел 3.5):
- AP: «shall enable AKM suite selector **00-0F-AC:12 (Suite B 192b)** and shall not enable any other AKM suite selector»; «shall be **PMF Required** (MFPC=1, MFPR=1)»; «shall enable cipher suite **00-0F-AC:9 (GCMP-256)** as the pairwise cipher and group data cipher … shall enable cipher suite **00-0F-AC:12 (BIP-GMAC-256)** as the group management cipher».
- STA: Network Profile «shall allow AKM suite selector 00-0F-AC:12», «PMF Required (MFPC=1, MFPR=1 в каждом (re)association request)», «shall allow GCMP-256 … and shall not allow any other cipher suites», «00-0F-AC:12 (BIP-GMAC-256) as the group management cipher».
- «WPA3-Enterprise 192-bit mode does not interoperate with any other security mode».

WPA3-Enterprise без 192-bit (раздел 3.2): «shall enable at least AKM suite selector **00-0F-AC:5 (IEEE 802.1X with SHA-256)**», «shall not enable 00-0F-AC:1 (SHA-1)», «PMF Required» (MFPC=1, MFPR=1). Transition mode (3.3): AKM :1 и :5, PMF Capable (MFPC=1, MFPR=0).

Таблица AKM (по WPA3 spec + Linux `include/linux/ieee80211.h`, см. b.3):

| AKM selector | Имя | Где фигурирует |
|---|---|---|
| 00-0F-AC:1 | 802.1X (SHA-1) | WPA2-Enterprise; WPA3-Enterprise Transition mode |
| 00-0F-AC:2 | PSK | WPA2-Personal |
| 00-0F-AC:5 | 802.1X SHA-256 | **базовый WPA3-Enterprise** |
| 00-0F-AC:6 | PSK SHA-256 | Personal (WPA3-совместимые сети, PMF) |
| 00-0F-AC:8 | **SAE** | WPA3-Personal |
| 00-0F-AC:9 | FT over SAE | WPA3-Personal (roam) |
| 00-0F-AC:12 | **802.1X Suite B 192-bit** | **WPA3-Enterprise 192-bit** |
| 00-0F-AC:13 | FT 802.1X SHA-384 | WPA3-Enterprise (FT) |
| 00-0F-AC:18 | OWE | Wi-Fi Enhanced Open (OWE) |

**Важно против исходной гипотезы в задании:** `00-0F-AC:8` — это **SAE**, а не 192-bit enterprise; `00-0F-AC:9` — FT-over-SAE, а не Suite-B. Suite-B-192 = **00-0F-AC:12**. (Спека WPA3 v4.0, раздел 3.5, цитата выше; в Linux это `WLAN_AKM_SUITE_SAE = SUITE(0x000FAC, 8)`, `WLAN_AKM_SUITE_8021X_SUITE_B_192 = SUITE(0x000FAC, 12)`.)

**Что в WDI:**
- `WDI_AUTH_ALGO_WPA3_ENT_192 = 8` (ранее в wlantypes.h: `DOT11_AUTH_ALGO_WPA3 = 8`, алиас `WPA3_ENT_192`; значение `WPA3` в Win32 docs помечено «Deprecated (and synonymous with WPA3ENT192)»);
- `WDI_AUTH_ALGO_WPA3_ENT = 11` — «Specifies a Wi-Fi Protected Access 3 (WPA3) enterprise algorithm»;
- FIPS-оговорка в `WDI_TLV_STATION_CAPABILITIES`: FIPS-режим требует пар `WDI_AUTH_ALGO_WPA3` + `WDI_CIPHER_ALGO_GCMP_256` (unicast и multicast data) и `WDI_AUTH_ALGO_WPA3` + `WDI_CIPHER_ALGO_BIP_GMAC_256` в multicast management — то есть по сути требует ровно набор 192-bit (<https://learn.microsoft.com/en-us/windows-hardware/drivers/network/wdi-tlv-station-capabilities>);
- `WDI_CIPHER_ALGO_GCMP_256 = 0x09`, `BIP_GMAC_256 = 0x0c`, `CCMP_256 = 0x0a` — все «Added in Windows 10, version 2004, WDI version 1.1.9»;
- `MFP` передаётся драйверу флагом в `WDI_TLV_CONNECTION_SETTINGS` («Specifies if MFP is enabled (1) or disabled (0)»), а capability — в `WDI_TLV_STATION_CAPABILITIES`.

**Что Windows умеет и с какой версии:**
- «Both WPA3-Enterprise and WPA3-Enterprise 192-bit mode are available starting in **Windows 10, version 2004 (build 19041)** and Windows Server 2022. However, WPA3-Enterprise was singled out as a separate authentication algorithm in Windows 11» (Microsoft Learn, EAP for network access, раздел «WPA3-Enterprise 192-bit mode») — <https://learn.microsoft.com/en-us/windows-server/networking/technologies/extensible-authentication-protocol/network-access>. Там же: 192-bit = «Suite B mode», требования CNSA, обязателен **EAP-TLS**, разрешены только `TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384` и `TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384` (P-384, SHA-384, RSA ≥3072).
- Windows 11: «includes WPA3 Personal with the new H2E protocol and WPA3 Enterprise 192-bit Suite B. Windows 11 also supports WPA3 Enterprise, which includes enhanced server certificate validation and TLS 1.3 … OWE … also included»; Wi-Fi 7 (24H2 + Sep 2025) требует WPA3-Enterprise — <https://learn.microsoft.com/en-us/windows/security/operating-system-security/network-security/wi-fi-protection>
- Профиль WLAN (XML): `<authentication>WPA3ENT192</authentication><encryption>GCMP256</encryption><useOneX>true</useOneX>`; допустимые значения authentication: open, shared, WPA, WPAPSK, WPA2, WPA2PSK, WPA3 (deprecated alias), WPA3ENT192, WPA3ENT, WPA3SAE, OWE; encryption: none, WEP, TKIP, AES, GCMP256 — <https://learn.microsoft.com/en-us/windows/win32/nativewifi/wlan-profileschema-authencryption-security-element> и <https://learn.microsoft.com/en-us/windows/win32/nativewifi/wpa3-enterprise-192bit-with-tls-profile-sample>
- WPA3-SAE: Win10 1903 / WDI 1.1.8 (см. a.4).

### a.6 802.1X в WDI: кто делает EAPOL и port authorization

- **Port authorization делает хост (ОС).** `OID_WDI_TASK_CONNECT`: «If the authentication algorithm that is used for the connection requires 802.1x port authorization for network access, **the host authorizes the port** after the association operation has completed successfully» — <https://learn.microsoft.com/en-us/windows-hardware/drivers/network/oid-wdi-task-connect>.
- Таблица соответствия Native WLAN → WDI: **`OID_GEN_PORT_AUTHENTICATION_PARAMETERS` → «Handled by Microsoft / Not applicable»** (т.е. до IHV-драйвера не доходит); `OID_DOT11_PMKID_LIST` → «Handled by Microsoft / Saved and set with OID_WDI_TASK_CONNECT»; `OID_DOT11_CIPHER_DEFAULT_KEY`/`KEY_MAPPING_KEY` → `OID_WDI_SET_ADD_CIPHER_KEYS`; `OID_DOT11_ENABLED_AUTHENTICATION_ALGORITHM` → «Saved and set with OID_WDI_TASK_CONNECT» — <https://learn.microsoft.com/en-us/windows-hardware/drivers/network/wdi-oid-to-wdi-message-mapping>.
- **Отдельного OID/WDI-сообщения «port authorization» не найдено.** В `dot11wdi.h` SDK 10.0.14393 (WDI Interface Version 0.90) среди 179 `WDI_*` идентификаторов есть `WDI_SET_ADD_CIPHER_KEYS`, `WDI_SET_DELETE_CIPHER_KEYS`, `WDI_SET_DEFAULT_KEY_ID`, `WDI_SET_ASSOCIATION_PARAMETERS`, `WDI_SET_FAST_BSS_TRANSITION_PARAMETERS`, но нет ни `WDI_SET_PORT_AUTHORIZATION`, ни `WDI_SET_SAE_*` (последние появились в 1903): <https://raw.githubusercontent.com/wmliang/wdk-10/master/Include/10.0.14393.0/km/dot11wdi.h>. Поиск по learn.microsoft.com по `"WDI_SET_PORT_AUTHORIZATION"` даёт только эту таблицу соответствия и `NDIS_PORT_AUTHORIZATION_STATE`.
- **EAPOL**: в WDI EAPOL-кадры — обычные данные data path. Подтверждение: в описании TX-пути WDI: «For **Non-EAPOL** packets, the first buffer contains the MAC and LLC/SNAP headers, but not the payload. The first contiguous buffer for an **EAPOL** packet may contain part (or all) of the payload», а шифрование отнесено к «Target» — <https://learn.microsoft.com/en-us/windows-hardware/drivers/network/wdi-transmit-operations-and-offloads>. Специального «EAPOL»-OID/indication в WDI нет (в списке сообщений и в заголовке 14393 слово EAPOL/802.1X не встречается).
- Для сравнения, старая модель Native 802.11: 802.1X-модуль — часть ОС; IHV Extensions DLL регистрирует EtherType 0x888E (`Dot11ExtSetEtherTypeHandling`) и вызывает `Dot11ExtStartOneX`, ОС шлёт EAPOL-Start — <https://learn.microsoft.com/en-us/windows-hardware/drivers/network/interface-to-the-native-802-11-802-1x-module>. В Native 802.11 Software Architecture: «the 802.1X module interfaces with the MSM to access the data path for the exchange of EAP frames encapsulated using the EAPOL format» — <https://learn.microsoft.com/en-us/previous-versions/windows/hardware/wireless/native-802-11-software-architecture>. В WDI этот IHV-Ext-DLL/`Dot11Ext*`-слой не используется (WDI — NDIS miniport, 802.1X остаётся за ОС).
- Практика (сообщество, не документация): вопросы драйвописателей «How to handle eapol frame in WDI driver» — EAPOL приходит как обычный data-кадр (msg1 4-way handshake), NDIS ожидает его как data; ответов нет — <https://community.osr.com/t/how-to-indicate-eapol-frame-form-wdi-driver/59709>, <https://stackoverflow.com/questions/79656071/how-to-handle-eapol-frame-in-windows-wifi-driver-developed-by-wdi>.

**Требования к miniport для WPA2-Enterprise (RSNA) по документации:**
- объявить `WDI_AUTH_ALGO_RSNA` (6) + `WDI_CIPHER_ALGO_CCMP` (0x04) в парах unicast (0x13) и multicast data (0x14) (`WDI_TLV_STATION_ATTRIBUTES`), при 802.11w — `AES_CMAC`/`BIP` и MFP-capability (0x11);
- принять `OID_WDI_TASK_CONNECT` с `WDI_TLV_CONNECT_PARAMETERS` (auth list, unicast/multicast cipher lists, MFP-флаг, SSID/BSSID-списки, PMKID на BSS) и выполнить auth/assoc;
- принять ключи через `OID_WDI_SET_ADD_CIPHER_KEYS` (а не через OID `OID_DOT11_CIPHER_*`);
- port authorization и весь 802.1X/EAPOL — на стороне ОС; драйверу достаточно не мешать EAPOL в data path и не блокировать данные до авторизации.

**Вывод (a):** WDI-драйвер для WPA2-Enterprise обязан уметь RSNA(6)+CCMP и MFP, но 802.1X (EAPOL) и port authorization не его работа — это ОС; для WPA3-SAE (9) драйвер лишь передаёт кадры и держит таймауты, вся криптография SAE — в Windows; для WPA3-Enterprise 192-bit нужны пары 8 (WPA3_ENT_192) + GCMP_256 (0x09) + BIP_GMAC_256 (0x0c) в multicast mgmt, MFP=required, EAP-TLS в ОС.

---

## (b) Linux

### b.1 Найденные реальные репозитории по ZT9612 / ACEV100 (неожиданно много)

| Репозиторий / источник | Что это | URL |
|---|---|---|
| **Spkicn/zt9612-linux** (GPL-2.0, push 2026-10-08) | Независимая реализация Linux-драйвера для ZT9612U/ACEV100 (350b:9612): **mac80211 station** (managed), один файл `driver/zt9612.c` (~178 КБ) + `driver/zt9612_fw.c`. README: «мак-стек: managed-интерфейс, 2.4/5 ГГц, hw_scan, ассоциация, WPA2-PSK, data path; CCMP — software в mac80211». «WPA2-Enterprise (802.1X): код-путь не проверен»; «AP-режим, Bluetooth, 80 МГц — не реализовано». «Сообщения — ABI CEVA RivieraWaves rwnx: `struct lmac_msg {u16 id; u16 dest; u16 src; u16 param_len; u32 param[];}`, хост-src_id = 100; номера MM-сообщений совпадают с открытой rwnx-энумерацией»; ссылается на «открытый AIC8800 (rwnx) драйвер». Вендорский Linux-драйвер не опубликован, но «существует внутренняя версия» и зовётся `ZTOP_ACEV100_Android_wifi_bt_*.tar.gz` с `build_linux.sh`. | <https://github.com/Spkicn/zt9612-linux> · README: <https://raw.githubusercontent.com/Spkicn/zt9612-linux/main/README.md> · код: <https://raw.githubusercontent.com/Spkicn/zt9612-linux/main/driver/zt9612.c> |
| Ohhu/zt9612-heartbeat (fork) | upstream zt9612-linux v0.3.2 + фиксированный heartbeat 2 с (борьба с watchdog-сбросами); `driver/zt9612.c` 182 КБ | <https://github.com/Ohhu/zt9612-heartbeat> |
| buruhsd/linux-driver-ztop-zt9612- | пустой/недоступный репозиторий (API: 409/0 байт) — **содержимого нет** | <https://github.com/buruhsd/linux-driver-ztop-zt9612-> |
| dobbsbp/ztop-wifi-driver | **не ZT9612**: ZT9101 (350b:9101, 802.11n), вендорский драйвер Realtek-подобной структуры (`driver/nic/{auth,assoc,mlme,mcu_cmd,...}.c`, `driver/os`, `driver/platform`, модуль `zt9101_ztopmac_usb`), не rwnx | <https://github.com/dobbsbp/ztop-wifi-driver> |
| CSDN/Laval статьи (2026-04/05) | «ZTOP_ACEV100_Android16_wifi_bt_20260417171536_V312D» → `wifi_driver/build/build_linux.sh` → `ztop_wifi_driver.ko` + `zt9612_fw.bin`; в дереве пакета есть `rwnx_karst.ini`; «ZTOP V312D … по умолчанию собирает полный стек **mac80211**», «драйверу нужно стыковаться с **nl80211/cfg80211**»; STA+SoftAP+P2P работают | <https://laval.csdn.net/6a1558dc10ee7a33f27545b6.html> · <https://laval.csdn.net/69e0342c54b52172bc6a35bc.html> |
| Даташит ZT9612 (ZT9612-USB Module, product manual) | есть разделы MAC/PHY/BT; **шифры/AKM/WPA не перечислены вообще** (слов WPA/WPA2/WPA3/AES/CCMP в тексте нет) — 'не найдено' | <https://device.report/m/e48ea9b5e844698d2e24dfa4b24ec00e89e1438b808207512d48a282dcdd07a5.pdf> |
| Страница чипа ZTOP | ZT9612S(SDIO)/ZT9612U(USB)/ZT9612E(PCIe), 802.11ax 2x2, BT 5.4; «可定制Windows/Linux/Android/RTOS驱动» — про безопасность ничего | <https://www.ztopmicro.com/wuxianshuchuanxinpian/177> |

Что реально есть в `driver/zt9612.c` (по исходнику, проверено grep'ом):
- `cipher` mapping (NL80211 → firmware): `WLAN_CIPHER_SUITE_WEP40→0`, `TKIP→1`, `CCMP→2`, `WEP104→3`, `AES_CMAC→5`; **GCMP/GCMP_256/CCMP_256/BIP_GMAC_* — 0 упоминаний**;
- **0 упоминаний** `SAE`, `OWE`(как AKM), `AKM`, `IEEE80211_AKM`, `MFP`, `802.1X`, `GCMP`;
- `EAPOL` упоминается 13 раз только как «незашифрованный data-кадр, идёт по management/отдельной TX-шаблонной ветке» (важно для 4-way handshake);
- комментарий в коде: «厂商 Windows 驱动里 `rwnx_send_sta_del` **нулевые ссылки** (мёртвый код)» — т.е. авторы реверсят именно Windows-драйвер, и в нём есть rwnx-функции;
- MM-токены, реально встречающиеся в `zt9612.c` (grep -o `MM_[A-Z0-9_]+`): `MM_RESET`, `MM_START_REQ/CFM`, `MM_ADD_IF_REQ/CFM`, `MM_STA_ADD_REQ/CFM`, `MM_STA_ADD`, `MM_STA_DEL_REQ/CFM`, `MM_STA_DEL`, `MM_KEY_ADD_REQ`, `MM_KEY_ADD`, `MM_KEY_DEL_REQ`, `MM_BA_ADD_REQ/CFM`, `MM_BA_DEL_REQ/CFM`; ещё в коде/README упоминаются `MM_VERSION`, `SET_CHANNEL`, `SET_SLOTTIME`, `SET_IDLE` (в исходнике идут числовыми id, без `MM_`-имени), а также комментарии про `rwnx_send_key_add`, `rwnx_send_key_del`, `rwnx_send_sta_del`.

### b.2 rwnx (RivieraWaves/VeriSilicon lineage) — реальные исходники и что в них есть

Официального репозитория «VeriSilicon/linux-rwnx» **не найдено** (в организации <https://github.com/VeriSilicon> только TIM-VX и пр.). Открытая rwnx-реализация живёт в драйверах AIC8800. Проверенный репозиторий: **OpenIPC/aic8800** (default branch master, push 2026-12-02):
- <https://raw.githubusercontent.com/OpenIPC/aic8800/master/aic8800_fdrv/rwnx_msg_tx.h>
- <https://raw.githubusercontent.com/OpenIPC/aic8800/master/aic8800_fdrv/lmac_msg.h>
- <https://raw.githubusercontent.com/OpenIPC/aic8800/master/aic8800_fdrv/rwnx_main.c>
- (соседние файлы там же: `rwnx_msg_rx.c`, `rwnx_defs.h`, `rwnx_platform.c`, `lmac_mac.h`; **`rwnx_cfg80211.c` в этом репозитории отсутствует** — cfg80211-ops внутри `rwnx_main.c`).

Что есть в `rwnx_msg_tx.h` (88 функций `rwnx_send_*`), по группам:
- `rwnx_send_me_*`: `me_config_req`, `me_chan_config_req`, `me_set_control_port_req`, `me_sta_add`, `me_sta_del`, `me_traffic_ind`, `me_rc_stats`, `me_rc_set_rate`, `me_set_ps_mode`, `me_set_lp_level`;
- `rwnx_send_sm_*`: `sm_connect_req`, `sm_disconnect_req`, **`sm_external_auth_required_rsp`**;
- `rwnx_send_mm_set_*` — **не найдено** (таких имён нет; MM-команды шлются через `rwnx_send_reset`, `rwnx_send_start`, `rwnx_send_version_req`, `rwnx_send_add_if`, `rwnx_send_remove_if`, `rwnx_send_set_channel`, `rwnx_send_key_add`, `rwnx_send_key_del`, `rwnx_send_set_power`, `rwnx_send_set_edca`, `rwnx_send_roc`, …);
- **`rwnx_send_sae_*` — не найдено (0 вхождений)**; всего 88 имён, ни одного с `sae`.
- остальные: `scanu_*`, `apm_start_req/stop_req`, `tdls_*`, `mesh_*`, `debugfs`-команды (`dbg_*`), `txpwr_*`, `coex_req`, `set_filter`, `reboot` и т.д.

Что есть в `lmac_msg.h` (энумерация сообщений; 301 идентификатор в стиле `MM_/SM_/ME_/SCANU_/APM_/TDLS_/MESH_/...`), релевантное безопасности:
- `SM_CONNECT_CFM/IND`, `SM_DISCONNECT_*`, `SM_EXTERNAL_AUTH_REQUIRED_IND`, `SM_EXTERNAL_AUTH_REQUIRED_RSP`, `SM_EXTERNAL_AUTH_REQUIRED_RSP_CFM`, `SM_FT_AUTH_IND/RSP`;
- `MM_FEAT_MFP_BIT` (фича-бит MFP), `MM_KEY_ADD_REQ/CFM`, `MM_KEY_DEL_REQ/CFM`, `MM_STA_ADD_REQ/CFM`, `MM_SET_*` — полный список `MM_SET_*` есть в файле (`MM_SET_IDLE_REQ`, `MM_SET_CHANNEL_REQ`, `MM_SET_SLOTTIME_REQ`, `MM_SET_VIF_STATE_REQ`, `MM_SET_PS_MODE_REQ`, `MM_SET_POWER_REQ`, … );
- **SAE-сообщений нет** (0 вхождений `sae`/`SAE`).

Поддержка SAE/OWE/256-bit в rwnx (проверено по исходникам):
- `rwnx_main.c`: `wiphy->features |= NL80211_FEATURE_SAE` (под `LINUX_VERSION_CODE >= 4.17` или `CONFIG_WPA3_FOR_OLD_KERNEL`); в connect: `else if ((sme->auth_type == NL80211_AUTHTYPE_SAE) && !(sme->flags & CONNECT_REQ_EXTERNAL_AUTH_SUPPORT)) { netdev_err(dev, "Doesn't support SAE without external authentication\n"); return -EINVAL; }` — т.е. **rwnx не делает SAE сам**, только при external-auth (SAE-обмен делает userspace; драйвер/прошивка лишь шлют кадры через `SM_EXTERNAL_AUTH_REQUIRED_IND/RSP` → `rwnx_send_sm_external_auth_required_rsp`);
- `cipher_suites[]` = `{WLAN_CIPHER_SUITE_WEP40, WEP104, TKIP, CCMP, AES_CMAC, SMS4, 0}`; `AES_CMAC` добавляется только в `rwnx_enable_mfp()`; **GCMP/GCMP_256/CCMP_256/BIP_GMAC_* отсутствуют**;
- `WLAN_AKM_SUITE_*` в `rwnx_main.c` — 0 вхождений;
- `NL80211_EXT_FEATURE_*` (SAE_OFFLOAD/OWE_OFFLOAD) в этом дереве не выставляются.

### b.3 mac80211 / cfg80211 (mainline: torvalds/linux, master на 2026-12-17)

WLAN_CIPHER_SUITE_* — `include/linux/ieee80211.h`, макрос `SUITE(oui,id) = ((oui)<<8)|id`, OUI 0x000FAC; значение = `0x000FAC00 | id` — <https://raw.githubusercontent.com/torvalds/linux/master/include/linux/ieee80211.h>:

| Имя | hex | id |
|---|---|---|
| `WLAN_CIPHER_SUITE_USE_GROUP` | 0x000FAC00 | 0 |
| `WLAN_CIPHER_SUITE_WEP40` | 0x000FAC01 | 1 |
| `WLAN_CIPHER_SUITE_TKIP` | 0x000FAC02 | 2 |
| `WLAN_CIPHER_SUITE_CCMP` | 0x000FAC04 | 4 |
| `WLAN_CIPHER_SUITE_WEP104` | 0x000FAC05 | 5 |
| `WLAN_CIPHER_SUITE_AES_CMAC` | 0x000FAC06 | 6 |
| `WLAN_CIPHER_SUITE_GCMP` | 0x000FAC08 | 8 |
| `WLAN_CIPHER_SUITE_GCMP_256` | 0x000FAC09 | 9 |
| `WLAN_CIPHER_SUITE_CCMP_256` | 0x000FAC0A | 10 |
| `WLAN_CIPHER_SUITE_BIP_GMAC_128` | 0x000FAC0B | 11 |
| `WLAN_CIPHER_SUITE_BIP_GMAC_256` | 0x000FAC0C | 12 |
| `WLAN_CIPHER_SUITE_BIP_CMAC_256` | 0x000FAC0D | 13 |
| `WLAN_CIPHER_SUITE_SMS4` | 0x00147201 | (OUI 0x001472, id 1) |

WLAN_AKM_SUITE_* (там же): `8021X`=1, `PSK`=2, `FT_8021X`=3, `FT_PSK`=4, `8021X_SHA256`=5, `PSK_SHA256`=6, `TDLS`=7, `SAE`=8, `FT_OVER_SAE`=9, `AP_PEER_KEY`=10, `8021X_SUITE_B`=11, **`8021X_SUITE_B_192`=12**, `FT_8021X_SHA384`=13, `FILS_SHA256`=14, `FILS_SHA384`=15, `FT_FILS_SHA256`=16, `FT_FILS_SHA384`=17, **`OWE`=18**, `FT_PSK_SHA384`=19, `PSK_SHA384`=20, плюс `WLAN_AKM_SUITE_WFA_DPP` (OUI 0x506f9a id 2); `WLAN_PMK_LEN_SUITE_B_192 = 48`.

`NL80211_AKM_*` — **не найдено**: в `include/uapi/linux/nl80211.h` такого энума нет; AKM передаются как u32-значения `WLAN_AKM_SUITE_*` в атрибутах `NL80211_ATTR_AKM_SUITES` (CONNECT/ASSOCIATE/NEW_BEACON, «an array of u32»; также в GET_WIPHY как список поддерживаемых), `NL80211_ATTR_IFTYPE_AKM_SUITES`, `NL80211_REKEY_DATA_AKM`. — <https://raw.githubusercontent.com/torvalds/linux/master/include/uapi/linux/nl80211.h>

`enum nl80211_auth_type` (там же; порядок = значения): `OPEN_SYSTEM`=0, `SHARED_KEY`=1, `FT`=2, `NETWORK_EAP`=3, **`SAE`=4**, `FILS_SK`=5, `FILS_SK_PFS`=6, `FILS_PK`=7, `EPPKE`=8, `IEEE8021X`=9, затем `__NL80211_AUTHTYPE_NUM`, `MAX`, `AUTOMATIC`.

SAE в mac80211/cfg80211:
- **`net/mac80211/sae.c` в mainline отсутствует** (проверено: листинг `net/mac80211` через GitHub API и raw-запрос → 404). Криптография SAE (commit/confirm, H2E) — в **userspace** (wpa_supplicant) либо в прошивке (offload); ядро лишь гоняет auth-кадры.
- mac80211 (`net/mac80211/mlme.c`, <https://raw.githubusercontent.com/torvalds/linux/master/net/mac80211/mlme.c>) обрабатывает auth с `WLAN_AUTH_SAE`: свои таймауты `IEEE80211_AUTH_TIMEOUT_SAE = 2*HZ`, `IEEE80211_AUTH_WAIT_SAE_RETRY = 2*HZ`; при статусах `WLAN_STATUS_ANTI_CLOG_REQUIRED`, `WLAN_STATUS_SAE_HASH_TO_ELEMENT`, `WLAN_STATUS_SAE_PK` в transaction 1 — «waiting for userspace now» (`auth_data->waiting = true`, ожидание ответа userspace); функции `ieee80211_send_auth`, `ieee80211_rx_mgmt_auth`, `ieee80211_mgd_auth`.
- cfg80211/nl80211 API для SAE: `NL80211_FEATURE_SAE` («driver supports SAE with user space SME (NL80211_CMD_AUTHENTICATE) in station mode»), `NL80211_ATTR_SAE_DATA`, `NL80211_ATTR_SAE_PASSWORD` («passing SAE password material … with NL80211_CMD_CONNECT to provide password for offloading SAE authentication»), `NL80211_ATTR_SAE_PWE` (`NL80211_SAE_PWE_HUNT_AND_PECK/HASH_TO_ELEMENT/BOTH`), `NL80211_EXT_FEATURE_SAE_OFFLOAD` («Device wants to do SAE authentication in station mode (SAE password is passed as part of the connect command)»), `NL80211_EXT_FEATURE_SAE_OFFLOAD_AP`, `NL80211_CMD_EXTERNAL_AUTH` (+ `NL80211_ATTR_EXTERNAL_AUTH_SUPPORT`, `NL80211_EXTERNAL_AUTH_START/ABORT`, `NL80211_RXMGMT_FLAG_EXTERNAL_AUTH`).
- OWE: `NL80211_CMD_UPDATE_OWE_INFO` («allows the host driver to offload OWE processing to user space … drivers that implement SME but rely on user space for the cryptographic/DH IE processing in AP mode»), `NL80211_EXT_FEATURE_OWE_OFFLOAD` («driver/device will take care of DH IE inclusion and processing of peer DH IE to generate PMK»), `NL80211_EXT_FEATURE_OWE_OFFLOAD_AP`; атрибута `NL80211_ATTR_OWE_DH_IE` — **не найдено**; `net/wireless/owe.c` — **не найдено** (DH IE обрабатывает userspace или устройство).

### b.4 «aceV100» / семейство / переносимость

- «ACEV100» встречается только в контексте ZTOP (репозитории Spkicn/Ohhu, статьи CSDN/Laval) — это **собственный Wi-Fi 6 2T2R SoC ZTOP** (README Spkicn: «芯片平台 ACEV100 (自研 Wi-Fi 6 2T2R SoC, не Realtek / MediaTek)»), вендорские пакеты называются `ZTOP_ACEV100_Android16_wifi_bt_<date>_V312D`, внутри — `ztop_wifi_driver.ko`, `rwnx_karst.ini`, полный mac80211-стек. Других значений термина («ace200», продукт VeriSilicon) — **не найдено**.
- Переносимость: открытого кода для ZT9612 всего два вида: (1) вендорский пакет (не публичен, получается у ZTOP, внутри — rwnx-производное ядро + mac80211); (2) независимый mac80211-драйвер Spkicn (только WPA2-PSK, без Enterprise/SAE). Драйвер ZT9101 (350b:9101, 802.11n) — другое семейство (Realtek-подобный стек `nic/`), на ZT9612 **не переносится**. Исходников ZT9612 в OpenWrt/linux-wireless — **не найдено** (в mainline драйвера нет).

**Вывод (b):** rwnx — fullmac-драйвер с прошивочным MLME: SAE в нём не реализован (только `NL80211_FEATURE_SAE` + external-auth обмен через `SM_EXTERNAL_AUTH_REQUIRED_IND/RSP`), 256-битных шифров (GCMP_256/CCMP_256/BIP_GMAC_256) в списке нет. В mainline mac80211 SAE-криптографии нет вообще (`sae.c` отсутствует), SAE делает userspace/прошивка. Найденный открытый Linux-драйвер ZT9612 (Spkicn/zt9612-linux) — mac80211-station только с WPA2-PSK (шифры 0..3,5), без SAE/GCMP/MFP/802.1X. Вендорский Linux-драйвер (V312D) существует, но не опубликован.

---

## (c) WDI miniport vs fullmac: где живёт MLME

Определения Microsoft (<https://learn.microsoft.com/en-us/windows-hardware/drivers/network/wdi-miniport-driver-design-guide>):
- «**Upper Edge Driver (UE)** refers to the **WdiWiFi driver**, called WDI in this documentation. The UE and the Lower Edge (LE) IHV driver **combine into a complete NDIS miniport driver**. The UE implements the **core Wi-Fi logic**.»
- «**Lower Edge Driver (LE)** refers to the IHV driver at the lower edge … The LE implements bus and hardware specific functions.»
- Принципы: «Wi-Fi functionality (**especially functionality that must be performed with low latency**) is expected to be handled by the **device**»; «Operations that require lot of system memory or fast processors and are not vendor specific are handled by the **host**».
- IHV-компонент — это NDIS miniport: «The IHV component in the WDI model is an **NDIS miniport**» — <https://learn.microsoft.com/en-us/windows-hardware/drivers/network/wdi-ihv-component-model>

Что это значит для 802.11 (MLME):
- **Аутентификация/ассоциация/роуминг — в miniport/устройстве.** `OID_WDI_TASK_CONNECT`: «As part of the connect, **the IHV component must synchronize with, authenticate to, and associate to the BSS**»; host лишь даёт отсортированный список BSS и параметры (auth/cipher/SSID/MFP/PMKID), а «IHV … can attempt to connect to each one … host may issue an abort». Сканирование тоже выполняет устройство по `OID_WDI_TASK_SCAN` (host задаёт параметры и обрабатывает результаты). — <https://learn.microsoft.com/en-us/windows-hardware/drivers/network/oid-wdi-task-connect>
- **Supplicant/802.1X/port authorization/криптография SAE — в ОС.** Port authorization: «the host authorizes the port after the association operation has completed successfully» (там же). SAE: «Frame content generation and parsing for SAE … is done within Windows» (<https://learn.microsoft.com/en-us/windows-hardware/drivers/network/wpa3-sae-authentication>). PMKID для роуминга хосту нужен заранее — он приходит в `WDI_TLV_PMKID` внутри `WDI_TLV_CONNECT_BSS_ENTRY`; из этого следует (вывод, не цитата), что PMK/PMKID и 4-way handshake тоже считает хост, а ключи драйвер получает готовыми через `OID_WDI_SET_ADD_CIPHER_KEYS`, после чего шифрование кадров делает «Target» (<https://learn.microsoft.com/en-us/windows-hardware/drivers/network/wdi-transmit-operations-and-offloads>).
- Для сравнения, Native 802.11 (до Windows 10): ОС = ACM + MSM + 802.1X-модуль + EAP framework; IHV = miniport ExtSTA + (опц.) IHV Extensions DLL с `Dot11ExtStartOneX` (802.1X/EAPOL через data path) — <https://learn.microsoft.com/en-us/previous-versions/windows/hardware/wireless/native-802-11-software-architecture>, <https://learn.microsoft.com/en-us/windows-hardware/drivers/network/interface-to-the-native-802-11-802-1x-module>.

Итоговая раскладка (WDI, STA):

| Функция | Кто делает |
|---|---|
| scan (probe/beacon, dwell, band) | устройство/miniport (host задаёт параметры) |
| 802.11 auth (Open/SHA/SAE-обмен кадрами), assoc/reassoc, roam, FT | miniport/устройство |
| RSN IE, выбор AKM/cipher из списков host | miniport (в рамках `CONNECT_PARAMETERS`), SAE AKM в RSN IE — драйвер |
| EAPOL/802.1X, EAP, port authorization | **ОС** (хост) |
| SAE commit/confirm криптография, PMK/PMKID | **ОС** (для WDI); драйвер только шлёт/принимает кадры и держит таймауты |
| установка ключей (PTK/GTK/IGTK/BIGTK) | хост → `OID_WDI_SET_ADD_CIPHER_KEYS` |
| шифрование/дешифрование, retry, aggregation | устройство (Target), в host-FIPS — хост |

**Вывод (c):** WDI — это «fullmac-подобная» модель в том смысле, что 802.11 MLME (join/assoc/roam и таймеры) живёт в IHV-miniport+устройстве, а «верх» (802.1X/EAPOL, port authorization, SAE-криптография, PMK/PMKID, установка ключей) — в Microsoft-компоненте (WdiWiFi / WLAN-сервис Windows). Поэтому Windows-драйвер ZT9612 с rwnx-нутром для WPA2-Enterprise обязан уметь только: объявить RSNA(6)+CCMP, принять коннект с MFP-флагом, выполнить auth/assoc, пропустить EAPOL как данные, принять ключи через `SET_ADD_CIPHER_KEYS`; а для WPA3-SAE — реализовать обмен «indication `SAE_AUTH_PARAMS_NEEDED` ↔ `SET_SAE_AUTH_PARAMS`», т.к. в Windows SAE-криптография на стороне ОС, в отличие от Linux, где её делает userspace/прошивка.

---

## Сводка «не найдено» (проверенные запросы)

- `WDI_TLV_AUTH_CIPHER_PAIR_LIST` — нет такого TLV (есть `*_ALGORITHM_LIST`, 0x13/0x14/0x15).
- `WDI_TLV_PMKID_LIST` — нет (404); PMKID — по одному на BSS-запись (`WDI_TLV_PMKID`, 0x9F).
- `OID_WDI_TASK_CONNECT_BY_BSS_ENTRY` — нет; только `OID_WDI_TASK_CONNECT` со списком BSS.
- `OID_WDI_SET_PORT_AUTHORIZATION` / `WDI_SET_PORT_AUTHORIZATION` — нет (в заголовке WDI 0.90 и в таблице OID-маппинга отсутствует; port auth — «Handled by Microsoft»).
- `WDI_AUTH_CIPHER_...`/`NL80211_AKM_*` — нет; AKM в nl80211 = `u32 WLAN_AKM_SUITE_*` в `NL80211_ATTR_AKM_SUITES`.
- `net/mac80211/sae.c`, `net/wireless/owe.c`, `NL80211_ATTR_OWE_DH_IE` — в mainline нет.
- `rwnx_send_sae_*`, `rwnx_send_mm_set_*`, SAE-сообщения в `lmac_msg.h` — нет.
- Официальный репозиторий `VeriSilicon/linux-rwnx`, «ace200», драйвер ZT9612 в OpenWrt/mainline — нет.
- Шифры/AKM/WPA3 в даташите ZT9612 и на странице продукта ZTOP — не указаны.
