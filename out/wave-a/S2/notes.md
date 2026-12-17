# S2 — Возможности (WDI capabilities) драйвера `usbwifi_ndis650.sys` (x64)

- Цель: `cabs/cab1/usbwifi_ndis650.sys`, sha256 `b2c49fb30abe84a59a0f8d04fab17d296a7ab7fce155870e5939872c210034f4`, ImageBase `0x140000000`.
- Все смещения проверяются скриптом `gen_cap_table.py` повторным чтением байтов (16 code-checks, 8 TLV-name checks, 2 descriptor checks, 16 array checks). Лог: `evidence/gen_cap_table.log`.
- Артефакты: `cap_table.json`, `gen_cap_table.py`, `evidence/` (`functions.tsv`, `cap_handler.asm`, `tlv_name_lookup.asm`, `tlv_id_name_map.tsv`, `tlv_strings.tsv`, `xrefs.md`, `docs_citations.md`, `worker1_tlv_builders.json/.md`, `worker2_arrays.json/.md`).

## 1. Обработчик WDI GET_ADAPTER_CAPABILITIES

- В таблице OID-команд (`OID_WDI_*`) запись с именем `OID_WDI_GET_ADAPTER_CAPABILITIES` лежит по file offset `0xfb8b8` (RVA `0xfd2b8`), OID-код в поле перед именем — `0xe4400025` (file `0xfb8b4`).
- Указатель на обработчик — qword `0x14008e100` по file `0xfb928` (RVA `0xfd328`), т.е. `name_fo + 0x70`. То же правило `+0x70` проверено на `OID_WDI_SET_RECEIVE_PACKET_FILTER` (0x140090950) и `OID_WDI_SET_ADD_CIPHER_KEYS` (0x14008eb30).
- Обработчик: `0x8e100..0x8e2ba` (`GenerateWdiGetAdapterCapabilities`, по строкам `WDI_OID_GET_ADAPTER_CAPABILITIES` и `GenerateWdiGetAdapterCapabilities failed...`, RVA `0xce050`/`0xce080`/`0xce0e0`).
  - `0x8e13b` memset 0x348 байт (агрегат на стеке `rsp+0x40`);
  - `0x8e186` `call 0x8d6a8` — заполнение агрегата;
  - `0x8e1ac` `call 0xa2fc8` — сериализация в TLV (через `0xa47a0` -> рекурсивный эмиттер `0xa44b0`, дескриптор `0x1400dae18`: 15 записей @ `0xdacb0`, size 0x348).
- Отдельного `SET_ADAPTER_CAPABILITIES` в бинаре нет; capability-ответ только GET.
- **Подтверждено кодом драйвера:** цепочка вызовов и адреса; **подтверждено документацией:** имя OID/TLV.

## 2. Сколько TLV-билдеров / списков найдено

- TLV-билдеров списков алгоритмов: **3 статических списка** (capability-ответ, вложены в `WDI_TLV_STATION_ATTRIBUTES` 0x22) + **3 «задачных» TLV** (`WDI_TLV_AUTH_ALGO_LIST` 0x3c, `WDI_TLV_MULTICAST_CIPHER_ALGO_LIST` 0x3d, `WDI_TLV_UNICAST_CIPHER_ALGO_LIST` 0x3e), значения для которых приходят из task-структур ОС (статических массивов нет; дескрипторы `0xda6e0` и `0xd9840`).
- Единая функция TLV-id -> имя: `0xa54a0..0xa67b0` (leaf, без `.pdata`); в ней подтверждены id: 0x11, 0x13, 0x14, 0x15, 0x22, 0x3c, 0x3d, 0x3e.
- Всего TLV-строк `WDI_TLV_*` в бинаре: 339 (338 в `.rdata` + 1 отладочная в `.text`), из них 338 отображены в id функцией `0xa54a0`.

## 3. Статические массивы (capability-ответ)

Формат хранения в `.data`: запись 8 байт = два little-endian UINT32 `(auth, cipher)`. В wire-формате WDI `WDI_ALGO_PAIRS` — 2 байта (`UINT8 auth, UINT8 cipher`); сериализатор `0xa44b0` (дескриптор `0x1400d8778`) формирует TLV.

| TLV | id | RVA массива | file off | элементов | код-строитель |
|---|---|---|---|---|---|
| `WDI_TLV_UNICAST_ALGORITHM_LIST` | 0x13 | 0xfc090 | 0xfa690 | 22 | `call 0x8d6a8`: `0x8d766` lea rcx; `0x8d832` count=22 (`r8d=r12+0x15`, `r12=1`); `0x8d839` ptr |
| `WDI_TLV_MULTICAST_DATA_ALGORITHM_LIST` | 0x14 | 0xfc140 | 0xfa740 | 22 | `0x8d772` lea rdx; `0x8d840` count=22; `0x8d7c8` ptr |
| `WDI_TLV_MULTICAST_MGMT_ALGORITHM_LIST` | 0x15 | 0xfc1f0 | 0xfa7f0 | 3 | `0x8d7ad` lea rax; `0x8d847` count=3 (`r11d=r12+2`); `0x8d7cf` ptr |

Массивы 0x13 и 0x14 побайтово идентичны (176 байт). Содержимое (пары auth,cipher):
`(1,0) (7,4) (1,1) (2,1) (1,5) (2,5) (1,0x101) (2,0x101) (3,2) (4,2) (6,2) (7,2) (3,4) (4,4) (6,4) (0x80000001,1) (0x80000001,5) (0x80000001,2) (0x80000001,4) (0x80000010,0x80000010) (0x80000011,0x80000010) (9,4)`;
mgmt (0x15): `(7,6) (6,6) (9,6)`.

Значения enum:
- **Подтверждено документацией** (Microsoft Learn, `dot11wificxtypes.h`): auth 1=80211_OPEN, 2=80211_SHARED_KEY, 3=WPA, 4=WPA_PSK, 6=RSNA (802.1X), 7=RSNA_PSK, 8=WPA3_ENT_192, 9=WPA3_SAE, 10=OWE, 11=WPA3_ENT; cipher 0=NONE, 1=WEP40, 2=TKIP, 4=CCMP, 5=WEP104, 6=BIP, 8=GCMP, 9=GCMP_256, 0xa=CCMP_256, 0xb=BIP_GMAC_128, 0xc=BIP_GMAC_256, 0xd=BIP_CMAC_256, 0x100=USE_GROUP, 0x101=WEP.
- **Не установлено:** 0x80000001, 0x80000010, 0x80000011 — попадают в диапазон IHV (`0x80000000..0xffffffff`), конкретные имена недокументированы; трактованы как IHV-proprietary.

## 4. Ответы

| Вопрос | Ответ | Основание |
|---|---|---|
| WPA2-Enterprise (802.1X) | **да** | auth 6 `WDI_AUTH_ALGO_RSNA` в списках: (6,2),(6,4) в data-списках; (6,6) в mgmt. Док: RSNA = 802.1X type 1 |
| WPA3-Enterprise | **нет** | auth 11 `WDI_AUTH_ALGO_WPA3_ENT` отсутствует во всех трёх списках |
| WPA3-Personal SAE | **да** | auth 9 `WDI_AUTH_ALGO_WPA3_SAE`: (9,4) в data-списках (RVA 0xfc138 / 0xfc1e8), (9,6) в mgmt (RVA 0xfc200) |
| OWE | **нет** | auth 10 отсутствует |
| GCMP-256 | **нет** | cipher 0x09 отсутствует (9 встречается только как auth=SAE) |
| CCMP-256 | **нет** | cipher 0x0a отсутствует |
| BIP-GMAC-256 | **нет** | cipher 0x0c отсутствует; в mgmt только BIP=6 |
| WPA3 192-bit (Suite-B) | **нет** | auth 8 и cipher 0x09 одновременно отсутствуют |

## 5. Прочие места с массивами auth/cipher-значений

Полный скан `.rdata/.data/.text` (4-байтное выравнивание, серии >=3 u32) дал 205 кандидатов; 16 «tier A» перечислены в `cap_table.json: all_array_locations` и `evidence/worker2_arrays.json` с xref. Ни один из 13 прочих tier-A кандидатов не используется в capability-билдере; наиболее «горячие» по xref — `.rdata` 0xd3e50, 0xd3ec0, 0xd6f80 (внутренние таблицы, не TLV-списки).

## 6. Категории достоверности

- **Подтверждено документацией (URL в `evidence/docs_citations.md`):** численные значения `WDI_AUTH_ALGORITHM` и `WDI_CIPHER_ALGORITHM` (страницы `dot11wificxtypes.h`); типы TLV 0x11, 0x13, 0x14, 0x15, 0x22, 0x3c, 0x3d, 0x3e; формат `WDI_ALGO_PAIRS` = UINT8+UINT8. Имён `WDI_TLV_AUTH_ALGORITHM_LIST` / `WDI_TLV_CIPHER_ALGORITHM_LIST` / `WDI_TLV_AUTH_ALGORITHM_PAIR_LIST` в документации нет — корректные имена `WDI_TLV_AUTH_ALGO_LIST` (0x3c), `WDI_TLV_UNICAST_CIPHER_ALGO_LIST` (0x3e), `WDI_TLV_MULTICAST_CIPHER_ALGO_LIST` (0x3d), `WDI_TLV_UNICAST_ALGORITHM_LIST` (0x13).
- **Подтверждено кодом драйвера:** адреса, счётчики 22/22/3, указатели массивов, id TLV из switch `0xa54a0`, структура дескрипторов, значение qword-указателя обработчика.
- **Не установлено:** имена IHV-значений 0x80000001/10/11; полевая семантика скалярных полей `WDI_TLV_STATION_CAPABILITIES` (не декодировалась); точная реализация преобразования 8-байтных записей в 2-байтные `WDI_ALGO_PAIRS` в `0xa44b0` (не исполнялась динамически).
