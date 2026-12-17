# S1 — статический инвентарь `cabs/cab1/usbwifi_ndis650.sys` + сравнение 4 `.sys` + INF/CAT

Дата: 2026-12-17. Область: только статика, read-only; `cabs/` и `SHA256_IN.txt` не изменялись,
драйвер не устанавливался, exe не запускались, реестр/службы не затрагивались, бинари никуда не загружались.

Целевой бинарь: `cabs/cab1/usbwifi_ndis650.sys`, 1 091 048 Б,
sha256 `b2c49fb30abe84a59a0f8d04fab17d296a7ab7fce155870e5939872c210034f4` (перепроверено `sha256sum`).

## Артефакты (контракт S1)

| файл | что внутри |
|---|---|
| `inventory.json` | PE-инвентарь: `pe_headers`, `sections`, `imports`, `exports` (пусто), `resources` (нет; VS_VERSIONINFO отсутствует), `debug_dir` (CodeView RSDS + POGO, PDB-путь), `certificate_table`, `driver_ver_from_inf` |
| `strings_wdi.tsv` | 489 ASCII-строк с `WDI_` (колонки `file_off`, `rva_if_in_section`, `sec`, `byte_len`, `string`) |
| `strings_wdi_utf16.tsv` | UTF-16LE-варианты: 0 строк (только заголовок с колонкой `encoding`) |
| `wdi_cmd_table_analysis.md` | реестр WDI-команд в `.data` (16 task + 27 OID), диспетчер `0x95ab8`, таблица `slot_index / message_id / rva`, §10 — независимая перепроверка S1 |
| `diff_4sys.md` | сравнение cab1..cab4: PE-факты, таймстемпы, PDB, rg-счётчики, множества WDI-строк, вывод |
| `inf_cat_notes.md` | INF: DriverVer, PnpLockdown, HWID, параметры реестра, сравнение 4 INF; CAT: подписант, алгоритмы, члены каталога, хэши |
| `evidence/` | сырые выводы и скрипты (см. ниже) |

## Скрипты, которыми получены артефакты

| скрипт | делает | выход |
|---|---|---|
| `evidence/assemble_inventory.py` | парсит PE (pefile) + INF, пишет `inventory.json` | `inventory.json`, `evidence/w1_pe/assemble_inventory.log` |
| `evidence/w2_strings/make_strings_wdi.py` | ASCII + UTF-16LE строки с `WDI_`, RVA по таблице секций | `strings_wdi.tsv`, `strings_wdi_utf16.tsv`, `evidence/w2_strings/log.txt` |
| `evidence/w1_pe/make_inventory_pe.py` | расширенный PE-инвентарь W1 (вкл. self-test VS_VERSIONINFO-парсера, POGO) | `evidence/w1_pe/inventory_pe.json` |
| `evidence/w3_table/extract_tables.py` | разбор обеих таблиц-реестров | `evidence/w3_table/tables_parsed.json` |
| `evidence/w4_diff/pe_facts.py`, `counts.sh`, `wdi_sets.py`, `semantic_diff.py` | 4 бинаря: PE-факты, счётчики, множества строк | `evidence/w4_diff/*` |
| `evidence/w5_infcat/inf_offsets.py`, `der_walk.py` | INF-смещения, DER-walker каталога | `evidence/w5_infcat/*` |
| `evidence/S1_verify.py` | **независимая перепроверка S1** всех ключевых чисел (свой парс байт, capstone) | `evidence/verify_report.txt` |

## Что перепроверено S1 лично (не со слов разнорабочих)

См. `evidence/verify_report.txt` (142 строки, exit 0) и `evidence/S1_verify.py`:

- sha256/размеры 4 `.sys` совпали с `SHA256_IN.txt`; машины/таймстемпы/entry/checksum/ImageBase/SizeOfImage.
- 7 секций, chars; импорт 5 DLL / 97 функций (32+58+2+1+4); экспортов нет; ресурсов нет.
- debug dir RVA `0xdf1a0`/`0x38`, file_off `0xdd7a0`; CodeView RSDS @0xdda74, GUID `{4F43BBF3-15B7-4B27-A1BD-F381BD61FCD0}`, age 1,
  PDB `D:\jenkins\workspace\aceV100_win_daily_build\wifi_driver\src\os\windows\ndis\ndis650\usbwifi_ndis650\x64\Release\usbwifi_ndis650.pdb`
  @0xdda8c — единственное `*.pdb` в файле; UTF-16LE `W\x00D\x00I\x00_` = 0 вхождений.
- entry `0xa7b00`: пролог `mov [rsp+8],rbx; push rdi; sub rsp,0x20; ... call 0x1402160d0`.
- `strings_wdi.tsv`: 489 строк, все 489 сверены с байтами файла (строка == байты, `WDI_` внутри, RVA == секция.rva + (file_off - raw_off)) — 0 расхождений;
  байтовых вхождений `WDI_` 492, токенов `WDI_[A-Za-z0-9_]+` 489; распределение: .rdata 338, .text 108, .data 43.
- WDI-реестр: TASK base `0xfc4b0` stride `0xa8` ×16 (id `+0x04`, имя inline с `+0x08`, handler `+0x80`), OID base `0xfcf30` stride `0x80` ×27 (handler `+0x78`);
  все 43 обработчика в `.text` и 16-выровнены; 43/43 записи совпали с `tables_parsed.json` (slot, entry_rva, id, name, handler_rva) — 0 расхождений.
- диспетчер `0x95ab8`: `lea r8,[rip+0x669f3]`→`0x1400fc4b4`, `cmp r9d,[r8]`, `add r8,0xa8`, `cmp edx,0x10`; затем `lea rcx,[rip+0x67454]`→`0x1400fcf34`, `sub rcx,-0x80`, `cmp eax,0x1b`; нет записи → `xor eax,eax; ret`.
- INF: `DriverVer = 06/11/2026,22.52.6.815` @0xd4, `PnpLockdown = 1` @0xa0, `CatalogFile = usbwifi_ndis650.cat` @0xb1, `KmdfLibraryVersion = 1.15` @0x1842, HWID @0x282.
- CAT: подписант `CN=Microsoft Windows Hardware Compatibility Publisher` ← `CN=Microsoft Windows Third Party Component CA 2012` ← `CN=Microsoft Root Certificate Authority 2010` (openssl pkcs7 -print_certs);
  `openssl dgst -sha256 -verify signer_pub.pem -signature sig.bin signedattrs.der` → `Verified OK`.
- Authenticode PE-hash (skip-режим: без CheckSum, без SecurityDirectory, без сертификата) sha256 .sys = `0d4fd355670f7be87a8227b5162bca012b43e8078acb1322043f7b3ef23ebf8c` = член 1 каталога;
  sha1 PE-hash = `cbd1bc3b4f9feb927a7186dde5502d7f623e51c3` = член 4. (проверено `S1_verify`-подобным расчётом; хэширование именно с пропуском полей, а не с обнулением.)
- Таймстемпы 4 сборок (UTC): cab1 `2026-06-11T14:53:53Z`, cab2 `14:55:39`, cab3 `14:57:24`, cab4 `14:58:53`.

## Замеченные и исправленные/помеченные неточности

- W3 в §1 назвал имя в записи «указателем»; на деле это inline-строка с `+0x08` (см. §10 в `wdi_cmd_table_analysis.md`).
- W4 в отчёте `diff_4sys.md` упоминает `uniq_wdi_strings` cab3/cab4 = 1: это единственная WDI-подобная строка в ndis620 (`WDI`-фрагмент), ndis620 — не WDI-драйвер (NATIVE_OID).
- W5 в `w5_checks.txt` заявил PE-хэш без приведённого скрипта; S1 пересчитал сам — значение подтвердилось (`0d4fd355…bf8c`), но в `w5_infcat/` отдельного скрипта PE-хэша нет (только текст).
- `capstone` в venv — 5.0.7 (не 5.0.9, как в общем контексте); `pefile` 2024.8.26; `openssl` 3.5.9.
- PE-хэш каталога пересчитан отдельным скриптом `evidence/pe_hash_authenticode.py` (skip-режим); его вывод — `evidence/pe_hash_authenticode.txt`.
  Важно: хэш считается с **пропуском** полей CheckSum/SecurityDirectory, а не с их обнулением (обнуление даёт другой хэш `84713827…`).
