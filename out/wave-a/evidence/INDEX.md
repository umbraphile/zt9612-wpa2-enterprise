# evidence/ — карта доказательств Wave A

Всё под `C:\Users\osakadrift\wifi6-re\out\wave-a\`. Входы `cabs\*` и `SHA256_IN.txt` не изменялись.

## Проверка воркера (этот каталог)
| файл | что содержит |
|---|---|
| `worker_verification.json` | машиночитаемая сводка перепроверок: 3 массива (RVA/offset/count/raw sha256/пары), 16 байтовых проверок кода (все ok), 43 записи WDI-таблиц, гейт 0x75b92, тест патча (sha256 пропатченного), O4-ссылка, сверка с динамикой, список исправлений |
| `worker_dump_arrays.py` | построчный дамп массивов 0xfc090/0xfc140/0xfc1f0 (запуск подтверждает 22/22/3) |
| `worker_verify_oidtable.py` / `.log` | повторное чтение TASK(16×0xa8)/OID(27×0x80) таблиц: id, имя, handler; поиск строк; счёт WDI_ (489) |
| `worker_d8d6a8.asm` | llvm-objdump 0x14008d6a8..0x14008d8a0 (счётчики 22/22/3, указатели на массивы, SAE-флаг [rbx+0x4a]=1) |
| `worker_gate_75b92.asm` | llvm-objdump 0x140075b40..0x140075e40 (гейт test eax,0xfffffff3; reject 0x75cdb; вызов 0x843e8) |
| `worker_authmap_77044.asm` | llvm-objdump 0x140077044..0x1400770a0 (маппинг WDI auth → internal auth) |
| `worker_verify_patch.py` | детерминированная проверка T1/T2 на копии (assert исходных байтов, применение, sha256) |
| `patched_TEST_ONLY.sys` | копия с T1+T2 для дизассемблерной проверки. НЕ устанавливалась. sha256 e539ccf59fa336ef4db86b334a14198b5656bf1a95b5d419b39ace78bedc3b6d |
| `worker_pe_recon.py` | быстрый PE-обзор (секции, импорт) |
| `worker_merge_artifacts.py` / `.log` | сборка корневых `cap_table.json` и `oid_map.json` из S2/S3 + блоки worker_verification |

## Каталоги субагентов (сырые выходы)
- `../S1/` — `inventory.json`, `strings_wdi.tsv` (489), `strings_wdi_utf16.tsv` (0), `wdi_cmd_table_analysis.md`, `diff_4sys.md`, `inf_cat_notes.md`, `README.md`, `evidence/` (`S1_verify.py`, `verify_report.txt`, `pe_hash_authenticode.py/.txt`, `der_walk.py`, `tables_parsed.json`).
- `../S2/` — `cap_table.json` (исходный), `gen_cap_table.py` (воспроизводимый), `notes.md`, `evidence/` (`cap_handler.asm`, `functions.tsv`, `docs_citations.md` — URL/цитаты Microsoft, `tlv_name_lookup.asm`, `tlv_id_name_map.tsv`, `tlv_strings.tsv`, `xrefs.md`, `worker1_tlv_builders.*`, `worker2_arrays.*`, `CORRECTIONS.md`, `gen_cap_table.log`).
- `../S3/` — `oid_map.json` (исходный), `connect_path.md`, `gates.json`, `patch_targets.json`, `notes.md`, `evidence/` (`text_disasm.txt`, `functions.tsv`, `build_oid_map.py`, `build_gates.py`, `build_gates2.py`, листинги subA–D).
- `../S4/` — `fw_notes.md`, `rwnx_interface.md`, `installer_notes.md`, `web_research.md`, `otg_android.md`, `evidence/` (скрипты, логи, дампы objdump, JSON).
- `../S5/` — `crosscheck.json`, `comparison.json`, `evidence/` (скрипты скана, objdump-дампы, `w1/wdi_enums.json`, `w2/other_candidates.json`).

## Воспроизведение
```
C:/Users/osakadrift/wifi6-re/.venv/Scripts/python.exe out/wave-a/S2/gen_cap_table.py
C:/Users/osakadrift/wifi6-re/.venv/Scripts/python.exe out/wave-a/evidence/worker_dump_arrays.py
C:/Users/osakadrift/wifi6-re/.venv/Scripts/python.exe out/wave-a/evidence/worker_verify_oidtable.py
C:/Users/osakadrift/wifi6-re/.venv/Scripts/python.exe out/wave-a/evidence/worker_verify_patch.py
C:/Users/osakadrift/wifi6-re/.venv/Scripts/python.exe out/wave-a/evidence/worker_merge_artifacts.py
```
