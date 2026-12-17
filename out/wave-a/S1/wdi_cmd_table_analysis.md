# W3 — таблица WDI-команд и диспетчер WDI в `cabs/cab1/usbwifi_ndis650.sys`

**Бинарь:** `C:/Users/osakadrift/wifi6-re/cabs/cab1/usbwifi_ndis650.sys`
**sha256:** `b2c49fb30abe84a59a0f8d04fab17d296a7ab7fce155870e5939872c210034f4` (перепроверено `sha256sum`, совпадает с ТЗ)
**ImageBase:** 0x140000000, **EntryRVA:** 0xa7b00
**Секции (использованы):** `.text` RVA 0x1000 / VSize 0xd11d1 / raw 0x400; `.rdata` RVA 0xd3000 / raw 0xd1600; `.data` RVA 0xe4000 / raw 0xe2600 (raw_size 0x1a000, далее BSS); `.pdata` RVA 0x20e000 / raw 0xfc600; `.reloc` RVA 0x217000 / raw 0x104e00.
**Инструменты:** `C:/Users/osakadrift/wifi6-re/.venv/Scripts/python.exe` (capstone 5.0.7, pefile 2024.8.26), `C:/Program Files/LLVM/bin/llvm-objdump.exe --arch-name=x86-64 -d --x86-asm-syntax=intel --no-show-raw-insn --adjust-vma=0x140000000`.
Пример команды (VMA = ImageBase+RVA):
```
llvm-objdump.exe --arch-name=x86-64 -d --x86-asm-syntax=intel --no-show-raw-insn \
  --adjust-vma=0x140000000 --start-address=0x140095ab8 --stop-address=0x140095b14 \
  C:/Users/osakadrift/wifi6-re/cabs/cab1/usbwifi_ndis650.sys
```
Все скрипты и сырые выводы: `out/wave-a/S1/evidence/w3_table/`.

---

## 1. Главный результат (кратко)

Таблицы вида «массив обработчиков, индексируемый по MessageId (`handler[id]`)» в бинаре **нет**. Вместо неё найден сгенерированный **реестр дескрипторов WDI-команд**: два массива структур в `.data`, у каждой записи — 32-битный **id команды** (`0xe44000XX`) и строка-имя (`OID_WDI_*`), а обработчик лежит в поле записи. Поиск записи — **линейный перебор по id** (функция RVA `0x95ab8`), а не `mov eax,[table+rax*4]`.

| | Таблица задач | Таблица свойств/OID |
|---|---|---|
| base RVA / VA | `0xfc4b0` / `0x1400fc4b0` | `0xfcf30` / `0x1400fcf30` |
| base file_off | `0xfaab0` | `0xfb530` |
| stride | `0xa8` | `0x80` |
| число записей | `16` (0x10) | `27` (0x1b) |
| конец (RVA) | `0xfc4b0 + 16*0xa8 = 0xfcf30` | `0xfcf30 + 27*0x80 = 0xfdcb0` |
| поле class (`+0x00`) | `1` (task) у всех 16 | `2` (property/OID) у всех 27 |
| поле id (`+0x04`) | `0xe44000XX` | `0xe44000XX` |
| имя (`+0x08`) | ASCII `OID_WDI_*`, NUL-терминировано | то же |
| смещение обработчика | `+0x80` (qword VA) | `+0x78` (qword VA) |
| все обработчики в `.text` 0x1000..0xd21d1 | да, 16/16 | да, 27/27 |
| выравнивание обработчиков на 16 | да, 16/16 | да, 27/27 |

Дополнительно: все 128 «похожих на указатель» qword-полей обеих таблиц (не только обработчики, но и `+0x60/+0x68/+0x88/+0x90/+0x98`, см. §4) лежат в `.text` и выровнены на 16 — проверено скриптом (`extract_tables.py`, вывод `tables_parsed.json`).

---

## 2. Как искали (и что отвергнуто)

1. `scan_rva_tables.py` — скан `.rdata` и `.data` (raw-часть) на серии подряд идущих dword-значений в диапазоне `.text` 0x1000..0xd21d1, а также на структуры с шагом 6/8/12/16 байт (вариант `{USHORT id; USHORT flags; DWORD rva}` = шаг 8, указатель по `+4`). Результат в `scan_out.json`.
2. `reloc_scan.py` / `reloc_layout.py` — разбор `.reloc` (18 блоков, 1995 записей DIR64; все в `.rdata`/`.data`) для поиска массивов 64-битных указателей.
3. `xref_scan.py` + `xref_bruteforce.py` — карта RIP-relative ссылок из `.text` (по 2210 функциям из `.pdata`; 165185 инструкций) плюс побайтный брутфорс 32-битных RIP-disp (8991 кандидатов) с верификацией через capstone.

Отвергнутые кандидаты (важно как отрицательный результат):

| Кандидат | Что это на самом деле | Доказательство |
|---|---|---|
| `0xd3340` (`.rdata`), 697 dword, шаг 4 | **таблица GFIDS (guard CF function ids)**: строго возрастающие уникальные RVA функций (697 из 697 уникальны, монотонность True), а не диспетчер. Все 43 обработчика WDI-команд присутствуют в ней (43/43) — т.е. она лишь подтверждает, что адреса обработчиков «берутся» (address-taken) | `hexplore.py`, `make_dumps.py`; `lea rax,[rip+...]` на неё отсутствует (0 xref) |
| `0xdf2f8` (`.rdata`), 95 dword | таблица переходов switch: 78 уникальных целей, все в узком кластере `0xa6377..0xa6781` (≈0x400 байт), много повторов одной цели (default) | `make_dumps.py`: `df2f8 entries 95 unique 78 min 0xa6377 max 0xa6781` |
| `0xda800` (`.data`), 105 qword-указателей | массив указателей на функции/структуры (xref: `lea rdx,[rip+0x3655d]` @0xa429c и др.), к WDI-командам отношения не имеет (рядом нет OID-имён) | `q1.py`, `reloc_out.json` |
| `0xfc3d0` (`.data`) | массив пар `{DWORD id; DWORD offset}` (id 0x24,0x28,...; offset растёт с шагом 0x14), 1 xref: `0x8d645 lea rax,[rip+0x6ed84]` — не обработчики | `hexplore.py`, `q1.py` |
| `0xfafd0` (`.data`), 176 qword | таблица указателей на структуры с 2-байтным ключом (`cmp byte [rax+8]`,`cmp byte [rax+9]`, поиск по буквам) — не WDI-команды | `q1.py` + дизасм 0x1d480..0x1d4d6 |

Ключевой негативный факт: **в `.text` нет ни одной инструкции с непосредственным сравнением OID-константы** вида `0x0d01xxxx` (`oid_consts.py`: всего 5 совпадений в диапазоне 0x0d000000..0x0dffffff, и все — не OID: `0xd010311`, `0xd010308`, `0xd010310` и две записи в дамп-логгере). В `.rdata`/`.data` также нет выровненных dword-таблиц OID-значений (`oid_aligned.py`). Поэтому диспетчеризация «по номеру NDIS OID» в этом бинаре идёт не через константы/таблицу OID, а через 32-битные id `0xe44000XX` (см. §3).

---

## 3. Диспетчер и поиск по id

### 3.1 Функция поиска записи — RVA `0x95ab8` (VA `0x140095ab8`), размер 0x5c

`llvm-objdump` (VMA / RVA = VMA-0x140000000), файл `lookup_95ab8.asm.txt`:
```
140095ab8:  xor   eax, eax
140095aba:  lea   r8, [rip + 0x669f3]      # 0x1400fc4b4  (RVA 0xfc4b4 = &tableA[0].id)
140095ac1:  mov   edx, eax                 ; idx = 0
140095ac3:  mov   r9d, ecx                 ; key = arg (32-bit id)
140095ac6:  cmp   r9d, dword ptr [r8]      ; id == tableA[i].id ?
140095ac9:  je    0x140095b00
140095acb:  inc   edx
140095acd:  add   r8, 0xa8                 ; stride 0xa8
140095ad4:  cmp   edx, 0x10                ; ГРАНИЦА: 16 записей
140095ad7:  jb    0x140095ac6
140095ad9:  lea   rcx, [rip + 0x67454]     # 0x1400fcf34  (RVA 0xfcf34 = &tableB[0].id)
140095ae0:  cmp   r9d, dword ptr [rcx]
140095ae3:  je    0x140095af3
140095ae5:  inc   eax
140095ae7:  sub   rcx, -0x80               ; add rcx, 0x80  (stride 0x80)
140095aeb:  cmp   eax, 0x1b                ; ГРАНИЦА: 27 записей
140095aee:  jb    0x140095ae0
140095af0:  xor   eax, eax                 ; не найдено -> NULL
140095af2:  ret
140095af3:  shl   rax, 7                   ; idx * 0x80
140095af7:  lea   rcx, [rip + 0x67432]     # 0x1400fcf30  (base tableB)
140095afe:  jmp   0x140095b10
140095b00:  mov   eax, edx
140095b02:  lea   rcx, [rip + 0x669a7]     # 0x1400fc4b0  (base tableA)
140095b09:  imul  rax, rax, 0xa8           ; idx * 0xa8
140095b10:  add   rax, rcx                 ; вернуть &entry
140095b13:  ret
```
Что это доказывает: масштабирование (`imul rax,rax,0xa8` / `shl rax,7`), проверки границ (`cmp edx,0x10` / `cmp eax,0x1b`), ключ = `dword[entry+0x04]`, базы `0xfc4b0` и `0xfcf30`, шаг `0xa8` и `0x80`. Никакого `mov eax,[base+rax*4]` нет.

### 3.2 Кто вызывает поиск — `N6WdiHandleOidRequestEx`, RVA `0x93a08` (VA `0x140093a08`)

`0x93a9b..0x93b12` (файл `N6WdiHandleOidRequestEx_93a08.asm.txt`):
```
140093a66:  mov   r8d, dword ptr [rdi + 0x4]
140093a6a:  cmp   r8d, 0xc                      ; тип запроса должен быть 0xc
140093a6e:  je    0x140093a9b
140093a91:  mov   ebx, 0x10001                  ; иначе ошибка
...
140093a9b:  mov   ecx, dword ptr [rdi + 0x20]   ; <-- КЛЮЧ поиска (id команды)
140093a9e:  call  0x140095ab8                   ; lookup(id) -> descriptor*
140093aa3:  mov   rsi, rax
140093aa6:  test  rax, rax
140093aa9:  jne   0x140093aca
...                                             ; лог "Failed to get valid OidHandle" (RVA 0xcefa0)
140093adc:  lea   r8, [rax + 0x8]               ; name = &entry->name
140093ae3:  lea   rcx, [rip + 0x3b496]          # 0x1400cef80 "[%s]<<< Oid_String: %s >>>"
...
140093aef:  mov   r8d, dword ptr [rsi]          ; class (1/2)
140093af2:  mov   rdx, rsi
140093af5:  mov   rcx, rbp
140093af8:  call  0x140095a6c                   ; проверка class/состояния
140093b08:  mov   rdx, rsi
140093b0b:  lea   rcx, [rbx + 0xb90]
140093b12:  call  0x140095b14                   ; выбор подконтекста по class
140093b44:  mov   r9, rsi                       ; r9 = descriptor
...
140093b50:  call  0x140094b00                   ; инициализация команды (см. §3.3)
140093b5b:  mov   edx, dword ptr [rsi]          ; edx = class
140093b60:  call  0x1400951f4                   ; WDICommandHandle
```
`0x951f4` (WDICommandHandle) ветвится по `edx`==1/2, а для `edx==2` сравнивает `dword [rax+4]` с `0xe4400013` (`14009520f: cmp dword ptr [rax + 4], 0xe4400013`) — это id записи `OID_WDI_SET_POWER_STATE` (см. таблицу B, slot 11), т.е. подтверждение, что `+0x04` записи — тот самый id. Иначе — лог `WDICommandHandle CommandType Invalid` (строка RVA `0xd0320`, xref `140095289 lea rcx,[rip+0x3b090]`).

Дополнительное подтверждение семантики id: жёстко зашитые id в коде — `140093bbe: mov edx, 0xe4400006` (TASK_CONNECT, наша запись A[3]) и `140093bea: mov edx, 0xe4400004` (TASK_SCAN, A[2]); `14008ead9: cmp dword ptr [rax + 0x20], 0xe4400055` (SET_ADAPTER_CONFIGURATION, B[18]). Все четыре константы совпадают с id из таблиц.

### 3.3 Вызов обработчика и подтверждение смещений `+0x80` / `+0x78`

* В `0x94b00` (VA `0x140094b00`) дескриптор сохраняется в объект команды: `140094b63: mov qword ptr [r8 + 0x170], r9` (r9 = результат lookup, передан из `0x93b44`).
* Путь задачи: `0x959d6: mov rax, qword ptr [rbx + 0x170]` → `0x959e3: mov rax, qword ptr [rax + 0x80]` → `0x959ea: call qword ptr [rip + 0x3d948] # 0x1400d3338` (файл `taskcall_957cb.asm.txt`/дизасм 0x959d6).
* Путь свойства: `0x957cb: mov rax, qword ptr [rbx + 0x170]` → `0x957d8: mov rax, qword ptr [rax + 0x78]` → `0x957dc: call qword ptr [rip + 0x3db56] # 0x1400d3338` (`propcall_959d6.asm.txt`).
* Слот `0x1400d3338` (`.rdata`) содержит VA `0x1400a8060`, а `0x1400a8060` — это `jmp rax` (трамплин CFG `__guard_dispatch_icall`), т.е. фактически `call rax` по указателю из записи. Проверено дизасмом `0xa8060`.

Итог: обработчик для class=1 (task) берётся из `entry+0x80`, для class=2 (property/OID) — из `entry+0x78`. Оба поля — 8-байтные VA (`0x1400xxxxxx`) с DIR64-релокациями.

### 3.4 Схема потока

```
NDIS OID request
  -> N6WdiHandleOidRequestEx (0x93a08)
        [rdi+4] == 0xc
        id = [rdi+0x20]
        lookup(id) @0x95ab8  --(линейный поиск по 16 + 27 записям)--> descriptor*
        log "<<< Oid_String: %s >>>" (descriptor->name)
        0x95a6c(descriptor) ; 0x95b14(descriptor->class) -> подконтекст
        0x94b00(..., descriptor)  -> объект команды: [cmd+0x170] = descriptor
        0x951f4(cmd, descriptor->class)  --class 1/2--> 
        WDITaskCommandWorkitem / WDIPropertyCommandWorkitem
            -> call [descriptor + 0x80]  (class 1)
               call [descriptor + 0x78]  (class 2)   через CFG-трамплин 0xa8060 (jmp rax)
```
Сопутствующие строки, подтверждающие имена сущностей (`.text`, RVA строк): `0xd0190 "WDITaskCommandWorkitem"`, `0xd01b0 "WDIPropertyCommandWorkitem"`, `0xcfdf0 "==> WDITaskCommandWorkItemCallback"`, `0xcff40 "==> WDIPropertyCommandWorkItemCallback"`, `0xd0320 "WDICommandHandle CommandType Invalid..."` (xref-ы см. `q2.py`, `q3.py`).

---

## 4. Структура записи (по байтам; ничего не додумывалось)

Layout выведен из дампов и из обращений в коде; размеры полей — по фактическим смещениям, где код читает данные.

### 4.1 Таблица задач (stride 0xa8), пример — A[3] `OID_WDI_TASK_CONNECT`, entry RVA `0xfc6a8`, file_off `0xfaca8`
```
+0x00 DWORD  0x00000001              ; class = 1 (task)   [читается: mov r8d,[rsi]; cmp с 1/2 в 0x951f4/0x95a6c]
+0x04 DWORD  0xe4400006              ; id (ключ поиска)   [cmp r9d,[r8] в 0x95ac6]
+0x08 char[0x50] "OID_WDI_TASK_CONNECT\0"
+0x58 DWORD  0                       ; флаг (== 1 у слотов 0,1,6,7,8; семантика не установлена)
+0x60 QWORD  0x1400a3860             ; .text (parse/TLV-функция)
+0x68 QWORD  0x1400a2e90             ; .text
+0x70 DWORD  0x140                   ; счётчик (для SCAN 0x78, DOT11_RESET 0xc, ROAM 0x140, ...)
+0x78 DWORD  0x40050040              ; + 0x7c DWORD 0x1c01   (у TASK_OPEN: 0x4005005f/0x1c00)
+0x80 QWORD  0x1400914a0             ; ОБРАБОТЧИК (class 1)
+0x88 QWORD  0x14008dba0             ; .text (встречается парой с +0x90)
+0x90 QWORD  0x14008dba0             ; .text
+0x98 QWORD  (только у SCAN: 0x140092d50)
```
(Поля `+0x60/+0x68/+0x88/+0x90/+0x98` у разных записей заполнены по-разному; все они лежат в `.text` и выровнены на 16.)

### 4.2 Таблица свойств/OID (stride 0x80), пример — B[0] `OID_WDI_SET_ADD_CIPHER_KEYS`, entry RVA `0xfcf30`, file_off `0xfb530`
```
+0x00 DWORD  0x00000002              ; class = 2 (property/OID)
+0x04 DWORD  0xe440001d              ; id (ключ поиска)
+0x08 char[0x50] "OID_WDI_SET_ADD_CIPHER_KEYS\0"
+0x58 DWORD  0                       ; флаг (у B[7],B[11],B[18],B[24] = 1)
+0x60 QWORD  0x1400a33e0             ; .text
+0x68 QWORD  0x1400a2c70             ; .text
+0x70 DWORD  0x18                    ; счётчик (0x18,0x4,0xc,0x1,0x28,0x20,0x60,0xc8,0xd0,0x50,0x88)
+0x78 QWORD  0x14008eb30             ; ОБРАБОТЧИК (class 2)
```

---

## 5. Итоговые таблицы: `slot_index | message_id | rva`

`message_id` ниже — это **32-битный id из `entry+0x04`** (`0xe44000XX`), т.е. то, что реально сравнивает диспетчер. `rva` — RVA обработчика (поле `+0x80` для задач, `+0x78` для свойств). Имя — из `entry+0x08`.

### 5.1 Таблица задач (base RVA `0xfc4b0` / VA `0x1400fc4b0` / file_off `0xfaab0`, stride `0xa8`, 16 записей, обработчик `+0x80`)

| slot_index | message_id | OID-имя из записи | entry RVA | entry file_off | handler RVA | handler slot RVA |
|---|---|---|---|---|---|---|
| 0 | 0xe4400001 | OID_WDI_TASK_OPEN | 0xfc4b0 | 0xfaab0 | 0x92150 | 0xfc530 |
| 1 | 0xe4400002 | OID_WDI_TASK_CLOSE | 0xfc558 | 0xfab58 | 0x91470 | 0xfc5d8 |
| 2 | 0xe4400004 | OID_WDI_TASK_SCAN | 0xfc600 | 0xfac00 | 0x921f0 | 0xfc680 |
| 3 | 0xe4400006 | OID_WDI_TASK_CONNECT | 0xfc6a8 | 0xfaca8 | 0x914a0 | 0xfc728 |
| 4 | 0xe4400007 | OID_WDI_TASK_DOT11_RESET | 0xfc750 | 0xfad50 | 0x91fe0 | 0xfc7d0 |
| 5 | 0xe4400008 | OID_WDI_TASK_DISCONNECT | 0xfc7f8 | 0xfadf8 | 0x91eb0 | 0xfc878 |
| 6 | 0xe440000b | OID_WDI_TASK_SET_RADIO_STATE | 0xfc8a0 | 0xfaea0 | 0x92a10 | 0xfc920 |
| 7 | 0xe440000c | OID_WDI_TASK_CREATE_PORT | 0xfc948 | 0xfaf48 | 0x91af0 | 0xfc9c8 |
| 8 | 0xe440000d | OID_WDI_TASK_DELETE_PORT | 0xfc9f0 | 0xfaff0 | 0x91d10 | 0xfca70 |
| 9 | 0xe440000e | OID_WDI_TASK_START_AP | 0xfca98 | 0xfb098 | 0x92ad0 | 0xfcb18 |
| 10 | 0xe440000f | OID_WDI_TASK_STOP_AP | 0xfcb40 | 0xfb140 | 0x92bb0 | 0xfcbc0 |
| 11 | 0xe4400011 | OID_WDI_TASK_SEND_AP_ASSOCIATION_RESPONSE | 0xfcbe8 | 0xfb1e8 | 0x927c0 | 0xfcc68 |
| 12 | 0xe440005a | OID_WDI_TASK_CHANGE_OPERATION_MODE | 0xfcc90 | 0xfb290 | 0x91290 | 0xfcd10 |
| 13 | 0xe4400064 | OID_WDI_TASK_ROAM | 0xfcd38 | 0xfb338 | 0x92180 | 0xfcdb8 |
| 14 | 0xe4400066 | OID_WDI_TASK_SEND_REQUEST_ACTION_FRAME | 0xfcde0 | 0xfb3e0 | 0x928a0 | 0xfce60 |
| 15 | 0xe4400069 | OID_WDI_TASK_SEND_RESPONSE_ACTION_FRAME | 0xfce88 | 0xfb488 | 0x92990 | 0xfcf08 |

### 5.2 Таблица свойств/OID (base RVA `0xfcf30` / VA `0x1400fcf30` / file_off `0xfb530`, stride `0x80`, 27 записей, обработчик `+0x78`)

| slot_index | message_id | OID-имя из записи | entry RVA | entry file_off | handler RVA | handler slot RVA |
|---|---|---|---|---|---|---|
| 0 | 0xe440001d | OID_WDI_SET_ADD_CIPHER_KEYS | 0xfcf30 | 0xfb530 | 0x8eb30 | 0xfcfa8 |
| 1 | 0xe440001e | OID_WDI_SET_DELETE_CIPHER_KEYS | 0xfcfb0 | 0xfb5b0 | 0x901d0 | 0xfd028 |
| 2 | 0xe440001f | OID_WDI_SET_DEFAULT_KEY_ID | 0xfd030 | 0xfb630 | 0x90160 | 0xfd0a8 |
| 3 | 0xe4400020 | OID_WDI_SET_CONNECTION_QUALITY | 0xfd0b0 | 0xfb6b0 | 0x90040 | 0xfd128 |
| 4 | 0xe440004e | OID_WDI_GET_AUTO_POWER_SAVE | 0xfd130 | 0xfb730 | 0x8e2c0 | 0xfd1a8 |
| 5 | 0xe4400022 | OID_WDI_GET_STATISTICS | 0xfd1b0 | 0xfb7b0 | 0x8e590 | 0xfd228 |
| 6 | 0xe4400024 | OID_WDI_SET_RECEIVE_PACKET_FILTER | 0xfd230 | 0xfb830 | 0x90950 | 0xfd2a8 |
| 7 | 0xe4400025 | OID_WDI_GET_ADAPTER_CAPABILITIES | 0xfd2b0 | 0xfb8b0 | 0x8e100 | 0xfd328 |
| 8 | 0xe4400029 | OID_WDI_SET_NETWORK_LIST_OFFLOAD | 0xfd330 | 0xfb930 | 0x90420 | 0xfd3a8 |
| 9 | 0xe440002e | OID_WDI_SET_RECEIVE_COALESCING | 0xfd3b0 | 0xfb9b0 | 0x908e0 | 0xfd428 |
| 10 | 0xe440001c | OID_WDI_SET_PRIVACY_EXEMPTION_LIST | 0xfd430 | 0xfba30 | 0x90560 | 0xfd4a8 |
| 11 | 0xe4400013 | OID_WDI_SET_POWER_STATE | 0xfd4b0 | 0xfbab0 | 0x90490 | 0xfd528 |
| 12 | 0xe440004b | OID_WDI_ABORT_TASK | 0xfd530 | 0xfbb30 | 0x8df50 | 0xfd5a8 |
| 13 | 0xe440004f | OID_WDI_SET_ADD_WOL_PATTERN | 0xfd5b0 | 0xfbbb0 | 0x8f8e0 | 0xfd628 |
| 14 | 0xe4400050 | OID_WDI_SET_REMOVE_WOL_PATTERN | 0xfd630 | 0xfbc30 | 0x90e10 | 0xfd6a8 |
| 15 | 0xe4400051 | OID_WDI_SET_MULTICAST_LIST | 0xfd6b0 | 0xfbcb0 | 0x902b0 | 0xfd728 |
| 16 | 0xe4400052 | OID_WDI_SET_ADD_PM_PROTOCOL_OFFLOAD | 0xfd730 | 0xfbd30 | 0x92c70 | 0xfd7a8 |
| 17 | 0xe4400053 | OID_WDI_SET_REMOVE_PM_PROTOCOL_OFFLOAD | 0xfd7b0 | 0xfbdb0 | 0x92ce0 | 0xfd828 |
| 18 | 0xe4400055 | OID_WDI_SET_ADAPTER_CONFIGURATION | 0xfd830 | 0xfbe30 | 0x8ea80 | 0xfd8a8 |
| 19 | 0xe4400056 | OID_WDI_GET_RECEIVE_COALESCING_MATCH_COUNT | 0xfd8b0 | 0xfbeb0 | 0x8e520 | 0xfd928 |
| 20 | 0xe4400059 | OID_WDI_SET_ADVERTISEMENT_INFORMATION | 0xfd930 | 0xfbf30 | 0x8f950 | 0xfd9a8 |
| 21 | 0xe440005d | OID_WDI_IHV_REQUEST | 0xfd9b0 | 0xfbfb0 | 0x8ea10 | 0xfda28 |
| 22 | 0xe440006c | OID_WDI_GET_NEXT_ACTION_FRAME_DIALOG_TOKEN | 0xfda30 | 0xfc030 | 0x8e3a0 | 0xfdaa8 |
| 23 | 0xe440002f | OID_WDI_GET_BSS_ENTRY_LIST | 0xfdab0 | 0xfc0b0 | 0x8e330 | 0xfdb28 |
| 24 | 0xe440007f | OID_WDI_SET_FAST_BSS_TRANSITION_PARAMETERS | 0xfdb30 | 0xfc130 | 0x90240 | 0xfdba8 |
| 25 | 0xe4400087 | OID_WDI_SET_SAE_AUTH_PARAMS | 0xfdbb0 | 0xfc1b0 | 0x90e80 | 0xfdc28 |
| 26 | 0xe4400083 | OID_WDI_DEVICE_SERVICE_COMMAND | 0xfdc30 | 0xfc230 | 0x8e080 | 0xfdca8 |

Итого 43 записи (16 + 27) — совпадает с числом найденных в `.data` тегов `0xe440xxxx` (43, `tags.py`).

---

## 6. `.data` dump найденных таблиц (hex, file_off)

Полные дампы: `evidence/w3_table/cmd_table_task.hex.txt` (+ `.bin`) и `cmd_table_oid.hex.txt` (+ `.bin`).
* `cmd_table_task.bin`: RVA 0xfc4b0, file_off 0xfaab0, 2688 байт, sha256 среза `067d179e899317cf5f2a1b32e1d500a88c0f3bd7326233b7549ec0a38e258e79`
* `cmd_table_oid.bin`: RVA 0xfcf30, file_off 0xfb530, 3456 байт, sha256 среза `1e658eda5513abcab431dc61ea4691e78be073b2272ac86fc5867f6f98abd991`

Начало таблицы задач (RVA 0xfc4b0 = file_off 0xfaab0):
```
000fc4b0 000faab0  01 00 00 00 01 00 40 e4 4f 49 44 5f 57 44 49 5f   ......@.OID_WDI_
000fc4c0 000faac0  54 41 53 4b 5f 4f 50 45 4e 00 00 00 00 00 00 00   TASK_OPEN.......
...
000fc520 000fab20  00 00 00 00 00 00 00 00 5f 00 05 40 00 1c 00 00   ........_..@....
000fc530 000fab30  50 21 09 40 01 00 00 00 00 00 00 00 00 00 00 00   P!.@............   <- handler 0x140092150 (RVA 0x92150)
000fc550 000fab50  00 00 00 00 00 00 00 00 01 00 00 00 02 00 40 e4   ..............@.   <- след. запись: class=1, id=0xe4400002
000fc560 000fab60  4f 49 44 5f 57 44 49 5f 54 41 53 4b 5f 43 4c 4f   OID_WDI_TASK_CLO
```
Начало таблицы свойств (RVA 0xfcf30 = file_off 0xfb530):
```
000fcf30 000fb530  02 00 00 00 1d 00 40 e4 4f 49 44 5f 57 44 49 5f   ......@.OID_WDI_   <- class=2, id=0xe440001d
000fcf40 000fb540  53 45 54 5f 41 44 44 5f 43 49 50 48 45 52 5f 4b   SET_ADD_CIPHER_K
000fcf50 000fb550  45 59 53 00 00 00 00 00 00 00 00 00 00 00 00 00   EYS.............
...
000fcf90 000fb590  e0 33 0a 40 01 00 00 00 70 2c 0a 40 01 00 00 00   .3.@....p,.@....   <- +0x60=0x1400a33e0, +0x68=0x1400a2c70
000fcfa0 000fb5a0  18 00 00 00 00 00 00 00 30 eb 08 40 01 00 00 00   ........0..@....   <- +0x70=0x18, +0x78=0x14008eb30 (handler 0x8eb30)
000fcfb0 000fb5b0  02 00 00 00 1e 00 40 e4 4f 49 44 5f 57 44 49 5f   ......@.OID_WDI_   <- B[1]: class=2, id=0xe440001e
```

---

## 7. Можно ли сопоставить `slot_index` с MessageId?

* `slot_index` **не используется как индекс**: поиск идёт сравнением 32-битного id (`entry+0x04`) в линейном цикле с границами 0x10/0x1b (0x95ac6..0x95ad7, 0x95ae0..0x95aee). Поэтому пары «индекс → id» — это просто порядок записей в массиве, и он приведён в §5.
* `message_id` = `0xe44000XX`. Верхние 24 бита (`0xe44000`) одинаковы у всех 43 записей, различается младший байт (0x01..0x87). Это внутренний id/«OidHandle» данного драйвера: строка лога `Failed to get valid OidHandle` (RVA 0xcefa0, xref `140093b31 lea rcx,[rip+0x3b468]`), а не значение NDIS OID.
* Сопоставить `0xe44000XX` с официальными числовыми константами WDI (например `WDI_TASK_CONNECT_TASK=1`) **нельзя**: в бинаре нет ни непосредственных сравнений `0x0d01xxxx` (`oid_consts.py`: 5 попаданий в диапазоне, все не OID), ни выровненной таблицы OID-значений в `.rdata`/`.data` (`oid_aligned.py`: в `.rdata` 2 «случайных» dword, в `.data` 21 — все выглядят как упакованные поля/смещения, ни один не образует ряд OID-значений). Единственная связь — **имя** (`OID_WDI_*`), лежащее в записи: по нему запись однозначно сопоставляется с сетевым OID-именем стандарта WDI.
* Наблюдение (гипотеза, не доказано): младшие байты id задач идут 0x01,0x02,0x04,0x06,0x07,0x08,0x0b,0x0c,0x0d,0x0e,0x0f,0x11 для OPEN,CLOSE,SCAN,CONNECT,DOT11_RESET,DISCONNECT,SET_RADIO_STATE,CREATE_PORT,DELETE_PORT,START_AP,STOP_AP,SEND_AP_ASSOCIATION_RESPONSE, т.е. выглядят как плотная нумерация enum с пропусками; для OID-таблицы соответствие имён и номеров 0x13,0x1c,0x1d,0x1e,0x1f,0x20,0x22,0x24,0x25,0x29,0x2e,0x2f,0x4b,0x4e,0x4f,0x50,0x51,0x52,0x53,0x55,0x56,0x59,0x5a,0x5d,0x64,0x66,0x69,0x6c,0x7f,0x83,0x87 не монотонно по именам (например ABORT_TASK=0x4b, SET_POWER_STATE=0x13). Никакого кода/таблицы, подтверждающего совпадение с публичными значениями WDI, не найдено — трактовать только как наблюдение.

---

## 8. Оговорки и ограничения

* Разбор `.text` шёл по функциям из `.pdata` (2210 функций) — это даёт корректные границы, но не гарантирует отсутствие «хвостов»/выровненных данных внутри функций; для спорных мест (xref на таблицы) применён независимый побайтный брутфорс RIP-disp (`xref_bruteforce.py`), который нашёл ссылки на `0xfc4b0` (`0x95b05`) и `0xfcf30` (`0x95afa`) — они и подтвердились дизасмом.
* Функция `0x95ab8` не имеет прямого имени; имя `N6WdiHandleOidRequestEx` относится к её вызывающему `0x93a08` (строка `0xceed0 "[%s]==> N6WdiHandleOidRequestEx Oid:0x%x"`, xref `140093a4b lea rcx,[rip+0x3b47e]`).
* Поля `+0x58` (флаг), `+0x78/+0x7c` (у задач: `0x4005xxxx`/`0x1c01`), `+0x70` (счётчик) — зафиксированы по байтам и по обращениям в коде (`+0x60`/`+0x70` читаются в `0x95c14`), но их семантика в этой задаче не устанавливалась (TLV-парсеры — не тема W3).
* Функции connect/auth не разбирались (S3), cap-таблицы — не разбирались (S2).
* В `cabs/` ничего не изменялось, драйвер не устанавливался, exe не запускались, реестр/службы не затрагивались, бинарь никуда не загружался.

---

## 9. Файлы доказательств (`out/wave-a/S1/evidence/w3_table/`)

| файл | что содержит |
|---|---|
| `scan_rva_tables.py`, `scan_out.json` | скан `.rdata`/`.data` на серии RVA-указателей (все шаги) |
| `reloc_scan.py`, `reloc_out.json`, `reloc_layout.py` | разбор `.reloc` (18 блоков, 1995 DIR64), раскладка по страницам |
| `xref_scan.py`, `xref_map.pkl`, `xref_bruteforce.py`, `xref_bruteforce.json` | карта RIP-relative xref + побайтный брутфорс |
| `q1.py`, `q2.py`, `q3.py`, `callers.py`, `find_table_refs.py`, `find_ptr_usage.py` | проверка кандидатов, поиск вызывающих |
| `hexplore.py`, `dump.py`, `tags.py`, `data_wdi_strings.py` | hex-дампы, поиск тегов `0xe440xxxx` (43 шт.) и имён `OID_WDI_*` в `.data` |
| `oid_consts.py`, `imm_tags.py`, `oid_aligned.py`, `oid_dwords.py` | поиск констант/таблиц OID и id |
| `extract_tables.py`, `tables_parsed.json` | разбор обеих таблиц (43 записи, поля, проверка `.text`/16-выравнивания) |
| `make_dumps.py`, `cmd_table_task.hex.txt`/`.bin`, `cmd_table_oid.hex.txt`/`.bin` | hex-дампы таблиц и sha256 срезов; проверка GFIDS и `0xdf2f8` |
| `lookup_95ab8.asm.txt`, `N6WdiHandleOidRequestEx_93a08.asm.txt`, `invoke_94b00.asm.txt`, `taskcall_957cb.asm.txt`, `propcall_959d6.asm.txt` | выгрузки дизассемблера |
| `strings_wdi.py`, `wdi_strings.json`, `strs2.py` | 563 WDI-строки с RVA/секцией и расшифровкой ключевых |

---

## 10. Независимая перепроверка S1 (сделана после отчёта W3)

Скрипт `evidence/S1_verify.py` (pefile 2024.8.26, capstone 5.0.7), вывод — `evidence/verify_report.txt`, строки 51–119. Ниже — что S1 подтвердил **своим** чтением байт, а не пересказом W3:

| Проверка | Результат S1 | Где |
|---|---|---|
| base/stride/кол-во TASK | `0xfc4b0` / `0xa8` / `16`; последняя запись RVA `0xfce88`, конец `0xfcf30` = base OID | verify_report.txt:52–68 |
| base/stride/кол-во OID | `0xfcf30` / `0x80` / `27`; конец `0xfdcb0` | verify_report.txt:69–96 |
| id в записи | поле `+0x04` (32 бит): TASK `0xe4400001..0xe4400069`, OID `0xe4400013..0xe4400087` | verify_report.txt:53–96 |
| имя в записи | **inline `char[]` с `+0x08`**, не указатель: `0xfc4b0` = `01 00 00 00 01 00 40 e4 "OID_WDI_TASK_OPEN"`, `0xfcf30` = `02 00 00 00 1d 00 40 e4 "OID_WDI_SET_ADD_CIPHER_KEYS"` | direct hexdump; verify_report.txt:53,70 |
| обработчик | `+0x80` (TASK) / `+0x78` (OID), qword VA 0x140000000+RVA; все 43 RVA в `.text` и кратны 16 | verify_report.txt:53–96 |
| диспетчер `0x95ab8` | `lea r8,[rip+0x669f3]` → `0x1400fc4b4` (id-поле TASK), `cmp r9d,[r8]`, `add r8,0xa8`, `cmp edx,0x10`, `jb`; затем `lea rcx,[rip+0x67454]` → `0x1400fcf34` (id-поле OID), `sub rcx,-0x80`, `cmp eax,0x1b`, `jb`; не найдено → `xor eax,eax; ret` | verify_report.txt:100–119 |
| согласование с W3 | все 43 handler RVA и все message_id совпали с `evidence/w3_table/tables_parsed.json` и таблицами §5 | сверка списков |

Уточнение формулировки: в §1 слово «указатель» для имени неверно — в записи лежит сама строка (`char name[0x50]`-подобное поле с `+0x08` до `+0x50`), а не RVA строки. Поля `+0x58`, `+0x70`, `+0x78/+0x7c` S1 не проверял (не тема S1).
