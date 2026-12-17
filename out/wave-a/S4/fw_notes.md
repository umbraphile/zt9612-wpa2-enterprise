# fw_notes.md — статический анализ `cabs/cab0/zt9612_fw.bin`

**Предмет:** прошивка USB Wi-Fi 6 адаптера ZT9612 (ZTOP / 山东兆通微电子, платформа **ACEV100**, USB `350b:9612`).
**Режим:** только чтение, ничего не запускалось, драйвер не устанавливался.

| | |
|---|---|
| Файл | `cabs/cab0/zt9612_fw.bin` |
| Размер | **219 076** байт = `0x357C4` |
| SHA-256 | `05215d6e1770c15288affcdcac4f2eca485beb0d0933765ce8ddcf03fc3c065e` |
| mtime (stat) | 2026-06-23 22:47:24 +0200 |
| Первые 2 байта | `5a 54` = `"ZT"` (u16 LE 0x545A) |

Соглашение об смещениях: **file offset** — в `zt9612_fw.bin`; **img offset** — в расшифрованном образе
(`img = file − 0x1C`, `file = img + 0x1C`), база образа `0x61070000`.

Воспроизведение: `python out/wave-a/S4/evidence/fw_analyze.py cabs/cab0/zt9612_fw.bin > out/wave-a/S4/evidence/fw_analyze.log`
(далее в тексте — ссылки на разделы этого лога).

---

## 1. Формат контейнера

### 1.1 Первые 64 байта (hex)

```
0000  5a 54 00 00 12 96 00 00 01 00 01 00 22 23 06 26
0010  00 00 07 61 a8 57 03 00 1c 00 00 00 3e 4b 99 be
0020  3a 1b 9d 7e da ea 98 8e da 8a 9c 0e da 8a 9c 06
0030  da 8a bc 0e da 8a bc 06 a8 9a 9d be a8 9a 9d be
```

Побайтовая разбивка глазами: `5a54 | 0000 | 1296 0000 | 01 | 00 01 00 | 22230626 | 00000761 | a8570300 | 1c000000 …`
→ `5a54 0000 1296 0000 0100 0100 22230626 00000761 a8570300 1c000000 3e4b99be …`

### 1.2 Разбор заголовка (таблица полей)

| file off | размер | значение | интерпретация | статус |
|---|---|---|---|---|
| `0x00` | u16 | `0x545A` = `"ZT"` | magic контейнера | **факт** (байты); совпадает с `ZT_MAGIC 0x545A` в публичном Linux-драйвере (см. 1.4) |
| `0x02` | u16 | `0x0000` | резерв, парсером не читается | факт (нули) |
| `0x04` | u32 | `0x00009612` | **pid = 0x9612** (chip id ZT9612) | **факт**: публичный драйвер печатает `pid = get_unaligned_le32(fw->data + 4)`; u16 по этому адресу = `0x9612`, верхние 2 байта нули |
| `0x08` | u8 | `0x01` | **count = 1** — число 19-байтовых записей таблицы секций | **факт**: драйвер: `count = fw->data[8]`, `fw->size >= 9 + count*19` |
| `0x09` | 19 байт | `entry[0]` | запись секции 0 (см. ниже) | факт по разбору |
| `0x09` | u8 | `0x00` | `e[0]` = idx (номер секции в RUN-таблице) | факт: драйвер `e[0]` |
| `0x0A` | u16 | `0x0001` | `e+1` = type (в RUN-записи уходит как u16) | факт: драйвер `get_unaligned_le16(e+1)` |
| `0x0C` | 4 байта | `22 23 06 26` (u32 LE `0x26062322`) | **гипотеза:** BCD-дата/время `26-06-23 22` = 2026-06-23 22:xx | **гипотеза, подкреплённая:** (a) mtime файла = 2026-06-23 22:47:24; (b) в образе строка сборки `Jun 23 2026 22:27:09`; (c) драйвер эти 4 байта не читает |
| `0x10` | u32 | `0x61070000` | **адрес загрузки секции в память устройства** | факт: драйвер `addr = get_unaligned_le32(e+7)`; совпадает с базой, по которой декодированный образ дизассемблируется как связный RISC-V код |
| `0x14` | u32 | `0x000357A8` = 219 048 | **длина секции** = размер файла − 28 | факт: драйвер `len = e+11`; арифметика: 28 + 219 048 = 219 076 = размер файла |
| `0x18` | u32 | `0x0000001C` = 28 | **file offset секции** = размер заголовка | факт: драйвер `foff = e+15`; 0x1C = 9 + 19 = 28 |

**Секции.** `count = 1` → в контейнере **одна** секция: плоский образ длиной 219 048 байт по адресу `0x61070000`,
занимающий файл целиком от `0x1C` до конца (`0x357C4`). Внутренних заголовков/таблиц секций внутри образа нет —
доказано: единственная «таблица секций» это 19-байтовая запись в заголовке; внутри образа нулевых прогонов ≥16 в сыром
виде нет вовсе, а после снятия XOR-маски (см. §3) видны только две большие «дыры»-BSS (28 080 и 6 816 байт) и мелкие
выравнивания; каталоги строк/указателей лежат внутри тех же 219 048 байт (см. §4).
**Отдельные секции как объекты формата: не найдено** (есть только одна секция загрузки).

### 1.3 Что проверено и не подтвердилось

Поля заголовка не являются контрольными суммами/хешами (проверено `fw_probe.py`, `fw_analyze.log` §1.4):

* crc32(payload@0x1C) = `9db9eb08`, adler32 = `87379d3a` — не совпадают ни с `0x9612`, ни с `0x6107`, ни с `0x0001`;
* md5/sha1 от файла и от payload — не совпадают с `0x1C..0x2B` (16 «случайных» байт — это на самом деле первые байты
  XOR-закодированного RISC-V кода, см. §3);
* CRC16 (CCITT poly 0x1021 / IBM poly 0xA001, c init 0/0xFFFF) по payload и по заголовку — не дают `0x6107`/`0x9612`
  (но в формате драйвера XOR16-контроль считается по секции при загрузке — в файле он не хранится; см. 1.4);
* `0x5A54` в файле встречается **2 раза**: `0x000000` (магия) и `0x01E54F` (случайное совпадение: ожидается ~3 на 219 КБ).

### 1.4 Внешняя перекрёстная проверка (не из файла; только как справка)

Публичный независимый Linux-драйвер `Spkicn/zt9612-linux` (GitHub) содержит README и `driver/zt9612_fw.c`, где описан
ровно этот контейнер: `"ZT"` magic, `u16 pid (0x9612)`, `u8 count`, далее `count` · 19-байтовых записей, поля которых
читаются как `e[0]`, `u16(e+1)`, `u32(e+7)`, `u32(e+11)`, `u32(e+15)`. Наши байты с этим разбором совпадают бит-в-бит
(см. таблицу 1.2). **Важно:** в README указан другой SHA-256 их версии `zt9612_fw.bin` (`8562003c…`) при том же размере
219 076 — значит наш файл это **другая сборка** (по дате — более новая, 2026-06-23), а не тот же самый файл.
Внешние данные использованы только для сверки; всё выше в таблице 1.2 подтверждено байтами файла.

---

## 2. Энтропия и «магии» сырого файла

### 2.1 Shannon entropy по блокам 16 КБ (сырой файл)

| блок | байт | энтропия | первые 8 байт |
|---|---|---|---|
| 0x000000 | 16384 | 5.902 | `5a54000012960000` |
| 0x004000 | 16384 | 7.469 | `a99a9cbea99a9cbe` |
| 0x008000 | 16384 | 7.482 | `ba9c9cba28dfb637` |
| 0x00c000 | 16384 | 7.402 | `ed4f9ff75d9819f9` |
| 0x010000 | 16384 | 7.435 | `5995ffbf5e929ff6` |
| 0x014000 | 16384 | 7.397 | `2a4d98bfaac258be` |
| 0x018000 | 16384 | 7.437 | `a8eb1dfb1b13beba` |
| 0x01c000 | 16384 | 7.495 | `ad9a9f668d9a7f49` |
| 0x020000 | 16384 | 7.467 | `cc9a01f9ca7d7bb4` |
| 0x024000 | 16384 | 7.450 | `3a1d1b24ca0b65a2` |
| 0x028000 | 16384 | 6.461 | `9e9b99bbaf9fd62b` |
| 0x02c000 | 16384 | 2.630 | `ca9a9cbed9f2e5e1` |
| 0x030000 | 16384 | 2.858 | `a99a9cbea99a9cbe` |
| 0x034000 | 6084 | 6.849 | `261a9d86a27776b0` |

Сводка: 14 блоков, **min 2.630, max 7.495, mean 6.552**. Блоки с энтропией ~7.4–7.5 — это «шумоподобные» данные
(в этом файле — из-за наложенной XOR-маски, §3). Блок 2.63 = область из одних и тех же 4 байт.

### 2.2 Shannon entropy по блокам 4 КБ (сырой файл) — компактно (offset, ent)

```
0x000000 7.224   0x001000 7.445   0x002000 4.521
0x003000 2.000   0x004000 7.322   0x005000 7.402
0x006000 7.311   0x007000 7.424   0x008000 7.363
0x009000 7.381   0x00a000 7.477   0x00b000 7.470
0x00c000 7.397   0x00d000 7.284   0x00e000 7.332
0x00f000 7.363   0x010000 7.390   0x011000 7.300
0x012000 7.327   0x013000 7.337   0x014000 7.358
0x015000 7.235   0x016000 7.341   0x017000 7.305
0x018000 7.329   0x019000 7.305   0x01a000 7.373
0x01b000 7.395   0x01c000 7.356   0x01d000 7.438
0x01e000 7.434   0x01f000 7.494   0x020000 7.268
0x021000 7.442   0x022000 7.367   0x023000 7.354
0x024000 7.342   0x025000 7.416   0x026000 7.369
0x027000 7.402   0x028000 7.415   0x029000 6.007
0x02a000 4.114   0x02b000 6.152   0x02c000 3.947
0x02d000 2.000   0x02e000 2.000   0x02f000 2.000
0x030000 2.000   0x031000 2.000   0x032000 2.000
0x033000 4.571   0x034000 6.739   0x035000 6.571
```

Сводка: 54 блока, **min 2.000, max 7.494, mean 6.369**. Где энтропия низкая (2.0–4.5): это блоки, целиком занятые
повторяющимся 4-байтовым словом `a99a9cbe` (см. §3) — аномалия, которая и выдала маску.

### 2.3 Частые 4-байтовые значения (сырой файл, выравнивание по 4)

| значение (hex) | частота | как u32 LE |
|---|---|---|
| `a99a9cbe` | 9399 | 0xbe9c9aa9 |
| `a6fb0f3b` | 116 | 0x3b0ffba6 |
| `a6fb0f39` | 112 | 0x390ffba6 |
| `b99a8cbe` | 106 | 0xbe8c9ab9 |
| `a89a9dbe` | 98 | 0xbe9d9aa8 |
| `a99b9cbe` | 94 | 0xbe9c9ba9 |
| `2cdf8fbb` | 85 | 0xbb8fdf2c |
| `1e2d93df` | 82 | 0xdf932d1e |
| `1e5d909f` | 71 | 0x9f905d1e |
| `a19294b6` | 68 | 0xb69492a1 |
| `e9909bdf` | 66 | 0xdf9b90e9 |
| `757292df` | 64 | 0xdf927275 |

Значение `a99a9cbe` встречается 9 399 раз и образует длинные серии (см. §3) — это не «код», а признак
периодической 4-байтовой маски.

### 2.4 Строки в сыром файле

| критерий | есть | нет |
|---|---|---|
| печатаемых ASCII-строк длиной ≥4 | **1 518** | |
| печатаемых ASCII-строк длиной ≥6 | **239** | |
| версии вида `x.y[.z]` | 1 совпадение `1.1` внутри `z1.1` @ `0x0265D5` — **мусорное** (порождено шумом, не версия) | настоящих версий **не найдено** |
| URL/домены/e-mail | — | **не найдено** (все 39 совпадений — случайные байты `@` в двоичных данных) |
| осмысленные имена/сообщения | — | **не найдено** (все строки ≥6 — случайные последовательности) |

Осмысленная часть в сыром файле отсутствует: 239 строк ≥6 — это случайные ASCII-последовательности из шумоподобных
данных. Причина — XOR-слой (§3).

---

## 3. XOR-слой: как снят и почему это точно он

**Наблюдение 1.** Самое частое выровненное 4-байтовое слово — `a99a9cbe` (9 399 раз, 4,3 % файла) и его сдвинутые
ротации (`9a9cbea9`, `9cbea99a`, `bea99a9c` — по ~9 300 раз). Внутри payload оно образует непрерывные серии:

| start (file) | end (file) | длина, байт |
|---|---|---|
| 0x02ca2c | 0x0337dc | 28080 |
| 0x00257c | 0x00401c | 6816 |
| 0x02c4bc | 0x02c824 | 872 |
| 0x029f34 | 0x029fe4 | 176 |
| 0x02c40c | 0x02c4a4 | 152 |
| 0x03498c | 0x0349ec | 96 |
| 0x035770 | 0x0357c0 | 80 |
| 0x000c1c | 0x000c58 | 60 |

**Наблюдение 2.** После XOR полезной нагрузки (`data[0x1C:]`) с периодической маской `A9 9A 9C BE` (фаза: `payload[0] ^ 0xA9`):

* ровно те же интервалы (со сдвигом 0x1C) становятся **нулями**: длиннейший нулевой прогон 28 080 байт
  (`img 0x02CA10..0x0337C0`), затем 6 816 байт (`img 0x002560..0x004000`), 875, 179, 152 … → это типичные BSS-«дыры»;
* доля нулей в образе 49 989 байт = **22,8 %**; энтропия payload падает **6.993 → 6.380**;
* появляются **осмысленные имена**: 43 файла исходников (`txl_cntrl.c`, `mm_bcn.c`, `hal_machw.c`, `zt9612_usb_gadget.c` …),
  таблицы имён сообщений (`SET_CHANNEL`, `SET_BASIC_RATES`, `TX_START`, `RRM_CFG_*` …), строка сборки и обработчик исключений
  (полные списки — §5);
* байты образа дизассемблируются llvm-objdump как осмысленный **RISC-V** код (см. §4.10).

**Ключ/маска:** байтовая последовательность `A9 9A 9C BE` (как u32 LE = `0xBE9C9AA9`), период 4, применена **только к
payload** (заголовок `0x00..0x1B` — открытый текст). Позиция фазы: `0x1C ≡ 0 mod 4`, т.е. маска совпадает с выравниванием
файла по 4. Из четырёх возможных фаз только эта даёт осмысленный результат (остальные — мусор; `fw_xor_probe.log`).

**Гипотеза о природе:** вендорская обфускация (не шифрование: ключ фиксированный, 4 байта, без IV). Проверено, что это
не CRC/хеш и не подпись (§1.3); после снятия маски структура образа связна и осмысленна, значит маска наложена на готовый
образ при упаковке.

---

## 4. Декодированный образ (`img = file − 0x1C`, база `0x61070000`, длина 219 048, конец `0x610A57A8`)

### 4.1 Энтропия (16 КБ блоки, декодировано)

| блок | байт | энтропия | первые 8 байт |
|---|---|---|---|
| 0x000000 | 16384 | 4.915 | `97d10500938101c0` |
| 0x004000 | 16384 | 7.168 | `97910200938101be` |
| 0x008000 | 16384 | 7.146 | `f902b7c7feca232e` |
| 0x00c000 | 16384 | 7.051 | `e4020bb9073cef80` |
| 0x010000 | 16384 | 7.066 | `d72037b70f619306` |
| 0x014000 | 16384 | 7.035 | `b3850741f98d0357` |
| 0x018000 | 16384 | 7.079 | `2685eff0f0668547` |
| 0x01c000 | 16384 | 7.137 | `b026832507120d8a` |
| 0x020000 | 16384 | 7.120 | `93f7f7075d8f8347` |
| 0x024000 | 16384 | 7.069 | `efd05ecb2286a685` |
| 0x028000 | 16384 | 5.727 | `edb703d481e26c00` |
| 0x02c000 | 16384 | 0.730 | `0000000000000000` |
| 0x030000 | 16384 | 1.049 | `0000000000000000` |
| 0x034000 | 6056 | 6.355 | `c50100088f020030` |

Сводка: 14 блоков, min 0.730, max 7.168, mean 5.903.

### 4.2 Энтропия (4 КБ блоки, декодировано) — компактно (offset, ent)

```
0x000000 6.880   0x001000 7.101   0x002000 3.051
0x003000 -0.000   0x004000 7.021   0x005000 7.055
0x006000 6.948   0x007000 7.052   0x008000 7.013
0x009000 7.066   0x00a000 7.120   0x00b000 7.080
0x00c000 7.006   0x00d000 6.940   0x00e000 6.968
0x00f000 6.981   0x010000 7.037   0x011000 6.876
0x012000 6.867   0x013000 6.972   0x014000 6.952
0x015000 6.819   0x016000 6.996   0x017000 6.901
0x018000 6.979   0x019000 6.866   0x01a000 6.992
0x01b000 6.964   0x01c000 6.984   0x01d000 7.071
0x01e000 7.075   0x01f000 7.082   0x020000 6.826
0x021000 7.053   0x022000 7.015   0x023000 6.985
0x024000 6.904   0x025000 7.043   0x026000 6.977
0x027000 6.974   0x028000 7.012   0x029000 5.302
0x02a000 2.696   0x02b000 5.568   0x02c000 2.357
0x02d000 -0.000   0x02e000 -0.000   0x02f000 -0.000
0x030000 -0.000   0x031000 -0.000   0x032000 -0.000
0x033000 3.310   0x034000 6.308   0x035000 5.912
```

Сводка: 54 блока, **min 0.000, max 7.120, mean 5.684**. Блоки с 0.000 — «дыры» (нули), 7 «нулевых» 4-КБ блока подряд
(`0x02D000..0x033000`). Блоки 0x029000–0x02C000 и 0x033000–0x035000 — таблицы/строки/код с низкой и средней энтропией.

### 4.3 Карта образа (по энтропии + строкам + дизассемблеру)

| img диапазон | что там | признак |
|---|---|---|
| `0x000000..0x002560` | код (reset-вектор: `auipc gp`, `csrci mstatus`, сброс `mcycle`/`minstret`; nop-«дорожка» c.nop (`01 00`) на `0x0028..0x006C`, далее код) | ent 6.9–7.1, чистый RISC-V |
| `0x002560..0x004000` | BSS-«дыра» (нули 6 816 Б) | ent 0.0 |
| `0x004000..0x029000` | код (плотный) | ent ~7.0; дизассемблируется |
| `0x029000..0x02C400` | **rodata/таблицы**: имена `.c`, таблица имён сообщений, USB-дескрипторы, указатели | ent 2.4–5.6, много ASCII |
| `0x02CA10..0x0337C0` | BSS-«дыра» (нули 28 080 Б) | ent 0.0 |
| `0x0337C0..0x0337E7` | строка сборки `scm_admin Jun 23 2026 22:27:09 0a128eb` | ASCII |
| `0x0337E8..0x0338E8` | таблица 256 байт: `00 01 02 02 03 03 03 03 04×8 05×16 06×32 07×64 08×128` — **гипотеза:** LUT «длина в битах / log2» для байта | значения монотонны, ровно 256 байт |
| `0x034000..0x0357A8` | код (обработчик исключений и пр.), хвост — код с `j`-переходами | ent 5.9–6.3 |

### 4.4 Строки декодированного образа

| критерий | количество |
|---|---|
| ASCII-строки ≥4 | **488** |
| ASCII-строки ≥6 | **157** |
| ASCII-строки ≥8 | **122** |
| имена файлов `*.c` | **43** |
| имена сообщений MM-кластера (`UPPER_SNAKE` с `_`; плюс `START`, `VERSION`, `RESET`) | **42** |
| имена сообщений стиля `UPPER_SNAKE` с `_` (вендорский/отладочный кластер) | 52 |

Топ-20 «осмысленных» строк (len ≥ 8; отсортировано по длине):

| len | img off | file off | строка |
|---|---|---|---|
| 39 | 0x03493c | 0x034958 | `cause: 0x%8x, tval = 0x%8x, epc = 0x%8x` |
| 38 | 0x0337c0 | 0x0337dc | `scm_admin Jun 23 2026 22:27:09 0a128eb` |
| 34 | 0x0348f0 | 0x03490c | `Enter interrupt default handler %x` |
| 30 | 0x03491a | 0x034936 | `Un-handled Exception on CPU 0:` |
| 23 | 0x02b4d4 | 0x02b4f0 | `GET_EFUSE_FREE_PHYSPACE` |
| 22 | 0x02b698 | 0x02b6b4 | `RF_TONE_DETECTOR_PARAM` |
| 20 | 0x02b584 | 0x02b5a0 | `RRM_CFG_NTX_ANTANSET` |
| 20 | 0x02b6b0 | 0x02b6cc | `RF_TONE_DETECTOR_POS` |
| 20 | 0x02c0ff | 0x02c11b | `azt9612_usb_gadget.c` |
| 18 | 0x0299b4 | 0x0299d0 | `SET_TXOP_RTS_THRES` |
| 18 | 0x02b570 | 0x02b58c | `RRM_CFG_FEC_CODING` |
| 18 | 0x02b684 | 0x02b6a0 | `RF_SIGNLE_TONE_GEN` |
| 17 | 0x02b420 | 0x02b43c | `XTAL_FREQ_CAL_SET` |
| 17 | 0x02b434 | 0x02b450 | `XTAL_FREQ_CAL_GET` |
| 17 | 0x02b50c | 0x02b528 | `RD_PHYSICAL_EFUSE` |
| 17 | 0x02b520 | 0x02b53c | `WR_PHYSICAL_EFUSE` |
| 17 | 0x02b55c | 0x02b578 | `RRM_CFG_RATE_INFO` |
| 17 | 0x02b5b0 | 0x02b5cc | `RRM_CFG_PROT_MODE` |
| 17 | 0x02b5c4 | 0x02b5e0 | `RRM_CFG_DBG_LEVEL` |
| 17 | 0x02b5f4 | 0x02b610 | `RRM_CFG_AMPDU_DUR` |

### 4.5 Таблица имён сообщений MM-уровня (rwnx-стиль), img `0x029904..0x029B10`

Строки лежат подряд, NUL-терминированные, с выравниванием до 4 байт; префикс `MM_` и суффиксы `_REQ`/`_CFM` в файле
**отсутствуют** (0 вхождений `MM_`/`MM_SET`/`MM_GET`; лог §5.4). Полный список (42 имён):

```
img 0x029904  file 0x029920  START
img 0x02990c  file 0x029928  VERSION
img 0x029914  file 0x029930  ADD_IF
img 0x02991c  file 0x029938  REMOVE_IF
img 0x029928  file 0x029944  RESET
img 0x029930  file 0x02994c  SET_CHANNEL
img 0x02993c  file 0x029958  SET_BASIC_RATES
img 0x02994c  file 0x029968  SET_BEACON_INT
img 0x02995c  file 0x029978  SET_DTIM
img 0x029968  file 0x029984  SET_FILTER
img 0x029974  file 0x029990  SET_BSSID
img 0x029980  file 0x02999c  SET_EDCA
img 0x02998c  file 0x0299a8  SET_MU_EDCA
img 0x029998  file 0x0299b4  SET_UORA
img 0x0299a4  file 0x0299c0  SET_BSS_COLOR
img 0x0299b4  file 0x0299d0  SET_TXOP_RTS_THRES
img 0x0299c8  file 0x0299e4  SET_SLOTTIME
img 0x0299d8  file 0x0299f4  SET_MODE
img 0x0299e4  file 0x029a00  SET_VIF_STATE
img 0x0299f4  file 0x029a10  DBG_TRIGGER
img 0x029a00  file 0x029a1c  SET_IDLE
img 0x029a0c  file 0x029a28  FORCE_IDLE
img 0x029a18  file 0x029a34  SET_POWER
img 0x029a24  file 0x029a40  KEY_ADD
img 0x029a2c  file 0x029a48  KEY_DEL
img 0x029a34  file 0x029a50  STA_ADD
img 0x029a3c  file 0x029a58  STA_DEL
img 0x029a44  file 0x029a60  BA_ADD
img 0x029a4c  file 0x029a68  BA_DEL
img 0x029a54  file 0x029a70  BCN_CHANGE
img 0x029a60  file 0x029a7c  SET_PS_MODE
img 0x029a6c  file 0x029a88  SET_PS_OPTIONS
img 0x029a7c  file 0x029a98  BA_RESET
img 0x029a88  file 0x029aa4  CFG_RSSI
img 0x029a94  file 0x029ab0  TBTT_MOVE
img 0x029aa0  file 0x029abc  RD_EFUSE
img 0x029aac  file 0x029ac8  BUFFER_INFO
img 0x029ab8  file 0x029ad4  SCAN_STATE
img 0x029ac4  file 0x029ae0  UPDATE_STA_RC
img 0x029ad4  file 0x029af0  TRACE_SWITCH
img 0x029ae4  file 0x029b00  SWITCH_TRX_BUF
img 0x029af4  file 0x029b10  SET_BTCOEX
```

Порядок совпадает с порядком `enum mm_msg_tag` в открытом rwnx (AIC8800-родословная) — **внешняя аналогия**, не проверяемая
по этому файлу; факт — сами имена и их порядок.

### 4.6 Вендорская / отладочная таблица имён (img `0x02B3C4..0x02B6D8`, 52 имён)

```
img 0x02b3c4  file 0x02b3e0  MP_MODE
img 0x02b3cc  file 0x02b3e8  TX_START
img 0x02b3d8  file 0x02b3f4  TX_STOP
img 0x02b3e0  file 0x02b3fc  RX_START
img 0x02b3ec  file 0x02b408  RX_STOP
img 0x02b3f4  file 0x02b410  GET_TRX_STAT
img 0x02b404  file 0x02b420  RESET_TRX_STAT
img 0x02b414  file 0x02b430  RF_TRX_CTRL
img 0x02b420  file 0x02b43c  XTAL_FREQ_CAL_SET
img 0x02b434  file 0x02b450  XTAL_FREQ_CAL_GET
img 0x02b448  file 0x02b464  TEMP_GET
img 0x02b454  file 0x02b470  RX_ANT_SET
img 0x02b460  file 0x02b47c  USB_U3_ENUM
img 0x02b46c  file 0x02b488  SAMPLE_SET
img 0x02b478  file 0x02b494  RX_GAIN_FIX
img 0x02b484  file 0x02b4a0  TSENSOR_SET
img 0x02b490  file 0x02b4ac  INI_SET
img 0x02b498  file 0x02b4b4  GET_RX_PER
img 0x02b4a4  file 0x02b4c0  RD_WIFI_REG
img 0x02b4b0  file 0x02b4cc  WR_WIFI_REG
img 0x02b4bc  file 0x02b4d8  RD_WIFI_MEM
img 0x02b4c8  file 0x02b4e4  WR_WIFI_MEM
img 0x02b4d4  file 0x02b4f0  GET_EFUSE_FREE_PHYSPACE
img 0x02b4ec  file 0x02b508  RD_LOGIC_EFUSE
img 0x02b4fc  file 0x02b518  WR_LOGIC_EFUSE
img 0x02b50c  file 0x02b528  RD_PHYSICAL_EFUSE
img 0x02b520  file 0x02b53c  WR_PHYSICAL_EFUSE
img 0x02b534  file 0x02b550  EFUSE_GET
img 0x02b540  file 0x02b55c  EFUSE_SET
img 0x02b54c  file 0x02b568  GET_SYS_STAT
img 0x02b55c  file 0x02b578  RRM_CFG_RATE_INFO
img 0x02b570  file 0x02b58c  RRM_CFG_FEC_CODING
img 0x02b584  file 0x02b5a0  RRM_CFG_NTX_ANTANSET
img 0x02b59c  file 0x02b5b8  RRM_CFG_TPC_CODE
img 0x02b5b0  file 0x02b5cc  RRM_CFG_PROT_MODE
img 0x02b5c4  file 0x02b5e0  RRM_CFG_DBG_LEVEL
img 0x02b5d8  file 0x02b5f4  RRM_CFG_STBC
img 0x02b5e8  file 0x02b604  RRM_CFG_SR
img 0x02b5f4  file 0x02b610  RRM_CFG_AMPDU_DUR
img 0x02b608  file 0x02b624  TRX_TEST_CFG
img 0x02b618  file 0x02b634  GET_LOG_LEVEL
img 0x02b628  file 0x02b644  SET_LOG_LEVEL
img 0x02b638  file 0x02b654  GET_LOG_STATIS
img 0x02b648  file 0x02b664  GET_FW_STAT
img 0x02b654  file 0x02b670  GET_FW_BUILD_VER
img 0x02b668  file 0x02b684  RF_CTRL_MODE
img 0x02b678  file 0x02b694  RF_GAIN_SET
img 0x02b684  file 0x02b6a0  RF_SIGNLE_TONE_GEN
img 0x02b698  file 0x02b6b4  RF_TONE_DETECTOR_PARAM
img 0x02b6b0  file 0x02b6cc  RF_TONE_DETECTOR_POS
img 0x02b6c8  file 0x02b6e4  DBB_CTRL_SET
img 0x02b6d8  file 0x02b6f4  RF_CALI
```

### 4.7 Имена файлов исходников (`*.c`), 43 шт.

```
img 0x0292d4  file 0x0292f0  tx_swdesc.c
img 0x0292e0  file 0x0292fc  txl_buffer.c
img 0x0292f0  file 0x02930c  txl_cntrl.c
img 0x029364  file 0x029380  txl_cfm.c
img 0x029394  file 0x0293b0  txl_frame.c
img 0x0293a0  file 0x0293bc  txl_agg.c
img 0x0294f4  file 0x029510  txl_he.c
img 0x02972b  file 0x029747  arxl_cntrl.c
img 0x029738  file 0x029754  rxl_hwdesc.c
img 0x02980f  file 0x02982b  avif_mgmt.c
img 0x02981c  file 0x029838  mm.c
img 0x029847  file 0x029863  amm_task.c
img 0x029d3c  file 0x029d58  mm_timer.c
img 0x029d48  file 0x029d64  mm_bcn.c
img 0x029d54  file 0x029d70  ps.c
img 0x029d5c  file 0x029d78  td.c
img 0x029d64  file 0x029d80  hal_machw.c
img 0x02b140  file 0x02b15c  baw.c
img 0x02b1d0  file 0x02b1ec  ke_timer.c
img 0x02b1dc  file 0x02b1f8  ke_msg.c
img 0x02b1e8  file 0x02b204  ke_mem.c
img 0x02b1f4  file 0x02b210  ke_task.c
img 0x02b250  file 0x02b26c  ke_event.c
img 0x02b35c  file 0x02b378  co_list.c
img 0x02b3b8  file 0x02b3d4  dbg_task.c
img 0x02b987  file 0x02b9a3  amacif.c
img 0x02b998  file 0x02b9b4  macif_usb.c
img 0x02be3f  file 0x02be5b  arrm_rc.c
img 0x02beab  file 0x02bec7  arrm_tpc.c
img 0x02beb8  file 0x02bed4  rrm_rts.c
img 0x02bee3  file 0x02beff  arrm_txmode.c
img 0x02bef4  file 0x02bf10  rrm_sr.c
img 0x02bf00  file 0x02bf1c  rrm_common.c
img 0x02bf10  file 0x02bf2c  rrm_cfg.c
img 0x02bf7b  file 0x02bf97  arrm.c
img 0x02bfc3  file 0x02bfdf  abtcoex.c
img 0x02bfd0  file 0x02bfec  rwnx_platform.c
img 0x02bfe0  file 0x02bffc  crm.c
img 0x02bfe8  file 0x02c004  phy_custom_rf.c
img 0x02bff8  file 0x02c014  intc.c
img 0x02c0ff  file 0x02c11b  azt9612_usb_gadget.c
img 0x02c11b  file 0x02c137  ahal_usb.c
img 0x02c3cf  file 0x02c3eb  ahal_ipc.c
```

rwnx-родословная: `tx_swdesc.c`, `txl_*`, `arxl_*`, `rxl_hwdesc.c`, `avif_mgmt.c`, `amm_task.c`, `mm_*`, `hal_machw.c`,
`ke_*`, `co_list.c`, `dbg_task.c`, `amacif.c`, `macif_usb.c`, `arrm_*`, `rrm_*`, `arrm.c`, `abtcoex.c`, `rwnx_platform.c`;
прочие `mm.c`, `ps.c`, `td.c`, `baw.c`, `crm.c`, `intc.c`; ZT-специфика: `azt9612_usb_gadget.c`, `ahal_usb.c`, `ahal_ipc.c`, `phy_custom_rf.c`. Строка `rwnx` (1 вхождение,
`img 0x02BFD0` = `rwnx_platform.c`).

### 4.8 Строка сборки и версии

* **Строка сборки:** `scm_admin Jun 23 2026 22:27:09 0a128eb` — img `0x0337C0` (= file `0x0337DC`), NUL-терминирована.
  Формат «пользователь / дата / время / короткий хеш» — **гипотеза:** `0a128eb` = git short hash сборки (проверить нельзя).
* **Дата в заголовке:** BCD `26-06-23 22` (см. 1.2) — согласуется со строкой сборки и mtime файла (2026-06-23 22:47).
* **Строкового semver (`x.y.z`) в образе нет** (`5.7` лога: `strings with x.y pattern: none`).
* Имя сообщения `GET_FW_BUILD_VER` (img `0x02B654`) — это **имя команды**, а не значение версии; само значение
  отдаётся устройством в рантайме.
* USB-дескриптор (см. 4.9) содержит `bcdDevice = 0x0200`.
* `pid` в контейнере = `0x9612`.

### 4.9 Встроенный USB-дескриптор (img `0x02C14C`)

```
img 0x02c14c : 12 01 00 02 00 00 00 40 0b 35 12 96 00 02 01 02 03 01
  bLength=18 type=1 bcdUSB=0x0200 class=0/0/0 bMaxPacketSize0=64
  idVendor=0x350b idProduct=0x9612 bcdDevice=0x0200 iMfr=1 iProd=2 iSerial=3 bNumCfg=1
img 0x02c15e : 09 02 35 00 01 01 00 80 fa   (config: wTotalLength=53, 1 interface, bmAttr=0x80, bMaxPower=250)
img 0x02c167 : 09 04 00 00 05 ff ff ff 02   (interface: bNumEndpoints=5, class FF/FF/FF)
  endpoint 0x84 attr=0x02 maxpkt=512
  endpoint 0x05 attr=0x02 maxpkt=512
  endpoint 0x06 attr=0x02 maxpkt=512
  endpoint 0x07 attr=0x02 maxpkt=512
  endpoint 0x08 attr=0x02 maxpkt=512
```

Рядом (img `0x02C18E`) лежит второй config-набор (`09 07 35 00 …`, bDescriptorType=7 «other-speed») с `maxpkt=64`.
Дескриптор сходится с паспортными данными `350b:9612`, `bcdDevice 0x0200`, 5 bulk-эндпоинтов 512 Б, class FF/FF/FF.

### 4.10 RISC-V

Образ обёрнут в минимальный ELF32 (riscv32) скриптом `fw_make_elf.py` (одна секция `.text` с `sh_addr=0x61070000`) и
дизассемблирован `llvm-objdump -d --triple=riscv32 --mattr=+c,+m`:

```
61070000: 97 d1 05 00  auipc  gp, 0x5d
61070004: 93 81 01 c0  addi   gp, gp, -0x400
61070008: 73 70 04 30  csrci  mstatus, 0x8
6107000c: 73 10 00 b0  csrw   mcycle, zero
61070010: 73 10 00 b8  csrw   mcycleh, zero
61070014: 73 10 20 b0  csrw   minstret, zero
61070018: 73 10 20 b8  csrw   minstreth, zero
6107001c: 01 00        nop        (c.nop-«дорожка» `01 00` до img 0x006C, далее код)
```

Т.е. первые слова декодированного образа — код (opcode 0x17 AUIPC, 0x13 OP-IMM, 0x73 SYSTEM) — **факт по дизассемблеру**.
В выводе 60 414 строк, из них 5 016 с `<unknown>` (в основном области данных/строк). Строки обработчика исключений
`Enter interrupt default handler %x` (img `0x0348F0`), `Un-handled Exception on CPU 0:` (img `0x03491A`),
`cause: 0x%8x, tval = 0x%8x, epc = 0x%8x` (img `0x03493C`) — это формат `mcause/mtval/mepc` RISC-V (гипотеза о
семантике, но набор регистров характерен для RISC-V; «CPU 0» — гипотеза: в SoC больше одного ядра/харта).
Вывод: ядро — **RISC-V rv32** (в дизассемблере 255 инструкций `mul*/div*/rem*` → M-расширение используется; `--mattr=+c,+m` даёт связный код); ARM/x86-кода нет.
Указатели: 1 517 u32-значений в `0x61000000..0x610FFCB7` (образ кончается на `0x610A57A8`, т.е. часть ссылок ведёт
на RAM за пределами образа — heap/stack/внешние области).

---

## 5. Ключевые слова (WPA2/WPA3/WPA-безопасность) — поиск

Поиск без учёта регистра по сырому файлу и по декодированному образу (совпадения — байты и строки):

| ключ | сырой файл (hi+lo) | декод. образ, байт | декод. образ, строки |
|---|---|---|---|
| `sae` | 0 | 0 | — |
| `wpa3` | 0 | 0 | — |
| `802` | 0 | 0 | — |
| `1x` | 6 | 1 | 0x0294b8 `,1Xb` |
| `enterprise` | 0 | 0 | — |
| `gcmp` | 0 | 0 | — |
| `pmk` | 0 | 0 | — |
| `owe` | 0 | 1 | 0x029a18 `SET_POWER` |
| `suite` | 0 | 0 | — |
| `bip` | 0 | 0 | — |
| `bip-gmac` | 0 | 0 | — |
| `ccmp` | 0 | 0 | — |
| `tkip` | 0 | 0 | — |
| `auth` | 0 | 0 | — |
| `eapol` | 0 | 0 | — |
| `rsn` | 1 | 0 | — |
| `akm` | 0 | 0 | — |

**Итог:** в открытом виде (и после снятия XOR-маски) **не найдено**: `sae`, `wpa3`, `802.1x`/`802`, `enterprise`,
`gcmp`, `pmk`, `owe`, `suite`, `bip`, `bip-gmac`, `ccmp`, `tkip`, `auth`, `eapol`, `rsn`, `akm`.
Единственные совпадения — случайные: `'1x'` (6 байт в сыром мусоре; после декодирования 1 совпадение внутри бинарного
`…,1Xb…` на img `0x0294B9`) и `'owe'` в имени `SET_POWER` (`img 0x029A1D`), `'rsn'` — 1 байт сырого мусора.

Что реально есть в образе из имён, связанных с безопасностью/ключами: сообщения **`KEY_ADD`, `KEY_DEL`** (img `0x029A24`,
`0x029A2C`), `STA_ADD`/`STA_DEL`, `BA_ADD`/`BA_DEL` — т.е. только имена команд, без каких-либо названий шифров/алгоритмов.
Это согласуется с тем, что WPA2-PSK/шифрование на этой платформе делает хост-драйвер (mac80211, программный CCMP), а
прошивка только принимает `KEY_ADD`/`KEY_DEL` (внешнее наблюдение из README/кода драйвера; в самом файле это
гипотеза о семантике).

---

## 6. Выводы

1. **Это точно прошивка ZT9612 (ZTOP/兆通微, ACEV100, USB 350b:9612), упакованная в собственный контейнер `"ZT"`.**
   Контейнер: `"ZT"` (u16 `0x545A`) + `u16 0` + `u32 pid=0x9612` + `u8 count=1` + 19-байтовая запись секции
   (`idx=0, type=1, [26-06-23 22], addr=0x61070000, len=219048, foff=0x1C`); payload начинается с `0x1C` и занимает
   весь остаток файла (проверено арифметикой: 0x1C + 0x357A8 = 0x357C4 = размер).
2. **Payload обфусцирован XOR-маской из 4 байт `A9 9A 9C BE`** (период 4, фаза от начала payload). После снятия:
   осмысленный, связный образ, база `0x61070000`, **RISC-V rv32** код (дизассемблируется llvm-objdump: `auipc gp`,
   `csrci mstatus`, `csrw mcycle/minstret`), 22,8 % нулей (BSS-«дыры» 28 080 и 6 816 Б), 43 имени `*.c`, строки сборки.
3. **Родословная — RivieraWaves/Ceva rwnx LMAC.** В образе имена файлов `rwnx_platform.c`, `txl_*`, `arxl_*`, `rxl_*`,
   `ke_*`, `mm_*`, `hal_machw.c`, `co_list.c`, `arrm_*`, `rrm_*`, `avif_mgmt.c`, `macif_usb.c`, `amacif.c` (полный список §4.7)
   — это стандартные файлы rwnx SDK; сверху ZT-специфика (`azt9612_usb_gadget.c`, `ahal_usb.c`, `ahal_ipc.c`,
   `phy_custom_rf.c`, `abtcoex.c`). Сигнатура/формат rwnx-прошивки (ELf-подобной таблицы секций) — **нет**, формат
   контейнера вендорский `"ZT"`; внутри — плоский RISC-V образ, а не ELF.
4. **Таблицы команд есть**, в виде **таблиц имён** (ASCII, NUL-терминированные, выровнены по 4):
   * MM-кластер (42 имён, img `0x029904..0x029B10`) в порядке, совпадающем с `enum mm_msg_tag` открытого rwnx:
     `START, VERSION, ADD_IF, REMOVE_IF, RESET, SET_CHANNEL, SET_BASIC_RATES, SET_BEACON_INT, SET_DTIM, SET_FILTER,
     SET_BSSID, SET_EDCA, SET_MU_EDCA, SET_UORA, SET_BSS_COLOR, SET_TXOP_RTS_THRES, SET_SLOTTIME, SET_MODE,
     SET_VIF_STATE, DBG_TRIGGER, SET_IDLE, FORCE_IDLE, SET_POWER, KEY_ADD, KEY_DEL, STA_ADD, STA_DEL, BA_ADD, BA_DEL,
     BCN_CHANGE, SET_PS_MODE, SET_PS_OPTIONS, BA_RESET, CFG_RSSI, TBTT_MOVE, RD_EFUSE, BUFFER_INFO, SCAN_STATE,
     UPDATE_STA_RC, TRACE_SWITCH, SWITCH_TRX_BUF, SET_BTCOEX` (список с offset'ами — §4.5);
   * вендорско-отладочный кластер (52 имён, img `0x02B3C4..0x02B6D8`): `TX_START, RX_START, GET_TRX_STAT, …,
     RD_WIFI_REG, RD_LOGIC_EFUSE, EFUSE_GET/SET, RRM_CFG_*, GET_FW_BUILD_VER, RF_TONE_DETECTOR_*, DBB_CTRL_SET` и т.п.
   * **Литералов `MM_SET_*`, `MM_GET_*`, `SM_*`, `LMAC_*` в файле нет** (0 вхождений `MM_`, `MM_SET`, `MM_GET`, `SM_`,
     `LMAC`). В файле имена без префикса: строка `SET_CHANNEL` соответствует `MM_SET_CHANNEL_REQ` из rwnx — это
     сопоставление по аналогии с открытым rwnx (внешняя гипотеза), в самом файле префикса нет.
5. **Зашитые «версии»:** строкового semver нет; есть (а) строка сборки `scm_admin Jun 23 2026 22:27:09 0a128eb`
   (img `0x0337C0`) — дата/время и короткий хеш (гипотеза: git hash); (б) BCD-дата в заголовке `26-06-23 22`
   (гипотеза, подтверждена mtime 2026-06-23 22:47 и строкой сборки); (в) `pid 0x9612`; (г) `bcdDevice 0x0200` в
   USB-дескрипторе. Функция `GET_FW_BUILD_VER` — только имя сообщения.
6. **Признаков WPA3/SAE/802.1X/GCMP/PMK/OWE/BIP/CCMP/TKIP/AKM/EAPOL/RSN/AUTH — нет** (ни строк, ни байтов, ни в сыром
   виде, ни после снятия маски). Криптографических названий/таблиц не найдено; из «безопасностных» имён только
   `KEY_ADD`/`KEY_DEL` (управление ключами на LMAC), т.е. шифрование выполняет хост, а не прошивка.
7. Прочее: в образе есть встроенный USB-дескриптор (`idVendor 0x350b`, `idProduct 0x9612`, `bcdDevice 0x0200`,
   интерфейс class FF/FF/FF, 5 bulk-эндпоинтов 512 Б: `0x84` IN и `0x05..0x08` OUT; `fw_analyze.log` §5.11), строка
   сборки, 256-байтовая таблица (гипотеза: LUT длины в битах), обработчик исключений RISC-V.

---

## 7. Доказательства и файлы (всё в `out/wave-a/S4/evidence/`)

| файл | что |
|---|---|
| `fw_analyze.py` | **основной** скрипт: заголовок, строки, энтропия, XOR-декод, таблицы имён, ключевые слова, USB-дескриптор |
| `fw_analyze.log` | полный вывод `fw_analyze.py` (1 400+ строк; все offset'ы выше — из него) |
| `fw_make_elf.py` | обёртка decoded-образа в минимальный ELF32 riscv32 → `fw_decoded.elf` |
| `fw_decoded.disasm.txt` | `llvm-objdump -d --triple=riscv32 --mattr=+c,+m fw_decoded.elf` (60 414 строк) |
| `fw_decoded.elf` | производный ELF (образ + ELF-заголовок), только для дизассемблера |
| `fw_probe.py` / `.log` | CRC16/CRC32/Adler32/MD5/SHA1-гипотезы, скан магий сжатия (gzip/zlib/zstd/lz4/xz/bz2), 4-байтовые трансформации |
| `fw_xor_probe.py` / `.log` | проверка 4 фаз XOR-маски (только фаза 0 осмысленна), топ-10 слов как ключей |
| `fw_structure_probe.py` / `.log`, `fw_more_probe.py` / `.log`, `fw_decoded_explore.py` / `.log` | доп. пробы: карта областей, раскладка строк, скан сжатых потоков (zlib/gzip — не найдено), контексты |
| `fw_analyze_rawonly.py` | первая (только сырая) версия анализатора — оставлена как есть |
| `build_fw_notes.py` + `fw_notes.tpl.md` | генератор этого `fw_notes.md`: шаблон-нарратив + таблицы, считаемые из бинаря |

**Команды (повторить):**

```bash
cd C:/Users/osakadrift/wifi6-re
PY=C:/Users/osakadrift/wifi6-re/.venv/Scripts/python.exe
$PY out/wave-a/S4/evidence/fw_analyze.py cabs/cab0/zt9612_fw.bin > out/wave-a/S4/evidence/fw_analyze.log
cd out/wave-a/S4/evidence
$PY fw_make_elf.py
"C:/Program Files/LLVM/bin/llvm-objdump.exe" -d --triple=riscv32 --mattr=+c,+m fw_decoded.elf > fw_decoded.disasm.txt
sha256sum C:/Users/osakadrift/wifi6-re/cabs/cab0/zt9612_fw.bin   # 05215d6e…065e
```

**Пометки о достоверности:**
* факты (байты/арифметика/дизассемблер): поля заголовка 1.2, размер/offset'ы, XOR-маска и результат, RISC-V-код,
  строки и их offset'ы, отсутствие ключевых слов;
* гипотезы: BCD-дата `0x0C` (§1.2), природа `0a128eb` как git-hash (§4.8), LUT `0x0337E8` (§4.3),
  соответствие `SET_CHANNEL` ↔ `MM_SET_CHANNEL_REQ` (§6 п.4), семантика `KEY_ADD/KEY_DEL` (§5);
* внешние данные (не из файла): README/драйвер `Spkicn/zt9612-linux` — только перекрёстная сверка (у них другой SHA-256
  их копии fw, т.е. другая сборка); URL/домены/версии в файле не найдены.
