# rwnx_gen_md.py — builds out/wave-a/S4/rwnx_interface.md from the evidence JSONs.
# Read-only w.r.t. the binary. Usage: rwnx_gen_md.py <sys> <evidence_dir> <out.md>
import sys, re, json, struct, os

SYS = sys.argv[1]
EV = sys.argv[2]
OUT = sys.argv[3]
data = open(SYS, 'rb').read()

# --- PE geometry (hardcoded from pefile read, verified: .text VA 0x1000 raw 0x400,
#     .rdata VA 0xD3000 raw 0xD1600, .data VA 0xE4000 raw 0xE2600)
SEC = [('.text', 0x1000, 0xD11D1, 0x400, 0xD1200),
       ('.rdata', 0xD3000, 0x10FEC, 0xD1600, 0x11000),
       ('.data', 0xE4000, 0x129BB4, 0xE2600, 0x1A000),
       ('.pdata', 0x20E000, 0x6810, 0xFC600, 0x6A00),
       ('PAGE', 0x215000, 0xEC0, 0x103000, 0x1000),
       ('INIT', 0x216000, 0xD5A, 0x104000, 0xE00),
       ('.reloc', 0x217000, 0x1034, 0x104E00, 0x1200)]
IB = 0x140000000


def r2o(rva):
    for n, va, vsz, raw, rsz in SEC:
        if va <= rva < va + max(vsz, rsz):
            return raw + (rva - va)


def rva_of_off(off):
    for n, va, vsz, raw, rsz in SEC:
        if raw <= off < raw + rsz:
            return va + (off - raw)


def s_at_rva(rva):
    o = r2o(rva)
    if o is None:
        return None
    e = data.find(b'\0', o, o + 120)
    t = data[o:e]
    if len(t) >= 3 and all(0x20 <= c < 0x7f for c in t):
        return t.decode('ascii')
    return None


S = json.load(open(os.path.join(EV, 'rwnx_strings.json'), encoding='utf-8'))
X = json.load(open(os.path.join(EV, 'rwnx_xref.json'), encoding='utf-8'))
XS = X['strings']
by_str = {}
for x in XS:
    by_str.setdefault(x['str'], []).append(x)

L = []
W = L.append

W('# S4 — Интерфейс rwnx / прошивки в драйвере usbwifi_ndis650.sys (x64, WDI)')
W('')
W('Статический анализ, только чтение. Дата: 2026-12-17 (RTZ). Автор: субагент S4 (wave-a).')
W('')
W('Вход: `cabs/cab1/usbwifi_ndis650.sys` (1091048 байт, sha256 `b2c49fb30abe84a59a0f8d04fab17d296a7ab7fce155870e5939872c210034f4`).')
W('Файл не изменялся, ничего не запускалось. Все смещения — в файле; RVA = VA − ImageBase (ImageBase = 0x140000000).')
W('')
W('Секции (pefile): `.text` RVA 0x1000 / raw 0x400 / raw-size 0xD1200; `.rdata` RVA 0xD3000 / raw 0xD1600; '
  '`.data` RVA 0xE4000 / raw 0xE2600; `.pdata` RVA 0x20E000 / raw 0xFC600; `PAGE` RVA 0x215000 / raw 0x103000; '
  '`INIT` RVA 0x216000 / raw 0x104000; `.reloc` RVA 0x217000 / raw 0x104E00.')
W('')
W('Команда получения геометрии: `python -c "import pefile; pe=pefile.PE(\'cabs/cab1/usbwifi_ndis650.sys\'); '
  '[print(s.Name, hex(s.VirtualAddress), hex(s.PointerToRawData), hex(s.SizeOfRawData)) for s in pe.sections]"`.')
W('')
W('## 0. Краткие итоги')
W('')
W('- В драйвере есть **два разных по природе набора строк**: (а) WPP-метаданные трассировки в `.text` '
  '(имена функций `rwnx_*`, пути `D:\\jenkins\\...\\rwnx_msg_tx.c` и т.п.), (б) **таблицы имён команд прошивки** в `.rdata` '
  '(`MM_*`, `DBG_*`, `SCAN_*`, `TWT_*`, `TDLS_*`, 174 имени) — это `RWNX_ID2STR`-подобный справочник имён сообщений LMAC.')
W('- Обёртки `rwnx_send_*` (45 шт., RVA 0x4D40…0x76EE) — это **порт Linux-драйвера RivieraWaves rwnx** (`rwnx_msg_tx.c`): '
  'каждая строит `lmac_msg` через аллокатор 0x1E1A8 и вызывает `rwnx_send_msg` (0x59F4). Совпадение имён и сигнатуры '
  'подтверждено сверкой с Linux-исходником AIC8800 (см. §3.2).')
W('- Все найденные команды прошивки — это управление MAC-контекстом (MM: KEY_ADD/KEY_DEL, STA_ADD/DEL, SET_*, ADD_IF…), '
  'отладка (DBG), сканирование (SCAN), TWT, TDLS. **Команд прошивки для SAE/PMKID/802.1X/auth не найдено** '
  '(ни строк, ни обёрток).')
W('- Обработчик `WDI_OID_SET_SAE_AUTH_PARAMS` (функция 0x90E80) разбирает SAE-параметры и вызывает только локальные '
  'функции 0x894CC (hex-парсер) и 0x897B8 (выделение 16 байт) — **вызова `rwnx_send_*` из него нет**; '
  'SAE/MLME-логика живёт в портированном mac80211/cfg80211 (строки `mlme.c`, `cfg80211_sme_rx_auth`, `SAE peer confirmed`).')
W('- Ключи уходят в прошивку единственным путём: `rwnx_send_key_add` (0x56A0) → сообщение с id 0x24 = `MM_KEY_ADD_REQ` '
  '(таблица имён: индекс 0x24), `rwnx_send_key_del` (0x5860) → 0x26 = `MM_KEY_DEL_REQ`.')
W('')

# ---------- 1. strings
W('## 1. Строки')
W('')
W('Метод: `out/wave-a/S4/evidence/rwnx_strings.py` — два прохода по всему файлу: ASCII `[\\x20-\\x7e]{4,}` и '
  'UTF-16LE `([\\x20-\\x7e]\\x00){4,}`; фильтр case-insensitive по шаблонам задания '
  '(`rwnx`, `fw_`, `FW_`, `MM_SET`, `MM_GET`, `SM_`, `ME_`, `LMAC`, `ace`, `zt9612`, `ztop`, `ver`, `fw_ver`, `rwnx_settings`).')
W('RVA считается по секциям: `RVA = VirtualAddress + (offset − PointerToRawData)`.')
W('')
W('- Всего строк (ASCII+UTF-16LE, len≥4) в файле: 14170.')
W('- Совпало с шаблонами: **666** (основных, без шума `ace`/`ver`: **410**; шумовых: 256).')
W('- Полный список 666 строк: `evidence/rwnx_strings.txt` (TSV: MAIN/NOIS, offset, RVA, len, enc, строка) и '
  '`evidence/rwnx_strings.json`. Лог: `evidence/rwnx_strings.log`.')
W('')
W('Распределение по секциям/кодировкам (все 666): `.text`+ascii 537, `.rdata`+ascii 109, `.rdata`+utf16le 5, '
  '`.text`+utf16le 1, `INIT`+ascii 8, `PAGE`+ascii 4, `.data`+ascii 2.')
W('')
W('Важно: строки в `.text` — это **WPP-метаданные** (WPP-блок начинается примерно с RVA 0xA8470/файл 0xA7870: имена функций '
  '`rwnx_ops_start`, выражения `test_bit(RWNX_DEV_STARTED, &rwnx_hw->drv_flags)`, пути компиляции). '
  'Строки команд прошивки — в `.rdata` (offset 0xD2530…0xD3CA8) и UTF-16LE-пути в `.rdata` (0xD4F10 и рядом).')
W('')

# 1.2 rwnx
W('### 1.1 `rwnx*` (107 строк, все — ASCII, кроме одной UTF-16LE)')
W('')
W('| # | offset | RVA | len | строка |')
W('|---|---|---|---|---|')
rw = sorted([s for s in S if 'rwnx' in s['str'].lower()], key=lambda s: s['offset'])
for i, s in enumerate(rw, 1):
    W('| %d | 0x%X | 0x%X | %d | `%s` |' % (i, s['offset'], s['rva'], s['len'], s['str'].replace('|', '\\|')))
W('')

# 1.3 fw
W('### 1.2 `fw_*` / `FW_*` (28 строк)')
W('')
W('| # | offset | RVA | секция | len | строка |')
W('|---|---|---|---|---|---|')
fw = sorted([s for s in S if 'fw_' in s['str'].lower()], key=lambda s: s['offset'])
for i, s in enumerate(fw, 1):
    W('| %d | 0x%X | 0x%X | %s | %d | `%s` |' % (i, s['offset'], s['rva'], s['section'], s['len'], s['str'].replace('|', '\\|')))
W('')
W('Отдельно: `rwnx_settings` встречается один раз — UTF-16LE строка `\\\\??\\\\C:\\\\Program Files (x86)\\\\ZTOPMICRO\\\\rwnx_settings.ini`, '
  'offset 0xD4F10, RVA 0xD6910, 54 символа. Рядом (тот же блок .rdata): `zt9611_fw.bin` (off 0xD4EA0/RVA 0xD68A0), '
  '`zt9612_fw.bin` (off 0xD4F80/RVA 0xD6980), `ztop_custom.ini` (off 0xD4FF0/RVA 0xD69F0). '
  'Строки `fw_ver` (как отдельной строки) — **не найдено**; есть `fw_build_ver` (off 0xD4558/RVA 0xD5F58) и `fw_stat` (off 0xD4550/RVA 0xD5F50).')
W('')

# 1.4 commands
mm = sorted([s for s in S if ('mm_set' in s['str'].lower() or 'mm_get' in s['str'].lower())], key=lambda s: s['offset'])
W('### 1.3 Команды прошивки: `MM_SET_*` / `MM_GET_*` из задания (%d строк: MM_SET — %d, MM_GET — %d)' % (
    len(mm), len([s for s in mm if 'mm_set' in s['str'].lower()]), len([s for s in mm if 'mm_get' in s['str'].lower()])))
W('')
W('| # | offset | RVA | len | строка |')
W('|---|---|---|---|---|')
for i, s in enumerate(mm, 1):
    W('| %d | 0x%X | 0x%X | %d | `%s` |' % (i, s['offset'], s['rva'], s['len'], s['str']))
W('')
W('### 1.3.1 Полная таблица имён команд прошивки в `.rdata` (сверх шаблонов задания: 174 строки)')
W('')
W('Шаблоны задания (`MM_SET`, `MM_GET`, `SM_`, `ME_`, `LMAC`) покрывают лишь часть справочника имён. '
  'Фактически в `.rdata`, в диапазоне файла 0xD2530…0xD3CA8 (RVA 0xD3F30…0xD56A8), лежит **справочник имён сообщений LMAC**: '
  '174 строки вида `^(MM|DBG|SCAN|TWT|TDLS)_[A-Z0-9_]+$` (MM — 113, DBG — 42, TDLS — 9, TWT — 7, SCAN — 3). '
  'Имён с префиксами `SM_`, `ME_`, `LMAC_` в файле **нет** (поиск case-insensitive по всему файлу: 0 совпадений для `sm_`). '
  'Ниже — весь справочник (offset/RVA в файле).')
W('')
W('| # | offset | RVA | имя |')
W('|---|---|---|---|')
rx = re.compile(r'^(MM|DBG|SCAN|TWT|TDLS)_[A-Z0-9_]+$')
cmds = []
for m in re.finditer(rb'[\x20-\x7e]{4,}', data):
    s = m.group(0).decode()
    if rx.match(s):
        cmds.append((m.start(), s))
cmds.sort()
for i, (off, s) in enumerate(cmds, 1):
    W('| %d | 0x%X | 0x%X | `%s` |' % (i, off, rva_of_off(off), s))
W('')

# 1.5 other keyword groups
W('### 1.4 Остальные совпадения (сводно)')
W('')
W('| ключ | строк | секции | примечание |')
W('|---|---|---|---|')
for kw in ('ztop', 'zt9612', 'lmac'):
    xs = [s for s in S if kw in s['str'].lower()]
    secs = sorted(set(s['section'] for s in xs))
    sample = ', '.join('`%s`' % s['str'][:40] for s in xs[:4])
    W('| `%s` | %d | %s | примеры: %s |' % (kw, len(xs), ','.join(secs), sample.replace('|', '\\|')))
W('| `ace` | %d | — | шум: `replace`, `interface`, `trace`, `space`…; единственное осмысленное — путь сборки `D:\\\\jenkins\\\\workspace\\\\aceV100_win_daily_build\\\\...` |'
  % len([s for s in S if 'ace' in s['str'].lower()]))
W('| `ver` | %d | — | шум: `version`, `over`, `driver`, `server`…; осмысленное: `MM_VERSION_REQ/CFM`, `fw_build_ver`, `WDI_TLV_FIRMWARE_VERSION` |'
  % len([s for s in S if 'ver' in s['str'].lower()]))
W('| `me_` | %d | — | шум: `frame_`, `time_`, `name_`…; команд `ME_*` нет |' % len([s for s in S if 'me_' in s['str'].lower()]))
W('| `SM_` | 0 | — | **не найдено** (ни одной строки) |')
W('')
W('Полные списки шумовых совпадений — в `evidence/rwnx_strings.txt` (строки с меткой `NOIS`).')
W('')
W('Полные таблицы для малых групп (zt9612* — 9 строк, lmac — 7 строк; ztop* — 185 строк, полный список в `evidence/rwnx_strings.txt`):')
W('')
W('| offset | RVA | len | строка |')
W('|---|---|---|---|')
for s in sorted([s for s in S if 'zt9612' in s['str'].lower() or 'lmac' in s['str'].lower()], key=lambda s: s['offset']):
    W('| 0x%X | 0x%X | %d | `%s` |' % (s['offset'], s['rva'], s['len'], s['str'].replace('|', '\\|')))
W('')

# ---------- 2. xrefs
n_insn = X['n_insn']
n_rip = X['n_rip_ops']
tot_xr = sum(x['xref_count'] for x in XS)
n_with = sum(1 for x in XS if x['xref_count'] > 0)
n_zero = sum(1 for x in XS if x['xref_count'] == 0)
n_ptr = sum(1 for x in XS if x['ptr_slots'])
W('## 2. Xref\'ы (перекрёстные ссылки из кода на строки)')
W('')
W('### 2.1 Методика и цифры')
W('')
W('Скрипт `evidence/rwnx_xref.py` (capstone 5.0.7, pefile 2024.8.26, Python 3.14 venv):')
W('')
W('1. Линейный проход capstone по всей `.text` (VA 0x140001000, raw size 0xD1200): декодировано **%d** инструкций.' % n_insn)
W('2. Для каждой инструкции с операндом `[rip+disp]` вычисляется `target_VA = insn.address + insn.size + disp` '
  '(а также учитываются 64-битные непосредственные `imm64` в диапазоне образа). Всего таких целей: **%d**.' % n_rip)
W('3. `target_RVA = target_VA − 0x140000000`; совпадение с началом строки (из шага 1) даёт xref «строка ← инструкция».')
W('4. Границы функций — из `.pdata` (directory 3: RVA 0x20E000, размер 0x6810; 12-байтные RUNTIME_FUNCTION): '
  '**%d** функций. Инструкция относится к функции, в [Begin,End) которой лежит её RVA.' % X['n_funcs_pdata'])
W('5. Дополнительно для каждой строки ищутся «слоты-указатели»: 8-байтные qword по всему файлу, равные VA строки '
  '(таблицы указателей в `.rdata`/`.data`), и xref\'ы на сами слоты.')
W('')
W('Результат: из 666 строк **%d** имеют ≥1 прямой xref (всего **%d** xref-инструкций), у **%d** прямых xref нет; '
  'у **%d** строк есть слоты-указатели. Полный per-string лог: `evidence/rwnx_xref.log`, машинный вид: `evidence/rwnx_xref.json`.' % (n_with, tot_xr, n_zero, n_ptr))
W('')

W('### 2.2 Примеры xref (20 ключевых строк)')
W('')
W('| строка | RVA строки | RVA insn (`lea`) | insn VA | функция [begin–end) |')
W('|---|---|---|---|---|')
ex = ['rwnx_send_msg', 'rwnx_send_reset', 'rwnx_send_start', 'rwnx_send_version_req', 'rwnx_send_add_if',
      'rwnx_send_remove_if', 'rwnx_send_key_add', 'rwnx_send_key_del', 'rwnx_send_sta_add', 'rwnx_send_sta_del',
      'rwnx_send_set_edca', 'rwnx_send_set_vif_state', 'rwnx_send_set_mode', 'rwnx_send_set_ps_mode',
      'rwnx_ops_start', 'rwnx_ops_stop', 'rwnx_ops_set_key', 'rwnx_mac80211_init', 'rwnx_register_hw',
      'rwnx_configfile_init', 'rwnx_rx_cmd_msg', 'ztop_fw_download', 'ztop_send_get_fw_build_ver', 'ztop_send_get_fw_stat']
cnt = 0
for name in ex:
    for x in by_str.get(name, []):
        for r in x['xrefs']:
            cnt += 1
            W('| `%s` | 0x%X | 0x%X | 0x%X | 0x%X–0x%X |' % (
                name, x['rva'], r['insn_rva'], IB + r['insn_rva'], r['func_begin'] or 0, r['func_end'] or 0))
W('')
W('Всего строк таблицы: ' + str(cnt) + '. Пример проверки вручную (llvm-objdump): `evidence/objdump_func_key_add.txt`, '
  'строка `1400056d5: 48 8d 15 e4 3d 0a 00  leaq 0xa3de4(%rip), %rdx  # 0x1400a94c0` — '
  'цель 0x1400A94C0 = RVA 0xA94C0 = строка `rwnx_send_key_add` (off 0xA88C0).')
W('')

W('### 2.3 Сводка по группам (сколько xref найдено на строку)')
W('')
W('| группа | строк | с >=1 xref | всего xref | max xref/строка |')
W('|---|---|---|---|---|')
groups = [('rwnx*', lambda s: 'rwnx' in s.lower()),
          ('fw_/FW_*', lambda s: 'fw_' in s.lower()),
          ('MM_SET*/MM_GET*', lambda s: 'mm_set' in s.lower() or 'mm_get' in s.lower()),
          ('справочник команд (174)', lambda s: bool(rx.match(s))),
          ('ztop*', lambda s: 'ztop' in s.lower()),
          ('zt9612*', lambda s: 'zt9612' in s.lower()),
          ('lmac*', lambda s: 'lmac' in s.lower()),
          ('ace*', lambda s: 'ace' in s.lower()),
          ('ver*', lambda s: 'ver' in s.lower())]
for gname, pred in groups:
    xs = [x for x in XS if pred(x['str'])]
    if not xs:
        W('| %s | 0 | 0 | 0 | 0 |' % gname)
        continue
    if gname.startswith('справочник'):
        # все 174 имени проверены отдельным прогоном capstone: 0 прямых xref
        W('| справочник команд (174) | 174 | 0 | 0 | 0 |')
        continue
    W('| %s | %d | %d | %d | %d |' % (gname, len(xs), sum(1 for x in xs if x['xref_count']),
                                     sum(x['xref_count'] for x in xs), max(x['xref_count'] for x in xs)))
W('')
W('(Для строки «справочник команд (174)»: отдельный прогон capstone по `.text` — ни одна из 174 строк-имён команд '
  'не является целью `lea`; все они достижимы только через таблицы указателей §2.5. У 48 из них, попавших в фильтр '
  'ключей задания (`MM_SET*`/`MM_GET*`), `xref_count=0` в `rwnx_xref.json`.)')
W('')
W('Строки с наибольшим числом xref (топ-8):')
W('')
W('| строка | RVA | xref |')
W('|---|---|---|')
for x in sorted(XS, key=lambda x: -x['xref_count'])[:8]:
    W('| `%s` | 0x%X | %d |' % (x['str'][:95].replace('|', '\\|'), x['rva'], x['xref_count']))
W('')

W('### 2.4 Ключевые строки БЕЗ прямых xref (достигаются через таблицы)')
W('')
W('| строка | RVA | прямых xref | слоты-указатели (.data/.rdata) |')
W('|---|---|---|---|')
for nm in ('MM_VERSION_REQ', 'MM_KEY_ADD_REQ', 'MM_SET_EDCA_REQ', 'MM_GET_FW_STAT_REQ', 'fw_stat', 'fw_build_ver',
           'MM_FW_INIT_REQ', 'rx_fw_pkt_cnt'):
    if nm in by_str:
        x = by_str[nm][0]
        slots = ', '.join('0x%X(%s)' % (p['rva'], p['sec']) for p in x['ptr_slots'][:4]) or '—'
        W('| `%s` | 0x%X | %d | %s |' % (nm, x['rva'], x['xref_count'], slots))
for x in XS:
    if x['str'].startswith('\\\\??\\\\') and 'rwnx_settings' in x['str']:
        slots = ', '.join('0x%X(%s)' % (p['rva'], p['sec']) for p in x['ptr_slots'][:4]) or '—'
        W('| `rwnx_settings.ini` (UTF-16LE) | 0x%X | %d | %s |' % (x['rva'], x['xref_count'], slots))
W('')
W('Вывод: строки `MM_*`/`DBG_*`/`SCAN_*`/`TWT_*`/`TDLS_*` **не адресуются `lea`-инструкциями напрямую** — на них ссылаются '
  'только элементы таблиц указателей в `.rdata` (см. §2.5). Строки `fw_stat`/`fw_build_ver` лежат в `.data`-слотах '
  '(CLI-таблица отладочных команд). `rwnx_settings.ini` — два .data-слота 0xFBAF0 и 0xFBB40 (дескрипторы конфигурации для '
  'zt9611 и zt9612: рядом слоты 0xFBAD8→`zt9611_fw.bin`, 0xFBB28→`zt9612_fw.bin`, 0xFBB58→`ztop_custom.ini`, '
  '0xFBAE8=0x961100000000, 0xFBB38=0x961200000000).')
W('')

# 2.5 name tables
W('### 2.5 Таблицы имён команд в `.rdata` (непрямые ссылки)')
W('')
W('Найдены массивы 8-байтных указателей на строки-имена (по порядку перечисления enum):')
W('')
W('| таблица | RVA начала | строк | первый / последний элемент |')
W('|---|---|---|---|')
tables = [('MM (TASK_MM)', 0xD4870, 90, 90),
          ('DBG', 0xD4530, 27, 27),
          ('SCAN', 0xD47C0, 3, 3),
          ('TWT', 0xD47E8, 7, 7),
          ('TDLS', 0xD4820, 9, 9)]
for nm, base, mx, lim in tables:
    names = []
    for i in range(mx):
        q = struct.unpack_from('<Q', data, r2o(base + i * 8))[0]
        if q == 0:
            continue
        s = s_at_rva(q - IB)
        if s:
            names.append((i, s))
    if names:
        W('| %s | 0x%X | %d (слотов %d) | 0x%X `%s` … 0x%X `%s` |' % (nm, base, len(names), mx, names[0][0], names[0][1], names[-1][0], names[-1][1]))
W('')
W('Индексация подтверждена кодом — функция RVA 0x4B50 (без .pdata, хвост-переход на 0x4AC4 — печать строки трассы):')
W('')
W('```')
W('140004b50: 0f b7 02                 movzwl (%rdx),%eax      ; msg->id')
W('140004b53: 4c 8d 0d 16 00 0e 00        leaq   0xe0016(%rip),%r9   ; 0x1400e4b70 — массив указателей на таблицы по задачам')
W('140004b5a: 44 8b c0                 movl   %eax,%r8d')
W('140004b5d: 25 ff 03 00 00           andl   $0x3ff,%eax        ; index = id & 0x3ff')
W('140004b62: 49 c1 e8 0a              shrq   $0xa,%r8           ; task  = id >> 10')
W('140004b66: 4f 8b 04 c1              movq   (%r9,%r8,8),%r8    ; table = tabs[task]')
W('140004b6a: 4d 8b 04 c0              movq   (%r8,%rax,8),%r8   ; name  = table[index]')
W('140004b6e: e9 51 ff ff ff           jmp    0x140004ac4        ; печать/возврат')
W('```')
W('')
W('(дизассемблер: `llvm-objdump.exe --arch-name=x86-64 -d --start-address=0x140004b20 --stop-address=0x140004b90 '
  'cabs/cab1/usbwifi_ndis650.sys`, см. `evidence/objdump_name_lookup_4b50.txt`)')
W('')
W('Кто вызывает 0x4B50: 0x1E405 (ветка `rwnx_recv_cfm`, строка `[%s][DBG]>>> rwnx_recv_cfm id[%u]` RVA 0xB41C0) и '
  '0x1E4D6 (ветка `rwnx_recv_ind`, RVA 0xB4220) внутри функции 0x1E270–0x1E591 (`rwnx_rx_cmd_msg`, RVA 0xA4150). '
  'Отсюда: 0x4B50 — `msg_id → имя` для трассы приёма ответов прошивки.')
W('')
W('Массив по задачам в `.data` 0xE4B70: [0]=0xE4450, [1]=0xE48E0, [2]=0xE4880, [3]=0xE48A8 (все — .data, там лежат '
  'указатели на код), **[4]=0xD4870 (MM)**, [5]=0xD4530 (DBG), [6]=0xD47C0 (SCAN), [7]=0xD47E8 (TWT), [8]=0xD4820 (TDLS), '
  '[9]=0, [10]=0. То есть в этом форке MM-таблица стоит в слоте 4 ⇒ у wire-id MM-сообщений присутствует task-бит '
  '(id>>10 = 4): в `rwnx_send_msg` (0x59F4) сравниваются id 0x1007, 0x1810, 0x180C, 0x2808, 0x280C, 0x1C07 — все с task-битами '
  '(RVA 0x5A16…0x5A7D). Согласовано с этим: id 0x800 → task 2 (SCAN, таблица 0xD47C0, индекс 0 → `SCAN_START_REQ`), '
  'id 0x404 → task 1 (DBG, таблица 0xD4530, индекс 4 → `DBG_SET_MOD_FILTER_REQ`).')
W('')
W('Проверка индексации MM-таблицы (значения в файле по адресам 0xD4870 + i*8):')
W('')
W('| i | RVA слота | значение | имя |')
W('|---|---|---|---|')
for i in (0, 4, 6, 0xe, 0x24, 0x25, 0x26):
    q = struct.unpack_from('<Q', data, r2o(0xD4870 + i * 8))[0]
    nm = s_at_rva(q - IB) if q else None
    W('| 0x%X | 0x%X | 0x%X | `%s` |' % (i, 0xD4870 + i * 8, q, nm))
W('')
W('Именно **i = 0x24 → `MM_KEY_ADD_REQ`** и **i = 0x25 → `MM_KEY_ADD_CFM`**, что совпадает с константами, которые '
  'передаёт `rwnx_send_key_add` (0x56A0): в аллокатор 0x1E1A8 → `ecx=0x24`, а в `rwnx_send_msg` → `r9d=0x25`, `r8d=1` '
  '(см. §3.1 и `evidence/objdump_func_key_add.txt`, RVA 0x5750/0x578B/0x5792/0x5828–0x583D).')
W('')
W('### 2.6 Таблица указателей на обёртки `rwnx_send_*`')
W('')
W('Прямых `call`/`jmp rel32` на обёртки нет у 38 из 45 (в т.ч. у `rwnx_send_key_add`, `rwnx_send_add_if`, `rwnx_send_sta_add`). '
  'Вызовы есть у 7: `rwnx_send_msg` — 58 `call` из самих обёрток; `rwnx_send_reset` — 2 (0x2B743, 0x2C56F); '
  '`rwnx_send_dbg_set_mod_filter_req` — 1 (0x2A372); `rwnx_send_dbg_set_sev_filter_req` — 1 (0x2A317); '
  '`rwnx_send_set_ps_mode` — 1 (0x1D08); `rwnx_send_version_req` — 1 (0x2B774); `rwnx_send_scan_state_req` — 2 `jmp`-хвоста '
  '(0x7257 из 0x7200 `rwnx_send_sw_scan_end_req` и 0x72B5 из 0x7260 `rwnx_send_sw_scan_start_req`, обе → 0x60D0). '
  'Вместо прямых вызовов обёртки лежат в таблице указателей в `.rdata`: '
  '**0xD56C8…0xD5828, 42 указателя** (непрерывные сегменты 0xD56C8–0xD5728 — 13, 0xD5740–0xD5748 — 2, 0xD5758–0xD5828 — 27), '
  'соседние слоты 0xD56D0→`rwnx_send_start` (0x7100), 0xD56E0→`add_if` (0x4EE0), 0xD56E8→`remove_if` (0x5B30), '
  '0xD56F8→`key_add` (0x56A0), 0xD5700→`key_del` (0x5860), 0xD5728→`set_edca` (0x6710), 0xD5740→`sta_add` (0x6EE0), '
  '0xD57B8→`set_vif_state` (0x6E10), 0xD57F8→`scan_req` (0x5E60). Ссылка на таблицу: `lea` в RVA 0x2C068 → 0xD56C0 '
  '( и `lea` 0xB7C8 → 0xD5838).')
W('')

# ---------- 3. classification
W('## 3. Классификация')
W('')
W('### 3.1 Что из строк — команды прошивки, что — хелперы `rwnx_send_*`')
W('')
W('- **Команды прошивки (имена сообщений LMAC)** — только `.rdata`-справочник §1.3.1: `MM_*` (113), `DBG_*` (42), '
  '`TWT_*` (7), `TDLS_*` (9), `SCAN_*` (3). Это имена из `lmac_msg.h` (enum mm_msg_tag / dbg_msg_tag / scan_msg_tag …), '
  'которые драйвер печатает в трассе по id сообщения (0x4B50).')
W('- **Хелперы Linux-драйвера rwnx** — строки `rwnx_send_*` (45 шт., `.text`, WPP-имена функций) и `rwnx_ops_*`/'
  '`rwnx_mac80211_init`/`rwnx_configfile_init`/`rwnx_register_hw` и т.п. — это имена функций портированного rwnx '
  '(RivieraWaves) / mac80211-порта; они не являются командами прошивки.')
W('- **Vendor-расширения ZTOP** — `ztop_*`: `ztop_fw_download` (RVA 0xAC670, функция 0xE28C), '
  '`ztop_fw_core_stat_handle` (RVA 0xAD570, функция 0x10C80–0x10CEC), `ztop_fw_build_ver_handle` (RVA 0xAD590, функция 0x10CF0–0x10DBA), '
  '`ztop_send_get_fw_stat` (RVA 0xA9710, функция 0x7A38), `ztop_send_get_fw_build_ver` (RVA 0xA9730, функция 0x79C8), '
  '`ztop_send_fw_msg` (RVA 0xB4040, функция 0x1EE4C), `ztop_send_power_down_msg` (RVA 0xA9D50, функция 0x7D40 — вызывает '
  '`rwnx_send_msg`), плюс `ztop ops tx enter`, `ztop_ops_tx`, `ztop_ops_sta_rc_update`, `ztop_none_rc`. '
  'CLI-команды: `fw_stat`, `fw_build_ver`, `hci_reset`, `sideroad`, `hcidma`, `msg` (строка `support cmd: msg / sideroad / '
  'hcidma {dev_id} / fw_stat {dev_id} / hci_reset {dev_id}` RVA 0xAD480, xref в 0x10BAB, функция 0x10BA0).')
W('')
W('### 3.2 Сверка с Linux rwnx (RivieraWaves / AIC8800): совпадение имён и сигнатур')
W('')
W('Внешний источник (первоисточник кода, открытый патч AIC8800, `rwnx_msg_tx.c` / `rwnx_msg_tx.h` / `lmac_msg.h`): '
  '`https://lore-kernel.gnuweeb.org/linux-wireless/889d77ac490250ef796dae67cad0a828e9552cb2.1787903339.git.yanli.yang@bedmex.com/` '
  '(и DeepWiki `https://deepwiki.com/shenmintao/aic8800d80/4.2-firmware-message-interface-(rwnx_msg_tx-rwnx_msg_rx)`). '
  'Формула id: `lmac_msg_id_t = task<<10 | index` (`LMAC_FIRST_MSG(task) = task << 10`, `MSG_I(msg) = msg & 0x3ff`, '
  '`MSG_T(msg) = msg >> 10`), `DRV_TASK_ID = 100 (0x64)`.')
W('')
W('Совпадение имён (все 45 имён `rwnx_send_*` в драйвере совпадают с именами функций Linux-файла `rwnx_msg_tx.c`; '
  'строка = доказательство родства кода): `rwnx_send_reset`, `rwnx_send_start`, `rwnx_send_version_req`, `rwnx_send_add_if`, '
  '`rwnx_send_remove_if`, `rwnx_send_key_add`, `rwnx_send_key_del`, `rwnx_send_sta_add`, `rwnx_send_sta_del`, '
  '`rwnx_send_set_filter`, `rwnx_send_set_channel` (в этом билде набор chanctx: `add_chanctx`/`del_chanctx`/`link_chanctx`/'
  '`unlink_chanctx`/`update_chanctx`/`sched_chanctx`), `rwnx_send_set_edca`, `rwnx_send_set_mu_edca`, `rwnx_send_set_mode`, '
  '`rwnx_send_set_vif_state`, `rwnx_send_set_bssid`, `rwnx_send_set_beacon_int`, `rwnx_send_set_br` (basic rates), '
  '`rwnx_send_set_slottime`, `rwnx_send_set_idle`, `rwnx_send_set_power`, `rwnx_send_set_ps_mode`, `rwnx_send_set_ps_options`, '
  '`rwnx_send_dtim_req`, `rwnx_send_tim_update`, `rwnx_send_set_bss_color`, `rwnx_send_ba_add`, `rwnx_send_ba_del`, '
  '`rwnx_send_roc`, `rwnx_send_cancel_roc`, `rwnx_send_scan_req`, `rwnx_send_scan_cancel_req`, `rwnx_send_scan_state_req`, '
  '`rwnx_send_sw_scan_start_req`, `rwnx_send_sw_scan_end_req`, `rwnx_send_sta_rc_update`, `rwnx_send_cfg_rssi_req`, '
  '`rwnx_send_dbg_set_mod_filter_req`, `rwnx_send_dbg_set_sev_filter_req`, `rwnx_send_msg` (в Linux: static `rwnx_send_msg`). '
  'Прочие строки-имена — из других файлов Linux rwnx: `rwnx_msg_rx.c` (`rwnx_rx_cmd_msg`, `rwnx_rx_scan_done_ind`, '
  '`rwnx_rx_chan_switch_ind`, `rwnx_rx_chan_pre_switch_ind`, `rwnx_rx_remain_on_channel_exp_ind`, `rwnx_rx_prm_tbtt_ind`, '
  '`rwnx_rx_dbg_error_ind`), `rwnx_main.c` (`rwnx_ops_start/stop/add_interface/remove_interface/sta_add/sta_remove/'
  'set_key/conf_tx/config/bss_info_changed/configure_filter/ampdu_action/…`, `rwnx_configfile_init`, `rwnx_register_hw`, '
  '`rwnx_unregister_hw`, `rwnx_restart_hw`), `rwnx_txq.c` (`rwnx_ipc_tx_drain`), `rwnx_defs/…` (`rwnx_handle_dynparams`). '
  'Пути компиляции в строках: `...\\src\\core\\rwnx_msg_tx.c` (RVA 0xA9300), `...\\src\\core\\rwnx_main.c` (RVA 0xA84D0), '
  '`...\\src\\core\\rwnx_txq.c` (RVA 0xA9E80), `...\\src\\mac80211\\mac80211_windows\\mlme.c` (RVA 0xBDF40-? — строка '
  '`D:\\jenkins\\workspace\\aceV100_win_daily_build\\wifi_driver\\src\\mac80211\\mac80211_windows\\mlme.c`, RVA 0xC09C0), '
  '`...\\src\\os\\windows\\cfg80211\\core.h` (RVA 0xC6? — см. строку RVA 0xBFC60) — т.е. исходники попали в билд как есть.')
W('')
W('### 3.3 Проверка соответствия «обёртка → id → имя команды» (автоматическая, `evidence/rwnx_msglen.py`)')
W('')
W('Для каждой обёртки найден вызов аллокатора 0x1E1A8 и непосредственное значение, записываемое в `ecx` перед ним '
  '(это id сообщения); id расшифрован через MM-таблицу `.rdata 0xD4870` (index = id). Результат (`evidence/rwnx_msglen.log`):')
W('')
W('| обёртка (имя из WPP-строки) | func RVA | id (ecx) | имя из MM-таблицы |')
W('|---|---|---|---|')
ml = open(os.path.join(EV, 'rwnx_msglen.log'), encoding='utf-8').read().splitlines()
ok = 0
bad = []
for line in ml:
    if ' | ' not in line or line.startswith('wrapper_name'):
        continue
    p = [t.strip() for t in line.split('|')]
    nm, fr, _, idimm, tbl = p[0], p[1], p[2], p[3], p[4]
    if tbl == 'None':
        bad.append('%s id=%s' % (nm, idimm))
        continue
    ok += 1
    W('| `%s` | %s | %s | `%s` |' % (nm, fr, idimm, tbl))
W('')
W('Итого подтверждено %d обёрток (имя обёртки и имя команды совпадают по смыслу; id = индекс в MM-таблице). '
  'Не сопоставлены автоматически (id не в MM-таблице или не найден перед вызовом): %s. '
  'Разбор вручную: `rwnx_send_reset` — `xor ecx,ecx` (id 0, `MM_RESET_REQ`); `rwnx_send_scan_req` id 0x800 → task 2, '
  'индекс 0 → `SCAN_START_REQ`; `rwnx_send_scan_cancel_req` id 0x803 → task 2, индекс 3; '
  '`rwnx_send_dbg_set_mod_filter_req` id 0x404 → task 1, индекс 4 → `DBG_SET_MOD_FILTER_REQ`; '
  '`rwnx_send_dbg_set_sev_filter_req` id 0x406 → `DBG_SET_SEV_FILTER_REQ`; `rwnx_send_sta_add` — id 0xa '
  '(`MM_STA_ADD_REQ`, см. таблицу: индекс 0xa); `rwnx_send_set_mu_edca` id 0x61, `sta_rc_update` 0x69, '
  '`set_bss_color` 0x67, `scan_state_req` 0x7f — MM-индексы за пределами первых 90 слотов (имена в .rdata есть, '
  'но правее разобранного окна таблицы).' % (ok, '; '.join(bad) if bad else '—'))
W('')

# ---------- 4 conclusion
W('## 4. Вывод: как формируется интерфейс host ↔ firmware')
W('')
W('### 4.1 Факты (подтверждено смещениями/дизассемблером)')
W('')
W('1. **Сообщение прошивке** = `lmac_msg`-формат RivieraWaves: `id`, `dest_id`, `src_id`, `param_len`, `param[]`. '
  'В этом билде аллокатор 0x1E1A8 (`rwnx_msg_zalloc`-аналог) пишет заголовок: `movl $0x40000,(%rbx)` (0x1E212), '
  '`movw %si,0x14(%rbx)` — id, `movw %r15w,0x16(%rbx)` — dest, `movw %r14w,0x18(%rbx)` — src, `movw %bp,0x1a(%rbx)` — param_len, '
  'param — с 0x1C; в тестовом вызове `rwnx_send_key_add`: `ecx=id=0x24`, `rdx=dest=0` (TASK_MM), `r8d=src=0x64=100` (DRV_TASK_ID), '
  '`r9d=param_len=0x27` (RVA 0x574E–0x575B).')
W('2. **Отправка**: `rwnx_send_msg` (0x59F4–0x5B28): берёт `msg->id` из `-0x8(%rdx)` (0x5A12), проверяет id по списку '
  '(маска 0x41..0x79 + id 0x1810/0x180C/0x1007/0x2808/0x280C/0x1C07/0x41B/0x41D/0x84/0x69 → признак в `bl`, 0x5A16–0x5A93), '
  'инкрементирует счётчик 0x1400FE648 (0x5AA3), складывает структуру запроса в стек (offset 0x20: флаг, offset 0x28: msg, '
  'offset 0x30: `0x3c` = id? слово 0x003c при r9b=1) и вызывает 0x1ED88 (0x5B0E), которая, в свою очередь, вызывает 0x1E594 '
  '(0x1EE3F) — низкоуровневая отправка/очередь IPC (в строке WPP есть `rwnx_send_msg` RVA 0xA9280 и '
  '`rwnx_recv_ack/cfm/ind` — RVA 0xB4160/0xB41C0/0xB4220).')
W('3. **Приём**: `rwnx_rx_cmd_msg` (0x1E270–0x1E591, строка RVA 0xB4150; assert-путь указывает файл '
  '`...\\src\\core\\msg\\ztop_msg.c`, RVA 0xB3A60) разбирает ответы: `rwnx_recv_ack` (`msg ack len[%u] err!`), '
  '`rwnx_recv_cfm` (0x1E3EC-ветка, вызов `0x4B50` по имени `rwnx_recv_cfm id[%u]`), `rwnx_recv_ind` (0x1E4C4-ветка, '
  'вызов `0x4B50`), `cfm msg handler error`, `ind msg handler error`, `unexpected sideroad type %d!`. '
  'Печать имени сообщения — функция 0x4B50 (таблица 0xE4B70, §2.5).')
W('4. **Что host готовит и отправляет в прошивку** (по найденным обёрткам/ids): конфигурация MAC-контекста и ключей — '
  '`MM_KEY_ADD_REQ` (0x24), `MM_KEY_DEL_REQ` (0x26) — **единственный** путь для ключей: в `rwnx_send_key_add` (0x56A0–0x585D) '
  'выделяется 0x27 байт (0x5753 `leal 0x27(%rdx),%r9d`; там же 0x5750 `leal 0x24(%rdx),%ecx` — id, 0x5757 `leal 0x64(%rdx),%r8d` — src_id=0x64), '
  'структура обнуляется (`xorps/movups` по 0..0x1F, 0x5770–0x577F), '
  'заполняются байтовые поля (0x5786 `cmpb $-1,%bl` — проверка sta_idx != 0xFF → default/pairwise; 0x578B/0x5792 — '
  'копирование key_idx/поля; 0x57A0–0x57B9 — `memcpy` (call 0xA81C0) поля ключа; 0x57B2/0x57AE/0x57C7/0x57CB — '
  'cipher_suite, inst_nbr, pairwise/spp), затем `rwnx_send_msg(hw, msg, 1, 0x25, cfm)` (0x5820–0x583D, r9d=0x25, r8d=1). '
  'Поля структуры (по аналогии с Linux `struct mm_key_add_req`: key_idx, sta_idx, key{len,array}, cipher_suite, inst_nbr, '
  'spp, pairwise) — **гипотеза о раскладке**, подтверждённая только размером 0x27 и совпадением имени/сигнатуры; '
  'сама раскладка по смещениям не проверялась.')
W('5. Прочие команды, найденные по строкам/обёрткам: ADD_IF/REMOVE_IF (0x6/0x8), STA_ADD/STA_DEL (0xA/0xC), SET_FILTER (0xE), '
  'SET_DTIM/SET_BEACON_INT/SET_BASIC_RATES/SET_BSSID/SET_EDCA/SET_MODE/SET_VIF_STATE/SET_SLOTTIME/SET_IDLE/SET_POWER/'
  'SET_PS_MODE/SET_PS_OPTIONS, BA_ADD/BA_DEL, CHAN_CTXT_ADD/DEL/LINK/UNLINK/UPDATE/SCHED, TIM_UPDATE, REMAIN_ON_CHANNEL, '
  'SCAN_START/SCAN_CANCEL/SCAN_STATE, DBG_SET_MOD/SEV_FILTER, CFG_RSSI, STA_RC_UPDATE, SET_BSS_COLOR, SET_MU_EDCA, START, '
  'VERSION, RESET; TWT_SETUP/TEARDOWN/READ_TSF/CHANGE_TXQ; TDLS_CHAN_SWITCH/CANCEL/PEER_PS/PEER_TRAFFIC — имена в '
  'таблицах `.rdata`, id по ним видны в соответствующих обёртках (§3.3). Команд с именами `SM_*`, `ME_*`, `LMAC_*`, '
  '`*SAE*`, `*PMKID*`, `*AUTH*` — **не найдено**.')
W('')
W('### 4.2 SAE / auth: что в драйвере, что делегировано прошивке')
W('')
W('- **Факт**: обработчик `WDI_OID_SET_SAE_AUTH_PARAMS` — функция 0x90E80–0x9128E (строка RVA 0xCEA10; xref-ы '
  '0x90E9A, 0x90FB8, 0x910C7, 0x911B2, 0x91212). Внутри: разбор TLV, ветки `WDI_SAE_REQUEST_TYPE_CONFIRM_REQUEST` '
  '(RVA 0xCEA90, xref 0x910B8) и `WDI_SAE_REQUEST_TYPE_COMMIT_REQUEST` (RVA 0xCEA30, xref 0x91140), проверка '
  '`Unsupported GroupID: %d` (RVA 0xCEA60, xref 0x911D4), `Invalid SAERequestType: %d` (0xCEB30), '
  '`SAERequestType: %d, SAEStatus: %d` (0xCEB00), `Invalid SAERequestType: %d, SAEStatus: %d` (0xCEAC0); '
  'вызовы: 0x894CC (0x910D7, 0x91219) — hex-парсер строки в буфер (виден код с `divw` на 10 и цифрами, 0x894E8–0x8952E), '
  '0x897B8 (0x910E7, 0x91229) — выделение 16 байт (call 0x9B3F9 с r9d=0x10) и сохранение указателя; '
  '0xA81C0 (memcpy) в 0x9125A/0x9126F/0x91284. **Ни одного вызова `rwnx_send_*`/0x1E1A8/0x59F4 из 0x90E80 нет** '
  '(проверено `rwnx_funcs.py` и полным call-графом обёрток: у 38/45 обёрток вообще 0 прямых call-сайтов).')
W('- **Факт**: SAE-логика MLME — в портированном mac80211: функция 0x58BA4–0x58E82 содержит строку `[INFO]%s: SAE peer '
  'confirmed` (RVA 0xC12B0, xref 0x58E3A), `unexpected authentication state: alg %d (expected %d) transact %d (expected %d)` '
  '(RVA 0xC11F0, 0x58C89), `denied authentication (status %d)` (0xC1250, 0x58D16), `invalid auth alg %d` (0xC1290, 0x58DBA), '
  'путь файла `...\\mac80211\\mac80211_windows\\mlme.c` (RVA 0xC09C0), вызовы 0x7F85C, 0x54184, 0x54B24, 0x56050; '
  'функция 0x8520C–0x8552E — `cfg80211_sme_rx_auth` (строка RVA 0xC91B0), `SAE: Unexpected auth transaction number: %u` '
  '(RVA 0xC91F0, xref 0x854D9), `cfg80211_sme_rx_assoc_resp` (0xC9220); функция 0x75968–0x75E75 — `IHV_Infra_Set_Connect` '
  '(строка 0xC5C40), выводит `===> WLAN_CIPHER_SUITE_CCMP with SAE (WPA3-Personal)` (RVA 0xC5D40, xref 0x75BD7), '
  '`===> WLAN_CIPHER_SUITE_CCMP` (0xC5D20), `===> WLAN_CIPHER_SUITE_TKIP` (0xC5D80), '
  '`===> Unknown UnicastAlgorithm = %d` (0xC5DA0), `===> WLAN_CIPHER_SUITE_WEP40 or ...` (0xC5CE0), '
  '`cfg80211_connect fail. ret %d` (0xC5DD0); функция 0x7543C–0x754BE — `[%s]SAESemaphore released` (RVA 0xC5E20, xref 0x7549B); '
  'функция 0x9ABEC–0x9AD39 — `GenerateWdiIndicationSaeAuthParamsNeeded failed with status 0x%08X` (RVA 0xD2030, xref 0x9ACAA), '
  '`Invalid trans value: %d` (0xD2010), вызов 0x94224.')
W('- **Факт**: WDI TLV-справочник (`.rdata`, указатели в таблицах, xref-ы в 0xA5DB3…0xA6540): `WDI_TLV_SAE_REQUEST_TYPE` '
  '(0xDD6D8), `WDI_TLV_SAE_COMMIT_REQUEST` (0xDD6F8), `WDI_TLV_SAE_CONFIRM_REQUEST` (0xDD718), `WDI_TLV_SAE_FINITE_CYCLIC_GROUP` '
  '(0xDE588), `WDI_TLV_SAE_SCALAR` (0xDE5A8), `WDI_TLV_SAE_ELEMENT` (0xDE5C0), `WDI_TLV_SAE_ANTI_CLOGGING_TOKEN` (0xDE5D8), '
  '`WDI_TLV_SAE_SEND_CONFIRM` (0xDE5F8), `WDI_TLV_SAE_CONFIRM` (0xDE618), `WDI_TLV_SAE_STATUS` (0xDD6C0), '
  '`WDI_TLV_SAE_COMMIT_RESPONSE` (0xDD680), `WDI_TLV_SAE_CONFIRM_RESPONSE` (0xDD6A0), `WDI_TLV_SAE_INDICATION_TYPE` (0xDD660), '
  '`WDI_TLV_OWE_DH_IE` (0xDE728), `WDI_TLV_PMKID` (0xDE740), `OID_WDI_SET_SAE_AUTH_PARAMS` (0xFDBB8, .data) — '
  'т.е. **WDI-интерфейс для SAE/PMKID/OWE в драйвере объявлен и разбирается host-стороной**.')
W('- **Факт (не найдено)**: ни одной строки/обёртки/команды прошивки для SAE, PMKID, 802.1X, auth, OWE (кроме '
  '`MM_SET_*`/`MM_KEY_*`: `MM_KEY_ADD`, `MM_KEY_DEL`). В таблицах имён команд нет `SM_*`/`ME_*`/`*SAE*`/`*AUTH*`.')
W('- **Гипотеза (не проверена динамически)**: SAE commit/confirm и PMKID обрабатываются целиком в host-стороне '
  '(mac80211-порт: `mlme.c`/`cfg80211`-порт + WDI SAE OID), а прошивка получает только итоговый ключ (MM_KEY_ADD с '
  '`cipher_suite`) и команды управления MAC; т.е. SAE не «делегирован прошивке». Это согласуется с отсутствием '
  'SAE-команд в справочнике имён и с отсутствием вызовов msg_tx из обработчика 0x90E80, но требует проверки '
  'динамикой (ETW/WPP-трасса в Wave B) — статически нельзя исключить непрямой путь (например, через указатель в таблице '
  '0xD56C8 или через mac80211-ops callback).')
W('')
W('### 4.3 Отдельно: где хост формирует данные для ключей/IE')
W('')
W('- `WDI_TLV_CIPHER_KEY_GCMP_256_KEY`/`WDI_TLV_PMKID`/`WDI_TLV_OWE_DH_IE` — имена WDI TLV (разбор в host-стороне, '
  'см. §4.2). Ключ в прошивку уходит как `MM_KEY_ADD_REQ` (cipher_suite + key material + pairwise/inst_nbr); '
  'SAE-элементы (commit/confirm) в прошивку не уходят (не найдено).')
W('- IE для (re)assoc формируются в mac80211-порте (функции семейства `IHV_Infra_Set_Connect` 0x75968 и '
  '`rwnx_ops_bss_info_changed`/`rwnx_ops_config` — имена WPP в `.text`). Проверка «какие именно IE» — вне рамок S4.')
W('')

# ---------- 5. inventory
W('## 5. Скрипты, логи, фрагменты дизассемблера')
W('')
W('Всё в `out/wave-a/S4/evidence/`:')
W('')
W('| файл | что | команда запуска |')
W('|---|---|---|')
W('| `rwnx_strings.py` | извлечение ASCII/UTF-16LE строк + фильтр по ключам + RVA по секциям | `python rwnx_strings.py cabs/cab1/usbwifi_ndis650.sys out/wave-a/S4/evidence/rwnx_strings.txt out/wave-a/S4/evidence/rwnx_strings.json` |')
W('| `rwnx_strings.txt` / `.json` / `.log` | полный список 666 совпадений (offset, RVA, len, enc, секция, строка) и сводка | — |')
W('| `rwnx_xref.py` | capstone-проход по `.text`, rip-relative цели, `.pdata`-функции, слоты-указатели | `python rwnx_xref.py cabs/cab1/usbwifi_ndis650.sys out/wave-a/S4/evidence/rwnx_xref` |')
W('| `rwnx_xref.json` / `rwnx_xref.log` | 666 строк: xref-инструкции (RVA, тип, мнемоника, функция [begin–end)), слоты-указатели | — |')
W('| `rwnx_extra.py` / `rwnx_extra.json` / `.log` | SAE/auth/key-строки (229) + их xref + карта 45 обёрток `rwnx_send_*` → функция | `python rwnx_extra.py cabs/cab1/usbwifi_ndis650.sys out/wave-a/S4/evidence/rwnx_extra` |')
W('| `rwnx_funcs.py` / `rwnx_funcs_sae.log` | сводка по функциям: диапазон из `.pdata`, прямые вызовы, lea на строки | `python rwnx_funcs.py cabs/cab1/usbwifi_ndis650.sys 0x90e80,0x894cc,0x897b8,0x58ba4,0x8520c,0x75968,0x7543c,0x9abec out/.../rwnx_funcs_sae.log` |')
W('| `rwnx_callers.py` / `rwnx_callers.log` | прямые call-сайты 45 обёрток (оказалось: почти все адресуются через таблицу) | `python rwnx_callers.py cabs/cab1/usbwifi_ndis650.sys out/wave-a/S4/evidence/rwnx_callers.log` |')
W('| `rwnx_msglen.py` / `rwnx_msglen.log` | id, передаваемый каждой обёрткой в аллокатор 0x1E1A8, и его расшифровка по MM-таблице | `python rwnx_msglen.py cabs/cab1/usbwifi_ndis650.sys out/wave-a/S4/evidence/rwnx_msglen.log` |')
W('| `rwnx_gen_md.py` | генератор этого файла из JSON-ов | `python rwnx_gen_md.py cabs/cab1/usbwifi_ndis650.sys out/wave-a/S4/evidence out/wave-a/S4/rwnx_interface.md` |')
W('| `objdump_msg_tx_4d40_5c60.txt` | `llvm-objdump --arch-name=x86-64 -d --start-address=0x140004d40 --stop-address=0x140005c60` | — |')
W('| `objdump_func_key_add.txt` | `--start-address=0x1400056a0 --stop-address=0x140005860` (rwnx_send_key_add) | — |')
W('| `objdump_func_send_msg.txt` | `--start-address=0x1400059f4 --stop-address=0x140005b30` (rwnx_send_msg) | — |')
W('| `objdump_func_add_if.txt`, `objdump_func_reset.txt` | `add_if` 0x4EE0–0x4FF0, `reset` 0x5BD0–0x5C57 | — |')
W('| `objdump_func_90e80_sae_oid.txt` | `--start-address=0x140090e80 --stop-address=0x140091300` (WDI_OID_SET_SAE_AUTH_PARAMS) | — |')
W('| `objdump_name_lookup_4b50.txt` | `--start-address=0x140004ac4 --stop-address=0x140004b90` (0x4B50 — поиск имени по id) | — |')
W('')

# ---------- 6 limits
W('## 6. Ограничения / что не проверено')
W('')
W('- Разбор `rwnx_send_msg`: поле `0x3c` (слово в стеке на rsp+0x30) и точная сигнатура 0x1E1A8/0x1ED88/0x1E594 '
  'определены по аналогии с Linux rwnx и по коду; имена функций восстановлены по WPP-строкам, а не по символам '
  '(PDB-путь `...\\x64\\Release\\usbwifi_ndis650.pdb` есть в `.rdata` RVA 0xDF48C, но символов в PE нет).')
W('- Точная раскладка `struct mm_key_add_req` по смещениям не подтверждена; подтверждены только размер 0x27, набор '
  'записываемых полей и соответствие имён Linux-коду.')
W('- Вопрос «есть ли непрямой путь из SAE-обработчика 0x90E80 в прошивку» (через таблицу 0xD56C8, callback-и '
  'mac80211-операций) статически не закрыт полностью: прямых вызовов msg_tx нет, но 0x894CC/0x897B8 — локальные функции '
  '(hex-парсер/аллокатор), и их конечные эффекты (глобальные переменные, из которых потом могли бы читать другие потоки) '
  'не трассировались.')
W('- Соответствие «task-индекс → слот массива 0xE4B70» (MM в слоте 4) — наблюдение; задача не проверялась по '
  'lmac_msg.h этого форка (его в билде нет).')
W('- Номера id для MM-команд за пределами первых 90 слотов таблицы (SET_MU_EDCA 0x61, SET_BSS_COLOR 0x67, '
  'STA_RC_UPDATE 0x69, SCAN_STATE_REQ 0x7f) расшифрованы по вычисленному id, но имена в таблице не сверены по месту.')
W('')

open(OUT, 'w', encoding='utf-8').write('\n'.join(L) + '\n')
print('written', OUT, len(L), 'lines')
