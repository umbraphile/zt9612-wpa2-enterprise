# Как читать x64 PE-драйвер (Windows)

## Инструменты без WDK

- Сегодня есть из коробки: `llvm-objdump.exe` (LLVM: `-d --x86-asm-syntax=intel --no-show-raw-insn --adjust-vma=0x140000000 --start-address=0x1400… --stop-address=0x1400…`), `llvm-readobj` (`--file-headers --sections --coff-imports --coff-debug-directory`), `rg -a` для строк. Python: `uv venv .venv` + `uv pip install capstone pefile`; на Windows утилиты `strings` может не быть — строки растрить регуляркой в ASCII и UTF-16LE.
- Нативные программы из git-bash получают пути `C:/…`, не `/tmp`. Для временных файлов — scratch-каталог Hermes.
- Файл-смещение: `file = RVA − section.VirtualAddress + section.PointerToRawData`. Вычислять из таблицы секций, не на глаз.

## PE-паспорт (что фиксировать)

Machine (0x8664 x64 / 0x14c x86), TimeDateStamp (число → ISO), ImageBase, SizeOfImage, EntryRVA, CheckSum, Subsystem (NATIVE), DllCharacteristics (DYNAMIC_BASE 0x40, NX 0x100, GUARD_CF 0x4000), секции (name/RVA/VSize/raw/off/chars), импорты, экспорты, отладочная директория (CodeView RSDS: GUID, возраст, путь PDB — источник путей исходников вендора), ресурсы/VS_VERSIONINFO (часто отсутствуют у драйверов — версию брать из INF), директория безопасности (наличие подписи).

- Ndis-минпорт: импорт `NDIS.SYS` (`NdisMRegister*`), `ntoskrnl`, `WDFLDR` → KMDF; строки `NDIS 6.50`/`NDIS 6.20` по функциям; `NdisMRegisterWdiMiniportDriver` → WDI-минпорт; наличие `NATIVE_OID_*`/`OID_DOT11_*` → классический Native 802.11.
- WDM: `DriverEntry` в x64 — rcx = `PDRIVER_OBJECT`; `MajorFunction[IRP_MJ_DEVICE_CONTROL = 0xE]` лежит по `+0xE0` (`0x70 + 0xE*8`); в дизасме ищи `mov [rcx+0E0h], rax`. IOCTL `CTL_CODE`: `type<<16 | access<<14 | function<<2 | method` (`wdm.h`). `METHOD_NEITHER=3` — сырой user-указатель. Источник: dkom.dev «Walking a Driver's IOCTL Dispatch», ioactive «Reverse Engineering & Bug Hunting on KMDF Drivers».
- KMDF: `DriverEntry` обёрнут; запросы идут через очереди (`EvtIoDeviceControl` и др.), а не MajorFunction. Диспетчеры — в секции `.data` (`WDF_DRIVER_CONFIG`, `WDF_IO_QUEUE_CONFIG`).

## Функции и переменные

- x64: `.pdata` = массив `RUNTIME_FUNCTION { ULONG Begin; ULONG End; ULONG UnwindInfo; }`, 12 байт, image-relative, отсортирован, `DWORD`-выровнен. Из него — таблица функций (в нашем случае ~тысячи). Листья без развёртки в .pdata могут отсутствовать. `UNWIND_INFO` — разворачивание стека/callee-saved (полезно для восстановления типов). Источник: Microsoft Learn «x64 exception handling».
- Строки → код: в x64 строковые литералы часто в `.data`/`.rdata`, ссылки — RIP-relative `lea reg,[rip+disp]`; адрес = next_insn_rva + disp. Перебор capstone по `.text` даёт xref. Не забывай: имена могут висеть в таблицах указателей (WDI/OID) и не иметь rip-ref — тогда ищи их слоты в таблицах.
- Таблицы команд/диспетчеров: ищи структуры с одинаковым stride (0x80/0xa8/0x18…), где указатели обработчиков попадают в `.text`; затем ищи код, индексирующий базу (масштабирование `imul`/`lea` и сравнение границы). Подтверждай вывод дизасма с VMA=ImageBase+RVA.
- TLV-сериализаторы (WDI): ищи дескриптор из записей `{type, size, offset, subdescriptor_ptr}`, где размеры совпадают с суммой; в дескрипторе видны id TLV (`0x13/0x14/0x15`, `0x22`, `0x0F`, …). Счётчики массивов бери из инструкций (`lea r8d,[r12+0x15]` = 22), а не из визуальной длины массива.
- Выравнивание и «пещеры»: до конца функции-джампа в `.text`/`.rdata` часто `0xCC` (int3) — безопасный code cave (`0xa8086..0xa80c0`, 58 байт, следующая функция `0xa80c0`). Проверять границы по `.pdata` и `set(bytes)=={0xCC}`.
- Проверка патча: применить на копии, дизасмить диапазон с `--adjust-vma`, убедиться, что новый `jcc/jmp` ведёт туда, куда считаешь (посчитать rel32 вручную: `target − (base+len)`), и что sha256 совпал с эталонным.

## Типовые ошибки

- Перепутать RVA и file offset (в наших кейсах: `.text` −0xC00, `.rdata` −0x1A00). Проверять байты по сигнатуре.
- Считать `mov rcx, 0x140000000`-подобные значения за строку; строки WDI лежат в `.rdata/.data`.
- Принимать строку за код (см. случай «строки WPA3 есть — логики нет»). Проверка: хендлер существует и вызывается; в нём есть разбор TLV и запись в структуру.
- `strings` без UTF-16LE — в WDI-драйверах часть TLV-имён может быть wide.
- На Windows `python3` — часто заглушка Store (код 49); использовать Hermes Python или собственный `.venv` (`uv venv` + `uv pip install --python …`).
