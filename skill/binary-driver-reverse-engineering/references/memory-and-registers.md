# Память, её виды и регистры (что знать реверсеру)

Источник: hwhacking.pavelknespl.cz «Memory Types», flashrom docs, Barr Group «Memory in Embedded Systems», rust-embedded «RTRM», slavamoskvin «Bare Metal Reversing: Physical Memory», RE StackExchange «device memory map».

## Виды памяти, как их читают

| Тип | Интерфейс | Типичный размер | Как читают |
|---|---|---|---|
| SPI NOR | SPI | 1–32 МБ | клипса+`flashrom`, CH341A; случайный доступ, XIP |
| SPI NAND | SPI | 128 МБ–2 ГБ | программатор с NAND; нужен ECC/OOB, bad blocks |
| Parallel NAND | x8/x16 | 128 МБ–ГБ | выпайка; TSOP-48; ONFI |
| eMMC | MMC | 4–128 ГБ | in-system/socketed reader |
| EEPROM | I2C (24Cxx)/Microwire (93Cxx) | байты–1 Мбит | I2C-снаффер/программатор; MAC, серийники, калибровка Wi-Fi, флаги блокировки |
| Внутренняя flash MCU | на кристалле | десятки КБ–МБ | JTAG/SWD, если не заблокировано |
| DRAM | параллельная шина | МБ–ГБ | вольтатильна; читать через JTAG-halt / cold boot |
| SRAM | на кристалле/внешняя | КБ–МБ | быстрая, без refresh |

- **NOR vs NAND**: у NOR — случайный доступ и XIP (bootloader тут), нет bad blocks, дамп = содержимое байт-в-байт. У NAND — страницы, ECC, OOB, таблица плохих блоков; сырой дамп надо пересобирать. `flashrom` знает шины SPI, Parallel, LPC, FWH (`flashrom.org/user_docs/overview.html`).
- **EEPROM** — держать первым в списке: маленькая, а секреты и калибровки там (MAC, серийник, ключи калибровки, флаги unlock).
- **DRAM** — рабочая среда: там расшифрованные ключи, конфигурация, код зашифрованной системы; читать halt-JTAG или cold-boot.
- Методы чтения: (1) chip-off, (2) in-system (JTAG/SWD, клипса), (3) software backup (root: `dd`, `nanddump`). Инструменты: J-Link, USBDM, Bus Pirate, `flashrom`, CH341A, FT2232H; для firmware-образов — `binwalk`, `unblob`.

## Регистры и MMIO

- **MMIO** — периферия в адресном пространстве: CPU читает/пишет по адресу как память. ВIDA/Ghidra это выглядит как обращения по «странным» адресам, которых нет в firmware (у нас: `#define` base + offset).
- **Регистры**: единица — слово (32/64 бита), у каждого поля маска/смещение; базовый адрес периметра (`base`) + offset; в даташите таблица «Registers» с offset, reset value, доступом. Пример: nRF52833 `P0` base `0x5000_0000` + `OUT` (`0x504`) → `0x50000504`.
- **Как найти карту без даташита**: (1) даташиты/«Software/programming manual» чипа семейства (в даташите pinout, в manual — регистры); (2) исходники OS/драйверов/заголовков; (3) тот же IP-блок у других чипов того же вендора; (4) стандартизованные блоки (PCI, OHCI/EHCI/XHCI USB, SD/eMMC); (5) внешняя шина/EBI: chip select, окна адресов; (6) чтение регистров живым JTAG и наблюдение за изменениями после действий в софте; (7) CMSIS-SVD-файл для Ghidra (имена/volatile-блоки; по отчёту erfi.dev на nRF52840-мыши число нераспознанных MMIO-записей упало до 0, распознанных выросло с 49 до 496).
- **Volatile/ROM**: для дизасмеблятора образ должен быть read-only/с volatile-блоками, иначе декомпилятор свернёт записи в константы; в Ghidra-скриптах задавать `volatile`-диапазоны MMIO, помечать literal-pool (Thumb) адреса как ROM (erfi.dev).
- **Практика**: подписывать регистры/периферию в проекте (SVD/скрипт), фиксировать карты памяти, отдавать в отчёт «адрес → периферия → строка даташита».
- **DMA**: контроллер копирует блоки между устройством и памятью; CPU получает прерывание по завершении; дескрипторы в памяти (ring), у периферии — счётчик/указатель. В реверсе ищи структуры `{addr, len, flags}` и кольца (см. xmm7360: 1 command ring + 16 descriptor rings, 8 queue pairs).
- **Кэш**: когерентность и выравнивание DMA (буферы выровнены по линии кэша); при анализе прошивки — сброс/invalidate инструкции после записи кода (latency effects) — невидимо статику, учитывай.
- Ссылки: rust-embedded «RTRM», slavamoskvin «Bare Metal Reversing: Physical Memory», RE StackExchange #2181 (Igor Skochinsky: сеть источников карты), Barr Group (DRAM controller, DMA), erfi.dev (MMIO/SVD в Ghidra headless).
