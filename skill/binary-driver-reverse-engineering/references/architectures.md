# Архитектуры и платформы: что помнить при реверсе

## 8086 / x86 / x64

- 8086 (1978): 16-битные регистры общего назначения AX/BX/CX/DX, сегментные CS/DS/SS/ES, `IP`, флаги; сегментированная адресация (20-битный адрес), real mode. Прямая отладка в DOSBox/эмуляторах (у нас есть скилл `win16-app-on-win64-otvdm` для 16-битных Windows-приложений).
- x86: регистры EAX…, указатель стека ESP, `cdecl` (аргументы на стек, чистка у caller), `stdcall` (чистка у callee, `ret n`), `fastcall` (первые в ECX/EDX); системные вещи через прерывания `int 0x21` (DOS), `int 0x13`, BIOS. Сегментные модели памяти (tiny/small/large) — разбирать по модели компилятора.
- x64: 64-битные регистры `RAX…R15`, RCX/RDX/R8/R9 — первые 4 аргумента (Microsoft), 32-байтовая shadow space у вызывающего; volatile/nonvolatile наборы; `.pdata/.xdata` (см. `re-method-windows-driver.md`), исключения через `UNWIND_INFO`; исполнение в ядре (ring 0) — `ntoskrnl`, `NDIS`, `WDM/KMDF`; драйверы Windows подписаны; `DriverEntry` и IRP/IOCTL — точки входа для анализа. Флаги: есть ли CFG (`GUARD_CF`), NX, ASLR (`DYNAMIC_BASE`).
- Ключевые практические источники: Microsoft Learn «x64 exception handling»; dkom.dev «Walking a Driver's IOCTL Dispatch»; IOActive «Reverse Engineering & Bug Hunting on KMDF Drivers».

## ARM32 / ARM64

- AArch64: EL0 (app), EL1 (OS), EL2 (hypervisor), EL3 (secure monitor/firmware); Security states Secure/Non-secure (TrustZone; переключение через EL3 и SCR_EL3.NS), Trusted OS и тяжёлая связка RME в Armv9. При загрузке стартует EL3 у monitor; Trusted OS (OP-TEE) исполняет SMC-сервисы; `HVC` — переключение к гипервизору. Реверсу важно: код в разных EL/security-состояниях может быть недоступен; MMIO — в device-memory (region attributes), volatile.
- AAPCS: аргументы в R0–R3 (первые 4), остальные на стеке; возврат R0 (R1 для 64-бит); callee-saved R4–R8, R10, R11 (и SP); caller-saved R0–R3, R9, R12 (`IP`), LR (`R14`), CPSR; функция возвращает `.void`; `r12` (intra-procedure call scratch register — `IP`), стек должен быть 8-байтным; ARMv7/Thumb — `AAPCS32`: R0–R3, R4–R11; у Thumb-кода — literal-pool-загрузки адресов (в Ghidra mark ROM). 64-битный аргумент — два R (R0+R1), а не разделять между рег и стеком.
- Инструменты: Ghidra (arm:LE:32/64), `arm-none-eabi-objdump`, OpenOCD+JTAG/SWD, QEMU/Unicorn для эмуляции.
- Источники: Arm «Learn the architecture — TrustZone for AArch64» (EL/Security state, вход в EL3, SCR_EL3.NS); embeddedsecurity.io «AAPCS Arm ABI» (правила вызовов).

## Apple Silicon (arm64e)

- ARM64e с PAC (pointer authentication): подпись указателя в старших битах, инструкции `PAC*`/`AUT*`; без валидной подписи — краш; при реверсе kext — `PAC`-инструкции по всему коду (KextFuzz sec23: 48 багов, 5 CVE; mitigations как источник interface-информации).
- Загрузка: iBoot (LLB в выпаяемой NOR → iBEC → iBoot2 → kernelcache); SEP-команды, LocalPolicy (im4m/vbmeta-подобный, 4CC ключи: `rpnh`, `nsih`, `coih`, `auxk`, `fuos`, …), кастомный kernelcache (fuOS) подписывается локальной политикой.
- Устройство-дерево: **ADT** (Apple Device Tree) — свой бинарный формат, не Linux FDT (по порядку байт несовместим); добывается через m1n1 (`python -m m1n1.adt --retrieve dt.bin`), ioreg (`ioreg -p IODeviceTree -l`), `im4p`-файлы (`DeviceTree.j274ap.im4p`, `img4tool -e`).
- Инструменты: m1n1 (bootloader-прокси, дампы, гипербзор для Linux), Asahi Linux docs (boot flow, ADT, устройства), dyld shared cache extraction (ipsw/dyld_shared_cache_util), img4tool/img4lib (IMG4/IM4P), `kp`→KPsymbolication; kext-анализ в Ghidra (arm64e). Бинарь: fat/Mach-O, `LC_*`, kext в kernelcache, подписи `__TEXT`.
- Источники: asahilinux.org docs «Boot Flow», «ADT»; leo3418.github.io asahi wiki «Introduction to Apple Silicon»; USENIX Sec23 KextFuzz.

## ESP8266 / ESP32 (Xtensa, RISC-V)

- Образ ESP: 8-байтный заголовок (магия `0xE9`, число сегментов, SPI-режим/размер/частота, entry point) + 16-байт расширенный (chip ID, min/max rev, hash appended) + сегменты `{load_addr, len, data}` + паддинг + контрольная сумма XOR всех байт `0xEF` + опционально SHA256 (и подпись Secure Boot). `esptool image-info app.bin`, `esptool.py read_flash`, `esptool elf2image`. App-описание в DROM (`esp_app_desc_t`: project_name, version, idf_ver, время/дата, sha256).
- Загрузчик в ROM: 0x40000000–0x4005FFFF (ESP32); ROM-символы лежат в `esp-idf/components/esp_rom/esp32/ld/*.ld` (`PROVIDE (esp_rom_printf = 0x40007d54);`) — сразу подставляй в Ghidra/r2.
- Ghidra: Xtensa:LE:32 (ESP32/8266 — Xtensa LX6/LX106), RISC-V (ESP32-C3/C6); r2: `-a xtensa -c esp32`. Признаки ESP-IDF: строки `E (%d) %s:`, `FreeRTOS`, `esp_event`, версия IDF в строке; два CPU — FreeRTOS-задачи; Wi-Fi/BT — большие зашитые блобы.
- Источники: Espressif esptool docs «Firmware Image Format», ESP-IDF «App Image Format», datanoisetv P3 «Xtensa and the ESP32».

## STM32 (ARM Cortex-M)

- Отладка: SWD (2 провода) или JTAG, OpenOCD, ST-Link; память flash с адреса 0x08000000, system memory bootloader (UART/USB DFU/CAN) — ROM-загрузчики вендора.
- Readout Protection: RDP level 0 (всё открыто), 1 (flash отключён при подключении отладчика, RAM/CPU доступны; понижение до 0 стирает flash), 2 (полная блокировка). RDP живёт в option bytes (`0x1FFFF800` для F1, в других — иначе; в OpenOCD `stm32f1x.c` — `STM32_OB_RDP`, `USER`, `WRP*`). «Обходные» пути — предмет публикаций (Goodspeed «Microcontroller Exploits»: STM32F0 SWD word leak, Oremaier & Tatschner 2017; глитчи/УФ), но для нас главное — понять, ЧТО защита не даёт делать: при RDP1 не получишь дамп, но можешь писать свой код/делать минимум.
- Уровни защиты (F2/F4/F7): 0/1/2, как выше; bootloader'ы в ROM — зачастую отдельные, с ошибками (книга Goodspeed).
- Инструменты: OpenOCD, st-link, STM32CubeProgrammer (DFU/UART), Ghidra arm:LE:32 Cortex M.
- Источники: OpenOCD source stm32f1x.c (option bytes), Goodspeed «Microcontroller Exploits» (главы про RDP/JTAG/bootloaders).

## AVR / ATmega / Arduino

- Прошивка в SPI-flash на кристалле, читается ISP (SPI-программатором/большим Arduino), `avrdude -c <prog> -p <part> -U flash:r:dump.hex:i`; также EEPROM/fuses/lock bits; fuse bits: clock-источник, reset-disable, boot size, ISP-enable, шифрование (x×), `avrdude -U hfuse/lfuse/efuse`.
- Если lock bits стоят — ISP не читает; перезапись возможна после chip-erase (тогда потеря). Arduino-платы: bootloader, скетч за ним; проще — ISPхедер.
- Реверс: Ghidra AVR8 (`avr16`), дизасмеблер `avr-objdump`; часто прошивка — Arduino core functions + скетч (sn `millis` и т.д.).
- Источники: AVRDUDE manual 8.3 (flash/eeprom/fuses/lock, read/write via ISP).

## Тензорные ядра, GPU, NPU

- NVIDIA: PTX (виртуальная ISA) → SASS (реальная; `cuobjdump -sass`, `nvdisasm`); Tensor Core: в PTX `wmma.*` (`wmma.load.a/b/c`, `wmma.mma`), в SASS — `HMMA` (4 операнда, пары регистров), ивались данные в регистровом файле (Volta FP16; Turing — int8/4bit, INT32-аккумулятор). Изучать по `cuobjdump` и по статьям о моделировании DLA-GPU (ETH Zürich).
- Google TPU: детальная реверс-публикация TPU v5e TensorCore (Gherkin Labs) — 1 TensorCore на чип + 16 ГБ HBM, доступ к HBM по DMA в VMEM/SMEM/IMEM, скалярная и векторная части (32 scalar registers, 14 predicate, четыре vector ALU слота, 4 MXU, 3 XLU, EUP), инструкции/латентности восстановлены прогонами, «ассемблер TPU» и драйвер-пробник; внутренние симуляторы — путь к ISA. Признак «недокументированный чип»: свой ISA и протокол host↔chip через PCIe.
- Qualcomm Hexagon/NPU: реверс компилятора QNPU SDK (Ghidra-декомпиляция .so, немангельенные имена, свип параметров; datavorous.com); NPU-микрокод лежит в «дыханиях» прошивки, искать по строкам, заголовкам и таблицам команд.
- Практика: начинать с документации вендорского компилятора/драйвера, дампить прошивки из драйверов (`.fw`, `.bin`, `*.elf`), искать загрузчик (blob в RAM), затем описать ISA «таблицей имён и операндов» и проверить прогоном микроядер. Статья по TensorCore — эталон того, как выглядит отчёт.
- Источники: ETH «Modeling DLA Enabled GPUs» (PTX wmma/HMMA), Gherkin Labs «TPU v5e TensorCore instructions», datavorous «Reverse engineering the Qualcomm NPU compiler».

## ПЛК (Siemens, Mitsubishi Electric, Allen-Bradley, ОВЕН) и FPGA

- **Siemens**: S7-300/400/1200/1500; протокол S7comm (TCP 102, TPKT/COTP; S7comm-Plus для 1200/1500 TIA); мониторинг/запись переменных, загрузка/выгрузка блоков; `snap7`/Wireshark-диссектор; TIA Portal/GX Works — для реверса логики снимать трафик на действиях (Monitor/Write, Download), строить таблицы команд (в нашем случае в докладе nullcon по Mitsubishi: 0131 model name, 0410 batch read, 0411 random read, 1001 remote run, 1002 stop, 100A remote reset, 1410 batch write, 1650/1651 password, 1867–186A file open/read/write/close).
- **Mitsubishi**: MELSEC MC-протокол (SLMP): TCP 5001/UDP 5000, 13 команд; GX Works3 (Ladder/ST/FBD/SFC); при недоступности прошивки (шифрованный флеш, JTAG заперт, «ID Code») работают по трафику: снять ПКСПЫ GX Works на каждом элементе меню, сопоставить команды и поля, синтезировать свои пакеты, сверить read/write monitor. Доклад: Anton Dorfman, nullcon «Hacking Mitsubishi PLC Without Access To Firmware».
- **Allen-Bradley / Rockwell**: EtherNet/IP + CIP (TCP 44818 explicit, UDP 2222 I/O implicit, объекты класса/инстанса/атрибута); атака/реверс через CIP-услуги, `cip`/cpppo/pycomm3; RSLogix/Studio 5000 — трафик при загрузке рутин.
- **ОВЕН (RU)**: контроллеры СПК/ПЛК2xx на CoDeSys v3.5; языки МЭК 61131-3 в CoDeSys; протоколы Modbus RTU/ASCII/TCP, ОВЕН (мастер, RS-485, OwenNet/OwenCommunication), OPC UA server, SNMP, MQTT, счётчики; прошивка `.bin`/`.swu` обновляется через web-конфигуратор или USB/SD (`reset_plc`); протокол ОВЕН — мастер-слейв, у slave число адресов = числу каналов, параметры оперативные/конфигурационные с именами (`PV`, `t.dn`), типы/формат (24-битный float); документы — `ftp.owen.ru/CoDeSys3/11_Documentation/` (CDSv3.5_ProtocolOWEN, VersionsHistory, FAQ).
- **Общий приём ПЛК-реверса**: считать трафик инженерного ПО (PCAP с порта по действию), построить таблицу опкодов/полей, сопоставить с действиями, восстановить логику (по battle-frame или через встроенный upload→декомпилятор вендора, Reditus/CLADF). Прошивки обновлений: скачать (часто бесплатно), но часто зашифрованы/подписаны (AES128/SHA256/ECDSA), закрыты от чтения — не тратить время на «дамп чипа», если JTAG заперт; источники — статья обзора «Reverse engineering of ICS protocols», доклад по Mitsubishi, репозитории `conduitscope` (S7comm/Plus, EtherNet-IP, MELSEC MC).
- **FPGA**: битфайлы — конфигурация LUT/DFF/маршрутов; **Project X-Ray** (Xilinx 7-Series: fuzzers, cross-correlation, база битов; `prjxray` GitHub, docs), **Project IceStorm** (Lattice iCE40), ECP5, **Gowin** (DeVos 2020 — fuzzing целых чипов + декодирование chipDB вендорских тулов: фреймы битстрима, CRC-16, «битбитмап» над tile grid;Reverse-GDDB — wire/fuse table). Метод: генерировать много разных netlist'ов с жёсткими constraint'ами, собирать битстримы и корреляцией узнать «бит→элемент», затем написать unpacker («битстрим→netlist») и packer и сверять с vendor PnR. Практика: сначала `yosys`/`nextpnr`/`ice40` для открытой платы; для реверса закрытой платы — искать битстрим флеша, расшифровку (иногда нет), и идентификацию серии по футпринту/uid.
- Источники: nullcon-доклад Dorfman (Mitsubishi), обзор в S&S 2025 (ICS protocol RE), `owen.ru` FTP docs, prjxray-docs, DeVos2020 (Gowin), conduitscope README.
