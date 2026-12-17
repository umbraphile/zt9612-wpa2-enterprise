# Источники Exa-рисёрча (2026-12-17) — URL и зачем

Все URL получены через Exa (`web_search_exa`), даты доступа 2026-12-17, если не указано иное.

## Память и регистры
- https://hwhacking.pavelknespl.cz/fundamentals/memory-types/ — таблица видов памяти (SPI NOR/NAND, eMMC, EEPROM, DRAM), способы чтения.
- https://www.flashrom.org/user_docs/overview.html — шины flash (SPI/Parallel/LPC/FWH), правила маппинга.
- https://barrgroup.com/embedded-systems/books/programming-embedded-systems/memory-ram-rom-flash — SRAM/DRAM, DRAM-контроллер, DMA.
- https://gorgias.me/posts/firmware-extraction-series-firmware-media/ — какой носитель чем читать (chip-off/in-system/software).
- https://docs.rust-embedded.org/discovery-mb2/07-registers/rtrm.html — регистры: base + offset, чтение reference manual.
- https://slavamoskvin.com/bare-metal-reversing-physical-memory/ — MMIO в bare-metal прошивке, адреса вне образа.
- https://reverseengineering.stackexchange.com/questions/2181/how-can-i-figure-out-the-device-memory-map-for-an-embedded-system — источники карты памяти (Skochinsky), семейства IP-блоков.
- https://erfi.dev/reference/agent-assisted-reverse-engineering/ — Ghidra headless + агент: MMIO/volatile, SVD, ROM/literal-pool (даёт числа по nRF52840).

## Прошивка матплат, UEFI
- https://florian-probst.de/uefi-firmware-image-forensic-analysis.html — `chipsec_util spi dump`, UEFITool.
- https://www.sentinelone.com/labs/moving-from-common-sense-knowledge-about-uefi-to-actually-dumping-uefi-firmware/ — SPI-контроллер (PCI, SPIBAR), FADDR/FDATA/HSFC, UEFITool NE, UEFIExtract, UEFI_REtool.
- https://doc.coreboot.org/util/ifdtool/binary_extraction.html — `ifdtool -d/-x`, регионы IFD.
- https://hwhacking.pavelknespl.cz/platform/uefi-bios/ — где SPI-флеш, `flashrom -p internal`, CH341A, chipsec, SMM/Secure Boot.

## Fastboot / Android boot chain / GKI
- https://source.android.com/docs/core/architecture/partitions/vendor-boot-partitions — boot header v3/v4, vendor_boot, GKI.
- https://source.android.com/docs/core/architecture/kernel/loadable-kernel-modules — GKI-модули, подпись, разделы, пути.
- https://source.android.com/docs/core/architecture/bootloader — порядок загрузки, проверка boot/vendor_boot/init_boot.
- https://android.googlesource.com/platform/external/avb/+/refs/heads/main/README.md — AVB 2.0, VBMeta, chained partitions.

## Передача данных host↔чипсет
- https://billauer.se/blog/2011/06/pcie-tlp-dump-sniffer-example-dma/ — сырой PCIe TLP-дамп (регистры AMD, DMA, completion).
- https://blog.benjojo.co.uk/post/userspace-usb-drivers — usbmon+Wireshark, извлечение firmware из USB-потока, FPGA-платформа.
- https://github.com/xmm7360/reversing — PCIe DMA ring buffers (1 cmd + 16 TD, QPs), статусы модема, RPC, network mux — образцовое описание протокола.
- https://datanoisetv.github.io/practical-reverse-engineering/part7/34-usb — USB-приммер, USBPcap, реверс вендорского протокола, DFU.

## Windows x64, драйверы, патчи
- https://learn.microsoft.com/en-us/cpp/build/exception-handling-x64?view=msvc-170 — `.pdata`/`.xdata`, RUNTIME_FUNCTION, UNWIND_INFO.
- https://auscitte.github.io/posts/Exception-Directory-pefile — разбор exception directory в pefile.
- https://dkom.dev/posts/walking-a-drivers-ioctl-dispatch/ — DriverEntry, MajorFunction (+0xE0), CTL_CODE, METHOD_NEITHER, IRP.
- https://www.ioactive.com/wp-content/uploads/2018/09/Reverse_Engineering_and_Bug_Hunting_On_KMDF_Drivers.pdf — KMDF, EvtIo*, соответствие WDM↔KMDF, NDIS-минпорты.
- https://initialrise.github.io/REWiki/05-tools/tool-catalog/ — каталог RE-инструментов AI-эпохи (Ghidra, Binary Ninja, angr/Unicorn/Qiling, binwalk), верификационный цикл через эмулятор.
- https://angr.io/ — angr + MCP (декомпиляция, CFG, xref, строки).
- https://raw.githubusercontent.com/rohitg00/ai-engineering-from-scratch/main/phases/13-tools-and-protocols/44-binary-diffing-and-symbolic-execution/docs/en.md — бинарный диффинг (BinDiff-алгоритмы, WARP), символ. исполнение (angr/Z3, конколическое).

## ARM / Apple Silicon
- https://documentation-service.arm.com/static/636e33404e6cf12278ad8ced — Arm «Learn the architecture — TrustZone for AArch64» (EL/security states, SMC).
- https://embeddedsecurity.io/sec-arm-abi — AAPCS: R0–R3 аргументы, R4–R8/10/11 callee-saved, правила стека.
- https://umanovskis.se/files/arm-baremetal-ebook.pdf — bare-metal ARM: memory map, PL011 регистры, CS.
- https://www.usenix.org/system/files/sec23fall-prepub-425-yin-tingting.pdf — KextFuzz: PAC в arm64e, kext, интерфейсы через обёртки.
- https://asahilinux.org/docs/fw/boot/ — Apple Silicon boot flow (LLB/iBoot/SEP/LocalPolicy 4CC, fuOS).
- https://asahilinux.org/docs/fw/adt/ — Apple Device Tree: получение через m1n1, ioreg, im4p/img4tool.
- https://leo3418.github.io/asahi-wiki-build/introduction-to-apple-silicon/ — загрузка XNU, ADT, рамки.

## ESP / STM32 / AVR
- https://docs.espressif.com/projects/esptool/en/latest/esp32/advanced-topics/firmware-image-format.html — формат образа ESP (0xE9, extended header, segments, XOR 0xEF, hash).
- https://docs.espressif.com/projects/esp-idf/en/stable/esp32/api-reference/system/app_image_format.html — `esp_app_desc_t`, `esptool image-info`.
- https://datanoisetv.github.io/practical-reverse-engineering/part3/14-xtensa-esp32 — суммы ESP32: сегменты IRAM/DRAM/flash, ROM-символы из .ld, следы ESP-IDF.
- https://openocd.org/doc-release/doxygen/stm32f1x_8c_source.html — option bytes/OB/RDP в OpenOCD.
- https://files.bithole.dev/books/Goodspeed_Microcontroller-Exploits.pdf — Goodspeed «Microcontroller Exploits»: уровни RDP, bootloader'ы в ROM, SWD-утечка в STM32F0.
- https://avrdudes.github.io/avrdude/8.3/avrdude.pdf — AVRDUDE: flash/eeprom/fuses/lock bits, чтение/запись.

## Тензорные ядра/NPU
- https://gherkinlabs.com/v5e-tensorcore-instructions — TPU v5e TensorCore ISA, восстановленная прогонами и симулятором; DMA в VMEM/SMEM/IMEM.
- https://safari.ethz.ch/digitaltechnik/spring2021/lib/exe/fetch.php?media=08695642.pdf — DLA-моделирование GPU: PTX wmma, SASS HMMA.
- https://datavorous.com/writing/qairt/ — реверс компилятора Qualcomm NPU (Ghidra, .so, немангельенные имена).

## ПЛК и FPGA
- https://nullcon.net/wp-content/uploads/2026/04/Hacking-Mitsubishi-PLC-Without-Access-To-Firmware.pdf — доклад Dorfman: прошивка зашифрована/подписана, работа по трафику GX Works, таблица команд MC.
- https://sands.edpsciences.org/articles/sands/full_html/2025/01/sands20250012/sands20250012.html — обзор реверса промышленных протоколов (Reditus, CLADF, firmware/log анализ).
- https://github.com/jkobierczynski/conduitscope — поддержка S7comm/Plus, EtherNet-IP, MELSEC MC (поля протоколов проверены на захватах).
- https://ftp.owen.ru/CoDeSys3/11_Documentation/03_3.5.11.5/CDSv3.5_ProtocolOWEN_v2.1.pdf — протокол ОВЕН (RS-485, master-slave, параметры/каналы, 24-bit float), библиотека OwenNet.
- https://ftp.owen.ru/CoDeSys3/11_Documentation/03_3.5.11.5/CDSv3.5_Faq_v.3.6.pdf — CoDeSys, обновление прошивки (web-конфигуратор, USB/SD), поддерживаемые протоколы.
- https://prjxray-docs.readthedocs.io/en/latest/ и https://github.com/F4PGA/prjxray — Project X-Ray: fuzzers/база битов Xilinx 7-Series.
- https://ris.utwente.nl/ws/files/249654527/DeVos2020complete.pdf — Gowin bitstream: fuzz фреймов + chipDB, unpacker/packer, сравнение с vendor netlist.

## В кейсе дополнительно
- Microsoft WDI docs (learn.microsoft.com; цитаты и URL в `out/wave-a/S2/evidence/docs_citations.md` и `S4/web_research.md` рабочего каталога кейса).
- Linux rwnx/mac80211 исходники — в `out/wave-a/S4/rwnx_interface.md`, `web_research.md`.
