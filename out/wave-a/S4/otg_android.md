# ZT9612 (USB 350B:9612) на Android по OTG — что нужно для работы

- Дата подготовки: 2026-12-17 (все URL — дата доступа 2026-12-17, если не указано иное).
- Метод: только открытые текстовые источники (`web_search`, `web_extract`, `curl` для `usb.ids`, GitHub API, git.kernel.org) и статический анализ. Никаких проверок на реальном Android-устройстве не выполнялось.
- Область: адаптер ZT9612U / ZTOP ACEV100, VID:PID `350b:9612` (сетевой режим), `350b:f179` (режим CD-ROM с драйвером).

## 0. Краткие выводы (TL;DR)

1. **Kernel-драйвер обязателен, и в mainline Linux его нет.** В `drivers/net/wireless` mainline нет ни ZTOP/ACEV100, ни CEVA/RivieraWaves `rwnx`, ни `aic8800`; в `usb.ids` (linux-usb.org, версия 2026.11.25) VID `350b` отсутствует. Android userspace (`wpa_supplicant`/`hostapd` + Wi-Fi HAL) работает поверх `nl80211`, то есть драйвер должен быть `cfg80211`-драйвером (fullmac) или `mac80211`-драйвером. Windows-драйвер `usbwifi_ndis650.sys` — NDIS/WDI miniport, на Android неприменим.
2. **Официально Android-драйвер у ZTOP есть, но только «по заказу».** Страница продукта ZTOP (Wi-Fi 6 STA 2x2, семейство ZT9612S/U/E): «可定制Windows/ Linux/Android/RTOS驱动» — «драйверы под Windows/Linux/Android/RTOS — кастомизируемые». Вендорский пакет `ZTOP_ACEV100_Android16_wifi_bt_<...>_V312D` реально существует (упоминается в отчётах интеграторов OpenHarmony и в README стороннего драйвера), но публичной ссылки на скачивание не найдено.
3. **Есть публичный независимый Linux-драйвер** `Spkicn/zt9612-linux` (mac80211, Linux 6.12+, проверен на x86_64 Ubuntu, не Android-порт). Это единственная публичная кодовая база под конкретно `350b:9612`.
4. **На стоковом Android (GKI, Android 12+) сторонний модуль просто так не загрузить**: нужен root (Magisk/KernelSU) либо custom kernel/ROM, либо OEM-сборка с модулём в `vendor`/`vendor_boot`; модуль должен собираться против того же ACK/KMI (CRC `module_layout`), использовать только экспортируемые KMI-символы, лежать в верифицированном разделе; `MODULE_SIG_FORCE=y` — жёсткий стоп для неподписанных модулей. Подпись vendor-модулей в GKI, по документации AOSP, не поддерживается — GKI-модули подписываются Google, а vendor-модули грузятся неподписанными за счёт dm-verity-раздела.
5. **Оценка**: это отдельный проект (недели — месяцы), а не побочный артефакт задачи по Windows-драйверу. Наиболее реалистичный маршрут — получить у ZTOP вендорский Android-пакет под конкретное ядро телефона; маршрут «взять `zt9612-linux`» требует портирования mac80211-API + решения конфликта с GKI `cfg80211`/`mac80211`.

---

## 1. Нужен ли kernel-драйвер и что об этом говорит mainline

### 1.1. Userspace Android не заменяет драйвер

- Wi-Fi в Android — это три HAL-поверхности: Vendor HAL, Supplicant HAL (для `wpa_supplicant`), Hostapd HAL (для `hostapd`); исходники `wpa_supplicant` лежат в `external/wpa_supplicant_8`.
  - https://source.android.com/docs/core/connect/wifi-hal (AOSP, «Wi-Fi HAL», last updated 2026-12-16 UTC).
- `wpa_supplicant` в AOSP ходит в ядро через `nl80211` (файл `src/drivers/driver_nl80211.c` в `platform/external/wpa_supplicant_8`).
  - https://android.googlesource.com/platform/external/wpa_supplicant_8/+/master/src/drivers/driver_nl80211.c
- Следствие: нужен драйвер ядра, регистрирующий wiphy в `cfg80211` (fullmac, как `rwnx`/`aic8800`/`rtw88`/`rtl8xxxu`/`mt7601u`) или использующий `mac80211` (SoftMAC). WDI — это модель Windows (WDI miniport); на Android её нет. В нашем разборе Windows-драйвера (`usbwifi_ndis650.sys`, S3) подтверждено: это NDIS/WDI-драйвер, т.е. к Android неприменим.

### 1.2. Поиск в mainline: 350b:9612 / zt9612 / ztop / aceV100 / rwnx — не найдено

| Что проверено | Результат | URL |
|---|---|---|
| Листинг `drivers/net/wireless` в mainline (git.kernel.org, torvalds/linux) | вендорские каталоги: admtek, atmel, broadcom, intersil, marvell, mediatek, microchip, purelifi, ralink, realtek, rsi; **каталогов `ztop`, `rwnx`, `aic8800`, `ceva` в листинге не найдено** | https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/drivers/net/wireless |
| `usb.ids` (linux-usb.org, `# Version: 2026.11.25`, файл 730 648 байт, скачан 2026-12-17) | **строки `350b` нет вообще** (grep `^350b` — пусто); grep `9612`/`f179` даёт только `0bda:f179  RTL8188FTV ...` (Realtek) — то есть ни `350b:f179`, ни `350b:9612` в базе нет | http://www.linux-usb.org/usb.ids |
| Альтернативная USB-база (the-sz.com) | `USB\VID_350B = Shandong ZTop Microelectronics Co., Ltd.` (www.ztopmicro.com) — т.е. в других базах VID 350B распознан как ZTop; расхождение с linux-usb.org объясняется тем, что база the-sz.com не идентична `usb.ids` | https://the-sz.com/products/usbid/index.php?v=0x350B |
| Независимая проверка проекта `zt9612-linux` (CHANGELOG, запись r54 от 2026-10-08) | «`drivers/net/wireless/` … **нет** AIC / CEVA / rwnx / ZTOP»; «GitHub code search `0x350b` (--repo torvalds/linux) — только камеры `ov*.c`»; «`usb.ids` — `350b` не зарегистрирован». Это данные стороннего проекта, но они совпадают с моей проверкой `usb.ids` и листинга каталога. | https://github.com/Spkicn/zt9612-linux/blob/main/CHANGELOG.md |

**Вывод по п.1**: `350b:9612` в mainline не поддержан; чтобы адаптер заработал на Android, нужен **внешний** драйвер, написанный под это семейство (rwnx-производный, как вендорский `ztop_wifi_driver.ko`, либо независимый `zt9612-linux`), либо OEM-модуль от ZTOP.

### 1.3. Родословная драйвера: rwnx → AIC8800 → ZTOP

- Вендорский драйвер ZTOP использует rwnx-стек: в описании интеграции фигурируют `src/core/rwnx_main.c`, `NL80211_IFTYPE_AP` в `rwnx_limits`, `MAC80211_COMPILE=1` (внутрь `.ko` заворачивается полный mac80211), `ANDROID=1` в `build_linux.sh`, продукт `ztop_wifi_driver.ko` + `fw/zt9612_fw.bin`.
  - https://laval.csdn.net/6a1558dc10ee7a33f27545b6.html (GK6780 / OpenHarmony 6.1, «GK 平台 OpenHarmony 6.1 适配兆通微 9612U WiFi 模组案例总结», 2026-05-26)
  - https://laval.csdn.net/69e0342c54b52172bc6a35bc.html (пакет `ZTOP_ACEV100_Android16_wifi_bt_20260417171536_V312D.tar.gz`, `build_linux.sh mp_hi3781v735`, linux 5.10.210)
- `zt9612-linux` про свой драйвер: «参考了开源 AIC8800（rwnx 系）驱动的分层与消息框架思路» и «消息 ABI: CEVA RivieraWaves rwnx 血统, `struct lmac_msg {...}`».
  - https://github.com/Spkicn/zt9612-linux
- В `aic8800` исходники буквально называются `rwnx_*` (`aic8800_fdrv/rwnx_main.c`, `rwnx_msg_rx.c`).
  - https://github.com/OpenIPC/aic8800

---

## 2. GKI / Android: требования к модулю ядра

### 2.1. Что говорит AOSP

- **GKI с Android 12**: «Beginning with Android 12, devices shipping with kernel version 5.10 or higher must ship with the GKI kernel». GKI = единое ядро из ACK + loadable vendor-модули, стабильный KMI.
  - https://source.android.com/docs/core/architecture/kernel/generic-kernel-image (last updated 2026-12-16 UTC)
- **Требования к загружаемым модулям** (loadable-kernel-modules):
  - `CONFIG_MODULES=y`, `CONFIG_MODULE_UNLOAD=y`, `CONFIG_MODVERSIONS=y` обязательны в всех device-ядрах;
  - «Kernel modules must be loaded from a read-only partition»; «For devices required to have verified boot, kernel modules should be loaded from verified partitions»; модули не должны лежать в `/system`; GKI-модули — `/system/lib/modules` (symlink на `/system_dlkm/lib/modules`); вендорские — `/vendor/lib/modules` (или `/odm/lib/modules`); для recovery — в ramfs `/lib/modules`;
  - **подпись**: «Module-signing is not supported for GKI vendor modules»; GKI-модули подписываются ключом сборки GKI (`CONFIG_MODULE_SIG_ALL=y`); «Unsigned modules are allowed to load as long as they only use symbols appearing on the allowlist or provided by other unsigned modules».
  - https://source.android.com/docs/core/architecture/kernel/loadable-kernel-modules
- `CONFIG_MODVERSIONS` считает CRC по прототипам экспортируемых символов; при несовпадении — модуль не грузится; при изменении ABI модуль надо пересобрать (там же).
- **Vendor modules** (kernel/modules): «Vendor modules … can be delivered in the `vendor` or the `vendor_boot` image. Modules required early in the boot process must be in `vendor_boot`».
  - https://source.android.com/docs/core/architecture/kernel/modules
- **system_dlkm / SELinux** (gki-partitions): для загрузки GKI-модулей загрузящему процессу нужен sepolicy в vendor-домене, например:
  `allow dlkm_loader self:capability sys_module; ... allow dlkm_loader system_dlkm_file:system module_load;`
  - https://source.android.com/docs/core/architecture/partitions/gki-partitions
- **Verified boot / dm-verity**: модификация верифицируемых разделов ломает цепочку доверия; описание — https://source.android.com/docs/security/features/verifiedboot/verified-boot и https://source.android.com/docs/security/features/verifiedboot/dm-verity

### 2.2. Что это значит на практике (стоковый телефон)

- GKI-ядро экспортирует только утверждённый список символов (KMI); модуль может собраться, но не загрузиться с `Unknown symbol ...` — это описано в практике проекта, который грузит внешние USB-Wi-Fi модули на GKI:
  - «Most stock kernels ship `cfg80211` but **not** `mac80211` or the USB-Wi-Fi driver stack»;
  - нужно: **rooted Android с Magisk** (грузить модули и задавать путь прошивки), GKI (5.10/5.15/6.1/6.6), «Module signature enforcement **off** (`CONFIG_MODULE_SIG_FORCE` not set) — the default on virtually all shipping Android kernels, since there's no Secure Boot», исходники ACK;
  - «`MODULE_SIG_FORCE=y` is the genuinely hard stop: no unsigned module will ever load»;
  - модули собираются против **точного** коммита ACK устройства, чтобы совпал CRC `module_layout`; «modules are not persistent» (после перезагрузки грузить заново).
  - https://github.com/markatsos/android-gki-usb-wifi и https://github.com/markatsos/android-gki-usb-wifi/blob/HEAD/COMPATIBILITY.md
- Реальный кейс на Android 15 / GKI 5.15 (OnePlus 11): модули rtw88 собраны, но `rtw_usb` не грузится из-за несовпадения версии символа `ieee80211_alloc_hw_nm`; `mac80211 & cfg80211` пришлось добавлять в defconfig; прошивку (`rtw8821a_fw.bin`) надо доставлять отдельно (Magisk-модулем).
  - https://github.com/lwfinger/rtw88/issues/381
- **SELinux**: загрузка модуля выполняется процессом с разрешениями `sys_module`/`module_load` (см. пример AOSP выше); на стоковом пользовательском устройстве `init` не имеет политики грузить ваш `.ko` из `/data`.

**Вывод по п.2**: на стоковом (locked, non-root) Android 12+ сторонний USB-Wi-Fi-драйвер не поставить: он должен быть частью `vendor`/`vendor_boot`-образа конкретного устройства (это делает OEM) или загружаться на root-устройстве (Magisk/KernelSU) с модулем, собранным под KMI этого ядра и с обходом подписи (`CONFIG_MODULE_SIG_FORCE` не выставлен). Требования «подписать модуль» для vendor-модуля GKI нет (AOSP прямо пишет, что подпись vendor-модулей не поддерживается), но есть dm-verity-блокировка и KMI/CRC. Практический путь для пользователя — **root + Magisk + модуль под конкретное ядро** или **custom kernel/ROM**.

---

## 3. Готовые проекты-аналоги

### 3.1. rwnx (RivieraWaves/VeriSilicon)

- Публичного репозитория с оригинальным `rwnx` от VeriSilicon/RivieraWaves **не найдено** (поиск по github/gitee/веб не дал такого репозитория; не найдено).
- Но в публичном доступе есть **rwnx-производные** драйверы AIC8800 (полный исходный код, USB-вариант):
  - `OpenIPC/aic8800` — `aic8800_fdrv/rwnx_main.c`, `Makefile` с `KDIR`-примерами под Android-деревья (RK3566 Android 11.0, Allwinner Android Q, Amlogic Android 9.0) и `ccflags-y += -DANDROID_PLATFORM`: https://github.com/OpenIPC/aic8800
  - `radxa-pkg/aic8800` — https://github.com/radxa-pkg/aic8800
  - `ronnyf/AIC8800-Linux-Driver` — README: «FullMAC mode: `CONFIG_RWNX_FULLMAC=y`», «USB support: `CONFIG_USB_SUPPORT=y`», тестовый стенд «USB Interface: AIC8800D80 USB WiFi adapter», платформы Rockchip/Allwinner/Amlogic: https://github.com/ronnyf/AIC8800-Linux-Driver
  - `gitee.com/linux-robustness/aic8800` — «Linux AX900双频无线USB网卡| UX9(免驱版) 驱动»: https://gitee.com/linux-robustness/aic8800
  - OpenWrt-обёртки: https://github.com/nickbash11/aic8800-usb_openwrt, https://github.com/bedlaj/aic8800-dkms
- **Ответ на вопрос «поддерживает ли rwnx USB»**: у семейства rwnx/AIC8800 USB-транспорт есть (USB 2.0/3.0, fullmac); в исходниках AIC8800 `rwnx_*` — ядро драйвера, транспорт отдельным слоем. Для ZT9612 вендорский драйвер использует тот же rwnx-`lmac_msg`-ABI (см. п.1.3).
- Публичный независимый драйвер **именно под ZT9612** (не rwnx-код, а самостоятельная реализация): `Spkicn/zt9612-linux` — mac80211, `alias: usb:v350Bp9612d*`, Linux 6.12+ (компилируется на 6.12–6.17), проверен на Ubuntu 24.04 x86_64 (7.0.0-31-generic): двойной скан, WPA2-PSK, DHCP, интернет; есть форки `Ohhu/zt9612-heartbeat`, `buruhsd/linux-driver-ztop-zt9612-`.
  - https://github.com/Spkicn/zt9612-linux
  - https://github.com/Spkicn/zt9612-linux/blob/main/supported-device-IDs
- Важно из README `zt9612-linux`: «厂商没有公开发布 Linux 驱动，但存在内部版本，向厂商索取是更省力的路线»; сам драйвер — «独立实现», без вендорского кода; прошивка в репозиторий не входит.
- Важно из supported-device-IDs: драйвер матчит только `350b:9612`; для `350b:f179` (CD-ROM) нужен предварительный перевод в сетевой режим (см. 3.3). Прошивка загружается через `request_firmware(&fw, "zt9612_fw.bin")` и `request_firmware(&st, "zt9612_settings.bin")`, файлы кладутся в `/lib/firmware/` (на Android — аналог `/vendor/firmware`).

### 3.2. Аналоги «USB Wi-Fi на Android» — реальные проекты (подтверждают, что маршрут существует)

| Проект | Что это | URL |
|---|---|---|
| `markatsos/android-gki-usb-wifi` | Сборка внешних USB-Wi-Fi модулей под **rooted GKI** (Magisk/KernelSU), «onto the running stock kernel, no reflash»; драйверы mt76x2u, mt7601u, rt2800usb, ath9k_htc, rtl8xxxu, rtl88xxau_oot; GKI-ветки android12-5.10 … android16-6.12; ~50 USB ID; для CD-ROM-режима адаптеров нужен `usb_modeswitch`; честно пишет про KMI-символы и `MODULE_SIG_FORCE` | https://github.com/markatsos/android-gki-usb-wifi |
| `ShorterKing/RTW88-Android-Drivers` | rtw88, пропатченный под Android-ядра 4.x/5.x (SDIO/USB/PCI), сборка clang/LLVM, установка через `adb remount` в `/vendor/lib/modules` и `/vendor/firmware/rtw88` | https://github.com/ShorterKing/RTW88-Android-Drivers |
| `lwfinger/rtw88` issue #381 | Живой кейс Android 15/GKI 5.15: `rtw_usb` не грузится из-за `ieee80211_alloc_hw_nm`; `mac80211`/`cfg80211` в defconfig; прошивка — отдельно | https://github.com/lwfinger/rtw88/issues/381 |
| AIC8800 на Android (RK Android 11) | Вендорская интеграция AIC8800 в Android BSP (rwnx-семейство): «RK Android11 WiFi模组 AIC8800 驱动移植流程» | https://blog.csdn.net/Beihai_Van/article/details/145763043 (по выдаче поиска; при curl 2026-12-17 отдавал 521 — доступ нестабилен) |
| `TinkerBoard-Android/rockchip-android-external-wifi_driver` | Внешний wifi-драйвер (в т.ч. aic8800) для Android 14 rockchip | https://github.com/TinkerBoard-Android/rockchip-android-external-wifi_driver/tree/android14-rockchip |
| Kali NetHunter | Отдельные ядра с вкомпилированными rtl8812au/rtw88 и др. — «custom NetHunter kernel» как альтернатива внешним модулям; список ядер | https://nethunter.kali.org/kernels.html (страница в выдаче поиска; curl с этой машины не ответил) |
| `aircrack-ng/rtl8812au`, `morrownr/8812au-20210820` | OOT-драйверы RTL8812AU, используемые в NetHunter-ядрах | https://github.com/aircrack-ng/rtl8812au , https://github.com/morrownr/8812au-20210820 |
| `DragonAOSP/rtl8812au` | **не найдено** (такого репозитория поиск не выдал; не найдено) | — |

Ни один из этих проектов не содержит драйвера для `350b:9612`: адаптер ZT9612 в них не входит (в списках ID его нет).

### 3.3. usb_modeswitch для ZT9612

- Устройство появляется как **CD-ROM `350b:f179`** (USB mass storage, метка «Wi-Fi6 Adapter», внутри `auto_load.exe` и CAB с драйвером+прошивкой); сетевой режим — **`350b:9612`**, `bcdDevice 0x0200`, iProduct «802.11ax 2x2 WLAN Adapter», интерфейс class FF/FF/FF, 5 bulk-эндпоинтов по 512 байт.
  - https://github.com/Spkicn/zt9612-linux/blob/main/supported-device-IDs
  - https://github.com/Spkicn/zt9612-linux/blob/main/firmware/README.md
- На Windows режим переключает установщик: `auto_load.exe` / `IOCTL_STORAGE_EJECT_MEDIA`; на Linux — стандартный SCSI eject (`eject /dev/sr0`, `sg_start --eject /dev/sr0`, `usb_modeswitch -K -W -v 350b -p f179`), т.е. **не** вендорская приватная команда. После переключения ROM оставляет «秒级» (секундное) окно для загрузки прошивки — «插上就切、切完就加载».
  - там же (supported-device-IDs, supported-device-IDs/scripts/setup-mode-switch.sh)
- Проверка баз:
  - `usb.ids` (linux-usb.org, 2026.11.25): `350b` отсутствует → `350b:f179` и `350b:9612` не описаны;
  - `usb_modeswitch.d` (зеркало `digidietze/usb-modeswitch-data` на GitHub, 240 записей, default branch master, проверено 2026-12-17): записи `350b:f179` нет (raw-запрос → 404), `350b:9612` нет; в списке имён файлов `350b` не встречается;
  - официальный сайт данных usb_modeswitch (`draisberghof.de`) с этой машины не открылся — проверить upstream-архив не удалось.
- **Вывод**: специальная запись в `usb_modeswitch` для ZT9612 **не нужна** — достаточно generic `usb_modeswitch -K -W -v 350b -p f179` (или `eject`), поскольку вендорский Windows-механизм — обычный SCSI media eject. Это единственное место, где Android-путь «бесплатен»: mode switch можно сделать из root-shell до загрузки модуля.

---

## 4. Оценка трудоёмкости

### 4.1. Что уже есть (база)

| Вариант | Плюсы | Минусы/риски |
|---|---|---|
| **A. Вендорский Android-пакет ZTOP** (`ZTOP_ACEV100_Android16_wifi_bt_<...>_V312D.tar.gz`, `ztop_wifi_driver.ko`, `build_linux.sh`, `ANDROID=1`, полный mac80211 внутри `.ko`) | Единственный официальный драйвер с поддержкой AP/P2P; собран вендором под rwnx-стек; в пакете есть `fw/zt9612_fw.bin` | Публично не скачивается (запрос через FAE/NDA); собран под ядро вендора (пример — linux 5.10.210 / 5.10), не под ядро вашего телефона; полный mac80211 внутри `.ko` конфликтует с GKI-ядром, где `cfg80211` уже есть; требует интеграции в `vendor` (OEM) |
| **B. Публичный `Spkicn/zt9612-linux` (mac80211, Linux 6.12+)** | Открытый код, проверен на x86_64 Ubuntu; прошивка загружается `request_firmware`; известны точные SHA-256 прошивки | Нет Android-порта; рассчитан на ядро 6.12–6.17 и новые mac80211 ops (`config(..., radio_idx, ...)`), на Android-ядрах 5.10/5.15/6.1 потребуется адаптация; mac80211 как внешний модуль поверх GKI — отдельная проблема (см. #381, android-gki-usb-wifi); нет AP-режима, нет BT, throughput ~15 Мбит/с up |

Иных публичных драйверов под `350b:9612` не найдено (в mainline, в Android-проектах, на gitee — не найдено).

### 4.2. Что реально нужно сделать (по пунктам задания)

1. **Найти/адаптировать rwnx-драйвер под ZT9612.** Либо получить `ZTOP_ACEV100_Android*` у вендора (тогда — сборка `build_linux.sh` с `KSRC` телефона, кросс-компиляция aarch64, `ANDROID=1`), либо портировать `zt9612-linux` на Android-ядро (переписать вызовы mac80211 под версию ядра, решить, откуда берётся mac80211: из ядра или внешним модулем).
2. **USB product id.** В коде драйверов ID уже прописан: `USB_DEVICE(0x350B, 0x9612)`; отдельно «разрешать» его не нужно. Нужно лишь переключить устройство `350b:f179 → 350b:9612` (SCSI eject/usb_modeswitch) до загрузки модуля и успеть загрузить прошивку в секундное окно.
3. **Доставить прошивку.** `zt9612_fw.bin` (219 076 байт, SHA-256 `8562003c...e2d`) + `zt9612_settings.bin` (212 байт, SHA-256 `58c2d73a...fb46`; по issue #1 генерится как `b'\x01' + 211 нулевых байт`; в CD-версии аналог — `rwnx_settings.ini`). На Android кладётся в `/vendor/firmware` (SELinux-контекст, доступный загрузчику) — https://github.com/Spkicn/zt9612-linux/blob/main/firmware/README.md , https://github.com/Spkicn/zt9612-linux/issues/1
4. **Путь загрузки прошивки.** В `zt9612-linux` — `request_firmware()` (`MODULE_FIRMWARE`), файлы ждут в `/lib/firmware/` (в Android — из `/vendor/firmware` по стандартному поиску firmware); у вендорского драйвера — `/vendor/firmware/zt9612_fw.bin` (CSDN-отчёт: «固件：/vendor/firmware/zt9612_fw.bin»). Плюс `rwnx_settings.ini`/`zt9612_settings.bin` как config-блок (212 байт, пишется по адресу `0x210CE700`, XOR16 = 0x0001). Проверять на устройстве: успевает ли firmware-load в окно после mode switch; нужен ли heartbeat (форк `Ohhu/zt9612-heartbeat` — «2 s fixed-cadence firmware heartbeat that stops random watchdog resets»).
5. **Root / разблокировка загрузчика.** Без root модуль не загрузить (SELinux, `/vendor` только для чтения, dm-verity): либо `adb root`+`remount` на eng-сборке, либо Magisk/KernelSU-модуль (как в `android-gki-usb-wifi`), либо custom kernel/ROM с вкомпилированным драйвером (NetHunter-стиль), либо OEM-сборка. Разблокировка загрузчика (`fastboot flashing unlock`) стирает данные и на части устройств недоступна.
6. **Интеграция в Android Wi-Fi framework (дополнительно, часто забывают).** Штатный Wi-Fi HAL ожидает чип, описанный в `IWifiChip`/конфигурации concurrency (`WIFI_HAL_INTERFACE_COMBINATIONS`), и один `wlan0`; внешний USB-адаптер, поднятый как `wlan1`, системным Wi-Fi-меню не управляется. Реалистичный сценарий — управление из root-shell (`iw`, `wpa_supplicant` из chroot/NetHunter) либо правка HAL/overlay (нет публичных примеров для ZT9612 — не найдено). См. https://source.android.com/docs/core/connect/wifi-hal
7. **BT (если нужен).** ZT9612U — Wi-Fi+BT5.2 combo, BT по USB (даташит: «BT interface: usb»); для BT на Android понадобится отдельный HCI-драйвер вендора — в публичных источниках не найдено.

### 4.3. Оценка сроков и статус «отдельный проект»

- **Если вендор даёт готовый Android-пакет под ваше ядро**: 1–2 недели на сборку/интеграцию/отладку на конкретном телефоне (плюс время на переписку с вендором; сам пакет — под NDA/запрос).
- **Если собирать из публичного `zt9612-linux`**: недели–месяцы. Объём: порт mac80211-API на ядро телефона (драйвер уже требовал `LINUX_VERSION_CODE`-ветвление для 6.12–6.17), решение вопроса «mac80211 из GKI или внешним модулем» (GKI экспортирует ограниченный KMI; в #381 внешний rtw_usb не загрузился), сборка под KMI (CRC `module_layout`), доставка прошивки и heartbeat, отладка через dmesg/uart, вероятная доработка HAL/фреймворка для показа адаптера системе.
- **Вывод**: это **отдельный проект** (портирование/интеграция драйвера ядра под Android), а не побочный артефакт задачи по Windows-драйверу. Артефакт по Windows-драйверу (S3) к Android напрямую не переиспользуется: там NDIS/WDI-бинарь; общими являются только знания о USB-протоколе, firmware-download и rwnx-ABI.

### 4.4. Что на 100% статически установить нельзя

- Реальный **канал доставки прошивки** на конкретном Android-устройстве: какой путь firmware ищет вендорский/портируемый модуль (`/vendor/firmware`, `/system/etc/firmware`, `/data/vendor/...`), хватает ли прав/SELinux-контекста, успевает ли firmware-load в окно после mode switch, нужен ли heartbeat.
- **GKI-совместимость**: совпадёт ли CRC `module_layout` и хватит ли KMI-символов для mac80211/rwnx (зависит от ядра и его конфигурации; на разных устройствах по-разному).
- **Наличие/отсутствие модульной подписи**: выставлен ли `CONFIG_MODULE_SIG_FORCE` на конкретном ядре (обычно нет, но проверяется только на устройстве), политика SELinux загрузчика, состояние verified boot / dm-verity.
- **Доступность вендорского пакета** `ZTOP_ACEV100_Android*` и его условия (NDA, версия ядра, наличие AP/Android-специфичных патчей).
- Отсутствие публичных примеров интеграции ZT9612 в Android Wi-Fi HAL/framework (не найдено) — означает, что объём работ по framework-части оценить статически нельзя.

---

## 5. Официальный статус «Android support» у ZTOP / ZT9612

- **ztopmicro.com, страница «Wi-Fi 6 STA 2x2 芯片»** (семейство ZT9612; модели ZT9612S — SDIO 3.0, ZT9612U — USB 3.0/USB 2.0, ZT9612E — PCI-e 2.0): в разделе «特性» прямо указано: **«可定制Windows/ Linux/Android/RTOS驱动»** — «драйверы под Windows/Linux/Android/RTOS — по заказу (кастомизируемые)». Публичной ссылки на скачивание Android-драйвера на странице нет.
  - https://www.ztopmicro.com/wuxianshuchuanxinpian/177 (дата доступа 2026-12-17)
- **Даташит «ZT9612-USB Module»** (копия на device.report, PDF, VID/PID `350B/9612`, Wi-Fi Dual-band 2T2R + BT5.2, USB2.0/3.0): упоминаний Android/Linux/Windows и слова «driver» в тексте **не найдено** (поиск по извлечённому тексту).
  - https://device.report/m/e48ea9b5e844698d2e24dfa4b24ec00e89e1438b808207512d48a282dcdd07a5.pdf
- **Публичной страницы «Android driver download» для ZT9612 не найдено** (не найдено).
- **Фактические свидетельства существования вендорского Android-пакета** (со стороны интеграторов, не со стороны ZTOP):
  - `ZTOP_ACEV100_Android16_wifi_bt_20260417171536_V312D.tar.gz` — пакет с `wifi_driver/build/build_linux.sh`, `wifi_driver/fw/zt9612_fw.bin`, продуктом `ztop_wifi_driver.ko`; сборка под OpenHarmony 6.1 (GK6780V100), `ANDROID=1` — «使能 Android 兼容宏, создаёт p2p0, android_if_*.c» — https://laval.csdn.net/6a1558dc10ee7a33f27545b6.html и https://laval.csdn.net/69e0342c54b52172bc6a35bc.html
  - `zt9612-linux/firmware/README.md`: «厂商有 Linux/Android 驱动包 `ZTOP_ACEV100_Android_wifi_bt_*.tar.gz` (内含 `fw/zt9612_fw.bin`). 模组型号 ZT9612U V1.0, 平台 ACEV100» — https://github.com/Spkicn/zt9612-linux/blob/main/firmware/README.md
- Итог: **официальный статус — «Android-драйвер доступен по заказу у производителя»** (страница продукта ZTOP); готового публичного Android-драйвера/образа нет. Единственный публичный драйвер — сторонний `zt9612-linux` (Linux, не Android).

---

## 6. Реестр источников (все — дата доступа 2026-12-17)

| # | URL | Что взято |
|---|---|---|
| 1 | https://source.android.com/docs/core/connect/wifi-hal | Wi-Fi HAL: Vendor/Supplicant/Hostapd HAL, wpa_supplicant в `external/wpa_supplicant_8` |
| 2 | https://android.googlesource.com/platform/external/wpa_supplicant_8/+/master/src/drivers/driver_nl80211.c | wpa_supplicant ходит через nl80211 |
| 3 | https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/drivers/net/wireless | листинг mainline-каталога: нет ztop/rwnx/aic8800 |
| 4 | http://www.linux-usb.org/usb.ids | usb.ids Version 2026.11.25: нет `350b` |
| 5 | https://the-sz.com/products/usbid/index.php?v=0x350B | VID 350B = Shandong ZTop Microelectronics |
| 6 | https://github.com/Spkicn/zt9612-linux | независимый Linux-драйвер, mac80211, 6.12+, не Android; «参考了开源 AIC8800 (rwnx 系)» |
| 7 | https://github.com/Spkicn/zt9612-linux/blob/main/supported-device-IDs | ID `350b:f179`/`350b:9612`, mode switch команды, окно прошивки |
| 8 | https://github.com/Spkicn/zt9612-linux/blob/main/firmware/README.md | прошивка fw/settings, request_firmware, вендорский пакет ZTOP_ACEV100_Android_wifi_bt_*.tar.gz |
| 9 | https://github.com/Spkicn/zt9612-linux/blob/main/CHANGELOG.md | r54: mainline пуст, usb.ids без 350b; r52: вендорский пакет — Windows |
| 10 | https://github.com/Spkicn/zt9612-linux/issues/1 | settings.bin генерится; reconnect-баг; Kubuntu 26.04 |
| 11 | https://source.android.com/docs/core/architecture/kernel/generic-kernel-image | GKI с Android 12 (kernel 5.10+) |
| 12 | https://source.android.com/docs/core/architecture/kernel/loadable-kernel-modules | CONFIG_MODULES/MODVERSIONS; модули из verified-разделов; «Module-signing is not supported for GKI vendor modules»; unsigned + allowlist |
| 13 | https://source.android.com/docs/core/architecture/kernel/modules | vendor modules в vendor/vendor_boot |
| 14 | https://source.android.com/docs/core/architecture/partitions/gki-partitions | system_dlkm; SELinux `module_load`/`sys_module` |
| 15 | https://source.android.com/docs/security/features/verifiedboot/verified-boot | verified boot |
| 16 | https://source.android.com/docs/security/features/verifiedboot/dm-verity | dm-verity |
| 17 | https://github.com/markatsos/android-gki-usb-wifi | внешние USB-Wi-Fi модули на rooted GKI: Magisk, KMI, CRC, MODULE_SIG_FORCE, usb_modeswitch для CD-ROM |
| 18 | https://github.com/markatsos/android-gki-usb-wifi/blob/HEAD/COMPATIBILITY.md | детали CRC module_layout, «prebuilt modules» |
| 19 | https://github.com/ShorterKing/RTW88-Android-Drivers | rtw88-порт под Android 4.x/5.x |
| 20 | https://github.com/lwfinger/rtw88/issues/381 | Android 15/GKI 5.15: rtw_usb не грузится (symbol version), mac80211/cfg80211 в defconfig, fw отдельно |
| 21 | https://github.com/OpenIPC/aic8800 | aic8800 = rwnx-производный; KDIR-примеры Android-деревьев |
| 22 | https://github.com/ronnyf/AIC8800-Linux-Driver | CONFIG_RWNX_FULLMAC, CONFIG_USB_SUPPORT, USB AIC8800D80 |
| 23 | https://github.com/radxa-pkg/aic8800 | пакетирование rwnx-драйвера |
| 24 | https://gitee.com/linux-robustness/aic8800 | AIC8800 USB (AX900) Linux-драйвер |
| 25 | https://github.com/nickbash11/aic8800-usb_openwrt | AIC8800 USB для OpenWrt |
| 26 | https://github.com/bedlaj/aic8800-dkms | AIC8800 DKMS |
| 27 | https://github.com/TinkerBoard-Android/rockchip-android-external-wifi_driver/tree/android14-rockchip | внешний wifi-драйвер Android 14 (rockchip) |
| 28 | https://blog.csdn.net/Beihai_Van/article/details/145763043 | RK Android11 AIC8800 移植 (в выдаче; curl дал 521) |
| 29 | https://nethunter.kali.org/kernels.html | NetHunter-ядра с вкомпилированными USB-Wi-Fi драйверами (в выдаче; curl не ответил) |
| 30 | https://github.com/aircrack-ng/rtl8812au | rtl8812au OOT (NetHunter) |
| 31 | https://github.com/morrownr/8812au-20210820 | RTL8812AU, поддерживаемый форк |
| 32 | https://laval.csdn.net/69e0342c54b52172bc6a35bc.html | пакет `ZTOP_ACEV100_Android16_wifi_bt_..._V312D`, `build_linux.sh`, ko 36 МБ → 2 МБ, /vendor/firmware |
| 33 | https://laval.csdn.net/6a1558dc10ee7a33f27545b6.html | GK6780/OH 6.1: `ztop_wifi_driver.ko`, `rwnx_main.c`, `MAC80211_COMPILE=1`, `ANDROID=1`, `NL80211_IFTYPE_AP` |
| 34 | https://laval.csdn.net/6a156442662f9a54cb773eed.html | mp_hi3781v735/OH 6.1: интеграция ztop_wifi_driver.ko + zt9612_fw.bin в vendor |
| 35 | https://www.ztopmicro.com/wuxianshuchuanxinpian/177 | официально: «可定制Windows/ Linux/Android/RTOS驱动»; ZT9612S/U/E |
| 36 | https://device.report/m/e48ea9b5e844698d2e24dfa4b24ec00e89e1438b808207512d48a282dcdd07a5.pdf | даташит ZT9612-USB Module: VID/PID 350B/9612, BT по USB, про ОС — ничего |
| 37 | https://github.com/digidietze/usb-modeswitch-data | зеркало usb_modeswitch.d: 240 записей, `350b:*` нет |
| 38 | https://github.com/Ohhu/zt9612-heartbeat | форк zt9612-linux с heartbeat 2 с против watchdog-сбросов |
| 39 | https://github.com/buruhsd/linux-driver-ztop-zt9612- | ещё один форк zt9612-linux |
| 40 | https://developer.android.com/develop/connectivity/usb/host | USB host (OTG) на Android |

## 7. Ограничения этого артефакта

- Всё выше — статический анализ доступных текстов; на Android-устройстве ничего не запускалось.
- Утверждения о mainline подтверждены моим листингом git.kernel.org и grep по `usb.ids`; таблица из CHANGELOG `zt9612-linux` (r54) приведена как независимое подтверждение и помечена как данные стороннего проекта.
- Не проверялось: наличие вендорского Android-пакета в природе (только упоминания в отчётах), его лицензия/NDA, реальная совместимость с ядром конкретного телефона, наличие подписей/`MODULE_SIG_FORCE` на конкретном устройстве, работоспособность `zt9612-linux` на Android-ядрах 5.10/5.15/6.1.
