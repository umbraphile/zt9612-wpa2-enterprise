# S4 — лог запросов и проверок (OTG / Android для ZT9612)

- Сессия: 2026-12-17, 15:36–15:53 (RTZ), хост Windows 11, терминал git-bash.
- Инструменты: `web_search`, `web_extract` (Hermes), `curl` (git-bash) для сырых файлов и GitHub API.
- Скретч: `C:/Users/osakadrift/AppData/Local/hermes/cache/scratch` (там же `ms.json`; `usb.ids` скачан в `$TMPDIR` = `C:/Users/osakadrift/AppData/Local/Temp/usb.ids`).
- Никаких загрузок бинарей/исполняемых файлов; PDF даташита читался через web_extract (текст).

## 1. web_search (запрос → что дало)

| # | Запрос | Ключевой результат |
|---|---|---|
| 1 | `"zt9612" linux driver rwnx` | `Spkicn/zt9612-linux` (независимый mac80211-драйвер, 350b:9612, Linux 6.12+, Ubuntu 24.04); `supported-device-IDs` (350b:f179 CD / 350b:9612 net); `firmware/README.md` (fw 219076 B + settings 212 B; вендорский пакет `ZTOP_ACEV100_Android_wifi_bt_*.tar.gz`); `CHANGELOG.md` (r54: mainline пуст; r52: вендорский пакет — Windows); issue #1 (Kubuntu 26.04, settings.bin = 0x01+211 нулей); CSDN/Laval отчёты по OpenHarmony 6.1 с `ztop_wifi_driver.ko` и `ZTOP_ACEV100_Android16_wifi_bt_20260417171536_V312D` |
| 2 | `usb.ids "350b" Ztop Microelectronics` | linux-usb.org/usb.ids; the-sz.com: `USB\VID_350B = Shandong ZTop Microelectronics Co., Ltd.`; manuals.plus; treexy |
| 3 | `site:github.com rwnx usb driver AIC8800 aic8800 usb linux` | bedlaj/aic8800-dkms, radxa-pkg/aic8800 (issue #3: pcie/sdio/usb делят имя `aic8800_fdrv`), shenmintao/aic8800d80, ronnyf/AIC8800-Linux-Driver |
| 4 | `"linux-rwnx" OR "rwnx" github driver RivieraWaves` | только rwnx-производные AIC8800 (OpenIPC/aic8800 `rwnx_main.c`, ulli-kroll/aic8800, milkv-duo) — оригинального репо VeriSilicon/rwnx не найдено |
| 5 | `rtl8812au android kernel driver github OTG` | aircrack-ng/rtl8812au, NetHunter-ядра (Neternels, DJY-NetHunter-Kernel), yupitek.com про OTG |
| 6 | `source.android.com kernel modules GKI signing vendor modules` | AOSP: loadable-kernel-modules, modules, gki-partitions, stable-kmi, generic-kernel-image |
| 7 | `ztopmicro.com ZT9612 Android driver` | ztopmicro.com/wuxianshuchuanxinpian/177 (Wi-Fi 6 STA 2x2), ztopmicro.com/wx, CSDN/Laval |
| 8 | `"aic8800" android kernel driver github ko` | blog.csdn.net/Beihai_Van/article/details/145763043 (RK Android11 AIC8800), witheart.top, TinkerBoard-Android/rockchip-android-external-wifi_driver (android14-rockchip) |
| 9 | `DragonAOSP rtl8812au` | DragonAOSP/rtl8812au **не найдено**; выданы aircrack-ng/rtl8812au, morrownr/8812au-20210820, svpcom/rtl8812au, nethunter.kali.org/kernels.html |
| 10 | `aic8800 usb android "wifi" driver github kernel` | ronnyf, shenmintao, Rainy101112/aic8800-modern-kernel, bedlaj, jishuzhan.net rk3568-android11-wifi-aic8800 |
| 11 | `rtw88 usb android kernel support` | ShorterKing/RTW88-Android-Drivers, markatsos/android-gki-usb-wifi, lwfinger/rtw88 issue #381, Rian-yes/android-gki-drivers, LineageOS android_kernel_qcom_sm8750 (rtw88 USB commit), ulli-kroll/rtw88-usb |
| 12 | `GKI module signing "vendor" modules signature source.android.com` | AOSP loadable-kernel-modules / modules / gki-partitions / howto-symbol-lists |
| 13 | `usb_modeswitch "350b" f179 ztop` | только страницы `Spkicn/zt9612-linux` (TROUBLESHOOTING, supported-device-IDs, firmware README); olimex forum «Working Linux driver for USB-WIFI6-5G-ANT» |
| 14 | `linux-hardware.org "350b:9612"` | только `Spkicn/zt9612-linux` (issue #1, CHANGELOG) |
| 15 | `gitee ZTOP_ACEV100 aic8800 rwnx` | gitee.com/linux-robustness/aic8800 («Linux AX900双频无线USB网卡| UX9(免驱版) 驱动»), gitee.com/careone/aic8800, gitee.com/im-eks-dev/aic8800-sdk |
| 16 | `"rwnx_usb" OR "rwnx_sdio" OR "rwnx_pci" driver` | aic8800_fdrv/rwnx_main.c (OpenIPC, milkv-duo, shenmintao), radxa-pkg/aic8800 issue #3, lists.openwall.net (попытка mainline-патча aic8800 2025-10-20) |
| 17 | `markatsos android-gki-usb-wifi` | репозиторий + COMPATIBILITY.md + AUTOMATION.md + releases v3.1 (MT7601U) |
| 18 | `android wifi HAL nl80211 wpa_supplicant source.android.com architecture` | source.android.com/docs/core/connect/wifi-hal, wifi-overview; android.googlesource.com wpa_supplicant_8 `driver_nl80211.c` |
| 19 | `VeriSilicon rwnx linux driver github` | github.com/VeriSilicon (организация), rwnx_version_gen.h в armbian/linux-rockchip, chinaunix «rwnx无线驱动主结构体分析» — оригинального репо rwnx **не найдено** |
| 20 | `openwrt aic8800 package rwnx` | nickbash11/aic8800-usb_openwrt, firtel-t/aic8800-sdio-openwrt, bobotechnology/aic8800-istoreos, shenmintao/aic8800d80, bedlaj/aic8800-dkms |
| 21 | `"aic8800" "rwnx" derive RivieraWaves readme` | ronnyf AGENTS.md, aic8800d80 rwnx_main.c, lamaper.github.io/posts/aic8800, deepwiki radxa-pkg/aic8800 |
| 22 | `source.android.com verified boot dm-verity kernel modules partition modification` | AOSP verified-boot, dm-verity, avb, system-as-root |
| 23 | `"ZTOP_ACEV100_Android" tar.gz` | только CSDN/Laval отчёты + индексы (open-rt.party, zebra.ddscentral.org, openworkstand) — публичного файла не найдено |
| 24 | `"ztop_wifi_driver.ko"` | CSDN/Laval (3 статьи), atomgit vendor_hisilicon modules_path.gni, atomgit PR «适配RTL8822CU» — публичного ZTOP-репо **не найдено** |
| 25 | `ZTOP 兆通微 9612U android 驱动 build_linux.sh ANDROID=1` | те же CSDN/Laval статьи + Spkicn README |
| 26 | `"zt9612" android` | только Spkicn + ztopmicro + CSDN/Laval + PDF-даташит device.report |
| 27 | `gitee ztop 9612 wifi 驱动` | только Spkicn/zt9612-linux, ztopmicro.com/wx, CSDN/Laval — gitee-зеркала вендорского драйвера нет |
| 28 | `"rwnx" github repository "RivieraWaves" fullmac driver` | aic8800-производные (OpenIPC rwnx_msg_rx.c/rwnx_main.c, ronnyf, JF3Env/ugreen-cm960-aic8800-linux, nbfalcon/aic8800) |

## 2. web_extract (URL → что снято)

| URL | Снято |
|---|---|
| https://www.ztopmicro.com/wuxianshuchuanxinpian/177 | «可定制Windows/ Linux/Android/RTOS驱动»; ZT9612S SDIO 3.0 / ZT9612U USB 3.0/2.0 / ZT9612E PCI-e 2.0; 802.11ax 2T2R, BT5.4; контакты |
| https://source.android.com/docs/core/architecture/kernel/loadable-kernel-modules | CONFIG_MODULES/UNLOAD/MODVERSIONS; «Module-signing is not supported for GKI vendor modules»; GKI-модули подписаны Google (CONFIG_MODULE_SIG_ALL=y); unsigned + allowlist; правила размещения модулей; verified-разделы; `BOARD_VENDOR_KERNEL_MODULES`; `modprobe -a` from init.rc |
| https://source.android.com/docs/core/architecture/kernel/generic-kernel-image | GKI с Android 12 (kernel 5.10+); ACK; KMI |
| https://the-sz.com/products/usbid/index.php?v=0x350B | VID 0x350B → Shandong ZTop Microelectronics Co., Ltd., www.ztopmicro.com (данные «taken from www.linux-usb.org» по футеру страницы) |
| https://github.com/markatsos/android-gki-usb-wifi | «rooted Android GKI», Magisk, «Most stock kernels ship cfg80211 but not mac80211 or the USB-Wi-Fi driver stack», KMI allowlist, `CONFIG_MODULE_SIG_FORCE=not set` default, drivers mt76x2u/mt7601u/rt2800usb/ath9k_htc/rtl8xxxu/rtl88xxau_oot; ветки android12-5.10…android16-6.12; ~50 USB ID; usb_modeswitch для CD-ROM |
| https://github.com/markatsos/android-gki-usb-wifi/blob/HEAD/COMPATIBILITY.md | CRC `module_layout` от struct layout; сборка на другом коммите ACK может подойти; `MODULE_SIG_FORCE=y` — жёсткий стоп; reference-устройство Teclast P30T (UMS9230) 5.15.178-android13 |
| https://source.android.com/docs/core/architecture/partitions/gki-partitions | system_dlkm; GKI-модули подписаны Google; пример sepolicy `dlkm_loader` (`sys_module`, `module_load`) |
| https://source.android.com/docs/core/architecture/kernel/modules | GKI modules vs vendor modules; vendor-модули в `vendor` или `vendor_boot` |
| https://github.com/ronnyf/AIC8800-Linux-Driver | `CONFIG_RWNX_FULLMAC=y`, `CONFIG_USB_SUPPORT=y`, USB-интерфейс AIC8800D80, PLATFORM_ROCKCHIP/ALLWINNER/AMLOGIC, «eject» для выхода из USB storage |
| https://github.com/ShorterKing/RTW88-Android-Drivers | rtw88 под Android 4.x/5.x, сборка clang/LLVM, `adb remount` → `/vendor/lib/modules`, `/vendor/firmware/rtw88` |
| https://source.android.com/docs/core/connect/wifi-hal | три HAL-поверхности; wpa_supplicant/hostapd в `external/wpa_supplicant_8`; `IWifiChip`, `WIFI_HAL_INTERFACE_COMBINATIONS` |
| https://github.com/lwfinger/rtw88/issues/381 | Android 15/GKI 5.15 OnePlus 11: `rtw_usb` не грузится (symbol version `ieee80211_alloc_hw_nm`), mac80211/cfg80211 в defconfig, firmware отдельно; позже — order:4 allocation failure |
| https://device.report/m/e48ea9b5e844698d2e24dfa4b24ec00e89e1438b808207512d48a282dcdd07a5.pdf | «Product manual ZT9612-USB Module»: VID/PID 350B/9612, Wi-Fi интерфейс USB, BT интерфейс USB, BT 5.2, FCC ID 2BOBE-ZT9612UV10; поиск по тексту: Android/Linux/Windows/driver — 0 упоминаний |
| https://github.com/buruhsd/linux-driver-ztop-zt9612- | пустое описание, создан 2026-11-19, 0 звёзд |

## 3. curl / GitHub API / сырые файлы

| Команда/URL | Результат |
|---|---|
| `curl http://www.linux-usb.org/usb.ids` → `usb.ids` (730 648 байт) | `head`: «List of USB ID's», `# Version: 2026.11.25`; `grep -n -i -A6 "^350b"` → **нет совпадений**; `grep -i -E "f179\|9612"` → одна строка 14126: `f179  RTL8188FTV 802.11b/g/n 1T1R 2.4G WLAN Adapter` (под Realtek) |
| `curl .../tree/drivers/net/wireless` (git.kernel.org), grep каталогов | видны admtek, atmel, broadcom, intersil, marvell, mediatek, microchip, purelifi, ralink, realtek, rsi; `ztop`/`rwnx`/`aic8800`/`ceva` — нет |
| `api.github.com/repos/OpenIPC/aic8800/contents/` | Kconfig, LICENSE, Makefile, README.md, aic8800_fdrv, aic_load_fw, fw |
| `raw …/OpenIPC/aic8800/master/Makefile` | `aic_load_fw` + `aic8800_fdrv`; `KDIR`-примеры: RK3566 Android 11.0, Allwinner Android Q, Amlogic Android 9.0, с `-DANDROID_PLATFORM` |
| `raw …/OpenIPC/aic8800/master/README.md` | «The aic8800 WiFi diver» |
| `api.github.com/repos/radxa-pkg/aic8800` | default README: сборка через devcontainer `make deb` |
| `api.github.com/repos/NetworkManager/usb-modeswitch-data` | 404 Not Found (репозитория нет) |
| `api.github.com/repos/digidietze/usb-modeswitch-data` | default_branch master; каталоги: 40-usb_modeswitch.rules, COPYING, ChangeLog, Makefile, README, usb_modeswitch.d |
| `api…/digidietze/usb-modeswitch-data/contents/usb_modeswitch.d` → `ms.json` | 240 записей; `grep -c '350b'` по именам — 0 (совпадения только в sha-хэшах, `grep '"name": ".*350b'` пусто); `0bda:1a2b` отсутствует (форк старше/неполон); raw `usb_modeswitch.d/350b:f179` → 404 |
| `curl http://www.draisberghof.de/usb_modeswitch/` | пустой ответ (upstream-каталог данных не получен; отметка в артефакте) |
| `api.github.com/search/repositories?q=zt9612` | Spkicn/zt9612-linux; Ohhu/zt9612-heartbeat; buruhsd/linux-driver-ztop-zt9612- |
| `curl -s -o /dev/null -w %{http_code} -L` по цитируемым URL | 200: developer.android.com/develop/connectivity/usb/host, laval.csdn.net/69e0342c…, gitee.com/linux-robustness/aic8800; 521: blog.csdn.net/Beihai_Van/article/details/145763043; 000 (не ответил): nethunter.kali.org/kernels.html, www.ztopmicro.com/…/177 (при этом web_extract страницу ZTOP получил успешно) |

## 4. Что проверено лично, а что — со слов источника

- Лично (curl): `usb.ids` — нет `350b`; листинг `drivers/net/wireless` — нет ztop/rwnx/aic8800; `usb_modeswitch.d` зеркала — нет `350b:f179`/`350b:9612`; состав репозиториев OpenIPC/aic8800, digidietze/usb-modeswitch-data; факт существования репозиториев Spkicn/zt9612-linux, Ohhu/zt9612-heartbeat, buruhsd/linux-driver-ztop-zt9612-.
- Со слов источников (не проверяемо статически): детали rwnx-ABI вендорского драйвера, содержимое пакета `ZTOP_ACEV100_Android16_wifi_bt_..._V312D` (только CSDN-отчёты), поведение GKI/`MODULE_SIG_FORCE` на конкретном телефоне, совместимость `zt9612-linux` с Android-ядрами, «окно прошивки» после mode switch.
- Намеренно НЕ утверждается: существование публичного вендорского Android-драйвера (не найдено), наличие `DragonAOSP/rtl8812au` (не найдено), наличие репозитория VeriSilicon/rwnx (не найдено).
