# S4 — Интерфейс rwnx / прошивки в драйвере usbwifi_ndis650.sys (x64, WDI)

Статический анализ, только чтение. Дата: 2026-12-17 (RTZ). Автор: субагент S4 (wave-a).

Вход: `cabs/cab1/usbwifi_ndis650.sys` (1091048 байт, sha256 `b2c49fb30abe84a59a0f8d04fab17d296a7ab7fce155870e5939872c210034f4`).
Файл не изменялся, ничего не запускалось. Все смещения — в файле; RVA = VA − ImageBase (ImageBase = 0x140000000).

Секции (pefile): `.text` RVA 0x1000 / raw 0x400 / raw-size 0xD1200; `.rdata` RVA 0xD3000 / raw 0xD1600; `.data` RVA 0xE4000 / raw 0xE2600; `.pdata` RVA 0x20E000 / raw 0xFC600; `PAGE` RVA 0x215000 / raw 0x103000; `INIT` RVA 0x216000 / raw 0x104000; `.reloc` RVA 0x217000 / raw 0x104E00.

Команда получения геометрии: `python -c "import pefile; pe=pefile.PE('cabs/cab1/usbwifi_ndis650.sys'); [print(s.Name, hex(s.VirtualAddress), hex(s.PointerToRawData), hex(s.SizeOfRawData)) for s in pe.sections]"`.

## 0. Краткие итоги

- В драйвере есть **два разных по природе набора строк**: (а) WPP-метаданные трассировки в `.text` (имена функций `rwnx_*`, пути `D:\jenkins\...\rwnx_msg_tx.c` и т.п.), (б) **таблицы имён команд прошивки** в `.rdata` (`MM_*`, `DBG_*`, `SCAN_*`, `TWT_*`, `TDLS_*`, 174 имени) — это `RWNX_ID2STR`-подобный справочник имён сообщений LMAC.
- Обёртки `rwnx_send_*` (45 шт., RVA 0x4D40…0x76EE) — это **порт Linux-драйвера RivieraWaves rwnx** (`rwnx_msg_tx.c`): каждая строит `lmac_msg` через аллокатор 0x1E1A8 и вызывает `rwnx_send_msg` (0x59F4). Совпадение имён и сигнатуры подтверждено сверкой с Linux-исходником AIC8800 (см. §3.2).
- Все найденные команды прошивки — это управление MAC-контекстом (MM: KEY_ADD/KEY_DEL, STA_ADD/DEL, SET_*, ADD_IF…), отладка (DBG), сканирование (SCAN), TWT, TDLS. **Команд прошивки для SAE/PMKID/802.1X/auth не найдено** (ни строк, ни обёрток).
- Обработчик `WDI_OID_SET_SAE_AUTH_PARAMS` (функция 0x90E80) разбирает SAE-параметры и вызывает только локальные функции 0x894CC (hex-парсер) и 0x897B8 (выделение 16 байт) — **вызова `rwnx_send_*` из него нет**; SAE/MLME-логика живёт в портированном mac80211/cfg80211 (строки `mlme.c`, `cfg80211_sme_rx_auth`, `SAE peer confirmed`).
- Ключи уходят в прошивку единственным путём: `rwnx_send_key_add` (0x56A0) → сообщение с id 0x24 = `MM_KEY_ADD_REQ` (таблица имён: индекс 0x24), `rwnx_send_key_del` (0x5860) → 0x26 = `MM_KEY_DEL_REQ`.

## 1. Строки

Метод: `out/wave-a/S4/evidence/rwnx_strings.py` — два прохода по всему файлу: ASCII `[\x20-\x7e]{4,}` и UTF-16LE `([\x20-\x7e]\x00){4,}`; фильтр case-insensitive по шаблонам задания (`rwnx`, `fw_`, `FW_`, `MM_SET`, `MM_GET`, `SM_`, `ME_`, `LMAC`, `ace`, `zt9612`, `ztop`, `ver`, `fw_ver`, `rwnx_settings`).
RVA считается по секциям: `RVA = VirtualAddress + (offset − PointerToRawData)`.

- Всего строк (ASCII+UTF-16LE, len≥4) в файле: 14170.
- Совпало с шаблонами: **666** (основных, без шума `ace`/`ver`: **410**; шумовых: 256).
- Полный список 666 строк: `evidence/rwnx_strings.txt` (TSV: MAIN/NOIS, offset, RVA, len, enc, строка) и `evidence/rwnx_strings.json`. Лог: `evidence/rwnx_strings.log`.

Распределение по секциям/кодировкам (все 666): `.text`+ascii 537, `.rdata`+ascii 109, `.rdata`+utf16le 5, `.text`+utf16le 1, `INIT`+ascii 8, `PAGE`+ascii 4, `.data`+ascii 2.

Важно: строки в `.text` — это **WPP-метаданные** (WPP-блок начинается примерно с RVA 0xA8470/файл 0xA7870: имена функций `rwnx_ops_start`, выражения `test_bit(RWNX_DEV_STARTED, &rwnx_hw->drv_flags)`, пути компиляции). Строки команд прошивки — в `.rdata` (offset 0xD2530…0xD3CA8) и UTF-16LE-пути в `.rdata` (0xD4F10 и рядом).

### 1.1 `rwnx*` (107 строк, все — ASCII, кроме одной UTF-16LE)

| # | offset | RVA | len | строка |
|---|---|---|---|---|
| 1 | 0xA7870 | 0xA8470 | 14 | `rwnx_ops_start` |
| 2 | 0xA78A0 | 0xA84A0 | 47 | `test_bit(RWNX_DEV_STARTED, &rwnx_hw->drv_flags)` |
| 3 | 0xA78D0 | 0xA84D0 | 77 | `D:\jenkins\workspace\aceV100_win_daily_build\wifi_driver\src\core\rwnx_main.c` |
| 4 | 0xA7920 | 0xA8520 | 13 | `rwnx_ops_stop` |
| 5 | 0xA7930 | 0xA8530 | 22 | `rwnx_ops_add_interface` |
| 6 | 0xA79E0 | 0xA85E0 | 25 | `rwnx_ops_remove_interface` |
| 7 | 0xA7A70 | 0xA8670 | 16 | `rwnx_ops_conf_tx` |
| 8 | 0xA7A90 | 0xA8690 | 16 | `rwnx_ops_sta_add` |
| 9 | 0xA7B00 | 0xA8700 | 19 | `rwnx_ops_sta_remove` |
| 10 | 0xA7B20 | 0xA8720 | 14 | `rwnx_ops_flush` |
| 11 | 0xA7B30 | 0xA8730 | 49 | `[%s][CRIT]%s: bypassing (RWNX_DEV_RESTARTING set)` |
| 12 | 0xA7B70 | 0xA8770 | 15 | `rwnx_ops_config` |
| 13 | 0xA7BC0 | 0xA87C0 | 25 | `rwnx_ops_bss_info_changed` |
| 14 | 0xA7C20 | 0xA8820 | 25 | `rwnx_ops_configure_filter` |
| 15 | 0xA7C70 | 0xA8870 | 16 | `rwnx_ops_set_key` |
| 16 | 0xA7CA0 | 0xA88A0 | 21 | `rwnx_ops_ampdu_action` |
| 17 | 0xA7CC0 | 0xA88C0 | 95 | `(ZTOP_MAC_CB->ba_add(rwnx_hw, BA_AGMT_RX, rwnx_sta->sta_idx, tid, buf_size, *ssn, &ba_add_cfm))` |
| 18 | 0xA7D90 | 0xA8990 | 25 | `rwnx_ops_sw_scan_complete` |
| 19 | 0xA7EE0 | 0xA8AE0 | 22 | `rwnx_ops_sw_scan_start` |
| 20 | 0xA7F00 | 0xA8B00 | 16 | `rwnx_ops_hw_scan` |
| 21 | 0xA7F30 | 0xA8B30 | 23 | `rwnx_ops_cancel_hw_scan` |
| 22 | 0xA7F50 | 0xA8B50 | 20 | `rwnx_ops_add_chanctx` |
| 23 | 0xA7F80 | 0xA8B80 | 23 | `rwnx_ops_remove_chanctx` |
| 24 | 0xA7FA0 | 0xA8BA0 | 23 | `rwnx_ops_change_chanctx` |
| 25 | 0xA7FC0 | 0xA8BC0 | 26 | `rwnx_ops_remain_on_channel` |
| 26 | 0xA7FE0 | 0xA8BE0 | 33 | `rwnx_ops_cancel_remain_on_channel` |
| 27 | 0xA8010 | 0xA8C10 | 27 | `rwnx_ops_assign_vif_chanctx` |
| 28 | 0xA8030 | 0xA8C30 | 17 | `rwnx_vif->chanctx` |
| 29 | 0xA8050 | 0xA8C50 | 29 | `rwnx_ops_unassign_vif_chanctx` |
| 30 | 0xA8070 | 0xA8C70 | 18 | `!rwnx_vif->chanctx` |
| 31 | 0xA8090 | 0xA8C90 | 27 | `rwnx_ops_switch_vif_chanctx` |
| 32 | 0xA80B0 | 0xA8CB0 | 23 | `rwnx_ops_mgd_prepare_tx` |
| 33 | 0xA80D0 | 0xA8CD0 | 16 | `rwnx_ops_set_tim` |
| 34 | 0xA80F0 | 0xA8CF0 | 13 | `rwnx_set_vers` |
| 35 | 0xA8260 | 0xA8E60 | 18 | `rwnx_mac80211_init` |
| 36 | 0xA8330 | 0xA8F30 | 16 | `rwnx_register_hw` |
| 37 | 0xA83B0 | 0xA8FB0 | 20 | `rwnx_mac80211_deinit` |
| 38 | 0xA8410 | 0xA9010 | 18 | `rwnx_unregister_hw` |
| 39 | 0xA8430 | 0xA9030 | 15 | `rwnx_restart_hw` |
| 40 | 0xA84B0 | 0xA90B0 | 21 | `rwnx_handle_dynparams` |
| 41 | 0xA84D0 | 0xA90D0 | 27 | `rwnx_rx_chan_pre_switch_ind` |
| 42 | 0xA84F0 | 0xA90F0 | 23 | `rwnx_rx_chan_switch_ind` |
| 43 | 0xA8510 | 0xA9110 | 33 | `rwnx_rx_remain_on_channel_exp_ind` |
| 44 | 0xA8570 | 0xA9170 | 20 | `rwnx_rx_prm_tbtt_ind` |
| 45 | 0xA8590 | 0xA9190 | 21 | `rwnx_rx_scan_done_ind` |
| 46 | 0xA85B0 | 0xA91B0 | 21 | `rwnx_rx_dbg_error_ind` |
| 47 | 0xA8620 | 0xA9220 | 28 | `rwnx_rx_dbg_sample_data_dump` |
| 48 | 0xA8640 | 0xA9240 | 47 | `[%s][ERR][cmd_mgr_run_callback] rwnx_hw is null` |
| 49 | 0xA8680 | 0xA9280 | 13 | `rwnx_send_msg` |
| 50 | 0xA86C0 | 0xA92C0 | 15 | `rwnx_send_reset` |
| 51 | 0xA86D0 | 0xA92D0 | 15 | `rwnx_send_start` |
| 52 | 0xA8700 | 0xA9300 | 79 | `D:\jenkins\workspace\aceV100_win_daily_build\wifi_driver\src\core\rwnx_msg_tx.c` |
| 53 | 0xA8780 | 0xA9380 | 21 | `rwnx_send_version_req` |
| 54 | 0xA8800 | 0xA9400 | 16 | `rwnx_send_add_if` |
| 55 | 0xA8820 | 0xA9420 | 19 | `rwnx_send_remove_if` |
| 56 | 0xA88C0 | 0xA94C0 | 17 | `rwnx_send_key_add` |
| 57 | 0xA8940 | 0xA9540 | 17 | `rwnx_send_key_del` |
| 58 | 0xA8960 | 0xA9560 | 13 | `rwnx_send_roc` |
| 59 | 0xA8970 | 0xA9570 | 20 | `rwnx_send_cancel_roc` |
| 60 | 0xA8990 | 0xA9590 | 19 | `rwnx_send_set_power` |
| 61 | 0xA89B0 | 0xA95B0 | 21 | `rwnx_send_set_mu_edca` |
| 62 | 0xA89D0 | 0xA95D0 | 18 | `rwnx_send_set_edca` |
| 63 | 0xA8C10 | 0xA9810 | 17 | `rwnx_send_sta_add` |
| 64 | 0xA8C30 | 0xA9830 | 17 | `rwnx_send_sta_del` |
| 65 | 0xA8C50 | 0xA9850 | 20 | `rwnx_send_set_filter` |
| 66 | 0xA8CB0 | 0xA98B0 | 21 | `rwnx_send_add_chanctx` |
| 67 | 0xA8D50 | 0xA9950 | 21 | `rwnx_send_del_chanctx` |
| 68 | 0xA8D70 | 0xA9970 | 22 | `rwnx_send_link_chanctx` |
| 69 | 0xA8D90 | 0xA9990 | 24 | `rwnx_send_unlink_chanctx` |
| 70 | 0xA8DB0 | 0xA99B0 | 24 | `rwnx_send_update_chanctx` |
| 71 | 0xA8DD0 | 0xA99D0 | 23 | `rwnx_send_sched_chanctx` |
| 72 | 0xA8DF0 | 0xA99F0 | 18 | `rwnx_send_dtim_req` |
| 73 | 0xA8E10 | 0xA9A10 | 16 | `rwnx_send_set_br` |
| 74 | 0xA8E30 | 0xA9A30 | 24 | `rwnx_send_set_beacon_int` |
| 75 | 0xA8E50 | 0xA9A50 | 19 | `rwnx_send_set_bssid` |
| 76 | 0xA8E70 | 0xA9A70 | 23 | `rwnx_send_set_vif_state` |
| 77 | 0xA8E90 | 0xA9A90 | 18 | `rwnx_send_set_mode` |
| 78 | 0xA8EB0 | 0xA9AB0 | 18 | `rwnx_send_set_idle` |
| 79 | 0xA8ED0 | 0xA9AD0 | 21 | `rwnx_send_set_ps_mode` |
| 80 | 0xA8EF0 | 0xA9AF0 | 24 | `rwnx_send_set_ps_options` |
| 81 | 0xA8F10 | 0xA9B10 | 22 | `rwnx_send_set_slottime` |
| 82 | 0xA8F30 | 0xA9B30 | 16 | `rwnx_send_ba_add` |
| 83 | 0xA8F50 | 0xA9B50 | 16 | `rwnx_send_ba_del` |
| 84 | 0xA8F70 | 0xA9B70 | 18 | `rwnx_send_scan_req` |
| 85 | 0xA8F90 | 0xA9B90 | 25 | `rwnx_send_scan_cancel_req` |
| 86 | 0xA8FB0 | 0xA9BB0 | 24 | `rwnx_send_scan_state_req` |
| 87 | 0xA8FD0 | 0xA9BD0 | 27 | `rwnx_send_sw_scan_start_req` |
| 88 | 0xA8FF0 | 0xA9BF0 | 25 | `rwnx_send_sw_scan_end_req` |
| 89 | 0xA9010 | 0xA9C10 | 20 | `rwnx_send_tim_update` |
| 90 | 0xA9030 | 0xA9C30 | 23 | `rwnx_send_set_bss_color` |
| 91 | 0xA9090 | 0xA9C90 | 23 | `rwnx_send_sta_rc_update` |
| 92 | 0xA90B0 | 0xA9CB0 | 32 | `rwnx_send_dbg_set_mod_filter_req` |
| 93 | 0xA90E0 | 0xA9CE0 | 32 | `rwnx_send_dbg_set_sev_filter_req` |
| 94 | 0xA9110 | 0xA9D10 | 22 | `rwnx_send_cfg_rssi_req` |
| 95 | 0xA9280 | 0xA9E80 | 76 | `D:\jenkins\workspace\aceV100_win_daily_build\wifi_driver\src\core\rwnx_txq.c` |
| 96 | 0xA92D0 | 0xA9ED0 | 17 | `rwnx_ipc_tx_drain` |
| 97 | 0xA9B00 | 0xAA700 | 20 | `rwnx_configfile_init` |
| 98 | 0xAD600 | 0xAE200 | 27 | `[%s][ERR]%s rwnx_hw is NULL` |
| 99 | 0xB1010 | 0xB1C10 | 33 | `rwnx_rx_twt_change_txq_status_ind` |
| 100 | 0xB3550 | 0xB4150 | 15 | `rwnx_rx_cmd_msg` |
| 101 | 0xB3560 | 0xB4160 | 33 | `[%s][DBG]>>> rwnx_recv_ack id[%u]` |
| 102 | 0xB35C0 | 0xB41C0 | 33 | `[%s][DBG]>>> rwnx_recv_cfm id[%u]` |
| 103 | 0xB3620 | 0xB4220 | 33 | `[%s][DBG]>>> rwnx_recv_ind id[%u]` |
| 104 | 0xBA320 | 0xBAF20 | 24 | `[%s][ERR]rwnx_hw is NULL` |
| 105 | 0xBAE30 | 0xBBA30 | 36 | `[%s][ERR]dev:%s rwnx_send_reset fail` |
| 106 | 0xBB060 | 0xBBC60 | 40 | `[%s][ERR]dev_id[%d] rwnx_send_reset fail` |
| 107 | 0xD4F10 | 0xD6910 | 54 | `\??\C:\Program Files (x86)\ZTOPMICRO\rwnx_settings.ini` |

### 1.2 `fw_*` / `FW_*` (28 строк)

| # | offset | RVA | секция | len | строка |
|---|---|---|---|---|---|
| 1 | 0xA85D0 | 0xA91D0 | .text | 68 | `[%s][ERR]fw is assert !!, wl ram will dump to /tmp/wf_fw_ram.bin_xxx` |
| 2 | 0xA8B10 | 0xA9710 | .text | 21 | `ztop_send_get_fw_stat` |
| 3 | 0xA8B30 | 0xA9730 | .text | 26 | `ztop_send_get_fw_build_ver` |
| 4 | 0xAA8D0 | 0xAB4D0 | .text | 23 | `fw_rx_free_size:     %d` |
| 5 | 0xAA8E9 | 0xAB4E9 | .text | 23 | `fw_rx_free_size_min: %d` |
| 6 | 0xAAD90 | 0xAB990 | .text | 38 | `[%s][DBG]my checksum is %#x, fw_len=%u` |
| 7 | 0xAAEF0 | 0xABAF0 | .text | 12 | `fw_files_pre` |
| 8 | 0xAAF70 | 0xABB70 | .text | 20 | `fw_files_buf_release` |
| 9 | 0xAB6D0 | 0xAC2D0 | .text | 55 | `[%s][ERR]left size[%u] is small than [%u]fw_header size` |
| 10 | 0xAB960 | 0xAC560 | .text | 28 | `combined_fw_download_and_run` |
| 11 | 0xAB9D0 | 0xAC5D0 | .text | 43 | `[%s][INFO]fw_file_header.firmware_type 0x%x` |
| 12 | 0xABA70 | 0xAC670 | .text | 16 | `ztop_fw_download` |
| 13 | 0xAC880 | 0xAD480 | .text | 95 | `[%s][INFO]support cmd: msg / sideroad / hcidma {dev_id} / fw_stat {dev_id} / hci_reset {dev_id}` |
| 14 | 0xAC970 | 0xAD570 | .text | 24 | `ztop_fw_core_stat_handle` |
| 15 | 0xAC990 | 0xAD590 | .text | 24 | `ztop_fw_build_ver_handle` |
| 16 | 0xAC9B0 | 0xAD5B0 | .text | 37 | `[%s][ERR]fw_build_ver alloc mem fail ` |
| 17 | 0xB3440 | 0xB4040 | .text | 16 | `ztop_send_fw_msg` |
| 18 | 0xB8870 | 0xB9470 | .text | 18 | `/tmp/wl_fw_ram.bin` |
| 19 | 0xB8A70 | 0xB9670 | .text | 18 | `/tmp/bt_fw_ram.bin` |
| 20 | 0xBA660 | 0xBB260 | .text | 92 | `[%s][WARN]chip status is fw_exception_try_reset, chip status is saved, here skip release dev` |
| 21 | 0xBAE20 | 0xBBA20 | .text | 8 | `fw_reset` |
| 22 | 0xD2A00 | 0xD4400 | .rdata | 14 | `MM_FW_INIT_REQ` |
| 23 | 0xD2A10 | 0xD4410 | .rdata | 14 | `MM_FW_INIT_CFM` |
| 24 | 0xD2A80 | 0xD4480 | .rdata | 18 | `MM_GET_FW_STAT_REQ` |
| 25 | 0xD2A98 | 0xD4498 | .rdata | 18 | `MM_GET_FW_STAT_CFM` |
| 26 | 0xD3E68 | 0xD5868 | .rdata | 13 | `rx_fw_pkt_cnt` |
| 27 | 0xD4550 | 0xD5F50 | .rdata | 7 | `fw_stat` |
| 28 | 0xD4558 | 0xD5F58 | .rdata | 12 | `fw_build_ver` |

Отдельно: `rwnx_settings` встречается один раз — UTF-16LE строка `\\??\\C:\\Program Files (x86)\\ZTOPMICRO\\rwnx_settings.ini`, offset 0xD4F10, RVA 0xD6910, 54 символа. Рядом (тот же блок .rdata): `zt9611_fw.bin` (off 0xD4EA0/RVA 0xD68A0), `zt9612_fw.bin` (off 0xD4F80/RVA 0xD6980), `ztop_custom.ini` (off 0xD4FF0/RVA 0xD69F0). Строки `fw_ver` (как отдельной строки) — **не найдено**; есть `fw_build_ver` (off 0xD4558/RVA 0xD5F58) и `fw_stat` (off 0xD4550/RVA 0xD5F50).

### 1.3 Команды прошивки: `MM_SET_*` / `MM_GET_*` из задания (42 строк: MM_SET — 36, MM_GET — 6)

| # | offset | RVA | len | строка |
|---|---|---|---|---|
| 1 | 0xD2778 | 0xD4178 | 21 | `MM_SET_PS_OPTIONS_REQ` |
| 2 | 0xD2790 | 0xD4190 | 21 | `MM_SET_PS_OPTIONS_CFM` |
| 3 | 0xD27F8 | 0xD41F8 | 18 | `MM_SET_P2P_NOA_REQ` |
| 4 | 0xD2810 | 0xD4210 | 20 | `MM_SET_P2P_OPPPS_REQ` |
| 5 | 0xD2828 | 0xD4228 | 18 | `MM_SET_P2P_NOA_CFM` |
| 6 | 0xD2840 | 0xD4240 | 20 | `MM_SET_P2P_OPPPS_CFM` |
| 7 | 0xD2940 | 0xD4340 | 26 | `MM_GET_TRACE_LOG_LEVEL_REQ` |
| 8 | 0xD2960 | 0xD4360 | 26 | `MM_GET_TRACE_LOG_LEVEL_CFM` |
| 9 | 0xD2980 | 0xD4380 | 26 | `MM_SET_TRACE_LOG_LEVEL_REQ` |
| 10 | 0xD29A0 | 0xD43A0 | 26 | `MM_SET_TRACE_LOG_LEVEL_CFM` |
| 11 | 0xD29C0 | 0xD43C0 | 27 | `MM_GET_TRACE_LOG_STATIS_REQ` |
| 12 | 0xD29E0 | 0xD43E0 | 27 | `MM_GET_TRACE_LOG_STATIS_CFM` |
| 13 | 0xD2A20 | 0xD4420 | 18 | `MM_SET_SUSPEND_REQ` |
| 14 | 0xD2A38 | 0xD4438 | 18 | `MM_SET_SUSPEND_CFM` |
| 15 | 0xD2A80 | 0xD4480 | 18 | `MM_GET_FW_STAT_REQ` |
| 16 | 0xD2A98 | 0xD4498 | 18 | `MM_GET_FW_STAT_CFM` |
| 17 | 0xD39B0 | 0xD53B0 | 17 | `MM_SET_FILTER_REQ` |
| 18 | 0xD39C8 | 0xD53C8 | 17 | `MM_SET_FILTER_CFM` |
| 19 | 0xD39E0 | 0xD53E0 | 18 | `MM_SET_CHANNEL_REQ` |
| 20 | 0xD39F8 | 0xD53F8 | 18 | `MM_SET_CHANNEL_CFM` |
| 21 | 0xD3A10 | 0xD5410 | 15 | `MM_SET_DTIM_REQ` |
| 22 | 0xD3A20 | 0xD5420 | 15 | `MM_SET_DTIM_CFM` |
| 23 | 0xD3A30 | 0xD5430 | 21 | `MM_SET_BEACON_INT_REQ` |
| 24 | 0xD3A48 | 0xD5448 | 21 | `MM_SET_BEACON_INT_CFM` |
| 25 | 0xD3A60 | 0xD5460 | 22 | `MM_SET_BASIC_RATES_REQ` |
| 26 | 0xD3A78 | 0xD5478 | 22 | `MM_SET_BASIC_RATES_CFM` |
| 27 | 0xD3A90 | 0xD5490 | 16 | `MM_SET_BSSID_REQ` |
| 28 | 0xD3AA8 | 0xD54A8 | 16 | `MM_SET_BSSID_CFM` |
| 29 | 0xD3AC0 | 0xD54C0 | 15 | `MM_SET_EDCA_REQ` |
| 30 | 0xD3AD0 | 0xD54D0 | 15 | `MM_SET_EDCA_CFM` |
| 31 | 0xD3AE0 | 0xD54E0 | 15 | `MM_SET_MODE_REQ` |
| 32 | 0xD3AF0 | 0xD54F0 | 15 | `MM_SET_MODE_CFM` |
| 33 | 0xD3B00 | 0xD5500 | 20 | `MM_SET_VIF_STATE_REQ` |
| 34 | 0xD3B18 | 0xD5518 | 20 | `MM_SET_VIF_STATE_CFM` |
| 35 | 0xD3B30 | 0xD5530 | 19 | `MM_SET_SLOTTIME_REQ` |
| 36 | 0xD3B48 | 0xD5548 | 19 | `MM_SET_SLOTTIME_CFM` |
| 37 | 0xD3B60 | 0xD5560 | 15 | `MM_SET_IDLE_REQ` |
| 38 | 0xD3B70 | 0xD5570 | 15 | `MM_SET_IDLE_CFM` |
| 39 | 0xD3C30 | 0xD5630 | 16 | `MM_SET_POWER_REQ` |
| 40 | 0xD3C48 | 0xD5648 | 16 | `MM_SET_POWER_CFM` |
| 41 | 0xD3C78 | 0xD5678 | 18 | `MM_SET_PS_MODE_REQ` |
| 42 | 0xD3C90 | 0xD5690 | 18 | `MM_SET_PS_MODE_CFM` |

### 1.3.1 Полная таблица имён команд прошивки в `.rdata` (сверх шаблонов задания: 174 строки)

Шаблоны задания (`MM_SET`, `MM_GET`, `SM_`, `ME_`, `LMAC`) покрывают лишь часть справочника имён. Фактически в `.rdata`, в диапазоне файла 0xD2530…0xD3CA8 (RVA 0xD3F30…0xD56A8), лежит **справочник имён сообщений LMAC**: 174 строки вида `^(MM|DBG|SCAN|TWT|TDLS)_[A-Z0-9_]+$` (MM — 113, DBG — 42, TDLS — 9, TWT — 7, SCAN — 3). Имён с префиксами `SM_`, `ME_`, `LMAC_` в файле **нет** (поиск case-insensitive по всему файлу: 0 совпадений для `sm_`). Ниже — весь справочник (offset/RVA в файле).

| # | offset | RVA | имя |
|---|---|---|---|
| 1 | 0xD2530 | 0xD3F30 | `MM_CHAN_CTXT_ADD_CFM` |
| 2 | 0xD2548 | 0xD3F48 | `MM_CHAN_CTXT_DEL_REQ` |
| 3 | 0xD2560 | 0xD3F60 | `MM_CHAN_CTXT_DEL_CFM` |
| 4 | 0xD2578 | 0xD3F78 | `MM_CHAN_CTXT_LINK_REQ` |
| 5 | 0xD2590 | 0xD3F90 | `MM_CHAN_CTXT_LINK_CFM` |
| 6 | 0xD25A8 | 0xD3FA8 | `MM_CHAN_CTXT_UNLINK_REQ` |
| 7 | 0xD25C0 | 0xD3FC0 | `MM_CHAN_CTXT_UNLINK_CFM` |
| 8 | 0xD25D8 | 0xD3FD8 | `MM_CHAN_CTXT_UPDATE_REQ` |
| 9 | 0xD25F0 | 0xD3FF0 | `MM_CHAN_CTXT_UPDATE_CFM` |
| 10 | 0xD2608 | 0xD4008 | `MM_CHAN_CTXT_SCHED_REQ` |
| 11 | 0xD2620 | 0xD4020 | `MM_CHAN_CTXT_SCHED_CFM` |
| 12 | 0xD2638 | 0xD4038 | `MM_BCN_CHANGE_REQ` |
| 13 | 0xD2650 | 0xD4050 | `MM_BCN_CHANGE_CFM` |
| 14 | 0xD2668 | 0xD4068 | `MM_TIM_UPDATE_REQ` |
| 15 | 0xD2680 | 0xD4080 | `MM_TIM_UPDATE_CFM` |
| 16 | 0xD2698 | 0xD4098 | `MM_CONNECTION_LOSS_IND` |
| 17 | 0xD26B0 | 0xD40B0 | `MM_CHANNEL_SWITCH_IND` |
| 18 | 0xD26C8 | 0xD40C8 | `MM_CHANNEL_PRE_SWITCH_IND` |
| 19 | 0xD26E8 | 0xD40E8 | `MM_REMAIN_ON_CHANNEL_REQ` |
| 20 | 0xD2708 | 0xD4108 | `MM_REMAIN_ON_CHANNEL_CFM` |
| 21 | 0xD2728 | 0xD4128 | `MM_REMAIN_ON_CHANNEL_EXP_IND` |
| 22 | 0xD2748 | 0xD4148 | `MM_PS_CHANGE_IND` |
| 23 | 0xD2760 | 0xD4160 | `MM_TRAFFIC_REQ_IND` |
| 24 | 0xD2778 | 0xD4178 | `MM_SET_PS_OPTIONS_REQ` |
| 25 | 0xD2790 | 0xD4190 | `MM_SET_PS_OPTIONS_CFM` |
| 26 | 0xD27A8 | 0xD41A8 | `MM_P2P_VIF_PS_CHANGE_IND` |
| 27 | 0xD27C8 | 0xD41C8 | `MM_CSA_COUNTER_IND` |
| 28 | 0xD27E0 | 0xD41E0 | `MM_CHANNEL_SURVEY_IND` |
| 29 | 0xD27F8 | 0xD41F8 | `MM_SET_P2P_NOA_REQ` |
| 30 | 0xD2810 | 0xD4210 | `MM_SET_P2P_OPPPS_REQ` |
| 31 | 0xD2828 | 0xD4228 | `MM_SET_P2P_NOA_CFM` |
| 32 | 0xD2840 | 0xD4240 | `MM_SET_P2P_OPPPS_CFM` |
| 33 | 0xD2858 | 0xD4258 | `MM_CFG_RSSI_REQ` |
| 34 | 0xD2868 | 0xD4268 | `MM_RSSI_STATUS_IND` |
| 35 | 0xD2880 | 0xD4280 | `MM_CSA_FINISH_IND` |
| 36 | 0xD2898 | 0xD4298 | `MM_CSA_TRAFFIC_IND` |
| 37 | 0xD28B0 | 0xD42B0 | `MM_MU_GROUP_UPDATE_REQ` |
| 38 | 0xD28C8 | 0xD42C8 | `MM_MU_GROUP_UPDATE_CFM` |
| 39 | 0xD28E0 | 0xD42E0 | `MM_STA_RC_UPDATE_REQ` |
| 40 | 0xD28F8 | 0xD42F8 | `MM_STA_RC_UPDATE_CFM` |
| 41 | 0xD2910 | 0xD4310 | `MM_TRACE_SWTICH_REQ` |
| 42 | 0xD2928 | 0xD4328 | `MM_TRACE_SWTICH_CFM` |
| 43 | 0xD2940 | 0xD4340 | `MM_GET_TRACE_LOG_LEVEL_REQ` |
| 44 | 0xD2960 | 0xD4360 | `MM_GET_TRACE_LOG_LEVEL_CFM` |
| 45 | 0xD2980 | 0xD4380 | `MM_SET_TRACE_LOG_LEVEL_REQ` |
| 46 | 0xD29A0 | 0xD43A0 | `MM_SET_TRACE_LOG_LEVEL_CFM` |
| 47 | 0xD29C0 | 0xD43C0 | `MM_GET_TRACE_LOG_STATIS_REQ` |
| 48 | 0xD29E0 | 0xD43E0 | `MM_GET_TRACE_LOG_STATIS_CFM` |
| 49 | 0xD2A00 | 0xD4400 | `MM_FW_INIT_REQ` |
| 50 | 0xD2A10 | 0xD4410 | `MM_FW_INIT_CFM` |
| 51 | 0xD2A20 | 0xD4420 | `MM_SET_SUSPEND_REQ` |
| 52 | 0xD2A38 | 0xD4438 | `MM_SET_SUSPEND_CFM` |
| 53 | 0xD2A50 | 0xD4450 | `MM_POWER_DOWN_REQ` |
| 54 | 0xD2A68 | 0xD4468 | `MM_POWER_DOWN_CFM` |
| 55 | 0xD2A80 | 0xD4480 | `MM_GET_FW_STAT_REQ` |
| 56 | 0xD2A98 | 0xD4498 | `MM_GET_FW_STAT_CFM` |
| 57 | 0xD2AB0 | 0xD44B0 | `MM_SCAN_STATE_REQ` |
| 58 | 0xD2AC8 | 0xD44C8 | `MM_SCAN_STATE_CFM` |
| 59 | 0xD2AE0 | 0xD44E0 | `MM_ACK_REPORT_IND` |
| 60 | 0xD2AF8 | 0xD44F8 | `MM_BTCOEX_INFO_REQ` |
| 61 | 0xD2B10 | 0xD4510 | `MM_BTCOEX_INFO_CFM` |
| 62 | 0xD32A0 | 0xD4CA0 | `DBG_MEM_READ_REQ` |
| 63 | 0xD32B8 | 0xD4CB8 | `DBG_MEM_READ_CFM` |
| 64 | 0xD32D0 | 0xD4CD0 | `DBG_MEM_WRITE_REQ` |
| 65 | 0xD32E8 | 0xD4CE8 | `DBG_MEM_WRITE_CFM` |
| 66 | 0xD3300 | 0xD4D00 | `DBG_SET_MOD_FILTER_REQ` |
| 67 | 0xD3318 | 0xD4D18 | `DBG_SET_MOD_FILTER_CFM` |
| 68 | 0xD3330 | 0xD4D30 | `DBG_SET_SEV_FILTER_REQ` |
| 69 | 0xD3348 | 0xD4D48 | `DBG_SET_SEV_FILTER_CFM` |
| 70 | 0xD3360 | 0xD4D60 | `DBG_ERROR_IND` |
| 71 | 0xD3370 | 0xD4D70 | `DBG_GET_SYS_STAT_REQ` |
| 72 | 0xD3388 | 0xD4D88 | `DBG_GET_SYS_STAT_CFM` |
| 73 | 0xD33A0 | 0xD4DA0 | `DBG_RRM_RATE_INFO_CFG_REQ` |
| 74 | 0xD33C0 | 0xD4DC0 | `DBG_RRM_RATE_INFO_CFG_CFM` |
| 75 | 0xD33E0 | 0xD4DE0 | `DBG_RRM_FEC_CODING_CFG_REQ` |
| 76 | 0xD3400 | 0xD4E00 | `DBG_RRM_FEC_CODING_CFG_CFM` |
| 77 | 0xD3420 | 0xD4E20 | `DBG_RRM_STBC_CFG_REQ` |
| 78 | 0xD3438 | 0xD4E38 | `DBG_RRM_STBC_CFG_CFM` |
| 79 | 0xD3450 | 0xD4E50 | `DBG_RRM_TPC_CODE_CFG_REQ` |
| 80 | 0xD3470 | 0xD4E70 | `DBG_RRM_TPC_CODE_CFG_CFM` |
| 81 | 0xD3490 | 0xD4E90 | `DBG_RRM_PROT_MODE_CFG_REQ` |
| 82 | 0xD34B0 | 0xD4EB0 | `DBG_RRM_PROT_MODE_CFG_CFM` |
| 83 | 0xD34D0 | 0xD4ED0 | `DBG_RRM_NTX_ANTANSET_CFG_REQ` |
| 84 | 0xD34F0 | 0xD4EF0 | `DBG_RRM_NTX_ANTANSET_CFG_CFM` |
| 85 | 0xD3510 | 0xD4F10 | `DBG_RRM_DEBUG_CFG_REQ` |
| 86 | 0xD3528 | 0xD4F28 | `DBG_RRM_DEBUG_CFG_CFM` |
| 87 | 0xD3540 | 0xD4F40 | `DBG_RRM_SCEN_UPLOAD_REQ` |
| 88 | 0xD3558 | 0xD4F58 | `DBG_RRM_SCEN_UPLOAD_CFM` |
| 89 | 0xD3570 | 0xD4F70 | `DBG_RRM_STAT_UPDATE_IND` |
| 90 | 0xD3588 | 0xD4F88 | `DBG_TRX_TEST_CFG_REQ` |
| 91 | 0xD35A0 | 0xD4FA0 | `DBG_TRX_TEST_CFG_CFM` |
| 92 | 0xD35B8 | 0xD4FB8 | `DBG_MACBYP_TX_CFG_REQ` |
| 93 | 0xD35D0 | 0xD4FD0 | `DBG_MACBYP_TX_CFG_CFM` |
| 94 | 0xD35E8 | 0xD4FE8 | `DBG_MACBYP_RX_CFG_REQ` |
| 95 | 0xD3600 | 0xD5000 | `DBG_MACBYP_RX_CFG_CFM` |
| 96 | 0xD3618 | 0xD5018 | `DBG_BTCOEX_PARAM_CFG_REQ` |
| 97 | 0xD3638 | 0xD5038 | `DBG_BTCOEX_PARAM_CFG_CFM` |
| 98 | 0xD3658 | 0xD5058 | `DBG_AD9361_REG_READ_REQ` |
| 99 | 0xD3670 | 0xD5070 | `DBG_AD9361_REG_READ_CFM` |
| 100 | 0xD3688 | 0xD5088 | `DBG_AD9361_REG_WRITE_REQ` |
| 101 | 0xD36A8 | 0xD50A8 | `DBG_AD9361_REG_WRITE_CFM` |
| 102 | 0xD36C8 | 0xD50C8 | `DBG_SAMPLE_SET_REQ` |
| 103 | 0xD36E0 | 0xD50E0 | `DBG_SAMPLE_SET_CFM` |
| 104 | 0xD36F8 | 0xD50F8 | `SCAN_START_REQ` |
| 105 | 0xD3708 | 0xD5108 | `SCAN_START_CFM` |
| 106 | 0xD3718 | 0xD5118 | `SCAN_DONE_IND` |
| 107 | 0xD3728 | 0xD5128 | `TWT_SETUP_REQ` |
| 108 | 0xD3738 | 0xD5138 | `TWT_SETUP_CFM` |
| 109 | 0xD3748 | 0xD5148 | `TWT_TEARDOWN_REQ` |
| 110 | 0xD3760 | 0xD5160 | `TWT_TEARDOWN_CFM` |
| 111 | 0xD3778 | 0xD5178 | `TWT_READ_TSF_REQ` |
| 112 | 0xD3790 | 0xD5190 | `TWT_READ_TSF_CFM` |
| 113 | 0xD37A8 | 0xD51A8 | `TWT_CHANGE_TXQ_IND` |
| 114 | 0xD37C0 | 0xD51C0 | `TDLS_CHAN_SWITCH_REQ` |
| 115 | 0xD37D8 | 0xD51D8 | `TDLS_CHAN_SWITCH_CFM` |
| 116 | 0xD37F0 | 0xD51F0 | `TDLS_CHAN_SWITCH_IND` |
| 117 | 0xD3808 | 0xD5208 | `TDLS_CHAN_SWITCH_BASE_IND` |
| 118 | 0xD3828 | 0xD5228 | `TDLS_CANCEL_CHAN_SWITCH_REQ` |
| 119 | 0xD3848 | 0xD5248 | `TDLS_CANCEL_CHAN_SWITCH_CFM` |
| 120 | 0xD3868 | 0xD5268 | `TDLS_PEER_PS_IND` |
| 121 | 0xD3880 | 0xD5280 | `TDLS_PEER_TRAFFIC_IND_REQ` |
| 122 | 0xD38A0 | 0xD52A0 | `TDLS_PEER_TRAFFIC_IND_CFM` |
| 123 | 0xD38C0 | 0xD52C0 | `MM_RESET_REQ` |
| 124 | 0xD38D0 | 0xD52D0 | `MM_RESET_CFM` |
| 125 | 0xD38E0 | 0xD52E0 | `MM_START_REQ` |
| 126 | 0xD38F0 | 0xD52F0 | `MM_START_CFM` |
| 127 | 0xD3900 | 0xD5300 | `MM_VERSION_REQ` |
| 128 | 0xD3910 | 0xD5310 | `MM_VERSION_CFM` |
| 129 | 0xD3920 | 0xD5320 | `MM_ADD_IF_REQ` |
| 130 | 0xD3930 | 0xD5330 | `MM_ADD_IF_CFM` |
| 131 | 0xD3940 | 0xD5340 | `MM_REMOVE_IF_REQ` |
| 132 | 0xD3958 | 0xD5358 | `MM_REMOVE_IF_CFM` |
| 133 | 0xD3970 | 0xD5370 | `MM_STA_ADD_REQ` |
| 134 | 0xD3980 | 0xD5380 | `MM_STA_ADD_CFM` |
| 135 | 0xD3990 | 0xD5390 | `MM_STA_DEL_REQ` |
| 136 | 0xD39A0 | 0xD53A0 | `MM_STA_DEL_CFM` |
| 137 | 0xD39B0 | 0xD53B0 | `MM_SET_FILTER_REQ` |
| 138 | 0xD39C8 | 0xD53C8 | `MM_SET_FILTER_CFM` |
| 139 | 0xD39E0 | 0xD53E0 | `MM_SET_CHANNEL_REQ` |
| 140 | 0xD39F8 | 0xD53F8 | `MM_SET_CHANNEL_CFM` |
| 141 | 0xD3A10 | 0xD5410 | `MM_SET_DTIM_REQ` |
| 142 | 0xD3A20 | 0xD5420 | `MM_SET_DTIM_CFM` |
| 143 | 0xD3A30 | 0xD5430 | `MM_SET_BEACON_INT_REQ` |
| 144 | 0xD3A48 | 0xD5448 | `MM_SET_BEACON_INT_CFM` |
| 145 | 0xD3A60 | 0xD5460 | `MM_SET_BASIC_RATES_REQ` |
| 146 | 0xD3A78 | 0xD5478 | `MM_SET_BASIC_RATES_CFM` |
| 147 | 0xD3A90 | 0xD5490 | `MM_SET_BSSID_REQ` |
| 148 | 0xD3AA8 | 0xD54A8 | `MM_SET_BSSID_CFM` |
| 149 | 0xD3AC0 | 0xD54C0 | `MM_SET_EDCA_REQ` |
| 150 | 0xD3AD0 | 0xD54D0 | `MM_SET_EDCA_CFM` |
| 151 | 0xD3AE0 | 0xD54E0 | `MM_SET_MODE_REQ` |
| 152 | 0xD3AF0 | 0xD54F0 | `MM_SET_MODE_CFM` |
| 153 | 0xD3B00 | 0xD5500 | `MM_SET_VIF_STATE_REQ` |
| 154 | 0xD3B18 | 0xD5518 | `MM_SET_VIF_STATE_CFM` |
| 155 | 0xD3B30 | 0xD5530 | `MM_SET_SLOTTIME_REQ` |
| 156 | 0xD3B48 | 0xD5548 | `MM_SET_SLOTTIME_CFM` |
| 157 | 0xD3B60 | 0xD5560 | `MM_SET_IDLE_REQ` |
| 158 | 0xD3B70 | 0xD5570 | `MM_SET_IDLE_CFM` |
| 159 | 0xD3B80 | 0xD5580 | `MM_KEY_ADD_REQ` |
| 160 | 0xD3B90 | 0xD5590 | `MM_KEY_ADD_CFM` |
| 161 | 0xD3BA0 | 0xD55A0 | `MM_KEY_DEL_REQ` |
| 162 | 0xD3BB0 | 0xD55B0 | `MM_KEY_DEL_CFM` |
| 163 | 0xD3BC0 | 0xD55C0 | `MM_BA_ADD_REQ` |
| 164 | 0xD3BD0 | 0xD55D0 | `MM_BA_ADD_CFM` |
| 165 | 0xD3BE0 | 0xD55E0 | `MM_BA_DEL_REQ` |
| 166 | 0xD3BF0 | 0xD55F0 | `MM_BA_DEL_CFM` |
| 167 | 0xD3C00 | 0xD5600 | `MM_PRIMARY_TBTT_IND` |
| 168 | 0xD3C18 | 0xD5618 | `MM_SECONDARY_TBTT_IND` |
| 169 | 0xD3C30 | 0xD5630 | `MM_SET_POWER_REQ` |
| 170 | 0xD3C48 | 0xD5648 | `MM_SET_POWER_CFM` |
| 171 | 0xD3C60 | 0xD5660 | `MM_DBG_TRIGGER_REQ` |
| 172 | 0xD3C78 | 0xD5678 | `MM_SET_PS_MODE_REQ` |
| 173 | 0xD3C90 | 0xD5690 | `MM_SET_PS_MODE_CFM` |
| 174 | 0xD3CA8 | 0xD56A8 | `MM_CHAN_CTXT_ADD_REQ` |

### 1.4 Остальные совпадения (сводно)

| ключ | строк | секции | примечание |
|---|---|---|---|
| `ztop` | 185 | .rdata,.text,INIT,PAGE | примеры: `ztop`, `ztop_ops_sta_rc_update`, `(ZTOP_MAC_CB->ba_add(rwnx_hw, BA_AGMT_RX`, `ZTOP` |
| `zt9612` | 9 | .rdata | примеры: `\??\C:\Program Files (x86)\ZTOPMICRO\zt9`, `zt9612`, `zt9612U`, `zt9612S` |
| `lmac` | 7 | .text | примеры: `[%s][CRIT]%s: Couldn't reset the LMAC ..`, `[%s][INFO]lmac:%u, mac1:%u, mac2:%u, phy`, `[%s][ERR]set lmac fw text addr fail`, `[%s][ERR]write lmac fw text fail` |
| `ace` | 175 | — | шум: `replace`, `interface`, `trace`, `space`…; единственное осмысленное — путь сборки `D:\\jenkins\\workspace\\aceV100_win_daily_build\\...` |
| `ver` | 221 | — | шум: `version`, `over`, `driver`, `server`…; осмысленное: `MM_VERSION_REQ/CFM`, `fw_build_ver`, `WDI_TLV_FIRMWARE_VERSION` |
| `me_` | 45 | — | шум: `frame_`, `time_`, `name_`…; команд `ME_*` нет |
| `SM_` | 0 | — | **не найдено** (ни одной строки) |

Полные списки шумовых совпадений — в `evidence/rwnx_strings.txt` (строки с меткой `NOIS`).

Полные таблицы для малых групп (zt9612* — 9 строк, lmac — 7 строк; ztop* — 185 строк, полный список в `evidence/rwnx_strings.txt`):

| offset | RVA | len | строка |
|---|---|---|---|
| 0xA8470 | 0xA9070 | 49 | `[%s][CRIT]%s: Couldn't reset the LMAC .. aborting` |
| 0xA87A0 | 0xA93A0 | 91 | `[%s][INFO]lmac:%u, mac1:%u, mac2:%u, phy1:%u, phy2:%u, max_sta:%u, max_vif:%u, features:%#x` |
| 0xAB740 | 0xAC340 | 35 | `[%s][ERR]set lmac fw text addr fail` |
| 0xAB770 | 0xAC370 | 32 | `[%s][ERR]write lmac fw text fail` |
| 0xB0910 | 0xB1510 | 63 | `[%s][ERR]send twt teardown request to lmac:error[%d]status[%d].` |
| 0xB0D20 | 0xB1920 | 45 | `[%s][ERR]send twt setup message to lmac fail.` |
| 0xB10E0 | 0xB1CE0 | 59 | `[%s][ERR]send twt setup request to lmac:ret[%d] status[%d].` |
| 0xD4F80 | 0xD6980 | 50 | `\??\C:\Program Files (x86)\ZTOPMICRO\zt9612_fw.bin` |
| 0xD5064 | 0xD6A64 | 6 | `zt9612` |
| 0xD5070 | 0xD6A70 | 7 | `zt9612U` |
| 0xD5078 | 0xD6A78 | 7 | `zt9612S` |
| 0xD5080 | 0xD6A80 | 7 | `zt9612E` |
| 0xD5088 | 0xD6A88 | 7 | `zt9612D` |
| 0xD5090 | 0xD6A90 | 7 | `zt9612T` |
| 0xD5098 | 0xD6A98 | 11 | `zt9612UV10C` |
| 0xD50A8 | 0xD6AA8 | 7 | `zt9612Y` |

## 2. Xref'ы (перекрёстные ссылки из кода на строки)

### 2.1 Методика и цифры

Скрипт `evidence/rwnx_xref.py` (capstone 5.0.7, pefile 2024.8.26, Python 3.14 venv):

1. Линейный проход capstone по всей `.text` (VA 0x140001000, raw size 0xD1200): декодировано **179741** инструкций.
2. Для каждой инструкции с операндом `[rip+disp]` вычисляется `target_VA = insn.address + insn.size + disp` (а также учитываются 64-битные непосредственные `imm64` в диапазоне образа). Всего таких целей: **14032**.
3. `target_RVA = target_VA − 0x140000000`; совпадение с началом строки (из шага 1) даёт xref «строка ← инструкция».
4. Границы функций — из `.pdata` (directory 3: RVA 0x20E000, размер 0x6810; 12-байтные RUNTIME_FUNCTION): **2220** функций. Инструкция относится к функции, в [Begin,End) которой лежит её RVA.
5. Дополнительно для каждой строки ищутся «слоты-указатели»: 8-байтные qword по всему файлу, равные VA строки (таблицы указателей в `.rdata`/`.data`), и xref'ы на сами слоты.

Результат: из 666 строк **570** имеют ≥1 прямой xref (всего **3094** xref-инструкций), у **96** прямых xref нет; у **72** строк есть слоты-указатели. Полный per-string лог: `evidence/rwnx_xref.log`, машинный вид: `evidence/rwnx_xref.json`.

### 2.2 Примеры xref (20 ключевых строк)

| строка | RVA строки | RVA insn (`lea`) | insn VA | функция [begin–end) |
|---|---|---|---|---|
| `rwnx_send_msg` | 0xA9280 | 0x5AC9 | 0x140005AC9 | 0x59F4–0x5B28 |
| `rwnx_send_reset` | 0xA92C0 | 0x5BE9 | 0x140005BE9 | 0x5BD0–0x5C57 |
| `rwnx_send_start` | 0xA92D0 | 0x7119 | 0x140007119 | 0x7100–0x71FC |
| `rwnx_send_version_req` | 0xA9380 | 0x7624 | 0x140007624 | 0x7600–0x76EE |
| `rwnx_send_add_if` | 0xA9400 | 0x4F10 | 0x140004F10 | 0x4EE0–0x4FF0 |
| `rwnx_send_remove_if` | 0xA9420 | 0x5B4F | 0x140005B4F | 0x5B30–0x5BC6 |
| `rwnx_send_key_add` | 0xA94C0 | 0x56D5 | 0x1400056D5 | 0x56A0–0x585D |
| `rwnx_send_key_add` | 0xA94C0 | 0x57DC | 0x1400057DC | 0x56A0–0x585D |
| `rwnx_send_key_del` | 0xA9540 | 0x587F | 0x14000587F | 0x5860–0x58F6 |
| `rwnx_send_sta_add` | 0xA9810 | 0x6F10 | 0x140006F10 | 0x6EE0–0x6F63 |
| `rwnx_send_sta_del` | 0xA9830 | 0x6F8F | 0x140006F8F | 0x6F70–0x7006 |
| `rwnx_send_set_edca` | 0xA95D0 | 0x6740 | 0x140006740 | 0x6710–0x67DD |
| `rwnx_send_set_vif_state` | 0xA9A70 | 0x6E41 | 0x140006E41 | 0x6E10–0x6ED3 |
| `rwnx_send_set_mode` | 0xA9A90 | 0x69F0 | 0x1400069F0 | 0x69D0–0x6A9F |
| `rwnx_send_set_mode` | 0xA9A90 | 0x6A1E | 0x140006A1E | 0x69D0–0x6A9F |
| `rwnx_send_set_ps_mode` | 0xA9AD0 | 0x6C20 | 0x140006C20 | 0x6C00–0x6C93 |
| `rwnx_ops_start` | 0xA8470 | 0x101D | 0x14000101D | 0x1000–0x10BD |
| `rwnx_ops_stop` | 0xA8520 | 0x10DD | 0x1400010DD | 0x10C0–0x1143 |
| `rwnx_ops_set_key` | 0xA8870 | 0x21F6 | 0x1400021F6 | 0x21C0–0x25D5 |
| `rwnx_mac80211_init` | 0xA8E60 | 0x2E8F | 0x140002E8F | 0x2E70–0x3140 |
| `rwnx_mac80211_init` | 0xA8E60 | 0x2ED8 | 0x140002ED8 | 0x2E70–0x3140 |
| `rwnx_register_hw` | 0xA8F30 | 0x3BDB | 0x140003BDB | 0x3BB4–0x3CDD |
| `rwnx_configfile_init` | 0xAA700 | 0xA510 | 0x14000A510 | 0xA4DC–0xA848 |
| `rwnx_rx_cmd_msg` | 0xB4150 | 0x1E53C | 0x14001E53C | 0x1E270–0x1E591 |
| `ztop_fw_download` | 0xAC670 | 0xE2C1 | 0x14000E2C1 | 0xE28C–0xE4BF |
| `ztop_send_get_fw_build_ver` | 0xA9730 | 0x79F0 | 0x1400079F0 | 0x79C8–0x7A37 |
| `ztop_send_get_fw_stat` | 0xA9710 | 0x7A51 | 0x140007A51 | 0x7A38–0x7AC1 |

Всего строк таблицы: 27. Пример проверки вручную (llvm-objdump): `evidence/objdump_func_key_add.txt`, строка `1400056d5: 48 8d 15 e4 3d 0a 00  leaq 0xa3de4(%rip), %rdx  # 0x1400a94c0` — цель 0x1400A94C0 = RVA 0xA94C0 = строка `rwnx_send_key_add` (off 0xA88C0).

### 2.3 Сводка по группам (сколько xref найдено на строку)

| группа | строк | с >=1 xref | всего xref | max xref/строка |
|---|---|---|---|---|
| rwnx* | 107 | 106 | 175 | 27 |
| fw_/FW_* | 28 | 20 | 20 | 1 |
| MM_SET*/MM_GET* | 42 | 0 | 0 | 0 |
| справочник команд (174) | 174 | 0 | 0 | 0 |
| ztop* | 185 | 173 | 2100 | 1806 |
| zt9612* | 9 | 0 | 0 | 0 |
| lmac* | 7 | 7 | 7 | 1 |
| ace* | 175 | 159 | 711 | 49 |
| ver* | 221 | 199 | 803 | 58 |

(Для строки «справочник команд (174)»: отдельный прогон capstone по `.text` — ни одна из 174 строк-имён команд не является целью `lea`; все они достижимы только через таблицы указателей §2.5. У 48 из них, попавших в фильтр ключей задания (`MM_SET*`/`MM_GET*`), `xref_count=0` в `rwnx_xref.json`.)

Строки с наибольшим числом xref (топ-8):

| строка | RVA | xref |
|---|---|---|
| `ZTOP` | 0xA8A50 | 1806 |
| `[ERR]%s: Failed check-sdata-in-driver check, flags: 0x%x` | 0xBD840 | 58 |
| `D:\jenkins\workspace\aceV100_win_daily_build\wifi_driver\src\os\windows\cfg80211\core.h` | 0xBFC60 | 49 |
| `D:\jenkins\workspace\aceV100_win_daily_build\wifi_driver\src\mac80211\mac80211_windows\cfg80211` | 0xBD4B0 | 40 |
| `D:\jenkins\workspace\aceV100_win_daily_build\wifi_driver\src\mac80211\mac80211_windows\util.c` | 0xBE780 | 35 |
| `D:\jenkins\workspace\aceV100_win_daily_build\wifi_driver\src\mac80211\mac80211_windows\ieee8021` | 0xBD530 | 30 |
| `D:\jenkins\workspace\aceV100_win_daily_build\wifi_driver\src\mac80211\mac80211_windows\chan.c` | 0xBEFD0 | 28 |
| `[%s][ERR]%s rwnx_hw is NULL` | 0xAE200 | 27 |

### 2.4 Ключевые строки БЕЗ прямых xref (достигаются через таблицы)

| строка | RVA | прямых xref | слоты-указатели (.data/.rdata) |
|---|---|---|---|
| `MM_VERSION_REQ` | 0xD5300 | 0 | 0xD4890(.rdata) |
| `MM_SET_EDCA_REQ` | 0xD54C0 | 0 | 0xD4940(.rdata) |
| `MM_GET_FW_STAT_REQ` | 0xD4480 | 0 | 0xD4C38(.rdata) |
| `fw_stat` | 0xD5F50 | 0 | 0xE5630(.data) |
| `fw_build_ver` | 0xD5F58 | 0 | 0xE5648(.data) |
| `MM_FW_INIT_REQ` | 0xD4400 | 0 | 0xD4C08(.rdata) |
| `rx_fw_pkt_cnt` | 0xD5868 | 0 | 0xE4BE8(.data) |

Вывод: строки `MM_*`/`DBG_*`/`SCAN_*`/`TWT_*`/`TDLS_*` **не адресуются `lea`-инструкциями напрямую** — на них ссылаются только элементы таблиц указателей в `.rdata` (см. §2.5). Строки `fw_stat`/`fw_build_ver` лежат в `.data`-слотах (CLI-таблица отладочных команд). `rwnx_settings.ini` — два .data-слота 0xFBAF0 и 0xFBB40 (дескрипторы конфигурации для zt9611 и zt9612: рядом слоты 0xFBAD8→`zt9611_fw.bin`, 0xFBB28→`zt9612_fw.bin`, 0xFBB58→`ztop_custom.ini`, 0xFBAE8=0x961100000000, 0xFBB38=0x961200000000).

### 2.5 Таблицы имён команд в `.rdata` (непрямые ссылки)

Найдены массивы 8-байтных указателей на строки-имена (по порядку перечисления enum):

| таблица | RVA начала | строк | первый / последний элемент |
|---|---|---|---|
| MM (TASK_MM) | 0xD4870 | 88 (слотов 90) | 0x0 `MM_RESET_REQ` … 0x59 `MM_CSA_TRAFFIC_IND` |
| DBG | 0xD4530 | 27 (слотов 27) | 0x0 `DBG_MEM_READ_REQ` … 0x1A `DBG_RRM_SCEN_UPLOAD_CFM` |
| SCAN | 0xD47C0 | 3 (слотов 3) | 0x0 `SCAN_START_REQ` … 0x2 `SCAN_DONE_IND` |
| TWT | 0xD47E8 | 7 (слотов 7) | 0x0 `TWT_SETUP_REQ` … 0x6 `TWT_CHANGE_TXQ_IND` |
| TDLS | 0xD4820 | 9 (слотов 9) | 0x0 `TDLS_CHAN_SWITCH_REQ` … 0x8 `TDLS_PEER_TRAFFIC_IND_CFM` |

Индексация подтверждена кодом — функция RVA 0x4B50 (без .pdata, хвост-переход на 0x4AC4 — печать строки трассы):

```
140004b50: 0f b7 02                 movzwl (%rdx),%eax      ; msg->id
140004b53: 4c 8d 0d 16 00 0e 00        leaq   0xe0016(%rip),%r9   ; 0x1400e4b70 — массив указателей на таблицы по задачам
140004b5a: 44 8b c0                 movl   %eax,%r8d
140004b5d: 25 ff 03 00 00           andl   $0x3ff,%eax        ; index = id & 0x3ff
140004b62: 49 c1 e8 0a              shrq   $0xa,%r8           ; task  = id >> 10
140004b66: 4f 8b 04 c1              movq   (%r9,%r8,8),%r8    ; table = tabs[task]
140004b6a: 4d 8b 04 c0              movq   (%r8,%rax,8),%r8   ; name  = table[index]
140004b6e: e9 51 ff ff ff           jmp    0x140004ac4        ; печать/возврат
```

(дизассемблер: `llvm-objdump.exe --arch-name=x86-64 -d --start-address=0x140004b20 --stop-address=0x140004b90 cabs/cab1/usbwifi_ndis650.sys`, см. `evidence/objdump_name_lookup_4b50.txt`)

Кто вызывает 0x4B50: 0x1E405 (ветка `rwnx_recv_cfm`, строка `[%s][DBG]>>> rwnx_recv_cfm id[%u]` RVA 0xB41C0) и 0x1E4D6 (ветка `rwnx_recv_ind`, RVA 0xB4220) внутри функции 0x1E270–0x1E591 (`rwnx_rx_cmd_msg`, RVA 0xA4150). Отсюда: 0x4B50 — `msg_id → имя` для трассы приёма ответов прошивки.

Массив по задачам в `.data` 0xE4B70: [0]=0xE4450, [1]=0xE48E0, [2]=0xE4880, [3]=0xE48A8 (все — .data, там лежат указатели на код), **[4]=0xD4870 (MM)**, [5]=0xD4530 (DBG), [6]=0xD47C0 (SCAN), [7]=0xD47E8 (TWT), [8]=0xD4820 (TDLS), [9]=0, [10]=0. То есть в этом форке MM-таблица стоит в слоте 4 ⇒ у wire-id MM-сообщений присутствует task-бит (id>>10 = 4): в `rwnx_send_msg` (0x59F4) сравниваются id 0x1007, 0x1810, 0x180C, 0x2808, 0x280C, 0x1C07 — все с task-битами (RVA 0x5A16…0x5A7D). Согласовано с этим: id 0x800 → task 2 (SCAN, таблица 0xD47C0, индекс 0 → `SCAN_START_REQ`), id 0x404 → task 1 (DBG, таблица 0xD4530, индекс 4 → `DBG_SET_MOD_FILTER_REQ`).

Проверка индексации MM-таблицы (значения в файле по адресам 0xD4870 + i*8):

| i | RVA слота | значение | имя |
|---|---|---|---|
| 0x0 | 0xD4870 | 0x1400D52C0 | `MM_RESET_REQ` |
| 0x4 | 0xD4890 | 0x1400D5300 | `MM_VERSION_REQ` |
| 0x6 | 0xD48A0 | 0x1400D5320 | `MM_ADD_IF_REQ` |
| 0xE | 0xD48E0 | 0x1400D53B0 | `MM_SET_FILTER_REQ` |
| 0x24 | 0xD4990 | 0x1400D5580 | `MM_KEY_ADD_REQ` |
| 0x25 | 0xD4998 | 0x1400D5590 | `MM_KEY_ADD_CFM` |
| 0x26 | 0xD49A0 | 0x1400D55A0 | `MM_KEY_DEL_REQ` |

Именно **i = 0x24 → `MM_KEY_ADD_REQ`** и **i = 0x25 → `MM_KEY_ADD_CFM`**, что совпадает с константами, которые передаёт `rwnx_send_key_add` (0x56A0): в аллокатор 0x1E1A8 → `ecx=0x24`, а в `rwnx_send_msg` → `r9d=0x25`, `r8d=1` (см. §3.1 и `evidence/objdump_func_key_add.txt`, RVA 0x5750/0x578B/0x5792/0x5828–0x583D).

### 2.6 Таблица указателей на обёртки `rwnx_send_*`

Прямых `call`/`jmp rel32` на обёртки нет у 38 из 45 (в т.ч. у `rwnx_send_key_add`, `rwnx_send_add_if`, `rwnx_send_sta_add`). Вызовы есть у 7: `rwnx_send_msg` — 58 `call` из самих обёрток; `rwnx_send_reset` — 2 (0x2B743, 0x2C56F); `rwnx_send_dbg_set_mod_filter_req` — 1 (0x2A372); `rwnx_send_dbg_set_sev_filter_req` — 1 (0x2A317); `rwnx_send_set_ps_mode` — 1 (0x1D08); `rwnx_send_version_req` — 1 (0x2B774); `rwnx_send_scan_state_req` — 2 `jmp`-хвоста (0x7257 из 0x7200 `rwnx_send_sw_scan_end_req` и 0x72B5 из 0x7260 `rwnx_send_sw_scan_start_req`, обе → 0x60D0). Вместо прямых вызовов обёртки лежат в таблице указателей в `.rdata`: **0xD56C8…0xD5828, 42 указателя** (непрерывные сегменты 0xD56C8–0xD5728 — 13, 0xD5740–0xD5748 — 2, 0xD5758–0xD5828 — 27), соседние слоты 0xD56D0→`rwnx_send_start` (0x7100), 0xD56E0→`add_if` (0x4EE0), 0xD56E8→`remove_if` (0x5B30), 0xD56F8→`key_add` (0x56A0), 0xD5700→`key_del` (0x5860), 0xD5728→`set_edca` (0x6710), 0xD5740→`sta_add` (0x6EE0), 0xD57B8→`set_vif_state` (0x6E10), 0xD57F8→`scan_req` (0x5E60). Ссылка на таблицу: `lea` в RVA 0x2C068 → 0xD56C0 ( и `lea` 0xB7C8 → 0xD5838).

## 3. Классификация

### 3.1 Что из строк — команды прошивки, что — хелперы `rwnx_send_*`

- **Команды прошивки (имена сообщений LMAC)** — только `.rdata`-справочник §1.3.1: `MM_*` (113), `DBG_*` (42), `TWT_*` (7), `TDLS_*` (9), `SCAN_*` (3). Это имена из `lmac_msg.h` (enum mm_msg_tag / dbg_msg_tag / scan_msg_tag …), которые драйвер печатает в трассе по id сообщения (0x4B50).
- **Хелперы Linux-драйвера rwnx** — строки `rwnx_send_*` (45 шт., `.text`, WPP-имена функций) и `rwnx_ops_*`/`rwnx_mac80211_init`/`rwnx_configfile_init`/`rwnx_register_hw` и т.п. — это имена функций портированного rwnx (RivieraWaves) / mac80211-порта; они не являются командами прошивки.
- **Vendor-расширения ZTOP** — `ztop_*`: `ztop_fw_download` (RVA 0xAC670, функция 0xE28C), `ztop_fw_core_stat_handle` (RVA 0xAD570, функция 0x10C80–0x10CEC), `ztop_fw_build_ver_handle` (RVA 0xAD590, функция 0x10CF0–0x10DBA), `ztop_send_get_fw_stat` (RVA 0xA9710, функция 0x7A38), `ztop_send_get_fw_build_ver` (RVA 0xA9730, функция 0x79C8), `ztop_send_fw_msg` (RVA 0xB4040, функция 0x1EE4C), `ztop_send_power_down_msg` (RVA 0xA9D50, функция 0x7D40 — вызывает `rwnx_send_msg`), плюс `ztop ops tx enter`, `ztop_ops_tx`, `ztop_ops_sta_rc_update`, `ztop_none_rc`. CLI-команды: `fw_stat`, `fw_build_ver`, `hci_reset`, `sideroad`, `hcidma`, `msg` (строка `support cmd: msg / sideroad / hcidma {dev_id} / fw_stat {dev_id} / hci_reset {dev_id}` RVA 0xAD480, xref в 0x10BAB, функция 0x10BA0).

### 3.2 Сверка с Linux rwnx (RivieraWaves / AIC8800): совпадение имён и сигнатур

Внешний источник (первоисточник кода, открытый патч AIC8800, `rwnx_msg_tx.c` / `rwnx_msg_tx.h` / `lmac_msg.h`): `https://lore-kernel.gnuweeb.org/linux-wireless/889d77ac490250ef796dae67cad0a828e9552cb2.1787903339.git.yanli.yang@bedmex.com/` (и DeepWiki `https://deepwiki.com/shenmintao/aic8800d80/4.2-firmware-message-interface-(rwnx_msg_tx-rwnx_msg_rx)`). Формула id: `lmac_msg_id_t = task<<10 | index` (`LMAC_FIRST_MSG(task) = task << 10`, `MSG_I(msg) = msg & 0x3ff`, `MSG_T(msg) = msg >> 10`), `DRV_TASK_ID = 100 (0x64)`.

Совпадение имён (все 45 имён `rwnx_send_*` в драйвере совпадают с именами функций Linux-файла `rwnx_msg_tx.c`; строка = доказательство родства кода): `rwnx_send_reset`, `rwnx_send_start`, `rwnx_send_version_req`, `rwnx_send_add_if`, `rwnx_send_remove_if`, `rwnx_send_key_add`, `rwnx_send_key_del`, `rwnx_send_sta_add`, `rwnx_send_sta_del`, `rwnx_send_set_filter`, `rwnx_send_set_channel` (в этом билде набор chanctx: `add_chanctx`/`del_chanctx`/`link_chanctx`/`unlink_chanctx`/`update_chanctx`/`sched_chanctx`), `rwnx_send_set_edca`, `rwnx_send_set_mu_edca`, `rwnx_send_set_mode`, `rwnx_send_set_vif_state`, `rwnx_send_set_bssid`, `rwnx_send_set_beacon_int`, `rwnx_send_set_br` (basic rates), `rwnx_send_set_slottime`, `rwnx_send_set_idle`, `rwnx_send_set_power`, `rwnx_send_set_ps_mode`, `rwnx_send_set_ps_options`, `rwnx_send_dtim_req`, `rwnx_send_tim_update`, `rwnx_send_set_bss_color`, `rwnx_send_ba_add`, `rwnx_send_ba_del`, `rwnx_send_roc`, `rwnx_send_cancel_roc`, `rwnx_send_scan_req`, `rwnx_send_scan_cancel_req`, `rwnx_send_scan_state_req`, `rwnx_send_sw_scan_start_req`, `rwnx_send_sw_scan_end_req`, `rwnx_send_sta_rc_update`, `rwnx_send_cfg_rssi_req`, `rwnx_send_dbg_set_mod_filter_req`, `rwnx_send_dbg_set_sev_filter_req`, `rwnx_send_msg` (в Linux: static `rwnx_send_msg`). Прочие строки-имена — из других файлов Linux rwnx: `rwnx_msg_rx.c` (`rwnx_rx_cmd_msg`, `rwnx_rx_scan_done_ind`, `rwnx_rx_chan_switch_ind`, `rwnx_rx_chan_pre_switch_ind`, `rwnx_rx_remain_on_channel_exp_ind`, `rwnx_rx_prm_tbtt_ind`, `rwnx_rx_dbg_error_ind`), `rwnx_main.c` (`rwnx_ops_start/stop/add_interface/remove_interface/sta_add/sta_remove/set_key/conf_tx/config/bss_info_changed/configure_filter/ampdu_action/…`, `rwnx_configfile_init`, `rwnx_register_hw`, `rwnx_unregister_hw`, `rwnx_restart_hw`), `rwnx_txq.c` (`rwnx_ipc_tx_drain`), `rwnx_defs/…` (`rwnx_handle_dynparams`). Пути компиляции в строках: `...\src\core\rwnx_msg_tx.c` (RVA 0xA9300), `...\src\core\rwnx_main.c` (RVA 0xA84D0), `...\src\core\rwnx_txq.c` (RVA 0xA9E80), `...\src\mac80211\mac80211_windows\mlme.c` (RVA 0xBDF40-? — строка `D:\jenkins\workspace\aceV100_win_daily_build\wifi_driver\src\mac80211\mac80211_windows\mlme.c`, RVA 0xC09C0), `...\src\os\windows\cfg80211\core.h` (RVA 0xC6? — см. строку RVA 0xBFC60) — т.е. исходники попали в билд как есть.

### 3.3 Проверка соответствия «обёртка → id → имя команды» (автоматическая, `evidence/rwnx_msglen.py`)

Для каждой обёртки найден вызов аллокатора 0x1E1A8 и непосредственное значение, записываемое в `ecx` перед ним (это id сообщения); id расшифрован через MM-таблицу `.rdata 0xD4870` (index = id). Результат (`evidence/rwnx_msglen.log`):

| обёртка (имя из WPP-строки) | func RVA | id (ecx) | имя из MM-таблицы |
|---|---|---|---|
| `rwnx_send_add_chanctx` | 0x4D40 | 0x33 | `MM_CHAN_CTXT_ADD_REQ` |
| `rwnx_send_add_if` | 0x4EE0 | 0x6 | `MM_ADD_IF_REQ` |
| `rwnx_send_ba_add` | 0x4FF0 | 0x28 | `MM_BA_ADD_REQ` |
| `rwnx_send_ba_del` | 0x50F0 | 0x2a | `MM_BA_DEL_REQ` |
| `rwnx_send_cancel_roc` | 0x5200 | 0x46 | `MM_REMAIN_ON_CHANNEL_REQ` |
| `rwnx_send_cfg_rssi_req` | 0x52C0 | 0x56 | `MM_CFG_RSSI_REQ` |
| `rwnx_send_del_chanctx` | 0x5530 | 0x35 | `MM_CHAN_CTXT_DEL_REQ` |
| `rwnx_send_dtim_req` | 0x5600 | 0x12 | `MM_SET_DTIM_REQ` |
| `rwnx_send_key_add` | 0x56A0 | 0x24 | `MM_KEY_ADD_REQ` |
| `rwnx_send_key_del` | 0x5860 | 0x26 | `MM_KEY_DEL_REQ` |
| `rwnx_send_link_chanctx` | 0x5900 | 0x37 | `MM_CHAN_CTXT_LINK_REQ` |
| `rwnx_send_remove_if` | 0x5B30 | 0x8 | `MM_REMOVE_IF_REQ` |
| `rwnx_send_roc` | 0x5C60 | 0x46 | `MM_REMAIN_ON_CHANNEL_REQ` |
| `rwnx_send_sched_chanctx` | 0x6150 | 0x3d | `MM_CHAN_CTXT_SCHED_REQ` |
| `rwnx_send_set_beacon_int` | 0x6250 | 0x14 | `MM_SET_BEACON_INT_REQ` |
| `rwnx_send_set_br` | 0x6300 | 0x16 | `MM_SET_BASIC_RATES_REQ` |
| `rwnx_send_set_bssid` | 0x64A0 | 0x18 | `MM_SET_BSSID_REQ` |
| `rwnx_send_set_edca` | 0x6710 | 0x1a | `MM_SET_EDCA_REQ` |
| `rwnx_send_set_filter` | 0x67E0 | 0xe | `MM_SET_FILTER_REQ` |
| `rwnx_send_set_idle` | 0x6930 | 0x22 | `MM_SET_IDLE_REQ` |
| `rwnx_send_set_mode` | 0x69D0 | 0x1c | `MM_SET_MODE_REQ` |
| `rwnx_send_set_power` | 0x6B40 | 0x2e | `MM_SET_POWER_REQ` |
| `rwnx_send_set_ps_mode` | 0x6C00 | 0x31 | `MM_SET_PS_MODE_REQ` |
| `rwnx_send_set_ps_options` | 0x6CA0 | 0x4b | `MM_SET_PS_OPTIONS_REQ` |
| `rwnx_send_set_slottime` | 0x6D70 | 0x20 | `MM_SET_SLOTTIME_REQ` |
| `rwnx_send_set_vif_state` | 0x6E10 | 0x1e | `MM_SET_VIF_STATE_REQ` |
| `rwnx_send_sta_del` | 0x6F70 | 0xc | `MM_STA_DEL_REQ` |
| `rwnx_send_start` | 0x7100 | 0x2 | `MM_START_REQ` |
| `rwnx_send_tim_update` | 0x72C0 | 0x41 | `MM_TIM_UPDATE_REQ` |
| `rwnx_send_unlink_chanctx` | 0x7390 | 0x39 | `MM_CHAN_CTXT_UNLINK_REQ` |
| `rwnx_send_update_chanctx` | 0x7460 | 0x3b | `MM_CHAN_CTXT_UPDATE_REQ` |
| `rwnx_send_version_req` | 0x7600 | 0x4 | `MM_VERSION_REQ` |

Итого подтверждено 32 обёрток (имя обёртки и имя команды совпадают по смыслу; id = индекс в MM-таблице). Не сопоставлены автоматически (id не в MM-таблице или не найден перед вызовом): rwnx_send_dbg_set_mod_filter_req id=0x404; rwnx_send_dbg_set_sev_filter_req id=0x406; rwnx_send_msg id=None; rwnx_send_reset id=None; rwnx_send_scan_cancel_req id=0x803; rwnx_send_scan_req id=0x800; rwnx_send_scan_state_req id=0x7f; rwnx_send_set_bss_color id=0x67; rwnx_send_set_mu_edca id=0x61; rwnx_send_sta_add id=None; rwnx_send_sta_rc_update id=0x69; rwnx_send_sw_scan_end_req id=None; rwnx_send_sw_scan_start_req id=None. Разбор вручную: `rwnx_send_reset` — `xor ecx,ecx` (id 0, `MM_RESET_REQ`); `rwnx_send_scan_req` id 0x800 → task 2, индекс 0 → `SCAN_START_REQ`; `rwnx_send_scan_cancel_req` id 0x803 → task 2, индекс 3; `rwnx_send_dbg_set_mod_filter_req` id 0x404 → task 1, индекс 4 → `DBG_SET_MOD_FILTER_REQ`; `rwnx_send_dbg_set_sev_filter_req` id 0x406 → `DBG_SET_SEV_FILTER_REQ`; `rwnx_send_sta_add` — id 0xa (`MM_STA_ADD_REQ`, см. таблицу: индекс 0xa); `rwnx_send_set_mu_edca` id 0x61, `sta_rc_update` 0x69, `set_bss_color` 0x67, `scan_state_req` 0x7f — MM-индексы за пределами первых 90 слотов (имена в .rdata есть, но правее разобранного окна таблицы).

## 4. Вывод: как формируется интерфейс host ↔ firmware

### 4.1 Факты (подтверждено смещениями/дизассемблером)

1. **Сообщение прошивке** = `lmac_msg`-формат RivieraWaves: `id`, `dest_id`, `src_id`, `param_len`, `param[]`. В этом билде аллокатор 0x1E1A8 (`rwnx_msg_zalloc`-аналог) пишет заголовок: `movl $0x40000,(%rbx)` (0x1E212), `movw %si,0x14(%rbx)` — id, `movw %r15w,0x16(%rbx)` — dest, `movw %r14w,0x18(%rbx)` — src, `movw %bp,0x1a(%rbx)` — param_len, param — с 0x1C; в тестовом вызове `rwnx_send_key_add`: `ecx=id=0x24`, `rdx=dest=0` (TASK_MM), `r8d=src=0x64=100` (DRV_TASK_ID), `r9d=param_len=0x27` (RVA 0x574E–0x575B).
2. **Отправка**: `rwnx_send_msg` (0x59F4–0x5B28): берёт `msg->id` из `-0x8(%rdx)` (0x5A12), проверяет id по списку (маска 0x41..0x79 + id 0x1810/0x180C/0x1007/0x2808/0x280C/0x1C07/0x41B/0x41D/0x84/0x69 → признак в `bl`, 0x5A16–0x5A93), инкрементирует счётчик 0x1400FE648 (0x5AA3), складывает структуру запроса в стек (offset 0x20: флаг, offset 0x28: msg, offset 0x30: `0x3c` = id? слово 0x003c при r9b=1) и вызывает 0x1ED88 (0x5B0E), которая, в свою очередь, вызывает 0x1E594 (0x1EE3F) — низкоуровневая отправка/очередь IPC (в строке WPP есть `rwnx_send_msg` RVA 0xA9280 и `rwnx_recv_ack/cfm/ind` — RVA 0xB4160/0xB41C0/0xB4220).
3. **Приём**: `rwnx_rx_cmd_msg` (0x1E270–0x1E591, строка RVA 0xB4150; assert-путь указывает файл `...\src\core\msg\ztop_msg.c`, RVA 0xB3A60) разбирает ответы: `rwnx_recv_ack` (`msg ack len[%u] err!`), `rwnx_recv_cfm` (0x1E3EC-ветка, вызов `0x4B50` по имени `rwnx_recv_cfm id[%u]`), `rwnx_recv_ind` (0x1E4C4-ветка, вызов `0x4B50`), `cfm msg handler error`, `ind msg handler error`, `unexpected sideroad type %d!`. Печать имени сообщения — функция 0x4B50 (таблица 0xE4B70, §2.5).
4. **Что host готовит и отправляет в прошивку** (по найденным обёрткам/ids): конфигурация MAC-контекста и ключей — `MM_KEY_ADD_REQ` (0x24), `MM_KEY_DEL_REQ` (0x26) — **единственный** путь для ключей: в `rwnx_send_key_add` (0x56A0–0x585D) выделяется 0x27 байт (0x5753 `leal 0x27(%rdx),%r9d`; там же 0x5750 `leal 0x24(%rdx),%ecx` — id, 0x5757 `leal 0x64(%rdx),%r8d` — src_id=0x64), структура обнуляется (`xorps/movups` по 0..0x1F, 0x5770–0x577F), заполняются байтовые поля (0x5786 `cmpb $-1,%bl` — проверка sta_idx != 0xFF → default/pairwise; 0x578B/0x5792 — копирование key_idx/поля; 0x57A0–0x57B9 — `memcpy` (call 0xA81C0) поля ключа; 0x57B2/0x57AE/0x57C7/0x57CB — cipher_suite, inst_nbr, pairwise/spp), затем `rwnx_send_msg(hw, msg, 1, 0x25, cfm)` (0x5820–0x583D, r9d=0x25, r8d=1). Поля структуры (по аналогии с Linux `struct mm_key_add_req`: key_idx, sta_idx, key{len,array}, cipher_suite, inst_nbr, spp, pairwise) — **гипотеза о раскладке**, подтверждённая только размером 0x27 и совпадением имени/сигнатуры; сама раскладка по смещениям не проверялась.
5. Прочие команды, найденные по строкам/обёрткам: ADD_IF/REMOVE_IF (0x6/0x8), STA_ADD/STA_DEL (0xA/0xC), SET_FILTER (0xE), SET_DTIM/SET_BEACON_INT/SET_BASIC_RATES/SET_BSSID/SET_EDCA/SET_MODE/SET_VIF_STATE/SET_SLOTTIME/SET_IDLE/SET_POWER/SET_PS_MODE/SET_PS_OPTIONS, BA_ADD/BA_DEL, CHAN_CTXT_ADD/DEL/LINK/UNLINK/UPDATE/SCHED, TIM_UPDATE, REMAIN_ON_CHANNEL, SCAN_START/SCAN_CANCEL/SCAN_STATE, DBG_SET_MOD/SEV_FILTER, CFG_RSSI, STA_RC_UPDATE, SET_BSS_COLOR, SET_MU_EDCA, START, VERSION, RESET; TWT_SETUP/TEARDOWN/READ_TSF/CHANGE_TXQ; TDLS_CHAN_SWITCH/CANCEL/PEER_PS/PEER_TRAFFIC — имена в таблицах `.rdata`, id по ним видны в соответствующих обёртках (§3.3). Команд с именами `SM_*`, `ME_*`, `LMAC_*`, `*SAE*`, `*PMKID*`, `*AUTH*` — **не найдено**.

### 4.2 SAE / auth: что в драйвере, что делегировано прошивке

- **Факт**: обработчик `WDI_OID_SET_SAE_AUTH_PARAMS` — функция 0x90E80–0x9128E (строка RVA 0xCEA10; xref-ы 0x90E9A, 0x90FB8, 0x910C7, 0x911B2, 0x91212). Внутри: разбор TLV, ветки `WDI_SAE_REQUEST_TYPE_CONFIRM_REQUEST` (RVA 0xCEA90, xref 0x910B8) и `WDI_SAE_REQUEST_TYPE_COMMIT_REQUEST` (RVA 0xCEA30, xref 0x91140), проверка `Unsupported GroupID: %d` (RVA 0xCEA60, xref 0x911D4), `Invalid SAERequestType: %d` (0xCEB30), `SAERequestType: %d, SAEStatus: %d` (0xCEB00), `Invalid SAERequestType: %d, SAEStatus: %d` (0xCEAC0); вызовы: 0x894CC (0x910D7, 0x91219) — hex-парсер строки в буфер (виден код с `divw` на 10 и цифрами, 0x894E8–0x8952E), 0x897B8 (0x910E7, 0x91229) — выделение 16 байт (call 0x9B3F9 с r9d=0x10) и сохранение указателя; 0xA81C0 (memcpy) в 0x9125A/0x9126F/0x91284. **Ни одного вызова `rwnx_send_*`/0x1E1A8/0x59F4 из 0x90E80 нет** (проверено `rwnx_funcs.py` и полным call-графом обёрток: у 38/45 обёрток вообще 0 прямых call-сайтов).
- **Факт**: SAE-логика MLME — в портированном mac80211: функция 0x58BA4–0x58E82 содержит строку `[INFO]%s: SAE peer confirmed` (RVA 0xC12B0, xref 0x58E3A), `unexpected authentication state: alg %d (expected %d) transact %d (expected %d)` (RVA 0xC11F0, 0x58C89), `denied authentication (status %d)` (0xC1250, 0x58D16), `invalid auth alg %d` (0xC1290, 0x58DBA), путь файла `...\mac80211\mac80211_windows\mlme.c` (RVA 0xC09C0), вызовы 0x7F85C, 0x54184, 0x54B24, 0x56050; функция 0x8520C–0x8552E — `cfg80211_sme_rx_auth` (строка RVA 0xC91B0), `SAE: Unexpected auth transaction number: %u` (RVA 0xC91F0, xref 0x854D9), `cfg80211_sme_rx_assoc_resp` (0xC9220); функция 0x75968–0x75E75 — `IHV_Infra_Set_Connect` (строка 0xC5C40), выводит `===> WLAN_CIPHER_SUITE_CCMP with SAE (WPA3-Personal)` (RVA 0xC5D40, xref 0x75BD7), `===> WLAN_CIPHER_SUITE_CCMP` (0xC5D20), `===> WLAN_CIPHER_SUITE_TKIP` (0xC5D80), `===> Unknown UnicastAlgorithm = %d` (0xC5DA0), `===> WLAN_CIPHER_SUITE_WEP40 or ...` (0xC5CE0), `cfg80211_connect fail. ret %d` (0xC5DD0); функция 0x7543C–0x754BE — `[%s]SAESemaphore released` (RVA 0xC5E20, xref 0x7549B); функция 0x9ABEC–0x9AD39 — `GenerateWdiIndicationSaeAuthParamsNeeded failed with status 0x%08X` (RVA 0xD2030, xref 0x9ACAA), `Invalid trans value: %d` (0xD2010), вызов 0x94224.
- **Факт**: WDI TLV-справочник (`.rdata`, указатели в таблицах, xref-ы в 0xA5DB3…0xA6540): `WDI_TLV_SAE_REQUEST_TYPE` (0xDD6D8), `WDI_TLV_SAE_COMMIT_REQUEST` (0xDD6F8), `WDI_TLV_SAE_CONFIRM_REQUEST` (0xDD718), `WDI_TLV_SAE_FINITE_CYCLIC_GROUP` (0xDE588), `WDI_TLV_SAE_SCALAR` (0xDE5A8), `WDI_TLV_SAE_ELEMENT` (0xDE5C0), `WDI_TLV_SAE_ANTI_CLOGGING_TOKEN` (0xDE5D8), `WDI_TLV_SAE_SEND_CONFIRM` (0xDE5F8), `WDI_TLV_SAE_CONFIRM` (0xDE618), `WDI_TLV_SAE_STATUS` (0xDD6C0), `WDI_TLV_SAE_COMMIT_RESPONSE` (0xDD680), `WDI_TLV_SAE_CONFIRM_RESPONSE` (0xDD6A0), `WDI_TLV_SAE_INDICATION_TYPE` (0xDD660), `WDI_TLV_OWE_DH_IE` (0xDE728), `WDI_TLV_PMKID` (0xDE740), `OID_WDI_SET_SAE_AUTH_PARAMS` (0xFDBB8, .data) — т.е. **WDI-интерфейс для SAE/PMKID/OWE в драйвере объявлен и разбирается host-стороной**.
- **Факт (не найдено)**: ни одной строки/обёртки/команды прошивки для SAE, PMKID, 802.1X, auth, OWE (кроме `MM_SET_*`/`MM_KEY_*`: `MM_KEY_ADD`, `MM_KEY_DEL`). В таблицах имён команд нет `SM_*`/`ME_*`/`*SAE*`/`*AUTH*`.
- **Гипотеза (не проверена динамически)**: SAE commit/confirm и PMKID обрабатываются целиком в host-стороне (mac80211-порт: `mlme.c`/`cfg80211`-порт + WDI SAE OID), а прошивка получает только итоговый ключ (MM_KEY_ADD с `cipher_suite`) и команды управления MAC; т.е. SAE не «делегирован прошивке». Это согласуется с отсутствием SAE-команд в справочнике имён и с отсутствием вызовов msg_tx из обработчика 0x90E80, но требует проверки динамикой (ETW/WPP-трасса в Wave B) — статически нельзя исключить непрямой путь (например, через указатель в таблице 0xD56C8 или через mac80211-ops callback).

### 4.3 Отдельно: где хост формирует данные для ключей/IE

- `WDI_TLV_CIPHER_KEY_GCMP_256_KEY`/`WDI_TLV_PMKID`/`WDI_TLV_OWE_DH_IE` — имена WDI TLV (разбор в host-стороне, см. §4.2). Ключ в прошивку уходит как `MM_KEY_ADD_REQ` (cipher_suite + key material + pairwise/inst_nbr); SAE-элементы (commit/confirm) в прошивку не уходят (не найдено).
- IE для (re)assoc формируются в mac80211-порте (функции семейства `IHV_Infra_Set_Connect` 0x75968 и `rwnx_ops_bss_info_changed`/`rwnx_ops_config` — имена WPP в `.text`). Проверка «какие именно IE» — вне рамок S4.

## 5. Скрипты, логи, фрагменты дизассемблера

Всё в `out/wave-a/S4/evidence/`:

| файл | что | команда запуска |
|---|---|---|
| `rwnx_strings.py` | извлечение ASCII/UTF-16LE строк + фильтр по ключам + RVA по секциям | `python rwnx_strings.py cabs/cab1/usbwifi_ndis650.sys out/wave-a/S4/evidence/rwnx_strings.txt out/wave-a/S4/evidence/rwnx_strings.json` |
| `rwnx_strings.txt` / `.json` / `.log` | полный список 666 совпадений (offset, RVA, len, enc, секция, строка) и сводка | — |
| `rwnx_xref.py` | capstone-проход по `.text`, rip-relative цели, `.pdata`-функции, слоты-указатели | `python rwnx_xref.py cabs/cab1/usbwifi_ndis650.sys out/wave-a/S4/evidence/rwnx_xref` |
| `rwnx_xref.json` / `rwnx_xref.log` | 666 строк: xref-инструкции (RVA, тип, мнемоника, функция [begin–end)), слоты-указатели | — |
| `rwnx_extra.py` / `rwnx_extra.json` / `.log` | SAE/auth/key-строки (229) + их xref + карта 45 обёрток `rwnx_send_*` → функция | `python rwnx_extra.py cabs/cab1/usbwifi_ndis650.sys out/wave-a/S4/evidence/rwnx_extra` |
| `rwnx_funcs.py` / `rwnx_funcs_sae.log` | сводка по функциям: диапазон из `.pdata`, прямые вызовы, lea на строки | `python rwnx_funcs.py cabs/cab1/usbwifi_ndis650.sys 0x90e80,0x894cc,0x897b8,0x58ba4,0x8520c,0x75968,0x7543c,0x9abec out/.../rwnx_funcs_sae.log` |
| `rwnx_callers.py` / `rwnx_callers.log` | прямые call-сайты 45 обёрток (оказалось: почти все адресуются через таблицу) | `python rwnx_callers.py cabs/cab1/usbwifi_ndis650.sys out/wave-a/S4/evidence/rwnx_callers.log` |
| `rwnx_msglen.py` / `rwnx_msglen.log` | id, передаваемый каждой обёрткой в аллокатор 0x1E1A8, и его расшифровка по MM-таблице | `python rwnx_msglen.py cabs/cab1/usbwifi_ndis650.sys out/wave-a/S4/evidence/rwnx_msglen.log` |
| `rwnx_gen_md.py` | генератор этого файла из JSON-ов | `python rwnx_gen_md.py cabs/cab1/usbwifi_ndis650.sys out/wave-a/S4/evidence out/wave-a/S4/rwnx_interface.md` |
| `objdump_msg_tx_4d40_5c60.txt` | `llvm-objdump --arch-name=x86-64 -d --start-address=0x140004d40 --stop-address=0x140005c60` | — |
| `objdump_func_key_add.txt` | `--start-address=0x1400056a0 --stop-address=0x140005860` (rwnx_send_key_add) | — |
| `objdump_func_send_msg.txt` | `--start-address=0x1400059f4 --stop-address=0x140005b30` (rwnx_send_msg) | — |
| `objdump_func_add_if.txt`, `objdump_func_reset.txt` | `add_if` 0x4EE0–0x4FF0, `reset` 0x5BD0–0x5C57 | — |
| `objdump_func_90e80_sae_oid.txt` | `--start-address=0x140090e80 --stop-address=0x140091300` (WDI_OID_SET_SAE_AUTH_PARAMS) | — |
| `objdump_name_lookup_4b50.txt` | `--start-address=0x140004ac4 --stop-address=0x140004b90` (0x4B50 — поиск имени по id) | — |

## 6. Ограничения / что не проверено

- Разбор `rwnx_send_msg`: поле `0x3c` (слово в стеке на rsp+0x30) и точная сигнатура 0x1E1A8/0x1ED88/0x1E594 определены по аналогии с Linux rwnx и по коду; имена функций восстановлены по WPP-строкам, а не по символам (PDB-путь `...\x64\Release\usbwifi_ndis650.pdb` есть в `.rdata` RVA 0xDF48C, но символов в PE нет).
- Точная раскладка `struct mm_key_add_req` по смещениям не подтверждена; подтверждены только размер 0x27, набор записываемых полей и соответствие имён Linux-коду.
- Вопрос «есть ли непрямой путь из SAE-обработчика 0x90E80 в прошивку» (через таблицу 0xD56C8, callback-и mac80211-операций) статически не закрыт полностью: прямых вызовов msg_tx нет, но 0x894CC/0x897B8 — локальные функции (hex-парсер/аллокатор), и их конечные эффекты (глобальные переменные, из которых потом могли бы читать другие потоки) не трассировались.
- Соответствие «task-индекс → слот массива 0xE4B70» (MM в слоте 4) — наблюдение; задача не проверялась по lmac_msg.h этого форка (его в билде нет).
- Номера id для MM-команд за пределами первых 90 слотов таблицы (SET_MU_EDCA 0x61, SET_BSS_COLOR 0x67, STA_RC_UPDATE 0x69, SCAN_STATE_REQ 0x7f) расшифрованы по вычисленному id, но имена в таблице не сверены по месту.

