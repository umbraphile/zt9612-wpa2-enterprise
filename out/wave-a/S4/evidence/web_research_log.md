# web_research_log.md — лог запросов и URL (S4)

Дата доступа: 2026-12-17. Инструменты: `web_search`, `web_extract`, `urllib` (raw.githubusercontent / GitHub API).
Все URL ниже либо успешно извлечены (`web_extract`), либо явно помечены как 404/недоступные.

## Запросы web_search (по порядку)

1. `wditypes.h WDI_AUTH_ALGO_RSNA_PSK enum value 6`
2. `WDI_AUTH_ALGO_WPA3_SAE enum numeric value wditypes`
3. `"WDI_TLV_AUTH_ALGORITHM_LIST" site:learn.microsoft.com`
4. `"WDI_TLV_CIPHER_ALGORITHM_LIST" site:learn.microsoft.com`
5. `WDI_OID_SET_SAE_AUTH_PARAMS site:learn.microsoft.com`
6. `WDI_TLV_SAE_COMMIT_REQUEST site:learn.microsoft.com`
7. `WDI_TLV_PMKID_LIST site:learn.microsoft.com`
8. `WDI_TLV_OWE_DH_IE site:learn.microsoft.com`
9. `"WDI_AUTH_ALGO_WPA3_ENT_192" "WDI_AUTH_ALGO_OWE" enum`
10. `"WDI_AUTH_ALGO_UNKNOWN" "WDI_AUTH_ALGO_80211_OPEN"`
11. `"WDI_CIPHER_ALGO_GCMP_256" "WDI_CIPHER_ALGO_BIP_GMAC_128"`
12. `wditypes.h "WDI_AUTH_ALGO_IHV_START" 0x80000000`
13. `"WDI_AUTH_ALGO_RSNA_PSK"`
14. `site:learn.microsoft.com windows-hardware drivers OWE opportunistic wireless encryption WDI`
15. `site:learn.microsoft.com WDI 802.1X port authorization miniport EAPOL`
16. `site:learn.microsoft.com "WPA3-Enterprise 192-bit" Windows drivers`
17. `site:learn.microsoft.com WDI_TLV_AUTH_CIPHER_PAIR_LIST`
18. `site:learn.microsoft.com "PortAuthorization" WDI`
19. `site:learn.microsoft.com WDI_TLV_STATION_ATTRIBUTES MFPCapable`
20. `github rwnx_main.c rwnx_msg_tx.c rwnx_cfg80211.c repository`
21. `"rwnx_send_sae" OR "rwnx_send_me_" github`
22. `VeriSilicon rwnx linux driver github`
23. `aceV100 wifi driver rwnx`
24. `ZT9612 wifi chip`
25. `"ZT9612" OR "aceV100" github`
26. `"WPA3-Enterprise 192-bit mode" site:learn.microsoft.com`
27. `Windows 10 1903 WPA3 support WPA3-Enterprise 192-bit mode`
28. `Wi-Fi Alliance WPA3 specification 192-bit AKM suite 00-0F-AC:12 GCMP-256 BIP-GMAC-256`
29. `WPA3 Enterprise 192-bit Suite-B AKM 00-0F-AC 12`
30. `IEEE 802.11 AKM suite selector 00-0F-AC:12 Suite B 192-bit`
31. `site:learn.microsoft.com windows-hardware "EAPOL" WDI miniport`
32. `site:learn.microsoft.com windows-hardware drivers WDI overview miniport 802.11 station`
33. `site:learn.microsoft.com windows-hardware drivers "WDI" "host" "miniport" architecture MLME`
34. `"WDI" "port authorization" OR "WDI_SET_PORT_AUTHORIZATION" OR "OID_WDI_SET_PORT"`
35. `"WDI_SET_PORT_AUTHORIZATION"`
36. `site:learn.microsoft.com windows-hardware drivers WDI supplicant 802.1X host handles`
37. `site:learn.microsoft.com "WDI_TLV_PM_PROTOCOL_RSN_OFFLOAD_KEYS" EAPOL`
38. `site:learn.microsoft.com windows-hardware drivers "WPA3-Enterprise" WDI`
39. `"OID_WDI_TASK_CONNECT_BY_BSS_ENTRY"`
40. `"WDI_SAE_REQUEST_TYPE"` / `"WDI_SAE_INDICATION_TYPE"` / `"WDI_TLV_SAE_COMMIT_RESPONSE"` / `"WDI_TLV_SAE_REQUEST_TYPE"`
41. `"ACEV100"`, `"acev100" wifi`, `兆通微 ACEV100 驱动`
42. `site:github.com VeriSilicon rwnx OR "linux-rwnx"`, `"rwnx_karst"`

GitHub API (поиск): `search/repositories?q=rwnx+driver | zt9612 | acev100 | ztop+wifi`.

## Проверенные URL (web_extract / raw fetch, все 200)

### Microsoft Learn
- https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wditypes/ne-wditypes-_wdi_auth_algorithm
- https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/dot11wificxtypes/ne-dot11wificxtypes-wdi_auth_algorithm (числа!)
- https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wditypes/ne-wditypes-_wdi_cipher_algorithm
- https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/dot11wificxtypes/ne-dot11wificxtypes-wdi_cipher_algorithm (числа!)
- https://learn.microsoft.com/en-us/windows/win32/nativewifi/dot11-auth-algorithm
- https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wditypes/ne-wditypes-_wdi_sae_request_type
- https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wditypes/ne-wditypes-_wdi_sae_indication_type
- https://learn.microsoft.com/en-us/windows-hardware/drivers/network/wpa3-sae-authentication
- https://learn.microsoft.com/en-us/windows-hardware/drivers/network/oid-wdi-set-sae-auth-params
- https://learn.microsoft.com/en-us/windows-hardware/drivers/network/ndis-status-wdi-indication-sae-auth-params-needed
- https://learn.microsoft.com/en-us/windows-hardware/drivers/network/wdi-tlv-sae-commit-request
- https://learn.microsoft.com/en-us/windows-hardware/drivers/network/wdi-tlv-sae-confirm-request
- https://learn.microsoft.com/en-us/windows-hardware/drivers/network/wdi-tlv-sae-commit-response
- https://learn.microsoft.com/en-us/windows-hardware/drivers/network/wdi-tlv-sae-confirm-response
- https://learn.microsoft.com/en-us/windows-hardware/drivers/network/wdi-tlv-sae-request-type
- https://learn.microsoft.com/en-us/windows-hardware/drivers/network/wdi-tlv-sae-status
- https://learn.microsoft.com/en-us/windows-hardware/drivers/network/wdi-tlv-sae-indication-type
- https://learn.microsoft.com/en-us/windows-hardware/drivers/network/oid-wdi-get-adapter-capabilities
- https://learn.microsoft.com/en-us/windows-hardware/drivers/network/oid-wdi-task-connect
- https://learn.microsoft.com/en-us/windows-hardware/drivers/network/oid-wdi-set-add-cipher-keys
- https://learn.microsoft.com/en-us/windows-hardware/drivers/network/wdi-tlv-connect-parameters
- https://learn.microsoft.com/en-us/windows-hardware/drivers/network/wdi-tlv-connection-settings
- https://learn.microsoft.com/en-us/windows-hardware/drivers/network/wdi-tlv-connect-bss-entry
- https://learn.microsoft.com/en-us/windows-hardware/drivers/network/wdi-tlv-pmkid
- https://learn.microsoft.com/en-us/windows-hardware/drivers/network/wdi-tlv-owe-dh-ie
- https://learn.microsoft.com/en-us/windows-hardware/drivers/network/wdi-tlv-auth-algo-list
- https://learn.microsoft.com/en-us/windows-hardware/drivers/network/wdi-tlv-unicast-algorithm-list
- https://learn.microsoft.com/en-us/windows-hardware/drivers/network/wdi-tlv-unicast-cipher-algo-list
- https://learn.microsoft.com/en-us/windows-hardware/drivers/network/wdi-tlv-multicast-data-algorithm-list
- https://learn.microsoft.com/en-us/windows-hardware/drivers/network/wdi-tlv-multicast-mgmt-algorithm-list
- https://learn.microsoft.com/en-us/windows-hardware/drivers/network/wdi-tlv-station-attributes
- https://learn.microsoft.com/en-us/windows-hardware/drivers/network/wdi-tlv-station-capabilities
- https://learn.microsoft.com/en-us/windows-hardware/drivers/network/wdi-tlv-interface-attributes
- https://learn.microsoft.com/en-us/windows-hardware/drivers/network/wdi-tlv-interface-capabilities
- https://learn.microsoft.com/en-us/windows-hardware/drivers/network/wdi-miniport-driver-design-guide
- https://learn.microsoft.com/en-us/windows-hardware/drivers/network/wdi-ihv-component-model
- https://learn.microsoft.com/en-us/windows-hardware/drivers/network/wdi-ihv-driver-interfaces
- https://learn.microsoft.com/en-us/windows-hardware/drivers/network/wdi-oid-to-wdi-message-mapping
- https://learn.microsoft.com/en-us/windows-hardware/drivers/network/wdi-transmit-operations-and-offloads
- https://learn.microsoft.com/en-us/windows-hardware/drivers/network/interface-to-the-native-802-11-802-1x-module
- https://learn.microsoft.com/en-us/windows-hardware/drivers/network/ndis-port-oid-requests
- https://learn.microsoft.com/en-us/previous-versions/windows/hardware/wireless/native-802-11-software-architecture
- https://learn.microsoft.com/en-us/windows-server/networking/technologies/extensible-authentication-protocol/network-access
- https://learn.microsoft.com/en-us/windows/security/operating-system-security/network-security/wi-fi-protection
- https://learn.microsoft.com/en-us/windows/win32/nativewifi/wlan-profileschema-authencryption-security-element
- https://learn.microsoft.com/en-us/windows/win32/nativewifi/wpa3-enterprise-192bit-with-tls-profile-sample
- https://learn.microsoft.com/en-us/windows-hardware/drivers/netcx/wdi-tlv-auth-algo-list (для сверки TLV type 0x3C)
- https://learn.microsoft.com/en-us/windows-hardware/drivers/netcx/oid-wdi-set-owe-dh-ie (WiFiCx-only OID)

404 / отсутствует:
- https://learn.microsoft.com/en-us/windows-hardware/drivers/network/oid-wdi-task-get-adapter-capabilities → 404 (правильное имя: oid-wdi-get-adapter-capabilities)
- https://learn.microsoft.com/en-us/windows-hardware/drivers/network/wdi-tlv-pmkid-list → 404
- https://learn.microsoft.com/en-us/windows-hardware/drivers/network/oid-wdi-set-owe-dh-ie → 404

### Заголовки/исходники (raw)
- https://raw.githubusercontent.com/wmliang/wdk-10/master/Include/10.0.14393.0/km/wditypes.hpp (WDI_AUTH_ALGORITHM / WDI_CIPHER_ALGORITHM, SDK 14393)
- https://raw.githubusercontent.com/wmliang/wdk-10/master/Include/10.0.14393.0/km/dot11wdi.h (список WDI_* message id, 179 шт.)
- https://raw.githubusercontent.com/torvalds/linux/master/include/linux/ieee80211.h (WLAN_CIPHER_SUITE_*, WLAN_AKM_SUITE_*)
- https://raw.githubusercontent.com/torvalds/linux/master/include/uapi/linux/nl80211.h (nl80211_auth_type, SAE/OWE attrs/features)
- https://raw.githubusercontent.com/torvalds/linux/master/net/mac80211/mlme.c (WLAN_AUTH_SAE, таймауты)
- https://api.github.com/repos/torvalds/linux/contents/net/mac80211 и /net/wireless (sae.c / owe.c отсутствуют)
- https://raw.githubusercontent.com/OpenIPC/aic8800/master/aic8800_fdrv/{lmac_msg.h,rwnx_msg_tx.h,rwnx_main.c}
- https://raw.githubusercontent.com/Spkicn/zt9612-linux/main/{README.md,driver/zt9612.c}
- https://raw.githubusercontent.com/dobbsbp/ztop-wifi-driver/main/README.md
- GitHub API: repos Spkicn/zt9612-linux (tree), Ohhu/zt9612-heartbeat (tree), buruhsd/linux-driver-ztop-zt9612- (409 Conflict), dobbsbp/ztop-wifi-driver (tree)

### Прочее
- https://www.wi-fi.org/system/files/WPA3%20Specification%20v4.0.pdf (PDF, извлечён; полный текст в кэше web_extract)
- https://laval.csdn.net/6a1558dc10ee7a33f27545b6.html (ZTOP V312D, mac80211, rwnx_karst.ini)
- https://laval.csdn.net/69e0342c54b52172bc6a35bc.html (имя вендорского пакета)
- https://laval.csdn.net/6a156442662f9a54cb773eed.html (извлечено, 2197 символов — почти пусто)
- https://device.report/m/e48ea9b5e844698d2e24dfa4b24ec00e89e1438b808207512d48a282dcdd07a5.pdf (даташит ZT9612-USB)
- https://www.ztopmicro.com/wuxianshuchuanxinpian/177 (страница ZT9612)
- https://community.osr.com/t/how-to-indicate-eapol-frame-form-wdi-driver/59709
- https://stackoverflow.com/questions/79656071/how-to-handle-eapol-frame-in-windows-wifi-driver-developed-by-wdi

## Ограничения
- Числа `WDI_AUTH_ALGORITHM`/`WDI_CIPHER_ALGORITHM` не печатаются на страницах wditypes.h → взяты со страниц dot11wificxtypes.h (тот же набор имён) и сверены с реальным `wditypes.hpp` 10.0.14393 (там WPA3-значений ещё нет).
- `WDI_SAE_INDICATION_TYPE` — числа в документации не приводятся; в артефакте только имена.
- Текст WDI_AUTH_ALGORITHM из PDF/страниц не содержит `WDI_AUTH_ALGORITHM_*`-имён — в заголовке они `WDI_AUTH_ALGO_*`.
