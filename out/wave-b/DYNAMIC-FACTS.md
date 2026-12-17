# WAVE B — live facts (owner installed vendor driver 2026-12-17 ~14:0x–15:0x)

Host: Windows 11 x64, user osakadrift, shell git-bash; adapter installed and running. All captures in this folder (`out\wave-b\`).

## Installed driver identity
- Device: `USB\VID_350B&PID_9612\B40418000012`, FriendlyName "USB 802.11AX Wireless Adapter", Status OK (CM_PROB_NONE).
- Interface name: `Беспроводная сеть 2`, GUID `28de1034-4fcc-4d07-ba1b-7c5690d5e17a`, MAC 90:de:80:5e:05:e6.
- Driver binary in use: `C:\Windows\System32\drivers\usbwifi_ndis650.sys`, sha256 `b2c49fb30abe84a59a0f8d04fab17d296a7ab7fce155870e5939872c210034f4` — identical to `cabs\cab1\usbwifi_ndis650.sys` (the file Wave A analyses).
- `netsh wlan show drivers`: Version 22.52.6.815, Date 11.06.2026, INF `oem150.inf`, Type "Native Wi-Fi Driver", Radio 802.11n/g/b/ac/ax/n/a, FIPS 140 mode supported Yes, 802.11w MFP Yes.

## Capability list reported to the OS (ZTOP adapter), full auth/cipher pairs
Open None; Open WEP-40bit; Open WEP-104bit; Open WEP; WPA-Enterprise TKIP; WPA-Personal TKIP; WPA2-Enterprise TKIP; WPA2-Personal TKIP; WPA-Enterprise CCMP; WPA-Personal CCMP; WPA2-Enterprise CCMP; WPA2-Personal CCMP; WPA3-Personal CCMP;
plus 6 "Vendor defined" entries: Vendor defined WEP-40bit; Vendor defined WEP-104bit; Vendor defined TKIP; Vendor defined CCMP; Vendor defined Vendor defined; Vendor defined Vendor defined.
NOT listed for ZTOP: "WPA3-Enterprise, 192 bits GCMP-256", OWE, CCMP-256, GCMP-256, BIP-GMAC-256. (Intel AX201 in the same table lists WPA3-Enterprise 192-bit GCMP-256 and OWE CCMP.)
So WPA2-Enterprise (auth algo RSNA + CCMP/TKIP) IS advertised; the failure is behavioural, not a missing capability line.

## Network of interest
SSID IKBFU-WiFi, WPA2-Enterprise, CCMP, 2.4 GHz ch 1, 802.11n, BSSID a0:ec:f9:9f:4f:22.
Exported user profile (`profiles\IKBFU-WiFi.xml`): WPA2 + AES + useOneX=true; PEAP (EAP type 25) with inner MSCHAPv2 (type 26); authMode user; server validation on with 4 TrustedRootCA; PMKCacheMode enabled; preAuth disabled.
Note: the profile existed only for the Intel interface; to attempt a connect on the ZTOP adapter the same XML was added with `netsh wlan add profile ... interface="Беспроводная сеть 2" user=current` (files 06-08). Also added a manual profile for `IKBFU-Free` (open) as baseline.

## Live results (event log Microsoft-Windows-WLAN-AutoConfig/Operational; timeline in 14_events_timeline.txt)
- ZTOP + IKBFU-Free (Open): connected OK, 802.11ac PHY, events 8000 -> 11000 -> 11001 -> 11010 -> 11005 -> 8001 all in the same second. Association works.
- ZTOP + `sugoma` (WPA2-Personal, pre-existing profile, owner's session at 15:04): connected OK, PHY 802.11ac, cipher AES-CCMP (event 8001). Baseline PSK works.
- ZTOP + IKBFU-WiFi (WPA2-Enterprise), my connect at 15:41: 8000 (AutoConfig start) -> 11000 (params: WPA2-Enterprise, AES-GCMP-128 label, 802.1X Yes) -> 4 s later 8002 ERROR: "Причина сбоя: Драйвер отключен при согласовании параметров сети" (driver disconnected during network negotiation). NO event 11001/11010, NO 12011 (802.1X start). Repeated every retry (15:41:24, 34, 49; 15:42:54; 15:43:01, 11, 26). State flaps disconnected -> associating (32 s after connect cmd) -> disconnected.
- Earlier owner attempts on ZTOP (14:18–15:04, before profile add) gave 8002 reason "Указанная сеть недоступна" (specified network unavailable) right after 11000. Both failure kinds occur BEFORE association/802.1X; the Enterprise attempt never reaches event 11001.
- Intel AX201 + IKBFU-WiFi: 8000 -> 11000 -> 11001 -> 11010 -> 12011 (802.1X started) -> 12014 (restart, cached) -> 12012 (802.1X succeeded) -> 11005 -> 8001 connected, PHY 802.11n, AES-CCMP, 802.1x Yes. Healthy reference.
- Note on event 11000 cipher label: it prints "AES-GCMP-128" for Intel and ZTOP on the Enterprise profile while the connected 8001 event prints AES-CCMP; label is not the negotiated cipher.
- ZTOP scan sees IKBFU-WiFi with Authentication WPA2-Enterprise, Encryption CCMP (file 02_networks_on_ztop.txt).

## Rejected/unused
- `netsh wlan show tracing` / ETW WDI WPP not captured yet (needs elevation); `Microsoft-Windows-Kernel-WDI/Operational` log exists but has 0 records.
- ZTOP profile `IKBFU-WiFi` added with auto-connect; the adapter keeps retrying in background (noise in logs). Remove with `netsh wlan delete profile name=IKBFU-WiFi interface="Беспроводная сеть 2"` when done.

## Key evidence files
01/02/03/04/05 (first connect, cmd failed before profile existed), 06-13 (profile add + connect + events), 14_events_timeline.txt (2 h, both adapters), 20-24 (open network baseline), show_drivers_utf8.txt.
