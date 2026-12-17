# FRAME: ZT9612 Wi-Fi 6 USB adapter — enable WPA-Enterprise / WPA3 (Windows driver) + Android OTG track

Date of frame: 2026-12-17 (RTZ, UTC+2). Owner: osakadrift (Windows 11 x64 host). Working dir: `C:\Users\osakadrift\wifi6-re`.
Language of all reports to the owner: Russian. This FRAME is the single source of facts for every wave; facts below are verified by the orchestrator (see `SHA256_IN.txt`).

## 1. What the owner has and wants

- USB Wi-Fi 6 adapter, vendor driver installer `auto_load.exe` (attached by owner, sha256 `51ec4d031b403c0e957f983c1b83ec9728965913bf82c3c83778c2bf3f6719d7`).
- Owner's symptom: adapter connects to ordinary networks (open / WPA2-PSK) but NOT to the university network which is WPA-Enterprise (802.1X), and (per owner) WPA3 networks also fail. Owner is sure the radio is capable and the code is simply missing.
- Owner wants: (a) the shipped driver analysed and its missing WPA-Enterprise / WPA3 code added; (b) a built driver package the owner installs himself; (c) add support for using the adapter on an Android phone over OTG.
- Owner insists on a 4-level multi-agent hierarchy: orchestrator (only accepts) -> worker (holds the frame, picks tasks) -> subagent (splits a task into operations) -> day-laborer (executes one narrow operation). Parallel agents on every level.

## 2. Verified facts (orchestrator's own read-only recon, 2026-12-17)

### Installer content
`auto_load.exe` = ZTOPMICRO GUI installer, contains 5 embedded CABs (MSCF). CABs extracted to `cabs\cab{0..4}.cab`, contents to `cabs\cab{0..4}\`. All sha256 in `SHA256_IN.txt`.

- `cab0\`: `zt9612_fw.bin` (219076 B, starts with `5a54` = 'ZT'), `rwnx_settings.ini`, `Ztopusbswsrvc.exe`, `Auto_eject.exe`, `uninstall.exe`.
- `cab1\`: `usbwifi_ndis650.sys` x64 (1091048 B, sha256 `b2c49fb3...`), `.inf`, `.cat` — NDIS 6.50 (Win10/11 x64) — this is the build to patch.
- `cab2\`: `usbwifi_ndis650.sys` x86 (PE 0x14c).
- `cab3\`: `usbwifi_ndis620.sys` x64; `cab4\`: `usbwifi_ndis620.sys` x86 (Win7/8 generation, NDIS 6.20).

### INF (`cab1\usbwifi_ndis650.inf`)
- Provider "ZTOP Microelectronics Corporation", driver `usbwifi_ndis650`, `DriverVer = 06/11/2026,22.52.6.815`, `PnpLockdown = 1`, KMDF library 1.15.
- Hardware IDs: `USB\VID_350B&PID_9612&REV_0200`, `USB\VID_350B&PID_9612&MI_02`, plus `PID_6126` variants.
- Model: native Wi-Fi miniport: `Include = netvwifibus.inf`, `Needs = VWiFiBus.*`, `*IfType = 71`, `*MediaType = 16`, `*PhysicalMediaType = 9`, `LowerRange = wlan,ethernet,vwifi`, `UpperRange = ndis5`. Service `usbwifi_ndis650` (kernel driver, NDIS group).
- Driver params exposed: TraceSwitch, USBMode (USB2/USB3/Auto), WirelessMode_24G (bgn/ax), WirelessMode_5G (a/n/ac/ax), HeMcsMap, Vht24gOn.
- Installer exe references `usbwifi_ndis650`, `usbwifi_ndis620`, `ZTfilter`, `KMDF-v1.9-*`, services `Ztopusbswsrvc`, `Ztopbtswsrvc` (BT service name exists), virtual CD `Auto_eject` (device enumerates as CDROM `S9612USB` + unknown USB device `VID_350B&PID_F179` while driver is not installed).

### Driver binary strings (cab1 x64) — already observed
- It is a **WDI** miniport (WLAN Device Driver Interface over NDIS): 489 strings containing `WDI_`, `OID_WDI_*`, `WDI_OID_*`, TLV names (`WDI_TLV_*`), `IHV_Common_Set_Add_Cipher_Keys()`.
- Compile paths: `D:\jenkins\workspace\aceV100_win_daily_build\wifi_driver\src\mac80211\mac80211_windows\wpa.c` -> the driver is a port of Linux mac80211/cfg80211 plus an RWNX-style firmware interface (105 `rwnx` strings, 24 `fw_`), firmware `zt9612_fw.bin` + `rwnx_settings.ini` (RivieraWaves IP).
- Code/strings found for: SAE (`WDI_OID_SET_SAE_AUTH_PARAMS`, `WDI_TLV_SAE_COMMIT_REQUEST/CONFIRM_REQUEST`, "SAE peer confirmed", "WLAN_CIPHER_SUITE_CCMP with SAE (WPA3-Personal)"), `WDI_TLV_CIPHER_KEY_GCMP_256_KEY`, `WDI_TLV_PMKID`, `WDI_TLV_OWE_DH_IE`, eapol_1_4..4_4, "the auth algo no need fill ie, auth=%d", `[%s][INFO]auth=%d, uni=%d, multi=%d, mfp=%d`, `set control port failed authorized %d`.
- So parts of WPA3/Enterprise machinery exist as strings; the task is to find what is actually advertised to the OS and what is gated/broken in the WDI handlers (capability TLVs, task-connect translation, key management, 802.1X / port authorization, EAPOL path, firmware command mapping).

## 3. Tooling on the host (orchestrator checked)

- Disassembler: `C:\Program Files\LLVM\bin\llvm-objdump.exe`, `llvm-readobj.exe`. Python has no capstone/pefile yet: create a venv with `uv venv C:\Users\osakadrift\wifi6-re\.venv` then `uv pip install --python C:\Users\osakadrift\wifi6-re\.venv\Scripts\python.exe capstone pefile` (uv 0.12 installed). `strings` is NOT present; use python regex or ripgrep.
- Shell is git-bash (MSYS). Native programs (python/llvm/expand) need `C:/...` forward-slash paths; do not rely on /tmp, use the scratch dir `C:\Users\osakadrift\AppData\Local\hermes\cache\scratch`.
- Windows `expand.exe` at `/c/Windows/System32/expand.exe` was used to unpack CABs already; do not re-extract unless needed.

## 4. Hard constraints for every wave

1. `cabs\` and `SHA256_IN.txt` are read-only inputs; never modify. Working outputs go under `C:\Users\osakadrift\wifi6-re\out\<wave>\`. Each subagent writes only in its own subdir.
2. No system changes: do NOT install drivers, do NOT run the installer, do NOT touch `bcdedit`, registry driver keys, services, or signature settings. Any live-device action is a separate phase explicitly authorised by the owner through the orchestrator.
3. No network uploads of binaries. Web research is allowed (docs, Linux rwnx/mac80211 sources, WDI docs).
4. Every claim in a report must carry its evidence: file, offset/RVA, sha256, command, or URL. A subagent report is a hypothesis until the worker re-runs the check itself.
5. Reports in Russian; prompt/contract files in ASCII.
6. Do not stop at a plan: produce the artifacts named in the contract.

## 5. Acceptance oracles (declared before the run)

- O1 Capability oracle: `cap_table.json` gives, for the x64 ndis650 binary, the byte offset + raw bytes + decoded values of the auth-algorithm and cipher-algorithm lists the driver reports in WDI capability TLVs. Orchestrator re-reads the bytes at those offsets and matches.
- O2 Handler map oracle: for each `OID_WDI_*` / `WDI_OID_*` string relevant to connect/auth/SAE/keys, `oid_map.json` gives the string RVA and the code RVA(s) that reference it; orchestrator spot-checks 3 entries with llvm-objdump.
- O3 Patch plan oracle: `patch_plan.md` names exact byte ranges (file offset, original bytes, new bytes or new-code cave/jump plan) and the expected observable change in the capability oracle after patching; the plan must be implementable as a deterministic script (original -> patched sha256).
- O4 Cross-check: a second, independent subagent re-derives the cap list location by a different method (e.g. TLV-type search in data vs. code xref) and both agree; disagreement is reported with both numbers.
- O5 (later, dynamic, needs owner): `netsh wlan show drivers` on the installed vendor driver shows the adapter and its supported auth/cipher list; ETW `Microsoft-Windows-WLAN-AutoConfig`/WDI trace of an attempted university-network connect shows the failing stage. Patch is accepted only when the patched driver connects to the owner's WPA-Enterprise network and still connects to WPA2-PSK.

## 6. Phase plan

- Wave A (static RE, read-only): architecture, WDI capability TLVs, OID handler map, connect/auth/key-mgmt/802.1X code path, firmware interface, patch plan, OTG/Android feasibility notes.
- Wave B (dynamic, owner-gated): vendor driver install, `netsh wlan show drivers`, ETW logs of a failed Enterprise connect; test-signing plan for the patched driver.
- Wave C: implement patch script + build patched package (sys, inf, cat status, README for test signing), static verification.
- Wave D: live connection test with owner; regression test on WPA2-PSK.
- Wave E: Android OTG track (recon first: kernel driver availability, Android's WDI-less stack, feasibility).
