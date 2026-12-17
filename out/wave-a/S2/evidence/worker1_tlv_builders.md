# Worker1: WDI adapter-capabilities TLV builders (`usbwifi_ndis650.sys`)

- Target: `C:/Users/osakadrift/wifi6-re/cabs/cab1/usbwifi_ndis650.sys`
- sha256: `b2c49fb30abe84a59a0f8d04fab17d296a7ab7fce155870e5939872c210034f4`
- ImageBase `0x140000000`; `.text` file_off = RVA-0xc00, `.rdata`/`.data` file_off = RVA-0x1a00
- Commands: `llvm-objdump.exe -d --arch-name=x86-64 --x86-asm-syntax=intel --adjust-vma=0x140000000 --start-address=VA --stop-address=VA <sys>`; static arrays dumped with `C:/Users/osakadrift/wifi6-re/.venv/Scripts/python.exe` (pefile mapping).
- MS docs: https://learn.microsoft.com/en-us/windows-hardware/drivers/network/oid-wdi-get-adapter-capabilities (result TLV list), https://learn.microsoft.com/en-us/windows-hardware/drivers/network/wdi-tlv-station-capabilities (type 0x11), https://learn.microsoft.com/en-us/windows-hardware/drivers/network/wdi-tlv-unicast-algorithm-list (type 0x13, WDI_ALGO_PAIRS), https://learn.microsoft.com/en-us/windows-hardware/drivers/netcx/wdi-tlv-auth-algo-list (type 0x3c).

## Call chain (capabilities response)

`0x8e100` (GenerateWdiGetAdapterCapabilities wrapper)
 -> `0x8d6a8` (fills 0x348-byte aggregate; also calls `0x8d460`)
 -> `0xa2fc8` (serializer wrapper: size 0x348, desc 0x1400dae18)
 -> `0xa47a0` (alloc + 2-pass)
 -> `0xa44b0` (recursive TLV emitter; descriptor-driven)
Reference: `0x8e186 call 0x14008d6a8`, `0x8e1ac call 0x1400a2fc8`. `0x8e100` references `WDI_OID_GET_ADAPTER_CAPABILITIES` at `0x8e164` (RVA 0xce050) and the `GenerateWdiGetAdapterCapabilities failed...` strings at `0x8e1db` (RVA 0xce080) and `0x8e246` (RVA 0xce0e0).

## TLVs emitted by descriptor `0x1400dae18` (15 records @ `0xdacb0`, 24-byte stride)

Records verified by raw bytes: `0xdacb0`..`0xdae17`, header at `0xdae18` = {Q 0x1400dacb0; u16 15; u16 0x348; u32 0}.

| idx | rec RVA | TLV id | name (lookup 0xa54a0) | struct off | flags |
|---|---|---|---|---|---|
|0|0xdacb0|0x20|WDI_TLV_COMMUNICATION_CONFIGURATION_ATTRIBUTES|0x4|0|
|1|0xdacc8|0x21|WDI_TLV_INTERFACE_ATTRIBUTES|0x10|0|
|2|0xdace0|0x22|WDI_TLV_STATION_ATTRIBUTES|0x80|0|
|3|0xdacf8|0x23|WDI_TLV_AP_ATTRIBUTES|0x108|0|
|4|0xdad10|0x24|WDI_TLV_VIRTUALIZATION_ATTRIBUTES|0x158|0|
|5|0xdad28|0x25|WDI_TLV_P2P_ATTRIBUTES|0x160|0|
|6|0xdad40|0xb8|WDI_TLV_DATAPATH_ATTRIBUTES|0x1b0|0|
|7|0xdad58|0x27|WDI_TLV_BAND_INFO|0x1c8|0xa2|
|8|0xdad70|0x26|WDI_TLV_PHY_INFO|0x1e0|0xa6|
|9|0xdad88|0x42|WDI_TLV_PM_CAPABILITIES|0x1f8|1|
|10|0xdada0|0x12|WDI_TLV_COUNTRY_REGION_LIST|0x230|1|
|11|0xdadb8|0x9a|WDI_TLV_RECEIVE_COALESCING_CAPABILITIES|0x248|1|
|12|0xdadd0|0xca|WDI_TLV_TCP_OFFLOAD_CAPABILITIES|0x290|0|
|13|0xdade8|0x130|UNKNOWN_TLV (MS: WDI_TLV_SUPPORTED_GUIDS, inferred)|0x328|0xab|
|14|0xdae00|0x144|UNKNOWN_TLV (MS: WDI_TLV_OS_POWER_MANAGEMENT_FEATURES, inferred)|0x340|1|

Note `0xa2fc8` sets `r8d=0x25`, but inside `0xa47a0` that value is only passed to trace logging (`0xa4828`, `0xa492d`, `0xa49e5`); the wire ids come from the descriptor.

## STATION_ATTRIBUTES (0x22) sub-descriptor `0x1400d8fc0` (6 recs @ `0xd8f30`)

| idx | rec RVA | TLV id | name | off (rel. 0x80) | abs struct off | flags |
|---|---|---|---|---|---|---|
|0|0xd8f30|0x11|WDI_TLV_STATION_CAPABILITIES|0x4|0x84|1|
|1|0xd8f48|0x11|WDI_TLV_STATION_CAPABILITIES|0x1|0x81|1|
|2|0xd8f60|0x11|WDI_TLV_STATION_CAPABILITIES|0x1|0x81|1|
|3|0xd8f78|0x13|WDI_TLV_UNICAST_ALGORITHM_LIST|0x40|0xc0|1|
|4|0xd8f90|0x14|WDI_TLV_MULTICAST_DATA_ALGORITHM_LIST|0x58|0xd8|1|
|5|0xd8fa8|0x15|WDI_TLV_MULTICAST_MGMT_ALGORITHM_LIST|0x70|0xf0|1|

Records 3-5 all point to payload descriptor `p1=0x1400d8778`.

### Code that fills these fields (in `0x8d6a8`)

- `0x8d7c1 or dword [rbx+0x80], 7`            (STATION_ATTRIBUTES flags)
- `0x8d772 lea rdx, [0x1400fc140]` / `0x8d7c8 mov [rbx+0xe0], rdx`
- `0x8d7a2 lea rax, [0x1400fc2a4]` ("wlans") / `0x8d7a9 mov [rbx+0x58], rax`
- `0x8d7ad lea rax, [0x1400fc1f0]` / `0x8d7cf mov [rbx+0xf8], rax`
- `0x8d832 mov dword [rbx+0xc0], r8d` (r8d=5)  / `0x8d839 mov qword [rbx+0xc8], 0x1400fc090`
- `0x8d840 mov dword [rbx+0xd8], r8d` (5)
- `0x8d847 mov dword [rbx+0xf0], r11d` (2)

## Static arrays (all in .data, writable, raw = RVA-0x1a00)

| RVA | file off | bytes (first 20) | used by |
|---|---|---|---|
|0xfc090|0xfa690|`01 00 00 00 00 00 00 00 07 00 00 00 04 00 00 00 01 00 00 00`|0x13 count=5 (0x8d832/0x8d839); also AP_ATTRIBUTES 0x13 */
|0xfc140|0xfa740|`01 00 00 00 00 00 00 00 07 00 00 00 04 00 00 00 01 00 00 00`|0x14 count=5 (0x8d840/0x8d7c8); also AP_ATTRIBUTES 0x14 */
|0xfc1f0|0xfa7f0|`07 00 00 00 06 00 00 00 06 00 00 00 06 00 00 00`|0x15 count=2 (0x8d847/0x8d7cf) */
|0xfc2a4|0xfa8a4|`77 6c 61 6e 73 00 00 00` ("wlans")|struct+0x58 name ptr (0x8d7a2/0x8d7a9)|
|0xfc208|0xfa808|`06 00 02 00 06 00 04 00 06 00 0b 00 06 00 16 00`|PHY type 5 list, len 4 (0x8dad6/0x8dade)|
|0xfc218|0xfa818|`06 00 02 00 06 00 04 00 06 00 0b 00 06 00 16 00`|PHY type 6 list, len 0xc (0x8dac1/0x8dacd)|
|0xfc248|0xfa848|`06 00 0c 00 06 00 12 00 06 00 18 00 06 00 24 00`|PHY type 4 list, len 8 (0x8dae7/0x8daf3)|
|0xfc268|0xfa868|`06 00 1e 00 06 00 3c 00 06 00 5a 00 06 00 78 00`|PHY type 7 list, len 0xf (0x8daac/0x8dab8)|
|0xfc2b0|0xfa8b0|`06 00 41 00 06 00 82 00 06 00 c3 00 06 00 04 01`|PHY type 8 list, len 0x1e (0x8da97/0x8daa3)|
|0xfc328|0xfa928|`06 00 1e 00 06 00 3c 00 06 00 5a 00 06 00 78 00`|PHY type 10 list, len 0xc (0x8da82/0x8da8e)|
|0xfc360|0xfa960|`01 00 00 00 6c 09 00 00 02 00 00 00 71 09 00 00 ...` ({u32 id,u32 off} x14)|BAND_INFO entry 0 (0x8d519/0x8d525, 0x8d533/0x8d53a)|
|0xfc3d0|0xfa9d0|`24 00 00 00 3c 14 00 00 28 00 00 00 50 14 00 00` (x24)|BAND_INFO entry 1 (0x8d62b/0x8d645/0x8d64c)|
|0xfc490|0xfaa90|`14 00 00 00 28 00 00 00 50 00 00 00 ...`|BAND_INFO entries (0x8d468/0x8d56a/0x8d67c)|

## PHY_INFO loop (0x8d9e2-0x8db1c in 0x8d6a8)

For each PHY/entity (count at [adapter+0x840], array [adapter+0x850], stride 0x428), fills 72-byte entries at adapter+0xb50: +0 type dword (e.g. `0x8da19`), +8 qword 1500 (`0x8da2d`), +0x10 dword 3 (`0x8da39`), +0x18 from adapter+0x868, +0x20 ptr adapter+0x86c, +0x30 list length, +0x38 list ptr. Type switch (`0x8da5b`-`0x8dafa`): 4->0xfc248/8, 5->0xfc208/4, 6->0xfc218/0xc, 7->0xfc268/0xf, 8->0xfc2b0/0x1e, 10->0xfc328/0xc. Count/ptr saved at struct+0x1e0/+0x1e8 (`0x8db22`, `0x8db32`).

BAND_INFO (0x8d460): adapter+0xb48 count entries: entry0 type 1 at 0x8d487, 4 subitems, ptr [adapter+0x840]+8; entry1 type 2 at 0x8d589, 1 subitem, ptr [adapter+0x840]+4*(cnt+2); counts stored struct+0x1c8/+0x1d0 at 0x8d699/0x8d6a0.

## TLV 0x3c / 0x3d / 0x3e (not in capabilities response)

- Name lookup `0xa54a0`: `0x583b lea rax,[0x1400dc6e0]` (0x3c AUTH_ALGO_LIST), `0x5832 lea rax,[0x1400dc6f8]` (0x3d MULTICAST_CIPHER_ALGO_LIST), `0x5829 lea rax,[0x1400dc720]` (0x3e UNICAST_CIPHER_ALGO_LIST).
- Descriptor `0xd9840` (12 recs @ `0xd9720`, size 296): rec 0xd9780 tid 0x3c off 0x68, rec 0xd9798 tid 0x3d off 0x80, rec 0xd97b0 tid 0x3e off 0x98. Same descriptor also has 0x3f CONNECTION_SETTINGS x2, 0x3b SSID, 0xff, 0x40 EXTRA_ASSOC_REQ_IES, 0x19 PHY_TYPE_LIST, 0xc3/0xc2 BSSID lists, 0x16a.
- Descriptor `0xda6e0` (8 recs @ `0xda620`, size 152): rec 0xda668 tid 0x3c off 0x30, rec 0xda680 tid 0x3d off 0x48, rec 0xda698 tid 0x3e off 0x60; plus 0x3b SSID off 8, 0xab x2, 0x82 P2P_CHANNEL_NUMBER, 0x127. Referenced by wrapper `0xa3b20` (`0xa3b2c mov r8d,0xe; 0xa3b32 size 0x98; 0xa3b3b lea r9,[0x1400da6e0]; 0xa3b47 call 0xa7234`). Matches OID_WDI_TASK_START_AP result TLV set.
- Single-TLV builder `0xa310c` for 0x3e: `0xa3125 mov ecx,0x20; 0xa312f lea r9,[0x1400daf78]; 0xa313d lea r8d,[rcx+0x1e]=0x3e; 0xa3141 call 0xa47a0`; descriptor header `0xdaf78` = {Q 0x1400daf60; u16 1; u16 0x20; u32 0}; 1 record @ `0xdaf60`.

## Unknowns / caveats

See `problems` array in `worker1_tlv_builders.json`.
