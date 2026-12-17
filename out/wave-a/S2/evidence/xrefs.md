# S2 — xref findings (cabs/cab1/usbwifi_ndis650.sys)

- Binary sha256: `b2c49fb30abe84a59a0f8d04fab17d296a7ab7fce155870e5939872c210034f4`
- ImageBase `0x140000000`; `.text` file_off = RVA-0xc00; `.rdata`/`.data` file_off = RVA-0x1a00.
- Commands: `llvm-objdump -d --arch-name=x86-64 --x86-asm-syntax=intel --adjust-vma=0x140000000 --start-address=<VA> --stop-address=<VA>`; capstone 5.0.7 RIP-relative scan of `.text`.

## 1. OID dispatch entry for GET_ADAPTER_CAPABILITIES

| Item | File offset | RVA | Bytes / value |
|---|---|---|---|
| Name string `OID_WDI_GET_ADAPTER_CAPABILITIES` | 0xfb8b8 | 0xfd2b8 | ASCII |
| OID field (u32) preceding name | 0xfb8b4 | 0xfd2b4 | `25 00 40 e4` = 0xe4400025 |
| Handler pointer qword (name+0x70) | 0xfb928 | 0xfd328 | `00 e1 08 40 01 00 00 00` = 0x14008e100 |
| Handler function | 0x8d500 | 0x8e100..0x8e2ba | 16 code-byte checks in `gen_cap_table.py` |

Rule "handler qword at name_offset+0x70" cross-checked on two more entries:
- `OID_WDI_SET_RECEIVE_PACKET_FILTER` name 0xfb838 -> qword at 0xfb8a8 = 0x140090950, and 0x140090950 references string `WDI_OID_SET_RECEIVE_PACKET_FILTER` (RVA 0xcdc50).
- `OID_WDI_SET_ADD_CIPHER_KEYS` name 0xfb538 -> qword at 0xfb5a8 = 0x14008eb30.
- (also `OID_WDI_SET_SAE_AUTH_PARAMS` 0xfc1b8 -> 0x140090e80.)

## 2. String / TLV-name references in capability path

| String | String RVA | Xref instruction RVA | Instruction |
|---|---|---|---|
| `WDI_OID_GET_ADAPTER_CAPABILITIES` | 0xce050 | 0x8e164, 0x8e27c | `lea r8, [rip+...]` (debug log) |
| `[WDI], GenerateWdiGetAdapterCapabilities failed...` | 0xce080 | 0x8e1db | `lea rcx, [rip+0x3fe9e]` |
| `GenerateWdiGetAdapterCapabilities() failed with status(%x)` | 0xce0e0 | 0x8e246 | `lea rcx, [rip+0x3fe93]` |
| `Wdi_GetCapabilities` (log) | 0xccdb0 | 0x8d6e5, 0x8db5b | `lea r8, [rip+...]` |

## 3. Call graph of the capabilities builder

- `0x8e100` (`GenerateWdiGetAdapterCapabilities`, pdata 0x8e100..0x8e2ba):
  - `0x8e135` `mov r8d,0x348`; `0x8e13b` `call 0xa80c0` (memset aggregate at `rsp+0x40`)
  - `0x8e186` `call 0x8d6a8` — fills the 0x348-byte aggregate
  - `0x8e1ac` `call 0xa2fc8` — serialize aggregate into TLVs
- `0x8d6a8..0x8db96` fills aggregate (pdata unwind 0xe365c); writes:
  - `0x8d832` `mov dword [rbx+0xc0], r8d` (count), `0x8d839` `mov qword [rbx+0xc8], rcx` (ptr)
  - `0x8d840` `mov dword [rbx+0xd8], r8d`, `0x8d7c8` `mov qword [rbx+0xe0], rdx`
  - `0x8d847` `mov dword [rbx+0xf0], r11d`, `0x8d7cf` `mov qword [rbx+0xf8], rax`
- `0xa2fc8` -> `0xa47a0` -> `0xa44b0` recursive TLV emitter; descriptor `0x1400dae18` (file 0xd9418? see below), 15 records at RVA 0xdacb0.

## 4. Array references (verified)

| Array RVA | File offset | Instruction RVA | Instruction | Meaning |
|---|---|---|---|---|
| 0xfc090 | 0xfa690 | 0x8d766 | `lea rcx,[rip+0x6e923]` -> 0x1400fc090 | ptr for TLV 0x13 |
| 0xfc140 | 0xfa740 | 0x8d772 | `lea rdx,[rip+0x6e9c7]` -> 0x1400fc140 | ptr for TLV 0x14 |
| 0xfc1f0 | 0xfa7f0 | 0x8d7ad | `lea rax,[rip+0x6ea3c]` -> 0x1400fc1f0 | ptr for TLV 0x15 |

Counts in code: `0x8d714 mov r12d,1`; `0x8d75a lea r8d,[r12+0x15]` = 22;
`0x8d789 lea r11d,[r12+2]` = 3. (No call between 0x8d75a and the stores.)

## 5. TLV type-id -> name lookup (`0xa54a0..0xa67b0`, leaf, no pdata)

| TLV id | Name string RVA | `lea rax,[rip+...]` RVA |
|---|---|---|
| 0x11 | 0xde2f8 WDI_TLV_STATION_CAPABILITIES | 0xa55e2 |
| 0x13 | 0xde318 WDI_TLV_UNICAST_ALGORITHM_LIST | 0xa55d0 |
| 0x14 | 0xde338 WDI_TLV_MULTICAST_DATA_ALGORITHM_LIST | 0xa55c7 |
| 0x15 | 0xde360 WDI_TLV_MULTICAST_MGMT_ALGORITHM_LIST | 0xa55be |
| 0x22 | 0xdca40 WDI_TLV_STATION_ATTRIBUTES | 0xa56a9 |
| 0x3c | 0xdc6e0 WDI_TLV_AUTH_ALGO_LIST | 0xa583b |
| 0x3d | 0xdc6f8 WDI_TLV_MULTICAST_CIPHER_ALGO_LIST | 0xa5832 |
| 0x3e | 0xdc720 WDI_TLV_UNICAST_CIPHER_ALGO_LIST | 0xa5829 |

## 6. Descriptors

- GET_ADAPTER_CAPABILITIES descriptor RVA 0xdae18 (file 0xd9418): `{ptr=0x1400dacb0, count=15, size=0x348}`; record[2] = `{subdesc=0x1400d8fc0, tid=0x22, off=0x80}` (`WDI_TLV_STATION_ATTRIBUTES`).
- STATION_ATTRIBUTES descriptor RVA 0xd8fc0: `{ptr=0x1400d8f30, count=6, size=0x88}`; records[0..2] tid 0x11; record[3] `{subdesc=0x1400d8778, tid=0x13, off=0x40}`, record[4] tid 0x14 off 0x58, record[5] tid 0x15 off 0x70.
- Task descriptors containing 0x3c/0x3d/0x3e (caller-supplied, no static array):
  - descriptor RVA 0xda6e0 (ptr 0xda620, count 8): records[3] tid 0x3c off 0x30, [4] tid 0x3d off 0x48, [5] tid 0x3e off 0x60.
  - descriptor RVA 0xd9840 (ptr 0xd9720, count 12): records[7] tid 0x3c off 0x68, [8] tid 0x3d off 0x80, [9] tid 0x3e off 0x98.

## 7. Whole-image candidate array scan

16 tier-A candidates (of 205 raw candidates) are listed with values and xrefs in
`cap_table.json: all_array_locations` and `worker2_arrays.json`. Every tier-A RVA is re-read from the
binary by `gen_cap_table.py`.
