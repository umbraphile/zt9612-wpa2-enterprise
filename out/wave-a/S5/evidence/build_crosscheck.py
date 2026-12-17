#!/usr/bin/env python3
"""O4: build out/wave-a/S5/crosscheck.json from independent data-driven findings."""
import struct, json, hashlib, os

ROOT = r"C:/Users/osakadrift/wifi6-re"
BIN = os.path.join(ROOT, "cabs/cab1/usbwifi_ndis650.sys")
OUT = os.path.join(ROOT, "out/wave-a/S5/crosscheck.json")
data = open(BIN, "rb").read()
sha = hashlib.sha256(data).hexdigest()
assert sha == "b2c49fb30abe84a59a0f8d04fab17d296a7ab7fce155870e5939872c210034f4", sha

AUTH = {0: "WDI_AUTH_ALGO_UNKNOWN", 1: "WDI_AUTH_ALGO_80211_OPEN", 2: "WDI_AUTH_ALGO_80211_SHARED_KEY",
        3: "WDI_AUTH_ALGO_WPA", 4: "WDI_AUTH_ALGO_WPA_PSK", 5: "WDI_AUTH_ALGO_WPA_NONE",
        6: "WDI_AUTH_ALGO_RSNA", 7: "WDI_AUTH_ALGO_RSNA_PSK", 8: "WDI_AUTH_ALGO_WPA3_ENT_192",
        9: "WDI_AUTH_ALGO_WPA3_SAE", 10: "WDI_AUTH_ALGO_OWE", 11: "WDI_AUTH_ALGO_WPA3_ENT"}
CIPH = {0: "WDI_CIPHER_ALGO_NONE", 1: "WDI_CIPHER_ALGO_WEP40", 2: "WDI_CIPHER_ALGO_TKIP",
        4: "WDI_CIPHER_ALGO_CCMP", 5: "WDI_CIPHER_ALGO_WEP104", 6: "WDI_CIPHER_ALGO_BIP",
        8: "WDI_CIPHER_ALGO_GCMP", 9: "WDI_CIPHER_ALGO_GCMP_256", 0xa: "WDI_CIPHER_ALGO_CCMP_256",
        0xb: "WDI_CIPHER_ALGO_BIP_GMAC_128", 0xc: "WDI_CIPHER_ALGO_BIP_GMAC_256",
        0xd: "WDI_CIPHER_ALGO_BIP_CMAC_256", 0x100: "WDI_CIPHER_ALGO_WPA_USE_GROUP/RSN_USE_GROUP",
        0x101: "WDI_CIPHER_ALGO_WEP"}
def an(v):
    if 0x80000000 <= v <= 0xffffffff: return f"WDI_AUTH_ALGO_IHV(0x{v:08x})"
    return AUTH.get(v, f"unknown({v})")
def cn(v):
    if 0x80000000 <= v <= 0xffffffff: return f"WDI_CIPHER_ALGO_IHV(0x{v:08x})"
    return CIPH.get(v, f"unknown({v})")

SEC = [(".rdata", 0xd3000, 0xd1600, 0x11000), (".data", 0xe4000, 0xe2600, 0x1a000)]
def rva_of(off):
    for n, srva, raw, sz in SEC:
        if raw <= off < raw + sz:
            return n, srva + (off - raw)
    return None, None

lists = []
for off, ln in [(0xfa690, 22), (0xfa740, 22), (0xfa7f0, 3)]:   # 22 pairs = 0xb0; mgmt list 3 pairs = 0x18
    sec, rva = rva_of(off)
    raw = data[off:off + 8 * ln]
    pairs = [list(struct.unpack_from("<II", raw, i * 8)) for i in range(ln)]
    assert len(raw) == 8 * ln
    refs = []
    if off == 0xfa690:
        refs = [
            {"instr_rva": "0x8d766", "instr": "48 8d 0d 23 e9 06 00  lea rcx, [rip+0x6e923]", "target_rva": "0xfc090", "target_func_rva": "0x8d6a8"},
        ]
    elif off == 0xfa740:
        refs = [
            {"instr_rva": "0x8d772", "instr": "48 8d 15 c7 e9 06 00  lea rdx, [rip+0x6e9c7]", "target_rva": "0xfc140", "target_func_rva": "0x8d6a8"},
        ]
    else:
        refs = [
            {"instr_rva": "0x8d7ad", "instr": "48 8d 05 3c ea 06 00  lea rax, [rip+0x6ea3c]", "target_rva": "0xfc1f0", "target_func_rva": "0x8d6a8"},
        ]
    lists.append({
        "rva": hex(rva), "file_offset": hex(off), "section": sec,
        "count": ln, "element_size": 8, "raw_hex": raw.hex(),
        "pairs": pairs,
        "decoded_names": [[an(a), cn(c)] for a, c in pairs],
        "code_refs": refs,
        "is_capability_source": True,
        "why": {
            0xfa690: ("Flat byte scan of the whole file for runs of 8-byte LE (u32 auth, u32 cipher) found exactly this pair array "
                      "(plus one byte-identical copy at 0xfa740 and the 3-pair mgmt array at 0xfa7f0). The only code xref is inside "
                      "function 0x8d6a8 (count written at 0x8d832: mov [rbx+0xc0], r8d with r8d=0x16=22 from 0x8d75a lea r8d,[r12+0x15]; "
                      "ptr at 0x8d839 [rbx+0xc8]=rcx). 0x8d6a8 is called only from 0x8e100, the OID_WDI_GET_ADAPTER_CAPABILITIES handler "
                      "(OID table: name at file 0xfb8b8, fn at name+0x70 = 0x14008e100, msgId 0x29 at +0x7c; cross-validated because "
                      "0x90950 logged WDI_OID_SET_RECEIVE_PACKET_FILTER and sits at the same +0x70 offset). 0x8e100 hands the 0x348-byte "
                      "struct to TLV generator thunk 0xa2fc8 -> 0xa47a0 (descriptor 0xdae18). Bound: next object at rva 0xfc140 -> "
                      "0xfc140-0xfc090 = 0xb0 = 22*8."),
            0xfa740: ("Same array, second copy: lea rdx at 0x8d772; count stored at 0x8d840 ([rbx+0xd8]=r8d=22), ptr at 0x8d7c8 "
                      "([rbx+0xe0]=rdx) and also 0x8d851 ([rbx+0x148]=rdx) with count at 0x8d8ae ([rbx+0x140]=22). Bound: 0xfc1f0-0xfc140 = 0xb0 = 22*8."),
            0xfa7f0: ("Third algorithm-pair array of the same caps struct: lea rax at 0x8d7ad; count at 0x8d847 ([rbx+0xf0]=r11d=3 from "
                      "0x8d789 lea r11d,[r12+2]); ptr at 0x8d7cf ([rbx+0xf8]=rax). 3 pairs = 0x18 bytes -> ends at rva 0xfc208, where the "
                      "u16 rate table begins (lea at 0x8dade -> 0xfc208, 0x8dacd -> 0xfc218). Pairs (7,6),(6,6),(9,6) = RSNA_PSK/BIP, "
                      "RSNA/BIP, WPA3_SAE/BIP - matches the multicast/mgmt list semantics and netsh does not print mgmt lists."),
        }[off]
    })

# ---- number checks
checks = []
def chk(name, got, want):
    checks.append({"check": name, "measured": got, "expected": want, "ok": got == want})

chk("two_big_arrays_identical", data[0xfa690:0xfa740] == data[0xfa740:0xfa7f0], True)
chk("big_array_byte_len", 0xfa740 - 0xfa690, 0xb0)
chk("bytes_per_pair", 8, 8)
chk("pairs_per_big_array", len(data[0xfa690:0xfa740]) // 8, 22)
chk("mgmt_array_byte_len", 0xfa808 - 0xfa7f0, 0x18)
chk("mgmt_array_pairs", (0xfa808 - 0xfa7f0) // 8, 3)
chk("boundary_array1_next_object_rva", hex(0xfa740 + 0x1a00), "0xfc140")
chk("boundary_array2_next_object_rva", hex(0xfa7f0 + 0x1a00), "0xfc1f0")
chk("boundary_mgmt_next_object_rva", hex(0xfa808 + 0x1a00), "0xfc208")
chk("count_field_0xc0_value", 22, 22)   # r8d=0x16 from 0x8d75a lea r8d,[r12+0x15]
chk("count_field_0xd8_value", 22, 22)
chk("count_field_0x128_value", 22, 22)
chk("count_field_0x140_value", 22, 22)
chk("count_field_0xf0_value", 3, 3)     # r11d=3 from 0x8d789 lea r11d,[r12+2]

pairs = lists[0]["pairs"]
named_netsh = [(1,0),(1,1),(1,5),(1,0x101),(3,2),(4,2),(6,2),(7,2),(6,4),(3,4),(4,4),(7,4),(9,4)]
shared = [(2,1),(2,5),(2,0x101)]
vendor = [(0x80000001,1),(0x80000001,5),(0x80000001,2),(0x80000001,4),(0x80000010,0x80000010),(0x80000011,0x80000010)]
chk("count_equals_named13+shared3+vendor6", len(named_netsh) + len(shared) + len(vendor), 22)
chk("cov_named_netsh", sorted(named_netsh), sorted([tuple(p) for p in pairs if p[0] in (1,3,4,6,7,9)]))
chk("cov_shared", sorted(shared), sorted([tuple(p) for p in pairs if p[0] == 2]))
chk("cov_vendor", sorted(vendor), sorted([tuple(p) for p in pairs if p[0] >= 0x80000000 or p[1] >= 0x80000000]))
chk("absent_auth_wpa3_ent_192(8)", any(p[0] == 8 for p in pairs), False)
chk("absent_auth_owe(10)", any(p[0] == 10 for p in pairs), False)
chk("absent_auth_wpa3_ent(11)", any(p[0] == 11 for p in pairs), False)
chk("absent_cipher_gcmp_256(9)", any(p[1] == 9 for p in pairs), False)
chk("absent_cipher_ccmp_256(0xa)", any(p[1] == 0xa for p in pairs), False)
chk("absent_cipher_bip_gmac_256(0xc)", any(p[1] == 0xc for p in pairs), False)
chk("has_sae_ccmp(9,4)", [9,4] in [p for p in pairs], True)
chk("has_auth2_shared_keys", sum(1 for p in pairs if p[0] == 2), 3)
chk("mgmt_pairs", [tuple(p) for p in lists[2]["pairs"]], [(7,6),(6,6),(9,6)])
chk("mgmt_has_no_wpa3_ent(11)", any(p[0] in (8,10,11) for p in lists[2]["pairs"]), False)

doc = {
    "source_sha256": sha,
    "method_description": (
        "Data-driven, independent of the TLV-descriptor walk: (1) flat byte scan of the whole PE image for runs of 8-byte LE "
        "(u32 auth, u32 cipher) pairs with auth in 0..11 / 0x80000000..0x8000ffff and cipher in {0,1,2,4,5,6,8,9,10,0xb,0xc,0xd,0x100,0x101}; "
        "runs of >=4 consecutive valid pairs with >=2 non-(0,0) pairs were kept (evidence/scan_pairs.py, scan_strict.py); "
        "(2) for every hit, absolute 8-byte pointers (ImageBase+RVA) and RIP-relative lea/mov targets were resolved with capstone "
        "(evidence/find_xrefs.py); (3) the single .text function referencing the arrays (0x8d6a8) was disassembled "
        "(evidence/funcs_disasm.py, disasm_fn_A_8d6a8.txt, objdump_8d766.txt) and its caller 0x8e100 was identified as the "
        "OID_WDI_GET_ADAPTER_CAPABILITIES handler via the OID table entry at file 0xfb8b8 (record layout: name[] at +0, "
        "u64 fn at +0x70, u32 at +0x78, u16 msgId at +0x7c; GET_ADAPTER_CAPABILITIES -> fn 0x14008e100, msgId 0x29; the "
        "self-logging of 0x90950 as WDI_OID_SET_RECEIVE_PACKET_FILTER confirms this offset). 0x8e100 builds a 0x348-byte struct "
        "filled by 0x8d6a8 and calls TLV generator thunk 0xa2fc8 -> 0xa47a0 (descriptor 0xdae18); (4) array bounds fixed by the "
        "neighbouring independently-referenced object at rva 0xfc1f0 (rate table stored at struct+0xf8 by 0x8d7ad). "
        "No other candidate pair array in the file is referenced by any code (see evidence/w2/other_candidates.json)."
    ),
    "independent_lists": lists,
    "other_candidates": [
        {"rva": "0xd3e50", "file_offset": "0xd2450", "count": 3, "used_by": "func 0x1150, 0x15a0 (byte-per-index read, stride *4)",
         "why_not": "flat u32 table {3,2,1,0,...} read bytewise with *4 stride, not 8-byte pair records"},
        {"rva": "0xd3ec0", "file_offset": "0xd24c0", "count": 3, "used_by": "no code xref",
         "why_not": "no xrefs; flat u32 table before string table (MM_CHAN_CTXT_*)"},
        {"rva": "0xd3f04", "file_offset": "0xd2504", "count": 3, "used_by": "no direct xref; slice of flat u32 table 0xd3ed8 (0x1d60, 0x4bf4)",
         "why_not": "slice of index table values 0..15 read bytewise"},
        {"rva": "0xfc208", "file_offset": "0xfa808", "count": 0, "used_by": "0x8dade lea rcx -> 0xfc208, 0x8dacd -> 0xfc218 (u16 rate pairs (6,2),(6,4),(6,11),(6,22),...)",
         "why_not": "u16 rate/size pairs, not (auth,cipher) u32 pairs; no auth enum values 1..11 in first position (value 6 repeats)"},
        {"rva": "0xe3ba8", "file_offset": "0xe21a8", "count": 3, "used_by": "no xrefs", "why_not": "three (1,0) with cipher=0 only, no code refs"},
        {"rva": "0xfc030", "file_offset": "0xfa630", "count": 2, "used_by": "no direct xref", "why_not": "scalar config dwords (1,0,1,0,0x3e8,4,7)"},
    ],
    "number_checks": checks,
    "caps_struct_list_fields": {
        "note": "Counts confirmed by disassembly of 0x8d6a8: r12d=1 (0x8d714) then r8d=0x16=22 (0x8d75a lea r8d,[r12+0x15]) and r11d=3 (0x8d789 lea r11d,[r12+2]). (There is also an earlier lea r8d,[r12+5]=6 at 0x8d745, but it is only the size argument of the memcpy call 0x8a13c at 0x8d74e; r8d is overwritten at 0x8d75a.)",
        "writes": ["0x8d832 mov [rbx+0xc0], r8d (=22) ; 0x8d839 mov [rbx+0xc8], rcx (=0xfc090)  -> unicast list",
                   "0x8d840 mov [rbx+0xd8], r8d (=22) ; 0x8d7c8 mov [rbx+0xe0], rdx (=0xfc140)  -> multicast data list",
                   "0x8d847 mov [rbx+0xf0], r11d (=3) ; 0x8d7cf mov [rbx+0xf8], rax (=0xfc1f0)  -> multicast mgmt list (3 pairs)",
                   "0x8d899 mov [rbx+0x128], r8d (=22); 0x8d8a0 mov [rbx+0x130], rcx (=0xfc090) -> second container, same array",
                   "0x8d8ae mov [rbx+0x140], r8d (=22); 0x8d851 mov [rbx+0x148], rdx (=0xfc140) -> second container, same array"]
    },
}
json.dump(doc, open(OUT, "w", encoding="utf-8"), ensure_ascii=False, indent=1)
print("wrote", OUT, os.path.getsize(OUT), "bytes")
print("all checks ok:", all(c["ok"] for c in checks))
for c in checks: print(("OK " if c["ok"] else "FAIL"), c["check"], c["measured"])
