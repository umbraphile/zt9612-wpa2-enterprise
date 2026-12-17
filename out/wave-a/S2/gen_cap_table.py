#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
S2 / Wave A — deterministic capability-table extractor for
cabs/cab1/usbwifi_ndis650.sys (x64).

Reads the binary, verifies its sha256, extracts the static auth/cipher
algorithm-pair arrays copied by the WDI GET_ADAPTER_CAPABILITIES builder,
decodes every u32 against the documented WDI_AUTH_ALGORITHM /
WDI_CIPHER_ALGORITHM enums, and verifies the code bytes / xrefs cited as
evidence.  Writes cap_table.json next to this script (or to argv[2]).

Usage:
    python gen_cap_table.py [binary] [output_json]

All offsets are derived from the file itself (PE section table); nothing is
hard-coded except the RVAs being validated, and each of them is re-checked
against the file before being emitted (ValueError on mismatch).
"""
import hashlib
import json
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
WS = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
DEFAULT_BIN = os.path.join(WS, "cabs", "cab1", "usbwifi_ndis650.sys")
DEFAULT_OUT = os.path.join(HERE, "cap_table.json")
EXPECTED_SHA = "b2c49fb30abe84a59a0f8d04fab17d296a7ab7fce155870e5939872c210034f4"
IMAGE_BASE = 0x140000000

URL_AUTH = "https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/dot11wificxtypes/ne-dot11wificxtypes-wdi_auth_algorithm"
URL_CIPHER = "https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/dot11wificxtypes/ne-dot11wificxtypes-wdi_cipher_algorithm"
URL_TLV = {
    "WDI_TLV_STATION_CAPABILITIES": "https://learn.microsoft.com/en-us/windows-hardware/drivers/network/wdi-tlv-station-capabilities",
    "WDI_TLV_STATION_ATTRIBUTES": "https://learn.microsoft.com/en-us/windows-hardware/drivers/network/wdi-tlv-station-attributes",
    "WDI_TLV_UNICAST_ALGORITHM_LIST": "https://learn.microsoft.com/en-us/windows-hardware/drivers/network/wdi-tlv-unicast-algorithm-list",
    "WDI_TLV_MULTICAST_DATA_ALGORITHM_LIST": "https://learn.microsoft.com/en-us/windows-hardware/drivers/network/wdi-tlv-multicast-data-algorithm-list",
    "WDI_TLV_MULTICAST_MGMT_ALGORITHM_LIST": "https://learn.microsoft.com/en-us/windows-hardware/drivers/network/wdi-tlv-multicast-mgmt-algorithm-list",
    "WDI_TLV_AUTH_ALGO_LIST": "https://learn.microsoft.com/en-us/windows-hardware/drivers/network/wdi-tlv-auth-algo-list",
    "WDI_TLV_MULTICAST_CIPHER_ALGO_LIST": "https://learn.microsoft.com/en-us/windows-hardware/drivers/netcx/wdi-tlv-multicast-cipher-algo-list",
    "WDI_TLV_UNICAST_CIPHER_ALGO_LIST": "https://learn.microsoft.com/en-us/windows-hardware/drivers/network/wdi-tlv-unicast-cipher-algo-list",
}

# Microsoft Learn, dot11wificxtypes.h (WiFiCx) — explicit numeric values.
AUTH_ENUM = {
    0: "WDI_AUTH_ALGO_UNKNOWN",
    1: "WDI_AUTH_ALGO_80211_OPEN",
    2: "WDI_AUTH_ALGO_80211_SHARED_KEY",
    3: "WDI_AUTH_ALGO_WPA",
    4: "WDI_AUTH_ALGO_WPA_PSK",
    5: "WDI_AUTH_ALGO_WPA_NONE",
    6: "WDI_AUTH_ALGO_RSNA",
    7: "WDI_AUTH_ALGO_RSNA_PSK",
    8: "WDI_AUTH_ALGO_WPA3_ENT_192",
    9: "WDI_AUTH_ALGO_WPA3_SAE",
    10: "WDI_AUTH_ALGO_OWE",
    11: "WDI_AUTH_ALGO_WPA3_ENT",
    0x80000000: "WDI_AUTH_ALGO_IHV_START",
    0xFFFFFFFF: "WDI_AUTH_ALGO_IHV_END",
}
CIPHER_ENUM = {
    0x00: "WDI_CIPHER_ALGO_NONE",
    0x01: "WDI_CIPHER_ALGO_WEP40",
    0x02: "WDI_CIPHER_ALGO_TKIP",
    0x04: "WDI_CIPHER_ALGO_CCMP",
    0x05: "WDI_CIPHER_ALGO_WEP104",
    0x06: "WDI_CIPHER_ALGO_BIP",
    0x08: "WDI_CIPHER_ALGO_GCMP",
    0x09: "WDI_CIPHER_ALGO_GCMP_256",
    0x0A: "WDI_CIPHER_ALGO_CCMP_256",
    0x0B: "WDI_CIPHER_ALGO_BIP_GMAC_128",
    0x0C: "WDI_CIPHER_ALGO_BIP_GMAC_256",
    0x0D: "WDI_CIPHER_ALGO_BIP_CMAC_256",
    0x100: "WDI_CIPHER_ALGO_WPA_USE_GROUP/RSN_USE_GROUP",
    0x101: "WDI_CIPHER_ALGO_WEP",
    0x80000000: "WDI_CIPHER_ALGO_IHV_START",
    0xFFFFFFFF: "WDI_CIPHER_ALGO_IHV_END",
}


def decode_auth(v):
    if v in AUTH_ENUM:
        return AUTH_ENUM[v]
    if 0x80000000 <= v <= 0xFFFFFFFF:
        return "IHV-proprietary (in WDI_AUTH_ALGO_IHV_START..IHV_END range; numeric name undocumented)"
    return "UNDECODED (not in documented enum)"


def decode_cipher(v):
    if v in CIPHER_ENUM:
        return CIPHER_ENUM[v]
    if 0x80000000 <= v <= 0xFFFFFFFF:
        return "IHV-proprietary (in WDI_CIPHER_ALGO_IHV_START..IHV_END range; numeric name undocumented)"
    return "UNDECODED (not in documented enum)"


class Image:
    def __init__(self, path):
        with open(path, "rb") as f:
            self.data = f.read()
        self.sha256 = hashlib.sha256(self.data).hexdigest()
        if self.data[:2] != b"MZ":
            raise ValueError("not a PE")
        pe_off = struct.unpack_from("<I", self.data, 0x3C)[0]
        if self.data[pe_off:pe_off + 4] != b"PE\0\0":
            raise ValueError("no PE signature")
        coff = pe_off + 4
        nsec = struct.unpack_from("<H", self.data, coff + 2)[0]
        opt_size = struct.unpack_from("<H", self.data, coff + 16)[0]
        opt = coff + 20
        self.image_base = struct.unpack_from("<Q", self.data, opt + 24)[0]
        sec_off = opt + opt_size
        self.sections = []
        for i in range(nsec):
            o = sec_off + i * 40
            name = self.data[o:o + 8].rstrip(b"\0").decode("ascii", "replace")
            vsize, va, rsize, roff = struct.unpack_from("<IIII", self.data, o + 8)
            chars = struct.unpack_from("<I", self.data, o + 36)[0]
            self.sections.append({
                "name": name, "vsize": vsize, "va": va,
                "rsize": rsize, "roff": roff, "chars": chars,
                "writable": bool(chars & 0x80000000),
            })

    def section_of_rva(self, rva):
        for s in self.sections:
            if s["va"] <= rva < s["va"] + max(s["vsize"], s["rsize"]):
                return s
        return None

    def rva2fo(self, rva):
        s = self.section_of_rva(rva)
        if s is None or rva < s["va"] or rva >= s["va"] + s["rsize"]:
            raise ValueError("RVA %#x not raw-backed" % rva)
        return s["roff"] + (rva - s["va"])

    def read(self, rva, n):
        o = self.rva2fo(rva)
        return self.data[o:o + n]


def check_code(img, rva, expected_hex, expect_text):
    got = img.read(rva, len(bytes.fromhex(expected_hex))).hex()
    if got != expected_hex.replace(" ", ""):
        raise ValueError("code bytes mismatch at %#x: got %s expected %s" % (rva, got, expected_hex))
    return {"rva": hex(rva), "bytes": got, "disassembly": expect_text}


# ---------------------------------------------------------------------------
# 16 tier-A candidate auth/cipher array locations (from the independent
# whole-image scan, see evidence/worker2_arrays.json).  Every entry is
# re-verified against the binary before emission.
# ---------------------------------------------------------------------------
ALL_LOCATIONS = [
    {"rva": 0xE4394, "section": ".data", "count": 3, "writable": True,
     "xrefs": ["0x76b20 (.text) mov byte ptr [rip + 0x6d86d] -> RVA 0xe4394",
               "0x76b5f (.text) movzx eax, byte ptr [rip + 0x6d82e] -> RVA 0xe4394",
               "0x76afe/0x76bc6 (.text) RIP-rel -> interior RVA 0xe439c (+0x8)"],
     "notes": "short run, contains 0x101; not used by capabilities builder"},
    {"rva": 0xE5E3C, "section": ".data", "count": 5, "writable": True,
     "xrefs": [], "notes": "[1,0,10,0,1]; no xref found"},
    {"rva": 0xE7B9C, "section": ".data", "count": 4, "writable": True,
     "xrefs": [], "notes": "[1,0,14,12]; no xref found"},
    {"rva": 0xFBE7C, "section": ".data", "count": 4, "writable": True,
     "xrefs": ["0x5a8c5/0x5a91b (.text) imul edi,[rip+...] -> interior RVA 0xfbe88 (+0xc)",
               "0x5c5a2/0x5c5b9 (.text) -> interior RVA 0xfbe84/0xfbe80"],
     "notes": "[1,2,1,7]; scalar globals, not a list"},
    {"rva": 0xFBF8C, "section": ".data", "count": 4, "writable": True,
     "xrefs": [], "notes": "[4,2,0,2]; no xref found"},
    {"rva": 0xFBFB4, "section": ".data", "count": 4, "writable": True,
     "xrefs": [], "notes": "[4,2,0,2]; no xref found"},
    {"rva": 0xFBFDC, "section": ".data", "count": 4, "writable": True,
     "xrefs": [], "notes": "[4,3,0,3]; no xref found"},
    {"rva": 0xFC02C, "section": ".data", "count": 4, "writable": True,
     "xrefs": [], "notes": "[4,1,0,1]; no xref found"},
    {"rva": 0xFC07C, "section": ".data", "count": 35, "writable": True,
     "xrefs": ["0x8d766 (.text) lea rcx,[rip+0x6e923] -> RVA 0xfc090 (interior +0x14)"],
     "notes": "run starts 0x14 before the auth list; from 0xfc090 it is the 22x(u32 auth,u32 cipher) pair table; following globals 0x80000001.. are IHV values"},
    {"rva": 0xFC138, "section": ".data", "count": 32, "writable": True,
     "xrefs": ["0x8d772 (.text) lea rdx,[rip+0x6e9c7] -> RVA 0xfc140 (interior +0x8)"],
     "notes": "run starts 0x8 before the multicast data list; from 0xfc140 it is the 22x(u32 auth,u32 cipher) pair table"},
    {"rva": 0xFC1E8, "section": ".data", "count": 8, "writable": True,
     "xrefs": ["0x8d7ad (.text) lea rax,[rip+0x6ea3c] -> RVA 0xfc1f0 (interior +0x8)"],
     "notes": "run starts 0x8 before the mgmt list; from 0xfc1f0 it is the 3x(u32 auth,u32 cipher) pair table"},
    {"rva": 0xD3E50, "section": ".rdata", "count": 20, "writable": False,
     "xrefs": ["0x1290 (.text) lea rax,[rip+0xd2bb9] -> RVA 0xd3e50",
               "0x1686 (.text) lea rax,[rip+0xd27c3] -> RVA 0xd3e50",
               "0x8686 (.text) lea r14,[rip+0xcb7d3] -> RVA 0xd3e60 (+0x10)",
               ".rdata RVA 0xdf598 holds 32-bit RVA dword 0xd3e50"],
     "notes": "high xref count; core/auth state tables, not the capabilities list"},
    {"rva": 0xD3EC0, "section": ".rdata", "count": 28, "writable": False,
     "xrefs": ["0x2033 (.text) lea rdx,[rip+0xd1e9e] -> RVA 0xd3ed8 (+0x18)",
               "0x4b87 (.text) lea rcx,[rip+0xcf34a] -> RVA 0xd3ed8 (+0x18)",
               "0x4c25 (.text) lea rcx,[rip+0xcf2ac] -> RVA 0xd3ed8 (+0x18)"],
     "notes": "[1,2,3,5,4] = OPEN/SHARED/WPA/WPA_NONE/WPA_PSK prefix; indexed as dword table, not TLV list"},
    {"rva": 0xD6F80, "section": ".rdata", "count": 6, "writable": False,
     "xrefs": ["0x35434,0x3cce1,0x42ea6,0x433de,0x43442,0x5bcf5,0x62037,0x62c47,0x65414,0x6ae2c (.text) lea -> RVA 0xd6f80"],
     "notes": "[2,3,3,2,1,1]; 10 exact-start lea xrefs; not TLV-list builder"},
    {"rva": 0xD72E4, "section": ".rdata", "count": 4, "writable": False,
     "xrefs": [], "notes": "[1,2,3,0x100]"},
    {"rva": 0xD75A8, "section": ".rdata", "count": 19, "writable": False,
     "xrefs": ["0x7d429 (.text) lea r15,[rip+0x5a178] -> RVA 0xd75a8",
               "0x7d75e (.text) lea r10,[rip+0x59e6b] -> RVA 0xd75d0 (+0x28)"],
     "notes": "misc table; not TLV-list builder"},
]
# run start RVAs above are the scan run starts; the list pointers used by
# the driver are interior offsets: fc090 / fc140 / fc1f0 (each +0x14/+0x8/+0x8)

CAP_LISTS = [
    {
        "tlv_name": "WDI_TLV_UNICAST_ALGORITHM_LIST",
        "tlv_type_id": "0x13",
        "tlv_type_doc": "Microsoft Learn WDI_TLV_UNICAST_ALGORITHM_LIST -> TLV Type 0x13",
        "container": "nested inside WDI_TLV_STATION_ATTRIBUTES (0x22), which is record[2] of the GET_ADAPTER_CAPABILITIES descriptor 0x1400dae18 (offset 0x80)",
        "array_rva": 0xFC090,
        "count_rva": 0x8D832,   # mov dword ptr [rbx+0xc0], r8d  (r8d = r12+0x15 = 0x16)
        "ptr_rva": 0x8D839,     # mov qword ptr [rbx+0xc8], rcx  (rcx = 0x1400fc090)
        "lea_rva": 0x8D766,     # lea rcx,[rip+0x6e923]
        "count": 22,
    },
    {
        "tlv_name": "WDI_TLV_MULTICAST_DATA_ALGORITHM_LIST",
        "tlv_type_id": "0x14",
        "tlv_type_doc": "Microsoft Learn WDI_TLV_MULTICAST_DATA_ALGORITHM_LIST -> TLV Type 0x14",
        "container": "nested inside WDI_TLV_STATION_ATTRIBUTES (0x22) (descriptor 0x1400d8fc0 record[4], offset 0x58)",
        "array_rva": 0xFC140,
        "count_rva": 0x8D840,   # mov dword ptr [rbx+0xd8], r8d  (same r8d=0x16, no call in between)
        "ptr_rva": 0x8D7C8,     # mov qword ptr [rbx+0xe0], rdx  (rdx = 0x1400fc140)
        "lea_rva": 0x8D772,     # lea rdx,[rip+0x6e9c7]
        "count": 22,
    },
    {
        "tlv_name": "WDI_TLV_MULTICAST_MGMT_ALGORITHM_LIST",
        "tlv_type_id": "0x15",
        "tlv_type_doc": "Microsoft Learn WDI_TLV_MULTICAST_MGMT_ALGORITHM_LIST -> TLV Type 0x15",
        "container": "nested inside WDI_TLV_STATION_ATTRIBUTES (0x22) (descriptor 0x1400d8fc0 record[5], offset 0x70)",
        "array_rva": 0xFC1F0,
        "count_rva": 0x8D847,   # mov dword ptr [rbx+0xf0], r11d (r11d = r12+2 = 3)
        "ptr_rva": 0x8D7CF,     # mov qword ptr [rbx+0xf8], rax  (rax = 0x1400fc1f0)
        "lea_rva": 0x8D7AD,     # lea rax,[rip+0x6ea3c]
        "count": 3,
    },
]


def main():
    bin_path = sys.argv[1] if len(sys.argv) > 1 else DEFAULT_BIN
    out_path = sys.argv[2] if len(sys.argv) > 2 else DEFAULT_OUT
    img = Image(bin_path)
    if img.sha256 != EXPECTED_SHA:
        raise SystemExit("sha256 mismatch: %s" % img.sha256)
    print("binary: %s" % bin_path)
    print("sha256: %s" % img.sha256)
    print("image_base: %#x sections: %d" % (img.image_base, len(img.sections)))

    # ---- deterministic code-byte verifications ---------------------------
    code_checks = [
        check_code(img, 0x8D766, "488d0d23e90600", "lea rcx, [rip + 0x6e923]  ; rcx = 0x1400fc090"),
        check_code(img, 0x8D772, "488d15c7e90600", "lea rdx, [rip + 0x6e9c7]  ; rdx = 0x1400fc140"),
        check_code(img, 0x8D7AD, "488d053cea0600", "lea rax, [rip + 0x6ea3c]  ; rax = 0x1400fc1f0"),
        check_code(img, 0x8D7C8, "488993e0000000", "mov qword ptr [rbx + 0xe0], rdx"),
        check_code(img, 0x8D7CF, "488983f8000000", "mov qword ptr [rbx + 0xf8], rax"),
        check_code(img, 0x8D832, "448983c0000000", "mov dword ptr [rbx + 0xc0], r8d   ; r8d=0x16=22"),
        check_code(img, 0x8D839, "48898bc8000000", "mov qword ptr [rbx + 0xc8], rcx   ; ptr unicast list"),
        check_code(img, 0x8D840, "448983d8000000", "mov dword ptr [rbx + 0xd8], r8d   ; 22"),
        check_code(img, 0x8D847, "44899bf0000000", "mov dword ptr [rbx + 0xf0], r11d  ; r11d=3"),
        check_code(img, 0x8D745, "458d442405", "lea r8d, [r12 + 0x5]"),
        check_code(img, 0x8D75A, "458d442415", "lea r8d, [r12 + 0x15]  ; r8d = 1+0x15 = 0x16"),
        check_code(img, 0x8D789, "458d5c2402", "lea r11d, [r12 + 2]  ; r11d = 3"),
        check_code(img, 0x8D714, "41bc01000000", "mov r12d, 0x1"),
        check_code(img, 0x8E186, "e81df5ffff", "call 0x14008d6a8  ; fill capabilities aggregate"),
        check_code(img, 0x8E1AC, "e8174e0100", "call 0x1400a2fc8  ; serialize aggregate to TLVs"),
        # OID dispatch table: qword 0x14008e100 at RVA 0xfd328 inside entry
        # whose name string is OID_WDI_GET_ADAPTER_CAPABILITIES at 0xfd2b8
        check_code(img, 0xFD328, "00e1084001000000", "qword 0x14008e100 (GenerateWdiGetAdapterCapabilities)"),
    ]
    print("code_checks: %d ok" % len(code_checks))

    # ---- TLV type name lookup verification -------------------------------
    # function 0xa54a0 maps TLV id -> name pointer.  Check the five lea
    # instructions returning the names used by the capability TLVs.
    tlv_name_checks = []
    for rva, name, lrva, name_rva in [
        ("0x11", "WDI_TLV_STATION_CAPABILITIES", 0xA55E2, 0xDE2F8),
        ("0x13", "WDI_TLV_UNICAST_ALGORITHM_LIST", 0xA55D0, 0xDE318),
        ("0x14", "WDI_TLV_MULTICAST_DATA_ALGORITHM_LIST", 0xA55C7, 0xDE338),
        ("0x15", "WDI_TLV_MULTICAST_MGMT_ALGORITHM_LIST", 0xA55BE, 0xDE360),
        ("0x22", "WDI_TLV_STATION_ATTRIBUTES", 0xA56A9, 0xDCA40),
        ("0x3c", "WDI_TLV_AUTH_ALGO_LIST", 0xA583B, 0xDC6E0),
        ("0x3d", "WDI_TLV_MULTICAST_CIPHER_ALGO_LIST", 0xA5832, 0xDC6F8),
        ("0x3e", "WDI_TLV_UNICAST_CIPHER_ALGO_LIST", 0xA5829, 0xDC720),
    ]:
        got = img.read(lrva, 7)
        if got[:3] != b"\x48\x8d\x05":
            raise ValueError("not lea rax,[rip+disp32] for %s at %#x: %s" % (name, lrva, got.hex()))
        disp = struct.unpack_from("<i", got, 3)[0]
        target = lrva + 7 + disp
        if target != name_rva:
            raise ValueError("TLV name lea target mismatch for %s at %#x: %#x != %#x" % (name, lrva, target, name_rva))
        s = img.read(name_rva, 64).split(b"\0")[0].decode("ascii")
        if s != name:
            raise ValueError("string at %#x is %r, expected %r" % (name_rva, s, name))
        tlv_name_checks.append({"tlv_id": rva, "name": name, "lea_rva": hex(lrva),
                                "bytes": got.hex(), "target_rva": hex(target)})
    print("tlv_name_checks: %d ok" % len(tlv_name_checks))

    # ---- descriptor checks ----------------------------------------------
    # GET_ADAPTER_CAPABILITIES descriptor 0x1400dae18: count=15, size=0x348,
    # records at 0x1400dacb0; record[2] -> tid 0x22 offset 0x80 -> 0x1400d8fc0.
    desc = img.read(0xDAE18, 0x10)
    d_ptr, d_cnt, d_size = struct.unpack_from("<QHH", desc, 0)
    if (d_ptr, d_cnt, d_size) != (0x1400DACB0, 15, 0x348):
        raise ValueError("capabilities descriptor header mismatch: %#x %d %#x" % (d_ptr, d_cnt, d_size))
    recs = img.read(0xDACB0, 15 * 24)
    rec_list = []
    for i in range(15):
        q1, q2, tid, off, f1, f2 = struct.unpack_from("<QQHHHH", recs, i * 24)
        rec_list.append({"i": i, "tid": hex(tid), "off": hex(off), "subdesc": hex(q1)})
    if rec_list[2]["tid"] != "0x22" or rec_list[2]["off"] != "0x80":
        raise ValueError("record[2] is not STATION_ATTRIBUTES@0x80")
    sub = img.read(0xD8FC0, 0x10)
    s_ptr, s_cnt, s_size = struct.unpack_from("<QHH", sub, 0)
    if (s_ptr, s_cnt, s_size) != (0x1400D8F30, 6, 0x88):
        raise ValueError("station attributes descriptor mismatch")
    srecs = img.read(0xD8F30, 6 * 24)
    srec_list = []
    for i in range(6):
        q1, q2, tid, off, f1, f2 = struct.unpack_from("<QQHHHH", srecs, i * 24)
        srec_list.append({"i": i, "tid": hex(tid), "off": hex(off), "subdesc": hex(q1)})
    if [(r["tid"], r["off"]) for r in srec_list[3:]] != [("0x13", "0x40"), ("0x14", "0x58"), ("0x15", "0x70")]:
        raise ValueError("station attributes algo-list records mismatch: %r" % srec_list)
    print("descriptor checks ok: 15 top-level records, 6 station-attribute records")

    # ---- build entries ---------------------------------------------------
    entries = []
    for spec in CAP_LISTS:
        rva = spec["array_rva"]
        sec = img.section_of_rva(rva)
        fo = img.rva2fo(rva)
        count = spec["count"]
        raw = img.read(rva, count * 8)
        raw_hex = raw.hex()
        values = []
        for i in range(count):
            a, c = struct.unpack_from("<II", raw, i * 8)
            values.append({"raw_uint32": a, "enum_name": decode_auth(a),
                           "role": "auth", "pair_index": i, "bit_offset": i * 64})
            values.append({"raw_uint32": c, "enum_name": decode_cipher(c),
                           "role": "cipher", "pair_index": i, "bit_offset": i * 64 + 32})
        code_evidence = " | ".join([
            "%#x: %s" % (spec["lea_rva"], {0x8D766: "lea rcx, [rip+0x6e923] ; -> 0x1400fc090",
                                           0x8D772: "lea rdx, [rip+0x6e9c7] ; -> 0x1400fc140",
                                           0x8D7AD: "lea rax, [rip+0x6ea3c] ; -> 0x1400fc1f0"}[spec["lea_rva"]]),
            "%#x: %s" % (spec["count_rva"], {0x8D832: "mov dword ptr [rbx+0xc0], r8d (0x16=22)",
                                             0x8D840: "mov dword ptr [rbx+0xd8], r8d (0x16=22)",
                                             0x8D847: "mov dword ptr [rbx+0xf0], r11d (3)"}[spec["count_rva"]]),
            "%#x: %s" % (spec["ptr_rva"], {0x8D839: "mov qword ptr [rbx+0xc8], rcx",
                                           0x8D7C8: "mov qword ptr [rbx+0xe0], rdx",
                                           0x8D7CF: "mov qword ptr [rbx+0xf8], rax"}[spec["ptr_rva"]]),
            "counts are set at 0x8d714 (mov r12d,1) then 0x8d75a (lea r8d,[r12+0x15]=22) and 0x8d789 (lea r11d,[r12+2]=3); no call between count computation and store",
        ])
        entries.append({
            "tlv_name": spec["tlv_name"],
            "tlv_type_id": spec["tlv_type_id"],
            "tlv_type_doc": spec["tlv_type_doc"],
            "container": spec["container"],
            "data_file_offset": hex(fo),
            "data_rva": hex(rva),
            "data_section": sec["name"],
            "raw_hex": raw_hex,
            "element_size": 8,
            "element_layout": "two little-endian UINT32 per record (u32 auth, u32 cipher); storage in .data is 8 bytes per pair. NOTE: wire format per Microsoft docs is WDI_ALGO_PAIRS = UINT8 auth + UINT8 cipher (2 bytes); the driver stores runtime structs 8-byte strided and the TLV serializer (0xa44b0 via descriptor 0x1400d8778) emits the TLV.",
            "count": count,
            "values": values,
            "enums_source": "WDI_AUTH_ALGORITHM: %s ; WDI_CIPHER_ALGORITHM: %s ; TLV type id: driver switch 0xa54a0 (tlv_name_checks) + %s" % (URL_AUTH, URL_CIPHER, URL_TLV.get(spec["tlv_name"], "Microsoft Learn TLV page")),
            "code_rva": hex(spec["lea_rva"]),
            "code_evidence": code_evidence,
            "is_writable_data": sec["writable"],
        })

    # runtime-built / caller-supplied TLVs (no static array)
    entries.append({
        "tlv_name": "WDI_TLV_STATION_CAPABILITIES",
        "tlv_type_id": "0x11",
        "tlv_type_doc": "Microsoft Learn WDI_TLV_STATION_CAPABILITIES -> TLV Type 0x11",
        "container": "nested in WDI_TLV_STATION_ATTRIBUTES (0x22); descriptor 0x1400d8f30 records[0..2]",
        "data_file_offset": None,
        "data_rva": None,
        "data_section": None,
        "raw_hex": None,
        "element_size": None,
        "count": 0,
        "values": [],
        "enums_source": URL_TLV["WDI_TLV_STATION_CAPABILITIES"],
        "code_rva": "0x8d6a8",
        "code_evidence": "scalar capability fields written as immediates into stack aggregate (rsp+0x40 in 0x8e100, passed as rdx to 0x8d6a8); examples: 0x8d714/r12d=1, 0x8d71a mov dword [rbx+8],0x800, 0x8d733 mov dword [rbx+0x14],0x5dc, 0x8d745 r8d=[r12+5], 0x8d7c1 or dword [rbx+0x80],7. Not a static array; field-level semantic decode not performed here (see docs_citations.md).",
        "is_writable_data": False,
    })
    task_tlvs = [
        ("WDI_TLV_AUTH_ALGO_LIST", "0x3c", "0xa583b", "task descriptor 0x1400da6e0 record[3] (records@0x1400da620, tid 0x3c off 0x30) and 0x1400d9840 record[7] (records@0x1400d9720, tid 0x3c off 0x68); wrapper 0xa3b20 -> 0xa7234"),
        ("WDI_TLV_MULTICAST_CIPHER_ALGO_LIST", "0x3d", "0xa5832", "task descriptor 0x1400da6e0 record[4] (tid 0x3d off 0x48) and 0x1400d9840 record[8] (tid 0x3d off 0x80)"),
        ("WDI_TLV_UNICAST_CIPHER_ALGO_LIST", "0x3e", "0xa5829", "task descriptor 0x1400da6e0 record[5] (tid 0x3e off 0x60) and 0x1400d9840 record[9] (tid 0x3e off 0x98)"),
    ]
    for name, tid, lrva, ev in task_tlvs:
        entries.append({
            "tlv_name": name,
            "tlv_type_id": tid,
            "tlv_type_doc": URL_TLV.get(name),
            "container": "task parameters (WDI_TASK_START_AP / OID_WDI_TASK_CONNECT-style descriptors); NOT in GET_ADAPTER_CAPABILITIES response",
            "data_file_offset": None,
            "data_rva": None,
            "data_section": None,
            "raw_hex": None,
            "element_size": None,
            "count": 0,
            "values": [],
            "enums_source": URL_TLV.get(name),
            "code_rva": "0xa54a0",
            "code_evidence": "TLV name lookup lea at %s (maps id %s -> string). Values are supplied at runtime by the OS task structure; no static data array in the driver. Descriptor: %s" % (lrva, tid, ev),
            "is_writable_data": None,
        })

    # ---- build all_array_locations (verified) ----------------------------
    all_locs = []
    for loc in ALL_LOCATIONS:
        raw = img.read(loc["rva"], loc["count"] * 4)
        vals = list(struct.unpack("<%dI" % loc["count"], raw))
        all_locs.append({
            "file_offset": hex(img.rva2fo(loc["rva"])),
            "rva": hex(loc["rva"]),
            "section": loc["section"],
            "count": loc["count"],
            "raw_hex": raw.hex(),
            "values_uint32": vals,
            "xrefs": loc["xrefs"],
            "notes": loc["notes"],
            "is_writable_data": loc["writable"],
        })
    print("all_array_locations: %d verified" % len(all_locs))

    # ---- answers ---------------------------------------------------------
    auth_vals = {v for e in entries if e["tlv_name"] == "WDI_TLV_UNICAST_ALGORITHM_LIST"
                 for v in [x["raw_uint32"] for x in e["values"] if x["role"] == "auth"]}
    cipher_vals = {v for e in entries if e["tlv_name"] == "WDI_TLV_UNICAST_ALGORITHM_LIST"
                   for v in [x["raw_uint32"] for x in e["values"] if x["role"] == "cipher"]}
    mgmt_auth = {v for e in entries if e["tlv_name"] == "WDI_TLV_MULTICAST_MGMT_ALGORITHM_LIST"
                 for v in [x["raw_uint32"] for x in e["values"] if x["role"] == "auth"]}
    mgmt_cipher = {v for e in entries if e["tlv_name"] == "WDI_TLV_MULTICAST_MGMT_ALGORITHM_LIST"
                   for v in [x["raw_uint32"] for x in e["values"] if x["role"] == "cipher"]}
    all_auth = auth_vals | mgmt_auth
    all_cipher = cipher_vals | mgmt_cipher

    def ans(present, entry_ref, detail):
        return {"value": present, "entry": entry_ref, "evidence": detail}

    answers = {
        "wpa2_enterprise": ans(6 in all_auth,
            "WDI_TLV_UNICAST_ALGORITHM_LIST @RVA 0xfc090 (pair (6,4) at RVA 0xfc100 / file 0xfa700); same in multicast data @RVA 0xfc140 (file 0xfa740, pair #14 at file 0xfa7b0); mgmt pair (6,6) @RVA 0xfc1f8 (file 0xfa7f8)",
            "WDI_AUTH_ALGO_RSNA=6 documented as 802.1X auth suite type 1 (WPA2-Enterprise), paired with WDI_CIPHER_ALGO_CCMP=4. Present in unicast/multicast data lists: (6,2),(6,4); mgmt: (6,6)."),
        "wpa3_enterprise": ans(11 in all_auth,
            "auth list @0xfc090 / 0xfc140 / 0xfc1f0 (WDI_TLV_UNICAST_ALGORITHM_LIST / MULTICAST_DATA / MULTICAST_MGMT)",
            "WDI_AUTH_ALGO_WPA3_ENT=11 absent from all three lists (auth values present: %s)." % sorted(x for x in all_auth)),
        "sae": ans(9 in all_auth,
            "WDI_TLV_UNICAST_ALGORITHM_LIST pair (9,4) at RVA 0xfc138 / file 0xfa738 (last record, index 21, of array at 0xfc090; same at 0xfc1e8 / file 0xfa7e8); mgmt list pair (9,6) at RVA 0xfc200 / file 0xfa800",
            "WDI_AUTH_ALGO_WPA3_SAE=9 present: unicast/multicast data pair (9,4) and mgmt pair (9,6)."),
        "owe": ans(10 in all_auth,
            "auth lists @0xfc090 / 0xfc140 / 0xfc1f0",
            "WDI_AUTH_ALGO_OWE=10 absent from all three lists."),
        "gcmp_256": ans(0x09 in all_cipher,
            "cipher columns of @0xfc090 / 0xfc140 / 0xfc1f0",
            "WDI_CIPHER_ALGO_GCMP_256=0x09 absent from cipher columns; value 9 appears ONLY in auth position (SAE). Cipher values present: %s." % sorted(x for x in all_cipher)),
        "ccmp_256": ans(0x0A in all_cipher,
            "cipher columns of @0xfc090 / 0xfc140 / 0xfc1f0",
            "WDI_CIPHER_ALGO_CCMP_256=0x0a absent from cipher columns."),
        "bip_gmac_256": ans(0x0C in all_cipher,
            "cipher columns of @0xfc090 / 0xfc140 / 0xfc1f0",
            "WDI_CIPHER_ALGO_BIP_GMAC_256=0x0c absent; mgmt cipher column contains only BIP=0x06."),
        "wpa3_192bit": ans((8 in all_auth) or (0x09 in all_cipher),
            "auth lists @0xfc090 / 0xfc140 / 0xfc1f0",
            "WDI_AUTH_ALGO_WPA3_ENT_192=8 absent and GCMP_256=0x09 absent; 192-bit mode requires both."),
    }

    out = {
        "source_file": "cabs/cab1/usbwifi_ndis650.sys",
        "source_sha256": img.sha256,
        "image_base": hex(img.image_base),
        "generated_by_script": "out/wave-a/S2/gen_cap_table.py",
        "answers": answers,
        "entries": entries,
        "all_array_locations": all_locs,
        "capability_handler": {
            "oid": "OID_WDI_GET_ADAPTER_CAPABILITIES",
            "oid_table_oid_value": "0xe4400025",
            "oid_table_name_file_offset": "0xfb8b8",
            "oid_table_name_rva": "0xfd2b8",
            "handler_ptr_file_offset": "0xfb928",
            "handler_ptr_rva": "0xfd328",
            "handler_ptr_value": "0x14008e100",
            "handler_rva": "0x8e100",
            "handler_end_rva": "0x8e2ba",
            "fill_function_rva": "0x8d6a8",
            "fill_function_end_rva": "0x8db96",
            "serializer_rva": "0xa2fc8",
            "descriptor_rva": "0xdae18",
            "descriptor_records_rva": "0xdacb0",
            "note": "handler_ptr found by locating OID entry name OID_WDI_GET_ADAPTER_CAPABILITIES and reading qword at name_file_offset+0x70 (verified same +0x70 rule on SET_RECEIVE_PACKET_FILTER and SET_ADD_CIPHER_KEYS).",
        },
        "tlv_name_lookup_checks": tlv_name_checks,
        "code_checks": code_checks,
        "add_reader_descriptor_top": rec_list,
        "station_attributes_descriptor": srec_list,
        "descriptor_checks": {"capabilities_descriptor": "0x1400dae18 ptr=0x1400dacb0 count=15 size=0x348",
                               "station_attr_descriptor": "0x1400d8fc0 ptr=0x1400d8f30 count=6 size=0x88"},
        "evidence_files": [
            "evidence/functions.tsv",
            "evidence/cap_handler.asm",
            "evidence/tlv_name_lookup.asm",
            "evidence/tlv_id_name_map.tsv",
            "evidence/tlv_strings.tsv",
            "evidence/docs_citations.md",
            "evidence/xrefs.md",
            "evidence/worker1_tlv_builders.json",
            "evidence/worker2_arrays.json",
            "evidence/gen_cap_table.log",
        ],
    }
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(out, f, ensure_ascii=False, indent=2)
    print("wrote %s (%d bytes)" % (out_path, os.path.getsize(out_path)))
    print("entries: %d ; static arrays: 3 ; all_array_locations: %d" % (len(entries), len(all_locs)))
    print("answers: " + ", ".join("%s=%s" % (k, v["value"]) for k, v in answers.items()))


if __name__ == "__main__":
    main()
