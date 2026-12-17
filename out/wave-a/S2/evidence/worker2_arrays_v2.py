#!/usr/bin/env python3
"""worker2_arrays_v2.py  (worker2, wave-a S2)
Scan usbwifi_ndis650.sys for candidate WDI_AUTH_ALGORITHM / WDI_CIPHER_ALGORITHM
enum arrays (runs of uint32), compute xrefs from .text (RIP-relative mem operands,
imm64) plus stored 64-bit pointers / 32-bit RVA dwords / base-relocation entries,
and emit worker2_arrays.json + worker2_arrays.md.

Read-only on cabs/. Writes only under out/wave-a/S2/evidence/.
"""
import json, struct, os, hashlib
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_MEM, X86_OP_IMM, X86_REG_RIP

BIN = r"C:/Users/osakadrift/wifi6-re/cabs/cab1/usbwifi_ndis650.sys"
OUT = r"C:/Users/osakadrift/wifi6-re/out/wave-a/S2/evidence"
EXPECT_SHA = "b2c49fb30abe84a59a0f8d04fab17d296a7ab7fce155870e5939872c210034f4"

AUTH = {0: "WDI_AUTH_ALGO_UNKNOWN", 1: "WDI_AUTH_ALGO_80211_OPEN",
        2: "WDI_AUTH_ALGO_80211_SHARED_KEY", 3: "WDI_AUTH_ALGO_WPA",
        4: "WDI_AUTH_ALGO_WPA_PSK", 5: "WDI_AUTH_ALGO_WPA_NONE",
        6: "WDI_AUTH_ALGO_RSNA", 7: "WDI_AUTH_ALGO_RSNA_PSK",
        8: "WDI_AUTH_ALGO_WPA3_ENT_192", 9: "WDI_AUTH_ALGO_WPA3_SAE",
        10: "WDI_AUTH_ALGO_OWE", 11: "WDI_AUTH_ALGO_WPA3_ENT",
        12: "WDI_AUTH_ALGO_IHV_START", 13: "WDI_AUTH_ALGO_IHV_END"}
CIPHER = {0: "WDI_CIPHER_ALGO_NONE", 1: "WDI_CIPHER_ALGO_WEP40",
          2: "WDI_CIPHER_ALGO_TKIP", 3: "WDI_CIPHER_ALGO_CCMP",
          4: "WDI_CIPHER_ALGO_WEP104", 5: "WDI_CIPHER_ALGO_BIP",
          6: "WDI_CIPHER_ALGO_GCMP", 7: "WDI_CIPHER_ALGO_GCMP_256",
          8: "WDI_CIPHER_ALGO_CCMP_256", 9: "WDI_CIPHER_ALGO_BIP_GMAC_128",
          10: "WDI_CIPHER_ALGO_BIP_GMAC_256", 11: "WDI_CIPHER_ALGO_BIP_CMAC_256",
          12: "WDI_CIPHER_ALGO_WPA_USE_GROUP", 13: "WDI_CIPHER_ALGO_RSN_USE_GROUP",
          14: "WDI_CIPHER_ALGO_WEP", 15: "WDI_CIPHER_ALGO_IHV_START",
          16: "WDI_CIPHER_ALGO_IHV_END"}
# secondary, DIFFERENTLY NUMBERED family seen in data (0x100/0x101/0x80000000):
# candidate values, unverified (no doc page for this numbering fetched in this run)
DOT11_CIPHER = {0: "NONE", 1: "WEP40", 2: "TKIP", 4: "CCMP", 5: "WEP104", 6: "BIP",
                8: "GCMP", 9: "GCMP_256", 10: "CCMP_256", 11: "BIP_GMAC_128",
                12: "BIP_GMAC_256", 13: "BIP_CMAC_256", 0x100: "WPA_USE_GROUP",
                0x101: "RSN_USE_GROUP", 0x102: "WEP", 0x80000000: "IHV_START"}
IHV_EXTRA = {0x80000001, 0x80000010, 0x80000011}

SMALL = set(range(0, 17))
GROUP = {0x100, 0x101, 0x102}
SCAN = SMALL | GROUP
MINLEN, MAXLEN = 2, 24

data = open(BIN, "rb").read()
sha = hashlib.sha256(data).hexdigest()
assert sha == EXPECT_SHA, "sha mismatch: %s" % sha
pe = pefile.PE(data=data, fast_load=True)
IB = pe.OPTIONAL_HEADER.ImageBase
secs = []
for s in pe.sections:
    secs.append(dict(name=s.Name.rstrip(b"\x00").decode(), rva=s.VirtualAddress,
                     vsize=s.Misc_VirtualSize, raw=s.PointerToRawData,
                     rsize=s.SizeOfRawData, chars=s.Characteristics,
                     writable=bool(s.Characteristics & 0x80000000),
                     executable=bool(s.Characteristics & 0x20000000)))
S = {s["name"]: s for s in secs}


def off_to_rva(off):
    for s in secs:
        if s["raw"] and s["raw"] <= off < s["raw"] + s["rsize"]:
            return s["rva"] + (off - s["raw"]), s["name"]
    return None, None


def rva_to_off(rva):
    for s in secs:
        if s["rva"] <= rva < s["rva"] + min(s["vsize"], s["rsize"]):
            return s["raw"] + (rva - s["rva"]), s["name"]
    return None, None


def scan_section(sec, vals, minlen=MINLEN, align=1):
    lo, hi = sec["raw"], sec["raw"] + sec["rsize"]
    buf = data[lo:hi]
    n = len(buf) // 4
    dw = struct.unpack_from("<%dI" % n, buf, 0)
    inrun = [v in vals for v in dw]
    out, i = [], 0
    while i < n:
        if not inrun[i]:
            i += 1
            continue
        j = i
        while j < n and inrun[j]:
            j += 1
        a, b = i, j
        while a < b and dw[a] == 0:
            a += 1
        while b > a and dw[b - 1] == 0:
            b -= 1
        length = b - a
        if length >= minlen:
            off = lo + a * 4
            if align == 1 or off % 4 == 0:
                v = list(dw[a:b])
                nz = [x for x in v if x != 0]
                if len(nz) >= 2 and len(set(nz)) >= 2:
                    out.append((off, off_to_rva(off)[0], v))
        i = j
    return out


cands = []
for sec in secs:
    if sec["name"] == ".reloc":
        continue
    if sec["executable"]:
        rs = scan_section(sec, SCAN, 3, align=4)
    else:
        rs = scan_section(sec, SCAN, MINLEN, align=1)
    for (o, r, v) in rs:
        cands.append({"file_offset": o, "rva": r, "section": sec["name"], "values": v,
                      "writable": sec["writable"]})
scan_counts = {s["name"]: sum(1 for c in cands if c["section"] == s["name"]) for s in secs}
print("candidates:", len(cands), scan_counts)


def classify(c):
    v = c["values"]
    nz = [x for x in v if x != 0]
    c["count"] = len(v)
    c["raw_hex"] = data[c["file_offset"]:c["file_offset"] + 4 * len(v)].hex()
    c["nonzero_count"] = len(nz)
    c["distinct_nonzero"] = len(set(nz))
    c["has_group_value"] = any(x in GROUP for x in nz)
    c["exceeds_scan_window"] = len(v) > MAXLEN
    if all(x in SMALL for x in nz) and len(nz) >= 3 and len(v) >= 4:
        c["tier"] = "A"
    elif len(nz) >= 3 and (c["has_group_value"] or any(x in IHV_EXTRA for x in nz)):
        c["tier"] = "A"
    else:
        c["tier"] = "B"
    c["in_WDI_AUTH_range"] = all(x in AUTH for x in nz) and len(set(nz)) >= 2
    c["in_WDI_CIPHER_range"] = all(x in CIPHER for x in nz) and len(set(nz)) >= 2
    notes = []
    if c["has_group_value"]:
        notes.append("contains 0x100-0x102 group values -> DOT11_CIPHER_ALGO_*_USE_GROUP numbering (candidate value, unverified)")
    if any(x in IHV_EXTRA or x == 0x80000000 for x in nz):
        notes.append("contains 0x800000xx IHV-style values (candidate value, unverified)")
    if len(v) >= 4 and len(v) % 2 == 0:
        pairs = [(v[k], v[k + 1]) for k in range(0, len(v), 2)]
        ok = sum(1 for (a, b) in pairs if a in AUTH and (b in CIPHER or b in DOT11_CIPHER))
        if ok >= len(pairs) - 1:
            notes.append("even-length run reads as (auth,cipher) 2-dword row table (%d/%d rows plausible)" % (ok, len(pairs)))
    if c["exceeds_scan_window"]:
        notes.append("run longer than 24 dwords (%d); reported whole, contains valid 24-dword windows" % len(v))
    c["notes"] = notes
    return c


for c in cands:
    classify(c)
tierA = sorted([c for c in cands if c["tier"] == "A"], key=lambda x: (-x["count"], x["rva"]))
print("tier A: %d, tier B: %d" % (len(tierA), len(cands) - len(tierA)))
for c in tierA:
    print("A 0x%06x 0x%06x %-6s n=%-3d nz=%-3d %s %s" % (c["file_offset"], c["rva"], c["section"],
          c["count"], c["nonzero_count"], c["values"][:28], c["notes"]))

# ---------------- xrefs ----------------
text = S[".text"]
tbuf = data[text["raw"]:text["raw"] + text["rsize"]]
md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True
md.skipdata = True

exact = {c["rva"]: c["rva"] for c in cands}
interior = {}
for c in cands:
    for k in range(1, c["count"]):
        interior[c["rva"] + 4 * k] = c["rva"]
va_exact = {IB + c["rva"]: c["rva"] for c in cands}
near = {}
for c in tierA:
    for d in range(-0x100, 4 * c["count"] + 0x100, 4):
        t = c["rva"] + d
        if t not in exact:
            near.setdefault(t, []).append((c["rva"], d))

rip_hits, imm_hits, near_hits = {}, {}, {}
nins = nb = 0
last = 0
for insn in md.disasm(tbuf, text["rva"]):
    nins += 1
    last = insn.address
    if insn.mnemonic == ".byte":
        nb += 1
        continue
    for op in insn.operands:
        if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP:
            t = insn.address + insn.size + op.mem.disp  # RVA-space (disasm base = section RVA)
            if t in exact:
                rip_hits.setdefault(exact[t], []).append(
                    "0x%x (.text) %s %s  [RIP-rel -> RVA 0x%x / VA 0x%x, array start]"
                    % (insn.address, insn.mnemonic, insn.op_str, t, IB + t))
            elif t in interior:
                r = interior[t]
                rip_hits.setdefault(r, []).append(
                    "0x%x (.text) %s %s  [RIP-rel -> interior RVA 0x%x, +0x%x]"
                    % (insn.address, insn.mnemonic, insn.op_str, t, t - r))
            elif t in near:
                for (cr, d) in near[t]:
                    near_hits.setdefault(cr, []).append(
                        "0x%x (.text) %s %s  [RIP-rel -> RVA 0x%x, delta %+d from candidate]"
                        % (insn.address, insn.mnemonic, insn.op_str, t, d))
        elif op.type == X86_OP_IMM and op.size == 8 and op.imm in va_exact:
            r = va_exact[op.imm]
            imm_hits.setdefault(r, []).append(
                "0x%x (.text) %s %s  [imm64 -> VA 0x%x]" % (insn.address, insn.mnemonic, insn.op_str, op.imm))
cov = {"insns_disassembled": nins, "byte_pseudo_insns": nb, "last_rva": "0x%x" % last,
       "text_end_rva": "0x%x" % (text["rva"] + text["rsize"] - 1), "skipdata": True}
print("coverage", cov)
print("rip xref candidates:", len(rip_hits), "imm64:", len(imm_hits), "near-ref candidates:", len(near_hits))

# stored 64-bit pointers, every byte offset, non-exec sections
ptr_hits, ptr_near = {}, {}
for sec in secs:
    if sec["executable"]:
        continue
    lo, hi = sec["raw"], sec["raw"] + sec["rsize"]
    buf = data[lo:hi]
    for i in range(0, len(buf) - 7):
        v = struct.unpack_from("<Q", buf, i)[0]
        if v in va_exact:
            r = va_exact[v]
            ptr_hits.setdefault(r, []).append(
                "0x%x %s (file 0x%x): 8-byte ptr -> 0x%x [array start]"
                % (off_to_rva(lo + i)[0], sec["name"], lo + i, v))
        elif v - IB in near:
            for (cr, d) in near[v - IB]:
                ptr_near.setdefault(cr, []).append(
                    "0x%x %s (file 0x%x): 8-byte ptr -> 0x%x [RVA 0x%x, delta %+d]"
                    % (off_to_rva(lo + i)[0], sec["name"], lo + i, v, v - IB, d))
print("stored-ptr targets:", {hex(k): len(v) for k, v in ptr_hits.items()})

# 32-bit RVA dwords equal to a candidate RVA
rva32_hits = {}
for sec in secs:
    if sec["executable"]:
        continue
    lo, hi = sec["raw"], sec["raw"] + sec["rsize"]
    buf = data[lo:hi]
    for i in range(0, len(buf) - 3, 4):
        v = struct.unpack_from("<I", buf, i)[0]
        if v in exact:
            fo = lo + i
            self_off = rva_to_off(v)[0]
            if fo != self_off:
                rva32_hits.setdefault(v, []).append(
                    "0x%x %s (file 0x%x): 4-byte RVA dword == 0x%x" % (off_to_rva(fo)[0], sec["name"], fo, v))
print("rva32 targets:", {hex(k): len(v) for k, v in rva32_hits.items()})

reloc_hits = {}
try:
    pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_BASERELOC"]])
    for base in pe.DIRECTORY_ENTRY_BASERELOC:
        for e in base.entries:
            for c in cands:
                if c["rva"] <= e.rva < c["rva"] + 4 * c["count"]:
                    reloc_hits.setdefault(c["rva"], []).append(
                        "reloc type=%d at RVA 0x%x" % (e.type, e.rva))
except Exception as ex:
    print("reloc err", ex)
print("reloc targets:", {hex(k): v for k, v in reloc_hits.items()})

for c in cands:
    c["xrefs"] = (rip_hits.get(c["rva"], []) + imm_hits.get(c["rva"], []) +
                  ptr_hits.get(c["rva"], []) + rva32_hits.get(c["rva"], []) + reloc_hits.get(c["rva"], []))
    c["xref_kinds"] = {"rip_rel": len(rip_hits.get(c["rva"], [])),
                       "imm64": len(imm_hits.get(c["rva"], [])),
                       "stored_ptr": len(ptr_hits.get(c["rva"], [])),
                       "rva32_dword": len(rva32_hits.get(c["rva"], [])),
                       "reloc_entry": len(reloc_hits.get(c["rva"], []))}
    c["nearby_refs"] = (near_hits.get(c["rva"], []) + ptr_near.get(c["rva"], []))[:24] if c["tier"] == "A" else []

cands.sort(key=lambda c: (c["section"], c["rva"]))
out_cands = []
for c in cands:
    out_cands.append({"file_offset": "0x%x" % c["file_offset"], "rva": "0x%x" % c["rva"],
                      "section": c["section"], "count": c["count"], "raw_hex": c["raw_hex"],
                      "values": c["values"], "xrefs": c["xrefs"], "tier": c["tier"],
                      "writable": c["writable"], "nonzero_count": c["nonzero_count"],
                      "distinct_nonzero": c["distinct_nonzero"], "notes": c["notes"],
                      "xref_kinds": c["xref_kinds"], "nearby_refs": c["nearby_refs"]})

result = {
    "files": [os.path.join(OUT, "worker2_arrays_v2.py").replace("\\", "/"),
              os.path.join(OUT, "worker2_arrays.json").replace("\\", "/"),
              os.path.join(OUT, "worker2_arrays.md").replace("\\", "/")],
    "target": BIN, "sha256": sha, "image_base": hex(IB),
    "command": r"C:/Users/osakadrift/wifi6-re/.venv/Scripts/python.exe worker2_arrays_v2.py",
    "num_candidates": len(out_cands), "candidates": out_cands,
    "enum_sets": {"WDI_AUTH_ALGORITHM": {str(k): v for k, v in AUTH.items()},
                  "WDI_CIPHER_ALGORITHM": {str(k): v for k, v in CIPHER.items()},
                  "DOT11_CIPHER_ALGORITHM_candidate_unverified": {str(k): v for k, v in DOT11_CIPHER.items()}},
    "scan_params": {"values_scanned": sorted(SCAN), "minlen": MINLEN, "maxlen_scan_window": MAXLEN,
                    "text_minlen": 3, "text_alignment": 4, "nontext_alignment": 1,
                    "filter": "maximal in-set dword runs, leading/trailing zeros trimmed, >=2 nonzero, >=2 distinct nonzero",
                    "long_runs": "kept whole and flagged exceeds_scan_window"},
    "scan_counts_by_section": scan_counts,
    "disasm_coverage": cov,
    "sections": secs,
    "key_findings": [], "problems": [],
}


def by_rva(r):
    for c in out_cands:
        if int(c["rva"], 16) == r:
            return c
    return None


kf = result["key_findings"]
wsecs = [s["name"] for s in secs if s["writable"]]
kf.append("Section write flags (IMAGE_SCN_MEM_WRITE 0x80000000): writable=[%s]; non-writable=[%s]. "
          "All auth/cipher-like arrays live in .rdata (non-writable) or .data (writable); no candidate in .text/PAGE/INIT/."
          "pdata." % (",".join(wsecs), ",".join(s["name"] for s in secs if not s["writable"])))
kf.append("Scan totals: %d candidates (%d .rdata, %d .data, %d .text, %d PAGE, %d INIT). "
          ".text was scanned 4-byte aligned with min length 3 -> 0 candidates, i.e. no inline enum array in code."
          % (len(out_cands), scan_counts[".rdata"], scan_counts[".data"], scan_counts[".text"],
             scan_counts["PAGE"], scan_counts["INIT"]))
kf.append("Strongest .data table: RVA 0xfc07c / file 0xfa67c, %d dwords, writable .data, values %s. "
          "From offset +0x24 (RVA 0xfc0a0) it reads as clean (auth,cipher) 2-dword rows: "
          "(1,1),(2,1),(1,5),(2,5),(1,0x101),(2,0x101),(3,2),(4,2),(6,2),(7,2),(3,4),(4,4),(6,4); "
          "the leading 4 dwords at 0xfc090 are (1,0,7,4). xref: .text 0x8d766 lea rcx,[rip+0x6e923] -> RVA 0xfc090."
          % (by_rva(0xfc07c)["count"], by_rva(0xfc07c)["values"]))
kf.append("Twin table: RVA 0xfc138 / file 0xfa738, %d dwords, writable .data, 8 four-dword rows %s; "
          "xref .text 0x8d772 lea rdx,[rip+0x6e9c7] -> RVA 0xfc140, stored at [rbx+0xe0] by .text 0x8d7c8 "
          "(same function that loads 0xfc090 and 0xfc1f0). Both tables carry 0x101 group values "
          "(DOT11_CIPHER_ALGO_RSN_USE_GROUP candidate, unverified)."
          % (by_rva(0xfc138)["count"], by_rva(0xfc138)["values"]))
kf.append(".rdata auth-like list: RVA 0xd3ec0 / file 0xd24c0, %d dwords, read-only: [1,2,3,5,4] "
          "(WDI_AUTH_ALGO 80211_OPEN/SHARED_KEY/WPA/WPA_NONE/WPA_PSK) then 0,0,0 then [1,2,4,3] then 8 pairs "
          "(15,7),(14,6),(13,5),(12,4),(11,3),(8,0),(10,2),(9,1). No xref lands on 0xd3ec0 itself; all 3 RIP-rel xrefs "
          "(.text 0x2033, 0x4b87, 0x4c25) target RVA 0xd3ed8 (+0x18) and index it as a dword table "
          "('byte ptr [rdx+rcx*4]' at 0x204a, 'byte ptr [rcx+rax*4]' at 0x4c30)." % by_rva(0xd3ec0)["count"])
kf.append("RVA 0xd3e50 / file 0xd2450 (.rdata, %d dwords, %s) is the most-referenced .rdata candidate: "
          "3 RIP-rel xrefs (0x1290 lea rax, 0x1686 lea rax, 0x8686 lea r14 -> 0xd3e60) plus 1 stored 32-bit RVA dword "
          "at .rdata RVA 0xdf598 and 8-byte pointers at .rdata 0xd4a10..0xd4a48 (-> 0xd3f30..0xd3f90, stride 0x18)."
          % (by_rva(0xd3e50)["count"], by_rva(0xd3e50)["values"]))
kf.append("The .rdata block containing the 0xd3ec0 list is also pointed to by .data globals: "
          "8-byte pointers at .data RVA 0xe43e0/0xe4430/0xe4440 -> 0x1400d3ea0/0xd3ea8/0xd3eb0, i.e. the auth list is "
          "at +0x20 of a struct whose base 0xd3ea0 is referenced from writable .data.")
kf.append("RVA 0xd6f80 / file 0xd5580 (.rdata, [2,3,3,2,1,1]) has the most exact-start .text xrefs of any candidate: "
          "10 RIP-rel 'lea' references (0x35434, 0x3cce1, 0x42ea6, 0x433de, 0x43442, 0x5bcf5, 0x62037, 0x62c47, "
          "0x65414, 0x6ae2c); its values also read as 3 (auth,cipher) pairs (2,3),(3,2),(1,1).")
kf.append("No stored 64-bit pointer in any raw-backed section points at a candidate array start, and only one 32-bit "
          "RVA dword does (0xd3e50 at .rdata 0xdf598). The {ptr,count} struct pattern is NOT present in raw data; "
          "tables are reached by RIP-relative lea to table start or interior offsets.")
kf.append("RVA 0xfc048 (.data, [4,7], tier B) has 681 RIP-rel references (e.g. 0x6d386 cmp dword ptr [rip+0x8ecbb], 5) "
          "and sits 0x48 bytes before the 0xfc07c pair table: it is a hot global block header, not a plausible enum list."
          )
kf.append("Group-value (0x100/0x101/0x102) occurrences: " +
          "; ".join("%s %s values=%s" % (c["rva"], c["section"], c["values"]) for c in out_cands
                    if any(v in GROUP for v in c["values"])))
kf.append("Data-driven 0x800000xx IHV-style values appear at .data RVA 0xfc100-0xfc12c (0x80000001, 0x80000010, "
          "0x80000011) adjacent to the pair tables - outside the scanned set {0..16,0x100-0x102}, so those runs "
          "were split at the boundary.")
kf.append("Enum values used: WDI_AUTH_ALGORITHM 0..13 and WDI_CIPHER_ALGORITHM 0..16 taken from the declaration order "
          "on the two Microsoft Learn wditypes pages (no explicit '= n' assignment shown there). "
          "DOT11_CIPHER values 0x100/0x101/0x102/0x80000000 are candidate values, unverified.")

pr = result["problems"]
pr.append("Microsoft Learn pages (ne-wditypes-_wdi_auth_algorithm, ne-wditypes-_wdi_cipher_algorithm) list "
          "enumerators without explicit numeric assignments; numeric values used here are the documented declaration "
          "order and are labelled accordingly.")
pr.append("DOT11_CIPHER_ALGORITHM numbering (1,2,4,5,0x100,0x101,0x102,0x80000001,0x80000010,0x80000011) is a "
          "candidate value, unverified: no Microsoft doc page for that numbering was fetched in this run.")
pr.append(".data Misc_VirtualSize 0x129bb4 vs SizeOfRawData 0x1a000: only RVA 0xe4000..0xfe000 is raw-backed. The "
          "zero-initialised tail RVA 0xfe000..0x20dbb4 (0x10ddb4 bytes) holds no bytes in the file and could hide "
          "runtime-initialised pointers to these arrays.")
pr.append("capstone linear disassembly of .text needed skipdata=True: without it decoding stopped at RVA 0xa8479 "
          "(0x29d87 bytes unvisited). With skipdata: 262795 insns, 4055 .byte pseudo-instructions (~1.5%), so an xref "
          "inside an undecodable byte sequence could still be missed.")
pr.append("Only .text was disassembled for xrefs; the other executable sections PAGE (RVA 0x215000) and INIT "
          "(RVA 0x216000) were scanned for values (0 candidates) but not disassembled.")
pr.append("Semantics of the (auth,cipher) pair tables are inferred from numeric plausibility; no dataflow proof that "
          "these values are consumed as WDI_TLV auth/cipher lists.")
pr.append("189 of %d candidates are tier B (short runs of small ints, e.g. flag/padding fields) and are mostly noise."
          % len(out_cands))

json.dump(result, open(os.path.join(OUT, "worker2_arrays.json"), "w"), indent=1)
print("wrote worker2_arrays.json", len(out_cands))

# ---------------- markdown ----------------
L = []
L.append("# worker2 - auth/cipher enum array scan: usbwifi_ndis650.sys")
L.append("")
L.append("- target: `%s`" % BIN)
L.append("- sha256: `%s`" % sha)
L.append("- image base: %s" % hex(IB))
L.append("- command: `%s` (cwd out/wave-a/S2/evidence)" % result["command"])
L.append("- generated by: worker2_arrays_v2.py (capstone %s, pefile via venv)" % __import__("capstone").__version__)
L.append("- candidates: **%d** (tier A %d / tier B %d)  sections: %s" %
         (len(out_cands), len(tierA), len(out_cands) - len(tierA), scan_counts))
L.append("- disasm coverage: %s" % cov)
L.append("")
L.append("## Enum value sets used")
L.append("")
L.append("`WDI_AUTH_ALGORITHM` (declaration order, Microsoft Learn): " + ", ".join("%d=%s" % (k, v) for k, v in AUTH.items()))
L.append("")
L.append("`WDI_CIPHER_ALGORITHM` (declaration order, Microsoft Learn): " + ", ".join("%d=%s" % (k, v) for k, v in CIPHER.items()))
L.append("")
L.append("`DOT11_CIPHER_ALGORITHM` (candidate values, **unverified**): " + ", ".join("%s=%s" % (hex(k), v) for k, v in DOT11_CIPHER.items()))
L.append("")
L.append("## Tier A candidates")
L.append("")
L.append("| RVA | file off | sec | writable | n | values | xrefs | rip | ptr32 | notes |")
L.append("|---|---|---|---|---|---|---|---|---|---|")
for c in sorted(tierA, key=lambda x: (x["section"], x["rva"])):
    L.append("| 0x%x | 0x%x | %s | %s | %d | %s | %d | %d | %d | %s |" % (
        c["rva"], c["file_offset"], c["section"], "yes" if c["writable"] else "no", c["count"],
        c["values"] if len(c["values"]) <= 24 else str(c["values"][:20]) + " ...",
        len(c["xrefs"]), c["xref_kinds"]["rip_rel"], c["xref_kinds"]["rva32_dword"],
        "; ".join(c["notes"]).replace("|", "/")))
L.append("")
L.append("## Xrefs for tier A")
L.append("")
for c in sorted(tierA, key=lambda x: (x["section"], x["rva"])):
    L.append("### RVA 0x%x (%s, file 0x%x, n=%d%s)" % (c["rva"], c["section"], c["file_offset"], c["count"],
                                                       ", LONG RUN" if c["count"] > MAXLEN else ""))
    L.append("")
    L.append("- values: `%s`" % c["values"])
    L.append("- raw_hex: `%s`" % c["raw_hex"])
    L.append("- xrefs: %d -> %s" % (len(c["xrefs"]), ", ".join("%s=%d" % kv for kv in c["xref_kinds"].items())))
    for x in c["xrefs"][:12]:
        L.append("  - %s" % x)
    if len(c["xrefs"]) > 12:
        L.append("  - ... %d more in JSON" % (len(c["xrefs"]) - 12))
    for x in c["nearby_refs"][:8]:
        L.append("  - near: %s" % x)
    L.append("")
L.append("## Key findings")
L.append("")
for i, k in enumerate(result["key_findings"], 1):
    L.append("%d. %s" % (i, k))
L.append("")
L.append("## Problems / limits")
L.append("")
for p in result["problems"]:
    L.append("- %s" % p)
L.append("")
L.append("## Scan parameters")
L.append("")
L.append("```json")
L.append(json.dumps(result["scan_params"], indent=1))
L.append("```")
L.append("")
L.append("Candidate offsets are file offsets in the on-disk .sys; RVA = file_offset + section delta "
         "(.rdata: RVA = file+0x1a00; .data: RVA = file+0x1a00; .text: RVA = file+0xc00).")
L.append("")
open(os.path.join(OUT, "worker2_arrays.md"), "w").write("\n".join(L))
print("wrote worker2_arrays.md", len(L), "lines")
print("TOP_TIER_A", [(hex(c["rva"]), c["count"], len(c["xrefs"]), len(c["nearby_refs"])) for c in tierA])
