import struct, json
PATH = r"C:/Users/osakadrift/wifi6-re/cabs/cab1/usbwifi_ndis650.sys"
data = open(PATH, "rb").read()
SEC = [(".text",0x1000,0x400,0xd1200),(".rdata",0xd3000,0xd1600,0x11000),(".data",0xe4000,0xe2600,0x1a000)]
def sec_of(rva):
    for n,r,o,s in SEC:
        if r <= rva < r+s: return n, o + (rva - r)
def pairs_at(rva, cnt):
    off = sec_of(rva)[1]
    return [list(struct.unpack_from("<II", data, off+8*i)) for i in range(cnt)], data[off:off+8*cnt].hex(), off, sec_of(rva)[0]

cand = []
def add(rva, cnt, refs, used_by, why):
    p, hx, off, sec = pairs_at(rva, cnt)
    cand.append({"rva": hex(rva), "file_offset": hex(off), "section": sec, "count": cnt,
                 "raw_hex": hx, "pairs": p, "code_refs": refs, "used_by": used_by, "why_not": why})

add(0xd3e50, 3,
    ["0x1290 lea rax,[rip+0xd2bb9] -> 0xd3e50 (func 0x1150); mov al,[rax+rcx*4], rcx<4, copy 4 bytes",
     "0x1686 lea rax,[rip+0xd27c3] -> 0xd3e50 (func 0x15a0); mov bpl,[rax+rbp*4]"],
    "funcs 0x1150..0x1355, 0x15a0..0x1707",
    "Not an 8-byte pair list: base of a flat u32 table at 0xd3e50 {3,2,1,0} (bytes read at [rax+idx*4], idx<4 -> {3,2,1,0}); no abs ptr; pair-boundary interpretation is accidental. Following dwords 0xd3e60..0xd3ea0 are a separate 16-entry u32 index table.")
add(0xd3ec0, 3,
    [],
    "no references found",
    "Zero code refs (no RIP-relative in .text, no ImageBase+RVA abs pointer). Flat small-int u32 table {1,2,3,5,4,0,0,0} (0xd3ec0..0xd3ee0); sits before the 0xd3ed8 flat table and the MM_CHAN_CTXT_* strings; not an array of 8-byte records.")
add(0xd3f04, 3,
    [],
    "no direct refs; from dword 11 of flat u32 table at 0xd3ed8 used by funcs 0x1d60 (0x2033 lea rdx->0xd3ed8; mov r9b,[rdx+rcx*4]) and 0x4bf4 (0x4c25 lea rcx->0xd3ed8)",
    "Slice of 22-entry flat u32 array at 0xd3ed8 {0,0,1,2,4,3,15,7,14,6,13,5,12,4,11,3,8,0,10,2,9,1} (values 0..15, a byte lookup indexed *4, idx=[rsi+0x80]). Not auth/cipher pairs: code reads bytes at [base+idx*4]; no 8-byte record indexing; followed by MM_CHAN_CTXT_ADD_CFM etc strings.")
add(0xd3f18, 3,
    [],
    "no direct refs; entries 16..18 of flat u32 table at 0xd3ed8 (same users 0x1d60, 0x4bf4)",
    "Same flat 22-entry u32 array at 0xd3ed8, read one byte per *4-indexed entry; not (auth,cipher) pairs. Abs ptr absent.")
add(0xfc1f0, 3,
    ["0x8d7ad lea rax,[rip+0x6ea3c] -> 0xfc1f0 (func 0x8d6a8); stored 0x8d7cf mov [rbx+0xf8], rax (pointer field in caps struct)",
     "note: scan group 0xfc1e8 n=4 = [(9,4) last pair of known array2 at 0xfc140] + 0xfc1f0 3 pairs",
     "neighbors in same .data blob: 0x8da8e->0xfc328, 0x8daa3->0xfc2b0, 0x8dab8->0xfc268, 0x8dacd->0xfc218, 0x8dade->0xfc208, 0x8daf3->0xfc248 (u16 rate tables)"],
    "func 0x8d6a8 (caps builder), field +0xf8",
    "6 consecutive dwords (7,6,6,6,9,6) contiguous with the known arrays but referenced by a DIFFERENT lea (0x8d7ad) and stored in a different struct field (+0xf8 vs +0xc8/+0xe0/+0x148 for 0xfc090/0xfc140). All 3 pair-ciphers are identical (=6); no WDI extended auth values (0x800000xx) unlike known lists. Immediately after 0xfc208 begins u16 rate tables ((6,2),(6,4),(6,11),(6,22),(6,12),(6,18)...). Structurally a small scalar/table blob, not the auth/cipher enumeration; the auth/cipher lists (0xfc090, 0xfc140) have exactly one lea each (0x8d766, 0x8d772).")
add(0xe3ba8, 3,
    [],
    "no references (no RIP-rel, no abs ptr)",
    "Three identical (1,0) pairs = 24 bytes of dwords 1,0,1,0,1,0, all cipher=0 (real=0); embedded in anonymous binary blob (TLV-like bytes at 0xe3b60..); zero refs.")
add(0xe5e3c, 2,
    [],
    "no references",
    "Pairs (1,0),(10,0) with cipher=0, inside u32 pair/config array; zero refs; not auth/cipher.")
add(0xfc030, 2,
    [],
    "no direct refs; .data globals block near config dwords 0xfc048 (=4) and 0xfc050 (flags) used by 0x8d6a8/0x8e100",
    "Two (1,0) dword pairs (1,0,1,0) followed at 0xfc040 by config constants 0x3e8,4,7,...; no 8-byte-pair referencing code; reads as scalar config flags, not an auth/cipher table.")

known = []
for rva, ref in ((0xfc090, "0x8d766 lea rcx,[rip+0x6e923] (func 0x8d6a8)"), (0xfc140, "0x8d772 lea rdx,[rip+0x6e9c7] (func 0x8d6a8)")):
    p, hx, off, sec = pairs_at(rva, 22)
    known.append({"rva": hex(rva), "file_offset": hex(off), "section": sec, "count_b184": 22, "raw_hex": hx,
                  "code_refs": [ref],
                  "note": "two blocks are byte-identical; single call to 0x8d6a8 is at 0x8e186 inside 0x8e100",
                  "pairs": p})
out = {
  "binary": "cabs/cab1/usbwifi_ndis650.sys",
  "sha256": "b2c49fb30abe84a59a0f8d04fab17d296a7ab7fce155870e5939872c210034f4",
  "image_base": "0x140000000",
  "scan": "all sections, every byte alignment, stride 8, runs >=3 matching pairs; plus runs >=2 starting with (1,0)",
  "candidates": cand,
  "known_arrays": known,
  "spurious_overlaps_of_known": [
    {"rva": "0xfc09c", "count": 5, "note": "sub-run starting at +0xc inside known array 0xfc090 (unaligned pair-boundary artifacts)"},
    {"rva": "0xfc14c", "count": 5, "note": "sub-run starting at +0xc inside known array 0xfc140"},
    {"rva": "0xfc138", "count": 20, "note": "run spanning boundary between the two contiguous known arrays: pair 21 of 0xfc090 (9,4) + 19 pairs of 0xfc140"}
  ],
  "conclusion": "No other auth/cipher pair array exists in the binary. Known two arrays (rva 0xfc090, 0xfc140; file 0xfa690, 0xfa740; 22x8 bytes each, byte-identical) are each referenced by exactly one RIP-relative lea at 0x8d766/0x8d772 in func 0x8d6a8, which is called only from 0x8e100 (OID_WDI_GET_ADAPTER_CAPABILITIES) at 0x8e186. Other hits are flat u32 byte-lookup tables at 0xd3e50/0xd3ed8 (values 0..15), an unreferenced 6-dword blob at 0xfc1f0 (referenced at 0x8d7ad into struct field +0xf8, distinct from +0xc8/+0xe0/+0x148), or unreferenced all-zero-cipher dwords. No absolute ImageBase+RVA pointers to any candidate."
}
json.dump(out, open(r"C:/Users/osakadrift/wifi6-re/out/wave-a/S5/evidence/w2/other_candidates.json", "w", encoding="utf-8"), ensure_ascii=False, indent=1)
print("candidates:", len(cand))
print("wrote other_candidates.json")
