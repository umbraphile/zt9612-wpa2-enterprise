#!/usr/bin/env python3
"""O4 independent scan, v2: strict filter for capability-like (auth,cipher) arrays.
Criteria: 4-byte aligned, chain of >=4 consecutive valid pairs, at least 2 pairs with
nonzero auth and cipher in known set, and chain must contain a known 'real' auth
(e.g. 1,2,3,4,6,7,8,9,10,11) combined with cipher in {0,1,2,4,5,6,8,9,10,0x100,0x101}.
"""
import struct, json, hashlib, os, sys

BIN = r"C:/Users/osakadrift/wifi6-re/cabs/cab1/usbwifi_ndis650.sys"
data = open(BIN, "rb").read()
assert hashlib.sha256(data).hexdigest() == "b2c49fb30abe84a59a0f8d04fab17d296a7ab7fce155870e5939872c210034f4"

SECTIONS = [
    (".text",  0x1000,   0xd11d1, 0x400,    0xd1200),
    (".rdata", 0xd3000,  0x10fec, 0xd1600,  0x11000),
    (".data",  0xe4000,  0x129bb4,0xe2600,  0x1a000),
    (".pdata", 0x20e000, 0x6810,  0xfc600,  0x6810),
    ("PAGE",   0x215000, 0xec0,   0x103000, 0xec0),
]
def rva_of(off):
    for name, rva, vsize, raw, rawsz in SECTIONS:
        if raw <= off < raw + rawsz:
            return name, rva + (off - raw)
    return None, None

AUTH_VALS = set(range(0, 12))
CIPH_VALS = {0, 1, 2, 4, 5, 6, 8, 9, 10, 11, 12, 0x100, 0x101}

def ok(a, c):
    if not (a in AUTH_VALS or 0x80000000 <= a <= 0x8000ffff):
        return False
    if c == 0:
        return True
    return c in CIPH_VALS and c != 3

def pair_at(off):
    return struct.unpack_from("<II", data, off)

results = []
step = 4
off = 0
n = len(data) - 8
while off <= n:
    a, c = pair_at(off)
    if ok(a, c) and (a != 0 or c != 0):
        # try chain starting here (8-byte stride)
        j = off
        pairs = []
        while j <= n:
            a2, c2 = pair_at(j)
            if ok(a2, c2) and (a2 != 0 or c2 != 0):
                pairs.append((a2, c2)); j += 8
            else:
                break
        # count real (nonzero, non-ihv-or-ihv) elements
        real = [p for p in pairs if p[0] != 0 and p[1] != 0]
        if len(pairs) >= 4 and len(real) >= 2:
            results.append((off, list(pairs)))
        off = max(off + step, j)
    else:
        off += step

# dedupe overlapping (keep earliest start for identical content)
print("candidates:", len(results))
for off, pairs in results:
    sec, rva = rva_of(off)
    print(f"off=0x{off:06x} rva=0x{(rva or 0):06x} sec={sec} n={len(pairs)} pairs={pairs}")

json.dump([{"file_offset": o, "pairs": p} for o, p in results],
          open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "scan_strict.json"), "w"), indent=1)
