#!/usr/bin/env python3
"""O4 independent method: data-driven scan for (auth,cipher) u32-pair arrays.
Pure byte scan of the whole file, no knowledge of TLV descriptor layout.
Run:  C:/Users/osakadrift/wifi6-re/.venv/Scripts/python.exe scan_pairs.py
"""
import struct, json, hashlib, sys, os

BIN = r"C:/Users/osakadrift/wifi6-re/cabs/cab1/usbwifi_ndis650.sys"
data = open(BIN, "rb").read()
assert hashlib.sha256(data).hexdigest() == "b2c49fb30abe84a59a0f8d04fab17d296a7ab7fce155870e5939872c210034f4"

# PE sections (RVA, VSize, raw_off, raw_size) as given
SECTIONS = [
    (".text",  0x1000,   0xd11d1, 0x400,   0xd1200),
    (".rdata", 0xd3000,  0x10fec, 0xd1600, 0x11000),
    (".data",  0xe4000,  0x129bb4,0xe2600, 0x1a000),
    (".pdata", 0x20e000, 0x6810,  0xfc600, 0x6810),
    ("PAGE",   0x215000, 0xec0,   0x103000,0xec0),
]

def rva_of(off):
    for name, rva, vsize, raw, rawsz in SECTIONS:
        if raw <= off < raw + rawsz:
            return name, rva + (off - raw)
    return None, None

AUTH_LO, AUTH_HI = 0, 11
CIPH_LO, CIPH_HI = 0, 0x1ff

def is_pair(a, c):
    if not (AUTH_LO <= a <= AUTH_HI or 0x80000000 <= a <= 0x8000ffff):
        return False
    if not (CIPH_LO <= c <= CIPH_HI):
        return False
    return True

runs = []
i = 0
n = len(data) - 8
while i <= n:
    a, c = struct.unpack_from("<II", data, i)
    if is_pair(a, c):
        j = i
        pairs = []
        while j <= n:
            a2, c2 = struct.unpack_from("<II", data, j)
            if not is_pair(a2, c2):
                break
            pairs.append((a2, c2))
            j += 8
        if len(pairs) >= 3:
            runs.append({"file_offset": i, "count": len(pairs), "pairs": pairs})
        i = j
    else:
        i += 1

# also look for runs of >=2 that start with (1,0) even if short
print(json.dumps({"total_runs": len(runs)}, indent=1))
for r in runs:
    sec, rva = rva_of(r["file_offset"])
    print(f"off=0x{r['file_offset']:06x} rva=0x{(rva or 0):06x} sec={sec} n={r['count']} "
          f"hex={data[r['file_offset']:r['file_offset']+8*r['count']].hex()} "
          f"pairs={r['pairs']}")

json.dump(runs, open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "scan_pairs_runs.json"), "w"), indent=1)
