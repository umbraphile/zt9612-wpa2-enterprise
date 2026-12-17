import struct, json, sys

PATH = r"C:/Users/osakadrift/wifi6-re/cabs/cab1/usbwifi_ndis650.sys"
OUT = r"C:/Users/osakadrift/wifi6-re/out/wave-a/S5/evidence/w2/pairs_scan.json"

SECS = [
    (".text",  0x1000,   0x400,   0xd1200),
    (".rdata", 0xd3000,  0xd1600, 0x11000),
    (".data",  0xe4000,  0xe2600, 0x1a000),
    (".pdata", 0x20e000, 0xfc600, 0x6810),
    ("PAGE",   0x215000, 0x103000, 0xec0),
]
CIPHERS = {0,1,2,4,5,6,8,9,10,11,12,0x100,0x101}

def is_auth(a):
    return (1 <= a <= 11) or (0x80000000 <= a <= 0x8000ffff)

data = open(PATH, "rb").read()
print("file size", len(data), hex(len(data)))

def rva_to_off(rva):
    for n, r, o, s in SECS:
        if r <= rva < r + s:
            return o + (rva - r), n
    return None, None

groups = []
seen = set()
for name, rva, off, size in SECS:
    blob = data[off:off+size]
    # scan every start byte, runs of stride-8 pairs
    n = len(blob)
    for start in range(0, n - 8*3 + 1):
        a, c = struct.unpack_from("<II", blob, start)
        if not (is_auth(a) and c in CIPHERS):
            continue
        # extend run forward
        cnt = 1
        while start + 8*(cnt+1) <= n:
            a2, c2 = struct.unpack_from("<II", blob, start + 8*cnt)
            if is_auth(a2) and c2 in CIPHERS:
                cnt += 1
            else:
                break
        # only maximal runs (start not preceded by matching pair at -8)
        if start >= 8:
            ap, cp = struct.unpack_from("<II", blob, start-8)
            if is_auth(ap) and cp in CIPHERS:
                continue
        if cnt >= 3:
            pairs = [struct.unpack_from("<II", blob, start + 8*i) for i in range(cnt)]
            real = sum(1 for a3, c3 in pairs if a3 != 0 and c3 != 0)
            key = (name, off + start)
            if key in seen: continue
            seen.add(key)
            groups.append({
                "section": name,
                "file_offset": off + start,
                "file_offset_hex": hex(off + start),
                "rva": rva + start,
                "rva_hex": hex(rva + start),
                "count": cnt,
                "real_pairs": real,
                "pairs": [[a3, c3] for a3, c3 in pairs],
                "raw_hex": blob[start:start+8*cnt].hex(),
            })

print("total groups >=3:", len(groups))
for g in sorted(groups, key=lambda x: (-x["real_pairs"], -x["count"], x["rva"])):
    if g["real_pairs"] >= 1 or g["count"] >= 6:
        print(g["section"], g["rva_hex"], "file", g["file_offset_hex"], "n=", g["count"], "real=", g["real_pairs"],
              "pairs=", g["pairs"][:8], "..." if g["count"] > 8 else "")

json.dump(groups, open(OUT, "w", encoding="utf-8"), ensure_ascii=False, indent=1)

# known arrays dump
for rva in (0xfc090, 0xfc140):
    off, name = rva_to_off(rva)
    blob = data[off:off+0xb0]
    pairs = [struct.unpack_from("<II", blob, i) for i in range(0, 0xb0, 8)]
    print("KNOWN", hex(rva), name, "file", hex(off), "n=", len(pairs), pairs)
