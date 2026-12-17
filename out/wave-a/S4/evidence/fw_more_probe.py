# -*- coding: utf-8 -*-
"""More probes: decoded-image sub-blocks, zlib candidates, region after build stamp."""
import re, zlib, math
from collections import Counter

d = open(r"C:/Users/osakadrift/wifi6-re/cabs/cab0/zt9612_fw.bin", "rb").read()
pl = d[0x1c:]
key = bytes.fromhex("a99a9cbe")
ks = (key * (len(pl) // 4 + 1))[:len(pl)]
x = bytes(a ^ b for a, b in zip(pl, ks))

def dump(off, ln=256):
    print("\n-- decoded dump 0x%06x --" % off)
    for i in range(0, ln, 16):
        row = x[off+i:off+i+16]
        print("%06x  %-48s  %s" % (off+i, " ".join("%02x" % v for v in row),
                                   "".join(chr(c) if 32 <= c < 127 else "." for c in row)))

dump(0x0337c0-0x20, 0x160)
dump(0x033900, 0x60)
dump(0x0298c0, 0x40)

print("\n### zlib/gzip try in decoded")
for m in re.finditer(rb"\x78[\x01\x9c\xda]", x):
    trial = x[m.start():m.start()+400000]
    try:
        out = zlib.decompressobj().decompress(trial[:200000])
        if len(out) > 64:
            print("  zlib @ img 0x%06x -> %d bytes out, head=%s" % (m.start(), len(out), out[:32].hex()))
    except Exception:
        pass
for m in re.finditer(rb"\x1f\x8b\x08", x):
    try:
        out = zlib.decompress(x[m.start():m.start()+200000], 31)
        print("  gzip @ img 0x%06x -> %d bytes" % (m.start(), len(out)))
    except Exception:
        pass

print("\n### repeated 4-byte values in DECODED (top 15, any offset)")
c = Counter(x[i:i+4] for i in range(0, len(x)-3))
for v, n in c.most_common(15):
    print("  %s count=%d" % (v.hex(), n))

print("\n### u32 pointer stats in decoded (values in 0x61000000..0x610FFFFF)")
cnt = 0; lo = None; hi = None
for i in range(0, len(x)-3, 4):
    v = int.from_bytes(x[i:i+4], "little")
    if 0x61000000 <= v < 0x61100000:
        cnt += 1
        lo = v if lo is None else min(lo, v); hi = v if hi is None else max(hi, v)
print("count=%d min=%s max=%s" % (cnt, hex(lo) if lo else None, hex(hi) if hi else None))

print("\n### where are the ascii string tables (clusters of >=6 strings)?")
S = [(m.start(), m.group().decode()) for m in re.finditer(rb"[\x20-\x7e]{6,}", x)]
last = None; start = None; cnt = 0
for o, s in S:
    if last is None or o - last > 0x400:
        if cnt: print("  cluster img 0x%06x..0x%06x  n=%d  first='%s'" % (start, last, cnt, first))
        start = o; cnt = 0; first = s
    last = o; cnt += 1
if cnt: print("  cluster img 0x%06x..0x%06x  n=%d  first='%s'" % (start, last, cnt, first))
