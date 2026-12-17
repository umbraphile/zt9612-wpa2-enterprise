# -*- coding: utf-8 -*-
"""Structure probes on decoded image: block entropy, name-table layout, contexts."""
import re, math
from collections import Counter

d = open(r"C:/Users/osakadrift/wifi6-re/cabs/cab0/zt9612_fw.bin", "rb").read()
pl = d[0x1c:]
key = bytes.fromhex("a99a9cbe")
ks = (key * (len(pl) // 4 + 1))[:len(pl)]
x = bytes(a ^ b for a, b in zip(pl, ks))

def ent(bs):
    c = Counter(bs); L = len(bs)
    return -sum((v / L) * math.log2(v / L) for v in c.values())

print("### decoded entropy per 4KB block")
for off in range(0, len(x), 4096):
    b = x[off:off+4096]
    print("img 0x%06x  ent=%.3f  zeros=%4d  head=%s" % (off, ent(b), b.count(0), b[:8].hex()))

def dump(off, ln=160, base="img"):
    print("\n-- %s dump 0x%06x --" % (base, off))
    for i in range(0, ln, 16):
        row = x[off+i:off+i+16]
        print("%06x  %-48s  %s" % (off+i, " ".join("%02x" % v for v in row),
                                   "".join(chr(c) if 32 <= c < 127 else "." for c in row)))

# name table region
dump(0x0298f0, 0x120)
dump(0x02b3c0, 0x80)
dump(0x033780, 0x80)
dump(0x0348e0, 0x120)
dump(0x02c0e0, 0xa0)
dump(0x02b980, 0x60)

# look at the name table as 15-byte/16-byte slots around 0x2991c
print("\n### slot layout probe near 0x2991c (offsets of NUL-terminated names)")
o = 0x02990e
region = x[o:o+0x200]
for m in re.finditer(rb"[\x20-\x7e]{4,}", region):
    print("  img 0x%06x  len=%d  %s" % (o + m.start(), len(m.group()), m.group().decode()))

# check pointer-like tables near the name strings (u32 values in image range 0x61000000..)
print("\n### pointer-looking u32 values (in 0x61070000..0x610B0000) count & first")
hits = []
for i in range(0, len(x) - 3, 4):
    v = int.from_bytes(x[i:i+4], "little")
    if 0x61070000 <= v < 0x61070000 + len(x):
        hits.append((i, v))
print("count:", len(hits))
for i, v in hits[:40]:
    print("  img 0x%06x = 0x%08x -> img off 0x%06x" % (i, v, v - 0x61070000))

# contexts for build string & exception strings
for s in (b"scm_admin", b"Un-handled", b"Enter interrupt", b"a99a", b"ZTOP", b"ztop", b"ACE", b"acev"):
    i = x.find(s)
    print("find %-16s -> %s" % (s.decode(), hex(i) if i >= 0 else "not found"))

# riscv quick opcode check of first words
print("\n### first 8 u32 words of decoded image and RISC-V opcode field (bits 6:0)")
for i in range(0, 32, 4):
    w = int.from_bytes(x[i:i+4], "little")
    print("  img 0x%04x word=0x%08x opcode=0x%02x" % (i, w, w & 0x7f))
