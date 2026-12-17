# -*- coding: utf-8 -*-
"""Exploratory pass on the XOR-decoded ZT9612 payload."""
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

print("decoded len:", len(x), "ent=%.3f" % ent(x), "zeros:", x.count(0), "= %.1f%%" % (100 * x.count(0) / len(x)))

# zero runs
zr = [(m.start(), m.end()) for m in re.finditer(rb"\x00{32,}", x)]
print("zero runs >=32:", len(zr))
for s, e in sorted(zr, key=lambda t: t[1]-t[0], reverse=True)[:12]:
    print("  img 0x%06x..0x%06x len=%d (file 0x%06x)" % (s, e, e-s, s+0x1c))

print("\nfirst 96 bytes decoded:")
for i in range(0, 96, 16):
    print("  img %04x: %s" % (i, " ".join("%02x" % b for b in x[i:i+16])))

S = [(m.start(), m.group().decode("ascii", "replace")) for m in re.finditer(rb"[\x20-\x7e]{4,}", x)]
S6 = [(o, s) for o, s in S if len(s) >= 6]
S8 = [(o, s) for o, s in S if len(s) >= 8]
print("\nstrings >=4: %d   >=6: %d   >=8: %d" % (len(S), len(S6), len(S8)))

print("\n--- strings >= 8 (sorted by offset) ---")
for o, s in S8:
    print("img 0x%06x  file 0x%06x  %s" % (o, o+0x1c, s))

print("\n--- strings >= 6 sorted by length desc, top 60 ---")
for o, s in sorted(S6, key=lambda t: -len(t[1]))[:60]:
    print("%3d  img 0x%06x  %s" % (len(s), o, s))

print("\n--- keyword search on decoded (case-insensitive) ---")
kws = ["sae", "wpa3", "802", "1x", "enterprise", "gcmp", "pmk", "owe", "suite",
       "bip", "bip-gmac", "ccmp", "tkip", "auth", "eapol", "rsn", "akm"]
low = x.lower()
for kw in kws:
    kb = kw.encode()
    pos = 0; hits = []
    while True:
        pos = low.find(kb, pos)
        if pos < 0: break
        hits.append(pos); pos += 1
    shits = [(o, s) for o, s in S if kw in s.lower()]
    print("'%s': raw=%d string=%d %s" % (kw, len(hits), len(shits), [(hex(o), s) for o, s in shits][:20]))

print("\n--- tokens ---")
for tok in (b"MM_", b"MM_SET", b"MM_GET", b"SM_", b"LMAC", b"rwnx", b"RWNX", b"Riviera", b"FW", b"wlan", b"WLAN", b"ver", b"VER", b".c"):
    print("'%s': %d" % (tok.decode(), x.count(tok)))

print("\n--- .c filenames ---")
for o, s in S6:
    if ".c" in s:
        print("img 0x%06x  %s" % (o, s))

print("\n--- version-like ---")
for o, s in S:
    for m in re.finditer(r"\d+\.\d+(?:\.\d+)*", s):
        print("img 0x%06x  %-40s -> %s" % (o, s, m.group(0)))
