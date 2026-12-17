# -*- coding: utf-8 -*-
"""Test the 'periodic XOR key' hypothesis on the ZT9612 firmware payload."""
import sys, math, re
from collections import Counter

path = r"C:/Users/osakadrift/wifi6-re/cabs/cab0/zt9612_fw.bin"
d = open(path, "rb").read()
pl = d[0x1c:]

def ent(bs):
    if not bs: return 0.0
    c = Counter(bs); L = len(bs)
    return -sum((v/L)*math.log2(v/L) for v in c.values())

def score(bs, label):
    s = bs
    pr = sum(1 for b in s[:131072] if 32 <= b < 127) / min(len(s), 131072)
    strs = [m.group().decode('ascii','replace') for m in re.finditer(rb"[\x20-\x7e]{6,}", s)]
    print("%-28s ent(all)=%.3f ent(first4k)=%.3f printable=%.3f  nstr>=6=%d" % (
        label, ent(s), ent(s[:4096]), pr, len(strs)))
    return strs

key = bytes.fromhex("a99a9cbe")
print("=== baseline ===")
score(pl, "payload as-is")
print("first 32 as-is:", pl[:32].hex())
print("ent per 4k (as-is):", ["%.2f" % ent(pl[i:i+4096]) for i in range(0, min(len(pl), 20000), 4096)])

print("\n=== XOR with 4-periodic key a99a9cbe, 4 phases ===")
for phase in range(4):
    k = key[phase:] + key[:phase]
    ks = (k * (len(pl)//4 + 1))[:len(pl)]
    x = bytes(a ^ b for a, b in zip(pl, ks))
    strs = score(x, "xor phase=%d key=%s" % (phase, k.hex()))
    print("  head:", x[:32].hex())
    print("  ent/4k:", ["%.2f" % ent(x[i:i+4096]) for i in range(0, min(len(x), 40000), 4096)])
    print("  sample strings:", strs[:25])
    # any recognizable tokens?
    for tok in (b"MM_", b"rwnx", b"FW", b"Riviera", b"WLAN", b"SM_", b"LMAC", b"wlan"):
        if tok in x:
            print("   TOKEN HIT:", tok)

# What about the other frequent words as potential keys?
print("\n=== XOR with each of the top-10 frequent 4-byte words (as periodic key) ===")
c4 = Counter(d[i:i+4] for i in range(0, len(d)-3, 4))
for w, c in c4.most_common(10):
    ks = (w * (len(pl)//4 + 1))[:len(pl)]
    x = bytes(a ^ b for a, b in zip(pl, ks))
    print("%s count=%d -> ent=%.3f ent4k0=%.3f" % (w.hex(), c, ent(x), ent(x[:4096])))

# Also test the idea that a99a9cbe decodes to 0x00000000 (consistent) - and look at neighbours
print("\n=== decoded sample around 0x2b000 if key applied (phase 0) ===")
ks = (key * (len(pl)//4 + 1))[:len(pl)]
x = bytes(a ^ b for a, b in zip(pl, ks))
for off in (0x2b000, 0x2c000, 0x34000, 0x0, 0x1000):
    print("off 0x%06x:" % off, x[off-0x1c:off-0x1c+48].hex() if off >= 0x1c else "")
