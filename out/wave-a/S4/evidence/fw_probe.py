# -*- coding: utf-8 -*-
"""Hypothesis probing for zt9612_fw.bin header / payload encoding (read-only)."""
import sys, struct, hashlib, zlib, binascii

path = sys.argv[1] if len(sys.argv) > 1 else r"C:/Users/osakadrift/wifi6-re/cabs/cab0/zt9612_fw.bin"
d = open(path, "rb").read()
n = len(d)

print("n =", n)
print("header bytes:", d[:28].hex())
print("bytes 0x1c..0x2c:", d[0x1c:0x2c].hex())

# --- candidate hashes of payload vs first16 ---
first16 = d[0x1c:0x2c]
print("\nfirst16 (0x1c..0x2c):", first16.hex())
for name, fn in [("md5", hashlib.md5), ("sha1", hashlib.sha1), ("sha256", hashlib.sha256)]:
    for start in (0x1c, 0x2c, 0):
        h = fn(d[start:]).hexdigest()
        mark = "MATCH" if h.startswith(first16.hex()) or first16.hex().startswith(h[:32]) else ""
        print("%s(payload@0x%x) = %s %s" % (name, start, h[:40], mark))

# --- CRC16 probes ---
def crc16_ccitt(data, init=0xFFFF, poly=0x1021, refin=False, refout=False, xorout=0):
    crc = init
    for b in data:
        if refin:
            b = int('{:08b}'.format(b)[::-1], 2)
        crc ^= b << 8
        for _ in range(8):
            crc = ((crc << 1) ^ poly) & 0xFFFF if crc & 0x8000 else (crc << 1) & 0xFFFF
    if refout:
        crc = int('{:016b}'.format(crc)[::-1], 2)
    return crc ^ xorout

def crc16_ibm(data, init=0xFFFF, poly=0xA001):
    crc = init
    for b in data:
        crc ^= b
        for _ in range(8):
            crc = (crc >> 1) ^ poly if crc & 1 else crc >> 1
    return crc & 0xFFFF

targets = {0x6107, 0x0761, 0x9612, 0x1296}
regions = {"payload(0x1c:)": d[0x1c:], "hdr(0..0x14)": d[:0x14], "all-hdr(0..0x1c)": d[:0x1c]}
print("\nCRC probes (targets 0x6107/0x0761/0x9612/0x1296):")
for rname, data in regions.items():
    c1 = crc16_ccitt(data)
    c2 = crc16_ccitt(data, 0x0000)
    c3 = crc16_ibm(data)
    c4 = crc16_ibm(data, 0x0000)
    print("  %-18s ccitt(FFFF)=%04x ccitt(0)=%04x ibm(FFFF)=%04x ibm(0)=%04x  %s" % (
        rname, c1, c2, c3, c4,
        "HIT" if {c1, c2, c3, c4} & targets else ""))

# --- adler32 / crc32 ---
print("\ncrc32(payload@0x1c) = %08x" % (zlib.crc32(d[0x1c:]) & 0xffffffff))
print("adler32(payload@0x1c) = %08x" % (zlib.adler32(d[0x1c:]) & 0xffffffff))

# --- compression magic scan ---
magics = {
    b"\x1f\x8b": "gzip", b"\x78\x9c": "zlib-default", b"\x78\xda": "zlib-best",
    b"\x28\xb5\x2f\xfd": "zstd", b"\x04\x22\x4d\x18": "lz4", b"\xfd7zXZ": "xz",
    b"BZh": "bzip2", b"\x5d\x00\x00": "lzma", b"7z\xbc\xaf": "7z",
    b"\x89PNG": "png", b"\x7fELF": "elf", b"\x55\xaa": "mbr?",
}
print("\ncompression/format magic scan:")
for m, name in magics.items():
    pos = 0
    hits = []
    while True:
        pos = d.find(m, pos)
        if pos < 0:
            break
        hits.append(pos)
        pos += 1
    if hits:
        print("  %-14s hits=%d first=%s" % (name, len(hits), [hex(x) for x in hits[:12]]))

# --- repeated pattern analysis ---
pat = bytes.fromhex("a99a9cbe")
print("\npattern a99a9cbe: find longest runs")
pos = 0
runs = []
while True:
    pos = d.find(pat, pos)
    if pos < 0:
        break
    # measure run length
    e = pos
    while d[e:e+4] == pat:
        e += 4
    runs.append((pos, e))
    pos = e
runs.sort(key=lambda r: r[1]-r[0], reverse=True)
print("  top runs (start,end,len):")
for s, e in runs[:15]:
    print("   0x%06x..0x%06x  %d bytes" % (s, e, e - s))

# --- what is around boundaries? dump hex ---
def dump(off, ln=96):
    print("\n-- dump 0x%06x (%d) --" % (off, ln))
    for i in range(0, ln, 16):
        row = d[off+i:off+i+16]
        print("%06x  %-48s  %s" % (off+i, " ".join("%02x" % b for b in row),
                                   "".join(chr(x) if 32 <= x < 127 else "." for x in row)))

for off in (0x2b000, 0x2c000, 0x2c800, 0x2cc00, 0x2d000, 0x33000, 0x33400, 0x34000, 0x34100, n-160):
    dump(off)

# --- 16-bit/32-bit stats in the pattern region ---
print("\nunique 32-bit words in 0x2d000..0x33000:",
      len(set(d[i:i+4] for i in range(0x2d000, 0x33000, 4))))
print("unique bytes in 0x2d000..0x33000:", len(set(d[0x2d000:0x33000])))

# --- maybe the payload is a 32-bit word-swapped / bit-reversed image? ---
def bitrev8(x):
    return int('{:08b}'.format(x)[::-1], 2)
variants = {
    "as-is": d[0x1c:],
    "byteswap32": b"".join(d[0x1c+i:0x1c+i+4][::-1] for i in range(0, (n-0x1c)//4*4, 4)),
    "bitrev8": bytes(bitrev8(b) for b in d[0x1c:]),
    "nibbleswap": bytes(((b & 0x0F) << 4) | (b >> 4) for b in d[0x1c:]),
    "not": bytes(b ^ 0xFF for b in d[0x1c:]),
}
print("\ntransform probes (printable-ratio of first 64KB & entropy):")
import math
from collections import Counter
def ent(bs):
    c = Counter(bs); L = len(bs)
    return -sum((v/L)*math.log2(v/L) for v in c.values())
for name, v in variants.items():
    smp = v[:65536]
    pr = sum(1 for b in smp if 32 <= b < 127)/len(smp)
    print("  %-12s ent=%.3f printable=%.3f head=%s" % (name, ent(smp), pr, v[:16].hex()))
