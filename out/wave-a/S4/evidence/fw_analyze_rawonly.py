# -*- coding: utf-8 -*-
"""
Static analysis of zt9612_fw.bin (read-only, nothing executed).
Usage: python fw_analyze.py <path-to-bin>
Writes a textual report to stdout.
"""
import sys, os, re, math, hashlib, struct
from collections import Counter

def shannon(data: bytes) -> float:
    if not data:
        return 0.0
    c = Counter(data)
    n = len(data)
    return -sum((v / n) * math.log2(v / n) for v in c.values())

def main(path: str):
    data = open(path, "rb").read()
    n = len(data)
    print("=" * 78)
    print("FILE:", path)
    print("SIZE:", n, "bytes")
    print("SHA256:", hashlib.sha256(data).hexdigest())
    print("=" * 78)

    # ---- 1. header ----
    print("\n### 1. FIRST 64 BYTES (hex)")
    h = data[:64]
    for i in range(0, len(h), 16):
        print("%04x: %s" % (i, " ".join("%02x" % b for b in h[i:i+16])))
    print("\n### 1b. FIRST 64 BYTES (u32 LE view)")
    for i in range(0, 64, 4):
        v = struct.unpack_from("<I", data, i)[0]
        print("off 0x%04x = 0x%08x  %d" % (i, v, v))
    print("\n### 1c. FIRST 64 BYTES (u16 LE view)")
    for i in range(0, 64, 2):
        v = struct.unpack_from("<H", data, i)[0]
        print("off 0x%04x = 0x%04x  %d" % (i, v, v))

    # signature 0x5a54 occurrences
    print("\n### 2. SIGNATURE 0x5a54 ('ZT') occurrences")
    idx = 0
    cnt = 0
    while True:
        idx = data.find(b"\x5a\x54", idx)
        if idx < 0:
            break
        cnt += 1
        if cnt <= 200:
            print("0x%06x (file offset)" % idx, "ctx:", data[idx:idx+16].hex())
        idx += 1
    print("TOTAL occurrences of 0x5a54:", cnt)

    # ---- 3. strings ----
    print("\n### 3. PRINTABLE ASCII STRINGS")
    def extract(minlen):
        res = []
        for m in re.finditer(rb"[\x20-\x7e]{%d,}" % minlen, data):
            res.append((m.start(), m.group().decode("ascii", "replace")))
        return res
    s4 = extract(4)
    s6 = extract(6)
    print("count (>=4 chars):", len(s4))
    print("count (>=6 chars):", len(s6))

    print("\n-- ALL strings >=4 (offset : string) --")
    for off, s in s4:
        print("0x%06x  %s" % (off, s))

    print("\n-- ALL strings >=6 (offset : string) --")
    for off, s in s6:
        print("0x%06x  %s" % (off, s))

    # versions
    print("\n### 4. VERSION-LIKE PATTERNS (v?x.y.z, x.y, etc.)")
    for off, s in s4:
        for m in re.finditer(r"(?:v|V|ver|ver\.|VERSION|version)?\s*(\d+\.\d+(?:\.\d+){0,3})", s):
            print("0x%06x  %-40s -> %s" % (off, s, m.group(0)))

    # domains / urls / emails
    print("\n### 4b. URLS / DOMAINS / EMAILS")
    for off, s in s4:
        if re.search(r"(https?://|www\.|\.com|\.cn|\.net|\.org|@)", s, re.I):
            print("0x%06x  %s" % (off, s))

    # ---- 5. entropy ----
    print("\n### 5. SHANNON ENTROPY per block")
    for bs in (4096, 16384):
        print("\n-- block size %d --" % bs)
        out = []
        for off in range(0, n, bs):
            blk = data[off:off+bs]
            e = shannon(blk)
            out.append((off, len(blk), e, blk[:8].hex()))
        # summary stats
        es = [e for _, _, e, _ in out]
        print("blocks:", len(out), "min=%.3f max=%.3f mean=%.3f" % (min(es), max(es), sum(es)/len(es)))
        for off, ln, e, hx in out:
            bar = "#" * int(e * 4)
            print("0x%06x  len=%5d  ent=%.3f  %s  head8=%s" % (off, ln, e, bar, hx))

    # ---- 6. frequent 4-byte patterns ----
    print("\n### 6. FREQUENT 4-BYTE VALUES (aligned at 4-byte boundaries)")
    c4 = Counter(data[i:i+4] for i in range(0, n - 3, 4))
    for val, c in c4.most_common(30):
        print("%s  count=%d  as_u32=0x%08x" % (val.hex(), c, struct.unpack("<I", val)[0]))

    print("\n### 6b. FREQUENT 4-BYTE VALUES (any offset)")
    c4a = Counter(data[i:i+4] for i in range(0, n - 3))
    for val, c in c4a.most_common(30):
        print("%s  count=%d  as_u32=0x%08x" % (val.hex(), c, struct.unpack("<I", val)[0]))

    # ---- 7. keyword search ----
    print("\n### 7. KEYWORD SEARCH (case-insensitive, ALL hits with hex context +/-32)")
    kws = ["sae", "wpa3", "802", "1x", "enterprise", "gcmp", "pmk", "owe",
           "suite", "bip", "bip-gmac", "ccmp", "tkip", "auth", "eapol",
           "rsn", "akm"]
    low = data.lower()
    for kw in kws:
        kb = kw.encode("ascii").lower()
        hits = []
        pos = 0
        while True:
            pos = low.find(kb, pos)
            if pos < 0:
                break
            hits.append(pos)
            pos += 1
        print("\n-- '%s' : %d hits --" % (kw, len(hits)))
        for pos in hits[:200]:
            a = max(0, pos - 32)
            b = min(n, pos + len(kw) + 32)
            ctx = data[a:b]
            printable = "".join(chr(x) if 32 <= x < 127 else "." for x in ctx)
            print("  0x%06x  hex=%s  |%s|" % (pos, ctx.hex(), printable))
        if len(hits) > 200:
            print("  ... %d more hits omitted" % (len(hits) - 200))

    # raw ASCII-keyword check without lowercase false positives on binary?
    print("\n### 7b. Exact ASCII-only keyword hits in >=4 strings")
    for kw in kws:
        found = [(off, s) for off, s in s4 if kw in s.lower()]
        print("-- '%s' : %d string hits --" % (kw, len(found)))
        for off, s in found:
            print("   0x%06x  %s" % (off, s))

    # ---- 8. zeros / structure ----
    print("\n### 8. ZERO RUNS >= 16 bytes (possible padding/section boundaries)")
    for m in re.finditer(rb"\x00{16,}", data):
        print("0x%06x .. 0x%06x  len=%d" % (m.start(), m.end(), m.end() - m.start()))

    # ---- 9. header field hypotheses (raw numbers) ----
    print("\n### 9. HEADER FIELD ARITHMETIC")
    print("u32@0x00 = 0x%08x" % struct.unpack_from("<I", data, 0)[0])
    print("u32@0x04 = 0x%08x = %d" % (struct.unpack_from("<I", data, 4)[0], struct.unpack_from("<I", data, 4)[0]))
    print("u32@0x08 = 0x%08x = %d" % (struct.unpack_from("<I", data, 8)[0], struct.unpack_from("<I", data, 8)[0]))
    print("u32@0x0c = 0x%08x = %d" % (struct.unpack_from("<I", data, 12)[0], struct.unpack_from("<I", data, 12)[0]))
    print("size - u32@0x04 =", n - struct.unpack_from("<I", data, 4)[0])
    print("size - u32@0x08 =", n - struct.unpack_from("<I", data, 8)[0])
    print("u32@0x08 / 4 =", struct.unpack_from("<I", data, 8)[0] / 4)
    print("u32@0x04 / 4 =", struct.unpack_from("<I", data, 4)[0] / 4)
    print("u32@0x0c hex = %08x" % struct.unpack_from("<I", data, 12)[0])

if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else r"C:/Users/osakadrift/wifi6-re/cabs/cab0/zt9612_fw.bin")
