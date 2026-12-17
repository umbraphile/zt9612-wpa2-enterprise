# -*- coding: utf-8 -*-
"""
fw_analyze.py - static analysis of cabs/cab0/zt9612_fw.bin (READ-ONLY, nothing executed).

Usage:
    python fw_analyze.py [path-to-bin] [> fw_analyze.log]

Sections:
  0. file identity (size, sha256)
  1. container header (hex + parsed, cross-checked with public Linux driver parser)
  2. raw strings (printable ASCII >=4 / >=6), versions, urls
  3. raw entropy (4KB/16KB), signature 0x5a54 occurrences, frequent 4-byte words
  4. XOR layer: key derivation evidence, decoded image stats
  5. decoded image: entropy, zero runs, strings, rwnx msg-name tables, keyword search,
     build stamp/version, top-20 meaningful strings
  6. command log

Derived file offsets: file_off = 0x1c + image_off (payload starts at file offset 0x1c).
"""
import sys, re, math, hashlib, struct, zlib
from collections import Counter

DEFAULT = r"C:/Users/osakadrift/wifi6-re/cabs/cab0/zt9612_fw.bin"
PAYLOAD_OFF = 0x1c
XOR_KEY_HEX = "a99a9cbe"          # periodic 4-byte mask, phase aligned at payload start
PAYLOAD_ADDR = 0x61070000         # from section entry, u32 at entry+7


def ent(bs):
    if not bs:
        return 0.0
    c = Counter(bs); n = len(bs)
    return -sum((v / n) * math.log2(v / n) for v in c.values())


def ascii_strings(buf, minlen):
    return [(m.start(), m.group().decode("ascii", "replace"))
            for m in re.finditer(rb"[\x20-\x7e]{%d,}" % minlen, buf)]


def hexdump(buf, off, ln, base_note=""):
    print("  dump 0x%06x (%d bytes) %s" % (off, ln, base_note))
    for i in range(0, ln, 16):
        row = buf[off + i:off + i + 16]
        print("  %06x  %-48s  %s" % (off + i, " ".join("%02x" % b for b in row),
                                     "".join(chr(c) if 32 <= c < 127 else "." for c in row)))


def main(path):
    d = open(path, "rb").read()
    n = len(d)
    print("=" * 78)
    print("0. FILE")
    print("=" * 78)
    print("path   :", path)
    print("size   : %d bytes (0x%x)" % (n, n))
    print("sha256 :", hashlib.sha256(d).hexdigest())

    # ---------------------------------------------------------------- 1
    print("\n" + "=" * 78)
    print("1. CONTAINER HEADER")
    print("=" * 78)
    print("\n1.1 first 64 bytes (hex)")
    for i in range(0, 64, 16):
        print("  %04x: %s" % (i, " ".join("%02x" % b for b in d[i:i + 16])))
    print("\n1.2 first 64 bytes as u16/u32 LE")
    for i in range(0, 64, 4):
        print("  off 0x%02x: u32=0x%08x (%d)   u16[0]=0x%04x u16[1]=0x%04x" % (
            i, struct.unpack_from("<I", d, i)[0], struct.unpack_from("<I", d, i)[0],
            struct.unpack_from("<H", d, i)[0], struct.unpack_from("<H", d, i + 2)[0]))

    print("\n1.3 parsed container (layout confirmed by public Linux driver zt9612_fw.c; see notes)")
    magic = struct.unpack_from("<H", d, 0)[0]
    print("  file+0x00  u16  = 0x%04x  %r  -> 'ZT' magic (driver: ZT_MAGIC 0x545A)" % (magic, bytes(d[0:2])))
    print("  file+0x02  u16  = 0x%04x  -> unused by driver" % struct.unpack_from("<H", d, 2)[0])
    pid = struct.unpack_from("<I", d, 4)[0]
    print("  file+0x04  u32  = 0x%08x  -> driver prints pid=get_unaligned_le32(data+4)=%#06x" % (pid, pid))
    cnt = d[8]
    print("  file+0x08  u8   = %d  -> count of 19-byte section entries (driver: count = fw->data[8])" % cnt)
    for i in range(cnt):
        e = 9 + i * 19
        idx = d[e]
        typ = struct.unpack_from("<H", d, e + 1)[0]
        d1 = d[e + 3:e + 7]
        addr = struct.unpack_from("<I", d, e + 7)[0]
        ln = struct.unpack_from("<I", d, e + 11)[0]
        foff = struct.unpack_from("<I", d, e + 15)[0]
        print("  entry[%d] @ file+0x%02x (19 bytes):" % (i, e))
        print("    e+0  u8  = 0x%02x            -> run idx (driver: e[0])" % idx)
        print("    e+1  u16 = 0x%04x          -> run 'type' (driver: get_unaligned_le16(e+1))" % typ)
        print("    e+3  4B  = %s -> not parsed by driver; HYPOTHESIS: BCD date/time 26-06-23 22 (u32 LE 0x%08x)" % (
            d1.hex(), struct.unpack_from("<I", d, e + 3)[0]))
        print("    e+7  u32 = 0x%08x    -> load address (driver: get_unaligned_le32(e+7))" % addr)
        print("    e+11 u32 = %d (0x%x) -> segment length (driver: e+11)" % (ln, ln))
        print("    e+15 u32 = %d (0x%x) -> file offset of segment (driver: e+15)" % (foff, foff))
        print("    check: foff+len = 0x%x ; file size = 0x%x -> %s" % (
            foff + ln, n, "EXACT MATCH (file fully consumed)" if foff + ln == n else "MISMATCH"))

    print("\n1.4 checksum/hash hypotheses for header fields (none matched)")
    for name, fn in (("md5", hashlib.md5), ("sha1", hashlib.sha1)):
        for start in (0, PAYLOAD_OFF):
            print("  %s(data[0x%x:]) = %s" % (name, start, fn(d[start:]).hexdigest()[:32]))
    print("  crc32(data[0x1c:])   = %08x" % (zlib.crc32(d[PAYLOAD_OFF:]) & 0xffffffff))
    print("  adler32(data[0x1c:]) = %08x" % (zlib.adler32(d[PAYLOAD_OFF:]) & 0xffffffff))
    print("  (bytes at 0x1c..0x2b look like random data; after XOR decode they are RISC-V code, see sec.5)")

    # ---------------------------------------------------------------- 2
    print("\n" + "=" * 78)
    print("2. RAW STRINGS (before any transformation)")
    print("=" * 78)
    s4 = ascii_strings(d, 4)
    s6 = ascii_strings(d, 6)
    print("printable ASCII strings >=4 chars: %d" % len(s4))
    print("printable ASCII strings >=6 chars: %d" % len(s6))
    print("\n2.1 strings >=6 (file offset : string)")
    for o, s in s6:
        print("  0x%06x  %s" % (o, s))
    print("\n2.2 strings >=4: first 80 of %d" % len(s4))
    for o, s in s4[:80]:
        print("  0x%06x  %s" % (o, s))
    print("\n2.3 version-like patterns in raw strings (x.y[.z])")
    hits = 0
    for o, s in s4:
        for m in re.finditer(r"\d+\.\d+(?:\.\d+)*", s):
            hits += 1
            print("  0x%06x  %-30s -> %s" % (o, s, m.group(0)))
    if not hits:
        print("  none")
    print("\n2.4 url/domain/email-like raw strings")
    hits = 0
    for o, s in s4:
        if re.search(r"(https?://|www\.|\.com|\.cn|\.net|\.org|@)", s, re.I):
            hits += 1
            print("  0x%06x  %s" % (o, s))
    if not hits:
        print("  none")
    print("\n2.5 signature 0x5a54 ('ZT') occurrences in whole file")
    pos, c = 0, 0
    while True:
        pos = d.find(b"\x5a\x54", pos)
        if pos < 0:
            break
        c += 1
        print("  file 0x%06x  ctx=%s" % (pos, d[pos:pos + 16].hex()))
        pos += 1
    print("  total: %d (expected random hits ~%d in %d bytes)" % (c, n // 65536, n))

    # ---------------------------------------------------------------- 3
    print("\n" + "=" * 78)
    print("3. RAW ENTROPY AND 4-BYTE MAGICS")
    print("=" * 78)
    for bs in (4096, 16384):
        print("\n3.x Shannon entropy, block size %d, whole file (raw)" % bs)
        es = []
        for off in range(0, n, bs):
            b = d[off:off + bs]
            e = ent(b); es.append(e)
            print("  file 0x%06x len=%5d ent=%.3f head8=%s" % (off, len(b), e, b[:8].hex()))
        print("  blocks=%d min=%.3f max=%.3f mean=%.3f" % (len(es), min(es), max(es), sum(es) / len(es)))

    print("\n3.y most frequent 4-byte values, 4-byte aligned (top 30)")
    c4 = Counter(d[i:i + 4] for i in range(0, n - 3, 4))
    for v, k in c4.most_common(30):
        print("  %s count=%d as_u32=0x%08x" % (v.hex(), k, struct.unpack("<I", v)[0]))
    print("\n3.z most frequent 4-byte values, ANY offset (top 30)")
    c4a = Counter(d[i:i + 4] for i in range(0, n - 3))
    for v, k in c4a.most_common(30):
        print("  %s count=%d as_u32=0x%08x" % (v.hex(), k, struct.unpack("<I", v)[0]))

    # ---------------------------------------------------------------- 4
    print("\n" + "=" * 78)
    print("4. XOR LAYER: KEY DERIVATION + DECODE")
    print("=" * 78)
    top = c4.most_common(1)[0][0]
    print("most frequent aligned 4-byte word in file: %s  count=%d" % (top.hex(), c4.most_common(1)[0][1]))
    runs = []
    p = 0
    while True:
        p = d.find(top, p)
        if p < 0:
            break
        e = p
        while d[e:e + 4] == top:
            e += 4
        runs.append((p, e)); p = e
    runs.sort(key=lambda r: r[1] - r[0], reverse=True)
    print("longest runs of that word in raw file:")
    for a, b in runs[:10]:
        print("  file 0x%06x..0x%06x  len=%d" % (a, b, b - a))
    print("hypothesis: payload = plaintext XOR 4-byte periodic mask %s (phase aligned at payload start)" % top.hex())

    pl = d[PAYLOAD_OFF:]
    key = bytes.fromhex(XOR_KEY_HEX)
    ks = (key * (len(pl) // 4 + 1))[:len(pl)]
    x = bytes(a ^ b for a, b in zip(pl, ks))
    print("payload len=%d ; decode => zeros=%d (%.1f%%) ent(raw payload)=%.3f ent(decoded)=%.3f" % (
        len(pl), x.count(0), 100 * x.count(0) / len(x), ent(pl), ent(x)))
    print("decoded zero runs >=32 bytes:")
    for m in re.finditer(rb"\x00{32,}", x):
        print("  img 0x%06x..0x%06x len=%d  (file 0x%06x)" % (m.start(), m.end(), m.end() - m.start(), m.start() + PAYLOAD_OFF))
    print("decoded first 64 bytes:")
    hexdump(x, 0, 64, "(image offset; image base = 0x%08x)" % PAYLOAD_ADDR)
    print("=> ASCII source names / rwnx message names / RISC-V code appear (sec.5); "
          "key is 0xA99A9CBE as byte pattern A9 9A 9C BE (LE u32 = 0xBE9C9AA9).")

    # ---------------------------------------------------------------- 5
    print("\n" + "=" * 78)
    print("5. DECODED IMAGE (image offset = file offset - 0x1c)")
    print("=" * 78)
    for bs in (4096, 16384):
        print("\n5.1 Shannon entropy per %d, decoded" % bs)
        es = []
        for off in range(0, len(x), bs):
            b = x[off:off + bs]
            e = ent(b); es.append(e)
            print("  img 0x%06x len=%5d ent=%.3f zeros=%4d head8=%s" % (off, len(b), e, b.count(0), b[:8].hex()))
        print("  blocks=%d min=%.3f max=%.3f mean=%.3f" % (len(es), min(es), max(es), sum(es) / len(es)))

    dx4 = ascii_strings(x, 4)
    dx6 = ascii_strings(x, 6)
    dx8 = ascii_strings(x, 8)
    print("\n5.2 decoded printable ASCII strings: >=4:%d  >=6:%d  >=8:%d" % (len(dx4), len(dx6), len(dx8)))
    print("  all decoded strings >=4 (img off / file off / text):")
    for o, s in dx4:
        print("  img 0x%06x file 0x%06x  %s" % (o, o + PAYLOAD_OFF, s))

    print("\n5.3 decoded source-file names (*.c):")
    cnames = [(o, s) for o, s in dx4 if s.endswith(".c")]
    for o, s in cnames:
        print("  img 0x%06x file 0x%06x  %s" % (o, o + PAYLOAD_OFF, s))
    print("  count=%d" % len(cnames))

    print("\n5.4 message-name / token search in decoded image (case-sensitive token counts)")
    for tok in (b"MM_", b"MM_SET", b"MM_GET", b"SM_", b"LMAC", b"rwnx", b"RWNX", b"Riviera",
                b"WLAN", b"FW", b"SET_", b"GET_", b"_CFM", b"_REQ", b"VERSION", b"RESET", b"START"):
        print("  %-10s count=%d" % (tok.decode(), x.count(tok)))

    print("\n5.5 decoded strings matching message-name style (UPPER_SNAKE with '_', len>=5)")
    msg = [(o, s) for o, s in dx4 if re.fullmatch(r"[A-Z][A-Z0-9_]*_[A-Z0-9_]+", s) and len(s) >= 5]
    print("  count=%d" % len(msg))
    for o, s in msg:
        print("  img 0x%06x file 0x%06x  %s" % (o, o + PAYLOAD_OFF, s))
    a1 = [x for x in msg if 0x029000 <= x[0] < 0x02a000]
    a2 = [x for x in msg if 0x02b000 <= x[0] < 0x02c000]
    print("  clusters: img 0x029000-0x02a000 -> %d names ; img 0x02b000-0x02c000 -> %d names" % (len(a1), len(a2)))

    print("\n5.6 KEYWORD SEARCH (case-insensitive) - raw file and decoded image")
    kws = ["sae", "wpa3", "802", "1x", "enterprise", "gcmp", "pmk", "owe", "suite",
           "bip", "bip-gmac", "ccmp", "tkip", "auth", "eapol", "rsn", "akm"]
    for kw in kws:
        kb = kw.encode()
        r_raw = d.count(kb) + d.count(kb.upper())  # case-insensitive approx for ASCII tokens
        lowx = x.lower()
        p, hx = 0, []
        while True:
            p = lowx.find(kb, p)
            if p < 0:
                break
            hx.append(p); p += 1
        hits = [(o, s) for o, s in dx4 if kw in s.lower()]
        print("  '%s': raw_ci_approx=%d decoded_bytes=%d decoded_string_hits=%s" % (
            kw, r_raw, len(hx), [(hex(o), s) for o, s in hits]))
        for p in hx[:20]:
            a = max(0, p - 24); b = min(len(x), p + len(kw) + 24)
            print("      img 0x%06x  ctx=%s |%s|" % (p, x[a:b].hex(),
                  "".join(chr(c) if 32 <= c < 127 else "." for c in x[a:b])))

    print("\n5.7 version / build-stamp search in decoded image")
    ver = [(o, s) for o, s in dx4 if re.search(r"\d+\.\d+", s)]
    print("  strings with x.y pattern: %s" % ver if ver else "  strings with x.y pattern: none")
    for pat in (rb"Jun \d+ \d{4}", rb"[A-Z][a-z]{2} [ 0-9]\d \d{4}", rb"[0-9a-f]{7}", rb"scm_admin"):
        for m in re.finditer(pat, x):
            a = max(0, m.start() - 24); b = min(len(x), m.end() + 24)
            print("  /%s/ img 0x%06x: |%s|" % (pat.decode(), m.start(),
                  "".join(chr(c) if 32 <= c < 127 else "." for c in x[a:b])))
    print("\n5.8 top-20 'meaningful' decoded strings (len>=8; text/%/,  .c names, UPPER_SNAKE)")
    mean = []
    for o, s in dx8:
        if (".c" in s) or re.fullmatch(r"[A-Z][A-Z0-9_]+", s) or (" " in s) or ("%" in s) or (":" in s):
            mean.append((o, s))
    mean.sort(key=lambda t: (-len(t[1]), t[0]))
    for o, s in mean[:20]:
        print("  len=%2d img 0x%06x file 0x%06x  %s" % (len(s), o, o + PAYLOAD_OFF, s))

    print("\n5.9 RISC-V plausibility: first 8 u32 words (opcode = bits 6:0)")
    for i in range(0, 32, 4):
        w = struct.unpack_from("<I", x, i)[0]
        print("  img 0x%04x word=0x%08x opcode=0x%02x" % (i, w, w & 0x7f))
    print("  (0x17=AUIPC, 0x13=OP-IMM, 0x73=SYSTEM(csr*)) - see fw_decoded.disasm.txt for llvm-objdump output)")

    print("\n5.10 pointer-like u32 values in decoded image (0x61000000..0x610FFFFF)")
    cnt_p = 0; lo = None; hi = None
    for i in range(0, len(x) - 3, 4):
        v = struct.unpack_from("<I", x, i)[0]
        if 0x61000000 <= v < 0x61100000:
            cnt_p += 1
            lo = v if lo is None else min(lo, v)
            hi = v if hi is None else max(hi, v)
    print("  count=%d min=%s max=%s" % (cnt_p, hex(lo) if lo else None, hex(hi) if hi else None))

    print("\n5.11 embedded USB device descriptor (search 18-byte pattern)")
    pat = bytes.fromhex("12010002000000400b35")
    i = x.find(pat)
    if i < 0:
        print("  not found")
    else:
        b = x[i:i + 18]
        print("  img 0x%06x file 0x%06x : %s" % (i, i + PAYLOAD_OFF, b.hex()))
        print("    bLength=%d bDescType=%d bcdUSB=0x%04x bDeviceClass=%d/%d/%d bMaxPacketSize0=%d" % (
            b[0], b[1], b[2] | b[3] << 8, b[4], b[5], b[6], b[7]))
        print("    idVendor=0x%04x idProduct=0x%04x bcdDevice=0x%04x iMfr=%d iProd=%d iSerial=%d bNumCfg=%d" % (
            b[8] | b[9] << 8, b[10] | b[11] << 8, b[12] | b[13] << 8, b[14], b[15], b[16], b[17]))
        c = x[i + 18:i + 18 + 9]
        print("  next 9 bytes (config descriptor?) @ img 0x%06x: %s" % (i + 18, c.hex()))
        if c[1] == 2:
            print("    bLength=%d type=%d wTotalLength=%d bNumIf=%d bCfgVal=%d bmAttr=0x%02x bMaxPower=%d" % (
                c[0], c[1], c[2] | c[3] << 8, c[4], c[5], c[7], c[8]))
        j = x.find(b"\x09\x04\x00\x00\x05\xff\xff\xff", i, i + 0x200)
        if j >= 0:
            print("  interface descriptor @ img 0x%06x: %s -> bNumEndpoints=%d class=0xFF/0xFF/0xFF" % (
                j, x[j:j + 9].hex(), x[j + 4]))
            k = j + 9
            n = 0
            while x[k] == 7 and x[k + 1] == 5 and n < 8:
                print("    endpoint: addr=0x%02x attr=0x%02x maxpkt=%d" % (x[k + 2], x[k + 3], x[k + 4] | x[k + 5] << 8))
                k += 7; n += 1
            print("    endpoints found: %d" % n)

    # ---------------------------------------------------------------- 6
    print("\n" + "=" * 78)
    print("6. COMMANDS (reproduce)")
    print("=" * 78)
    print("  python fw_analyze.py cabs/cab0/zt9612_fw.bin            # this report")
    print("  python fw_make_elf.py                                   # wrap decoded image into ELF32 riscv32")
    print('  "C:/Program Files/LLVM/bin/llvm-objdump.exe" -d --triple=riscv32 --mattr=+c,+m fw_decoded.elf')
    print("  python fw_probe.py   # CRC/hash/transform probes, compression magic scan")
    print("  python fw_xor_probe.py  # 4-phase XOR probe")
    print("  python fw_structure_probe.py / fw_more_probe.py / fw_decoded_explore.py  # extra probes")
    print("=" * 78)


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else DEFAULT)
