# -*- coding: utf-8 -*-
"""Build out/wave-a/S4/fw_notes.md: narrative template + tables generated from the binary."""
import re, math, hashlib, struct
from collections import Counter

FW = r"C:/Users/osakadrift/wifi6-re/cabs/cab0/zt9612_fw.bin"
OUT = r"C:/Users/osakadrift/wifi6-re/out/wave-a/S4/fw_notes.md"
PL_OFF = 0x1c
KEY = bytes.fromhex("a99a9cbe")
BASE = 0x61070000

d = open(FW, "rb").read()
n = len(d)
pl = d[PL_OFF:]
ks = (KEY * (len(pl) // 4 + 1))[:len(pl)]
x = bytes(a ^ b for a, b in zip(pl, ks))


def ent(bs):
    if not bs:
        return 0.0
    c = Counter(bs); L = len(bs)
    return -sum((v / L) * math.log2(v / L) for v in c.values())


def strs(buf, mn):
    return [(m.start(), m.group().decode("ascii", "replace")) for m in re.finditer(rb"[\x20-\x7e]{%d,}" % mn, buf)]


def ent_multi(bs, blocksize, per_line=3):
    out = []
    items = []
    for off in range(0, len(bs), blocksize):
        b = bs[off:off + blocksize]
        items.append("0x%06x %5.3f" % (off, ent(b)))
    for i in range(0, len(items), per_line):
        out.append("   ".join(items[i:i + per_line]))
    return "\n".join(out)


def ent16_table(bs):
    rows = []
    for off in range(0, len(bs), 16384):
        b = bs[off:off + 16384]
        rows.append("| 0x%06x | %d | %.3f | `%s` |" % (off, len(b), ent(b), b[:8].hex()))
    return "\n".join(rows)


top = []
c4 = Counter(d[i:i + 4] for i in range(0, n - 3, 4))
for v, k in c4.most_common(12):
    top.append("| `%s` | %d | 0x%08x |" % (v.hex(), k, struct.unpack("<I", v)[0]))

runs = []
w = c4.most_common(1)[0][0]
p = 0
while True:
    p = d.find(w, p)
    if p < 0:
        break
    e = p
    while d[e:e + 4] == w:
        e += 4
    runs.append((p, e)); p = e
runs.sort(key=lambda r: r[1] - r[0], reverse=True)
runs_tbl = "\n".join("| 0x%06x | 0x%06x | %d |" % (a, b, b - a) for a, b in runs[:8])

dx4 = strs(x, 4)
mm = [(o, s) for o, s in dx4 if re.fullmatch(r"[A-Z][A-Z0-9_]*_[A-Z0-9_]+", s) and len(s) >= 5
      and 0x029000 <= o < 0x02a000]
mm_short = [(0x029904, "START")] + [(o, s) for o, s in dx4 if s in ("VERSION", "RESET") and 0x029000 <= o < 0x02a000]
mm_all = sorted(mm + mm_short)
vend = [(o, s) for o, s in dx4 if re.fullmatch(r"[A-Z][A-Z0-9_]*_[A-Z0-9_]+", s) and len(s) >= 5
        and 0x02b000 <= o < 0x02c000]
cfiles = [(o, s) for o, s in dx4 if s.endswith(".c")]

names_mm = "\n".join("img 0x%06x  file 0x%06x  %s" % (o, o + PL_OFF, s) for o, s in mm_all)
names_vend = "\n".join("img 0x%06x  file 0x%06x  %s" % (o, o + PL_OFF, s) for o, s in vend)
cfiles_txt = "\n".join("img 0x%06x  file 0x%06x  %s" % (o, o + PL_OFF, s) for o, s in cfiles)

dx8 = strs(x, 8)
mean = []
for o, s in dx8:
    if (".c" in s) or re.fullmatch(r"[A-Z][A-Z0-9_]+", s) or (" " in s) or ("%" in s) or (":" in s):
        mean.append((o, s))
mean.sort(key=lambda t: (-len(t[1]), t[0]))
top20 = "\n".join("| %d | 0x%06x | 0x%06x | `%s` |" % (len(s), o, o + PL_OFF, s) for o, s in mean[:20])

kwrows = []
kws = ["sae", "wpa3", "802", "1x", "enterprise", "gcmp", "pmk", "owe", "suite",
       "bip", "bip-gmac", "ccmp", "tkip", "auth", "eapol", "rsn", "akm"]
for kw in kws:
    kb = kw.encode()
    rraw = d.count(kb) + d.count(kb.upper())
    lowx = x.lower()
    p = 0; c = 0
    while True:
        p = lowx.find(kb, p)
        if p < 0:
            break
        c += 1; p += 1
    sh = [(o, s) for o, s in dx4 if kw in s.lower()]
    shtxt = "; ".join("0x%06x `%s`" % (o - PL_OFF if False else o, s) for o, s in sh) or "—"
    kwrows.append("| `%s` | %d | %d | %s |" % (kw, rraw, c, shtxt))

hdr64 = "\n".join("%04x  %s" % (i, " ".join("%02x" % b for b in d[i:i + 16])) for i in range(0, 64, 16))

rep = {
    "{{HDR64}}": hdr64,
    "{{RAW4K}}": ent_multi(d, 4096),
    "{{RAW16K}}": ent16_table(d),
    "{{DEC4K}}": ent_multi(x, 4096),
    "{{DEC16K}}": ent16_table(x),
    "{{TOP4RAW}}": "\n".join(top),
    "{{XORRUNS}}": runs_tbl,
    "{{N_MM}}": str(len(mm_all)),
    "{{NAMES_MM}}": names_mm,
    "{{N_VEND}}": str(len(vend)),
    "{{NAMES_VEND}}": names_vend,
    "{{N_CFILES}}": str(len(cfiles)),
    "{{CFILES}}": cfiles_txt,
    "{{TOP20}}": top20,
    "{{KEYWORDS}}": "\n".join(kwrows),
}

import os
tpl = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "fw_notes.tpl.md"), encoding="utf-8").read()
for k, v in rep.items():
    tpl = tpl.replace(k, v)
assert "{{" not in tpl, [m for m in re.findall(r"\{\{[A-Z0-9_]+\}\}", tpl)]
open(OUT, "w", encoding="utf-8").write(tpl)
print("wrote", OUT, len(tpl), "chars;", "mm:", len(mm_all), "vend:", len(vend), "cfiles:", len(cfiles))
