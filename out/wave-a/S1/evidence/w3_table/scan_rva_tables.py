import struct, sys, json
PATH = r"C:/Users/osakadrift/wifi6-re/cabs/cab1/usbwifi_ndis650.sys"
data = open(PATH, 'rb').read()

SECS = [
    ('.text', 0x1000, 0xd11d1, 0x400, 0xd1200),
    ('.rdata', 0xd3000, 0x10fec, 0xd1600, 0x11000),
    ('.data', 0xe4000, 0x129bb4, 0xe2600, 0x1a000),
    ('.pdata', 0x20e000, 0x6810, 0xfc600, 0x2000),
    ('PAGE', 0x215000, 0xec0, 0x103000, 0x1000),
    ('INIT', 0x216000, 0xd5a, 0x104000, 0x1000),
    ('.reloc', 0x217000, 0x1034, 0x104e00, 0x1200),
]
TEXT_LO, TEXT_HI = 0x1000, 0x1000 + 0xd11d1

def r2o(rva):
    for n, va, vs, off, rs in SECS:
        if va <= rva < va + min(vs, rs):
            return off + (rva - va)
    return None

def rd(rva, n):
    o = r2o(rva)
    if o is None or o + n > len(data): return None
    return data[o:o+n]

def is_ptr(v):
    return TEXT_LO <= v < TEXT_HI

def runs_of_dwords(name, rva_lo, rva_hi, minlen=8):
    out = []
    r = rva_lo
    cur = []
    start = None
    while r + 4 <= rva_hi:
        b = rd(r, 4)
        if b is None: break
        v, = struct.unpack('<I', b)
        if is_ptr(v):
            if not cur: start = r
            cur.append((r, v))
        else:
            if len(cur) >= minlen:
                out.append((start, r, cur))
            cur = []
        r += 4
    if len(cur) >= minlen:
        out.append((start, r, cur))
    return out

def runs_stride(name, rva_lo, rva_hi, stride, off_in, minlen=8):
    """stride-byte entries, dword pointer at offset off_in within entry"""
    out = []
    cur = []
    start = None
    r = rva_lo
    # align to stride grid
    while r + stride <= rva_hi:
        b = rd(r, stride)
        if b is None: break
        v, = struct.unpack('<I', b[off_in:off_in+4])
        if is_ptr(v):
            if not cur: start = r
            cur.append((r, v))
        else:
            if len(cur) >= minlen: out.append((start, r, cur))
            cur = []
        r += stride
    if len(cur) >= minlen: out.append((start, r, cur))
    return out

res = {"dword_runs": {}, "stride_runs": {}}
for nm, va, vs, off, rs in SECS:
    if nm not in ('.rdata', '.data'): continue
    lo, hi = va, va + min(vs, rs)
    d = runs_of_dwords(nm, lo, hi, 8)
    res["dword_runs"][nm] = [{"start": hex(s), "end": hex(e), "count": len(c),
                              "first": [hex(x[1]) for x in c[:6]]} for s, e, c in d]
    for stride, oin in ((8, 4), (8, 0), (6, 2), (12, 4), (16, 4), (16, 8), (4, 0)):
        key = f"{nm}_stride{stride}_off{oin}"
        ss = runs_stride(nm, lo, hi, stride, oin, 6)
        res["stride_runs"][key] = [{"start": hex(s), "end": hex(e), "count": len(c),
                                    "first": [hex(x[1]) for x in c[:6]]} for s, e, c in ss]

print(json.dumps(res, indent=1))
