import struct, json, hashlib
PATH = r"C:/Users/osakadrift/wifi6-re/cabs/cab1/usbwifi_ndis650.sys"
data = open(PATH, 'rb').read()
SHA = "b2c49fb30abe84a59a0f8d04fab17d296a7ab7fce155870e5939872c210034f4"
assert hashlib.sha256(data).hexdigest() == SHA
TEXT_LO, TEXT_HI = 0x1000, 0x1000+0xd11d1

def r2o(rva):
    if 0xd3000 <= rva < 0xd3000+0x10fec: return 0xd1600 + (rva-0xd3000)
    if 0xe4000 <= rva < 0xe4000+0x1a000: return 0xe2600 + (rva-0xe4000)
    if 0x1000 <= rva < 0x1000+0xd11d1: return 0x400 + (rva-0x1000)
    raise ValueError(hex(rva))
def rd(rva, n):
    o = r2o(rva); return data[o:o+n]
def u32(rva): return struct.unpack('<I', rd(rva,4))[0]
def u64(rva): return struct.unpack('<Q', rd(rva,8))[0]
def cstr(rva, maxn=0x50):
    b = rd(rva, maxn); return b.split(b'\0')[0].decode('latin1')

def parse(base, stride, n, ptr_off, label):
    out = []
    for i in range(n):
        e = base + i*stride
        t = u32(e)
        tag = u32(e+4)
        name = cstr(e+8)
        hp = u64(e+ptr_off)
        rec = {"slot": i, "entry_rva": hex(e), "type": t, "tag": hex(tag),
               "name": name, "handler_slot_rva": hex(e+ptr_off),
               "handler_va": hex(hp), "handler_rva": hex(hp-0x140000000) if hp else None,
               "in_text": (TEXT_LO <= hp-0x140000000 < TEXT_HI) if hp else False,
               "aligned16": (hp % 16 == 0) if hp else False}
        # extra fields
        rec["fields"] = {}
        for fo in range(0, stride, 8):
            v = u64(e+fo)
            if v: rec["fields"][hex(fo)] = hex(v)
        out.append(rec)
    return out

A = parse(0xfc4b0, 0xa8, 16, 0x80, 'task')
B = parse(0xfcf30, 0x80, 27, 0x78, 'oid')
json.dump({"A": A, "B": B}, open("tables_parsed.json","w"), indent=1)
for r in A+B:
    print(f"{r['slot']:2d} {r['entry_rva']:>9} type={r['type']} tag={r['tag']:>10} {r['name']:<45} handler={r['handler_va']} rva={r['handler_rva']} text={r['in_text']} al16={r['aligned16']}")
print("\nA extra fields (non-pointer):")
for r in A: print(r['slot'], r['name'], r['fields'])
print("\nB extra fields:")
for r in B: print(r['slot'], r['name'], r['fields'])
