import struct
PATH = r"C:/Users/osakadrift/wifi6-re/cabs/cab1/usbwifi_ndis650.sys"
data = open(PATH, 'rb').read()
def r2o(rva):
    if 0x1000 <= rva < 0x1000+0xd11d1: return 0x400 + (rva-0x1000)
    if 0xd3000 <= rva < 0xd3000+0x10fec: return 0xd1600 + (rva-0xd3000)
    if 0xe4000 <= rva < 0xe4000+0x1a000: return 0xe2600 + (rva-0xe4000)
    return None
def s(rva, n=160):
    o = r2o(rva); b = data[o:o+n]
    return b.split(b'\0')[0].decode('latin1','replace')
for a in (0xd06e0,0xd0710,0xd0740,0xd0770,0xd0370,0xd00b0,0xd00f0):
    print(hex(a), repr(s(a)))

# scan .rdata and .data for dword values 0x0d0xxxxx (NDIS OID range) and 0xe440xxxx
for nm, lo, hi in (('.rdata',0xd1600,0xd1600+0x11000), ('.data',0xe2600,0xe2600+0x1a000)):
    hits_o = {}; hits_t = {}
    for i in range(lo, hi-4):
        v, = struct.unpack_from('<I', data, i)
        if 0x0d000000 <= v <= 0x0dffffff: hits_o.setdefault(v, []).append(i)
        if (v & 0xffff0000)==0xe4400000: hits_t.setdefault(v, []).append(i)
    print(nm, "distinct 0x0d...... dwords:", len(hits_o))
    for v, ps in sorted(hits_o.items())[:40]: print("   ", hex(v), len(ps), [hex(p) for p in ps[:4]])
    print(nm, "distinct 0xe440xxxx:", len(hits_t))
