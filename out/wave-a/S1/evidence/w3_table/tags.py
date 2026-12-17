import struct, re
PATH = r"C:/Users/osakadrift/wifi6-re/cabs/cab1/usbwifi_ndis650.sys"
data = open(PATH, 'rb').read()
def r2o(rva):
    if 0xe4000 <= rva < 0xe4000+0x1a000: return 0xe2600 + (rva-0xe4000)
    if 0xd3000 <= rva < 0xd3000+0x10fec: return 0xd1600 + (rva-0xd3000)
    if 0x1000 <= rva < 0x1000+0xd11d1: return 0x400 + (rva-0x1000)
    return None
def astr(rva, maxn=48):
    o = r2o(rva); b = data[o:o+maxn]
    s = b.split(b'\0')[0]
    return s.decode('latin1', 'replace')

o0 = 0xe2600; o1 = 0xe2600+0x1a000
hits = []
for i in range(o0, o1-4):
    v, = struct.unpack_from('<I', data, i)
    if (v & 0xffff0000) == 0xe4400000:
        hits.append((0xe4000 + (i - o0), v))
print("tags 0xe440xxxx in .data:", len(hits))
prev = None
for rva, v in hits:
    print(f"tag_rva={hex(rva)} tag=0x{v:08x}", "str@+8:", repr(astr(rva+8)) if rva+8 in [h[0]+0 for h in hits] else "")
