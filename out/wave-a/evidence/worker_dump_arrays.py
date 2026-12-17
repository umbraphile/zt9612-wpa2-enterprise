import sys, struct
p = r"C:/Users/osakadrift/wifi6-re/cabs/cab1/usbwifi_ndis650.sys"
b = open(p,'rb').read()
print("file len", len(b))
# rdata/data mapping: file = rva - 0x1a00
def fo(rva):
    return rva - 0x1a00
for base,cnt,label in ((0xfc090,22,"unicast@fc090"),(0xfc140,22,"multicast@fc140"),(0xfc1f0,3,"mgmt@fc1f0")):
    print("=== %s rva %#x file %#x count %d" % (label, base, fo(base), cnt))
    for i in range(cnt):
        o = fo(base) + i*8
        a,c = struct.unpack_from("<II", b, o)
        print("  [%2d] file %#x rva %#x  auth=%-10d (%#x) cipher=%-10d (%#x)" % (i, o, base+i*8, a,a,c,c))
    print("  raw:", b[fo(base):fo(base)+cnt*8].hex())
# surrounding
print("before fc090:", b[fo(0xfc090)-0x20:fo(0xfc090)].hex())
print("after fc208:", b[fo(0xfc208):fo(0xfc208)+0x40].hex())
