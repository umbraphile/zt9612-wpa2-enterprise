import struct
PATH = r"C:/Users/osakadrift/wifi6-re/cabs/cab1/usbwifi_ndis650.sys"
data = open(PATH, 'rb').read()
def r2o(rva):
    if 0x1000 <= rva < 0x1000+0xd11d1: return 0x400 + (rva-0x1000)
    if 0xd3000 <= rva < 0xd3000+0x10fec: return 0xd1600 + (rva-0xd3000)
    if 0xe4000 <= rva < 0xe4000+0x1a000: return 0xe2600 + (rva-0xe4000)
    return None
def s(rva):
    o = r2o(rva); b = data[o:o+200]
    return b.split(b'\0')[0].decode('latin1','replace')
for a in (0xceed0, 0xcef00, 0xcef40, 0xcef80, 0xcefa0, 0xceff0, 0xd0000, 0xd00b0, 0xd00f0, 0xd0110, 0xd0320, 0xcf030, 0xcf080, 0xcf360, 0xcf380, 0xcff00, 0xd0000):
    print(hex(a), repr(s(a)))
