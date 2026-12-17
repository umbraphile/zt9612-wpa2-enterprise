import struct, json, re
p = r"C:/Users/osakadrift/wifi6-re/cabs/cab1/usbwifi_ndis650.sys"
b = open(p,'rb').read()
def fo(rva): return rva - 0x1a00 if rva >= 0xd3000 else rva - 0xc00
def cstr(off, n=96):
    e = b.index(b"\0", off)
    return b[off:min(e, off+n)].decode('ascii','replace')
def u32(o): return struct.unpack_from("<I", b, o)[0]
def u64(o): return struct.unpack_from("<Q", b, o)[0]
print("=== TASK table RVA 0xfc4b0 stride 0xa8 x16")
for i in range(16):
    rec = 0xfc4b0 + i*0xa8
    f = fo(rec)
    cls = u32(f); mid = u32(f+4); name = cstr(f+8); h = u64(f+0x80)
    print("%2d rec_rva %#x cls %d id %#x handler %#x %s" % (i, rec, cls, mid, h, name))
print("=== OID table RVA 0xfcf30 stride 0x80 x27")
for i in range(27):
    rec = 0xfcf30 + i*0x80
    f = fo(rec)
    cls = u32(f); mid = u32(f+4); name = cstr(f+8); h = u64(f+0x78)
    print("%2d rec_rva %#x cls %d id %#x handler %#x %s" % (i, rec, cls, mid, h, name))
# string offset checks
for s in (b"OID_WDI_TASK_CONNECT", b"OID_WDI_GET_ADAPTER_CAPABILITIES", b"OID_WDI_SET_ADD_CIPHER_KEYS", b"OID_WDI_SET_SAE_AUTH_PARAMS", b"OID_WDI_TASK_SCAN"):
    idx = b.find(s)
    print(s.decode(), "file_off", hex(idx), "rva", hex(idx+0x1a00) if idx>=0xd1600 else "?")
print("WDI_ occurrences:", len(re.findall(rb"WDI_[A-Za-z0-9_]+", b)), " raw WDI_ count:", b.count(b"WDI_"))
