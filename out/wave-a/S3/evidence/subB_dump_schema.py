import pefile, struct, json, os

PE = r"C:/Users/osakadrift/wifi6-re/cabs/cab1/usbwifi_ndis650.sys"
EV = r"C:/Users/osakadrift/wifi6-re/out/wave-a/S3/evidence"
pe = pefile.PE(PE, fast_load=True)
data = open(PE, 'rb').read()

def off(rva):
    for s in pe.sections:
        if s.VirtualAddress <= rva < s.VirtualAddress + max(s.Misc_VirtualSize, s.SizeOfRawData):
            return s.PointerToRawData + (rva - s.VirtualAddress)
    return None

# ---------- decode per-OID TLV schema used by OID 0x87 ----------
def hdr(rva):
    o = off(rva)
    ptr, = struct.unpack_from('<Q', data, o)
    cnt, sz = struct.unpack_from('<HH', data, o + 8)
    return ptr - 0x140000000, cnt, sz

def entries(tbl):
    p, cnt, sz = hdr(tbl)
    out = []
    for i in range(cnt):
        o = off(p + i * 0x18)
        q, = struct.unpack_from('<Q', data, o)
        tid, soff, a, b = struct.unpack_from('<HHHH', data, o + 0x10)
        out.append(dict(i=i, desc=hex(q), tlv_id=hex(tid), struct_off=hex(soff), opt=hex(a), sub=hex(b)))
    return out

lines = []
def w(s=''):
    lines.append(s)

w("OID_WDI_SET_SAE_AUTH_PARAMS (OID 0x87) WDI TLV schema, decoded from the WDI OID record")
w("record rva 0xfdbb0 (file_off 0xfdbb0-0x1a00=0xe3bb0? see note): +0x00 type=2, +0x04 0xe4400087,")
w("+0x08 name 'OID_WDI_SET_SAE_AUTH_PARAMS', +0x60 ptr1=0x1400a37e0 (TLV parse),")
w("+0x68 ptr2=0x1400a2e40 (free parsed params), +0x70 size=0x88 (parsed struct), +0x78 handler=0x140090e80")
w()
w("parse wrapper 0xa37e0: call 0xa7234(r8d=0x87, r9=0x1400db7a8, [rsp+0x28]=0x88) -> 0xa67b0 (generic TLV parse)")
w("schema table header @0xdb7a8: entries_ptr=0x1400db730, count=5, parsed_struct_size=0x88")
for t, label in ((0xdb7a8, 'OID 0x87 top'), (0xd9610, 'WDI_TLV_SAE_COMMIT_REQUEST sub-table'), (0xd9650, 'WDI_TLV_SAE_CONFIRM_REQUEST sub-table')):
    p, cnt, sz = hdr(t)
    w("")
    w("TABLE %s rva=0x%x entries=0x%x count=%d size=0x%x" % (label, t, p, cnt, sz))
    for e in entries(t):
        w("   ent%(i)d tlv_id=%(tlv_id)s struct_off=%(struct_off)s opt=%(opt)s sub=%(sub)s desc=%(desc)s" % e)

open(os.path.join(EV, 'subB_tlv_schema_0x87.txt'), 'w', encoding='utf-8').write('\n'.join(lines) + '\n')
print('\n'.join(lines))
