import pefile, struct, json
OUT = r"C:/Users/osakadrift/wifi6-re/out/wave-a/S3/evidence"
SYS = r"C:/Users/osakadrift/wifi6-re/cabs/cab1/usbwifi_ndis650.sys"
pe = pefile.PE(SYS, fast_load=True); data = open(SYS, 'rb').read()
secs = [(s.VirtualAddress, s.VirtualAddress + s.SizeOfRawData, s.PointerToRawData) for s in pe.sections]
def raw(rva):
    for a, b, r in secs:
        if a <= rva < b: return r + rva - a
def rd(rva, n):
    o = raw(rva); return data[o:o+n]
handlers = []
for i in range(16):
    b = 0xfc4b0 + i * 0xa8
    rec = rd(b, 0xa8)
    d0, d1 = struct.unpack('<II', rec[:8])
    name = rec[8:0x78].split(b'\0')[0].decode('ascii', 'replace')
    p = struct.unpack('<4Q', rec[0x80:0xa0])
    hdr78 = rec[0x78:0x80].hex()
    handlers.append({'id': '0x%08x' % d1, 'id_num': d1, 'name': name, 'entry_rva': '0x%x' % b,
                     'entry_file_offset': '0x%x' % (b - 0x1a00), 'handler_rva': '0x%x' % p[0],
                     'aux_rvas': ['0x%x' % x if x else None for x in p[1:]],
                     'rec78_hex': hdr78, 'group': 'task'})
for i in range(27):
    b = 0xfcf30 + i * 0x80
    rec = rd(b, 0x80)
    d0, d1 = struct.unpack('<II', rec[:8])
    name = rec[8:0x78].split(b'\0')[0].decode('ascii', 'replace')
    h = struct.unpack('<Q', rec[0x78:0x80])[0]
    handlers.append({'id': '0x%08x' % d1, 'id_num': d1, 'name': name, 'entry_rva': '0x%x' % b,
                     'entry_file_offset': '0x%x' % (b - 0x1a00), 'handler_rva': '0x%x' % h,
                     'group': 'setget'})
json.dump(handlers, open(OUT + "/subD_handlers.json", 'w'), indent=1)
for h in handlers:
    print('%-12s %-46s entry=%-8s h=%-10s %s' % (h['group'], h['name'], h['entry_rva'], h['handler_rva'], h.get('aux_rvas', '')))
