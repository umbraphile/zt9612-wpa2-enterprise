import json, struct
OUT = r"C:/Users/osakadrift/wifi6-re/out/wave-a/S3/evidence"
BIN = r"C:/Users/osakadrift/wifi6-re/cabs/cab1/usbwifi_ndis650.sys"
data = open(BIN, 'rb').read()
def rva2off(rva):
    return rva - 0x1a00 if 0xe4000 <= rva < 0xe4000 + 0x1a000 else None
t = json.load(open(OUT + '/wdi_table.json'))
for e in t:
    name = e['name']
    if name in ('OID_WDI_TASK_OPEN',): continue
    r = e['entry_rva']; o = rva2off(r)
    print('==== %s entry_rva=%x off=%x' % (name, r, o))
    for i in range(0, 0xa8, 16):
        chunk = data[o+i:o+i+16]
        print(' +%02x %s  %s' % (i, chunk.hex(' '), ''.join(chr(c) if 32 <= c < 127 else '.' for c in chunk)))
