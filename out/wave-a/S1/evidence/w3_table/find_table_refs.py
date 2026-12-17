import struct, pickle, json
PATH = r"C:/Users/osakadrift/wifi6-re/cabs/cab1/usbwifi_ndis650.sys"
data = open(PATH, 'rb').read()
SECS = [('.text',0x1000,0xd11d1,0x400),('.rdata',0xd3000,0x10fec,0xd1600),('.data',0xe4000,0x1a000,0xe2600)]
def r2o(rva):
    for nm,va,vs,off in SECS:
        if va <= rva < va+vs: return off + (rva-va)
    return None
def o2r(off):
    for nm,va,vs,o in SECS:
        if o <= off < o+vs: return nm, va + (off-o)
    return '?', None

for t in (0xfc4b0, 0xfcf30, 0xfc4b4, 0xfcf34):
    p4 = struct.pack('<I', t); p8 = struct.pack('<Q', 0x140000000+t)
    hits = []
    for i in range(len(data)-8):
        if data[i:i+4] == p4:
            nm, rva = o2r(i)
            if nm in ('.rdata','.data'): hits.append(('dword', nm, hex(rva)))
        if data[i:i+8] == p8:
            nm, rva = o2r(i)
            hits.append(('qword', nm, hex(rva)))
    print(hex(t), hits[:20])

cands = pickle.load(open("raw_disp_cands.pkl","rb"))
for t in (0xfc4b0, 0xfcf30):
    print("disp cands for", hex(t), [hex(x) for x in cands.get(t, [])][:10])
