import struct
PATH = r"C:/Users/osakadrift/wifi6-re/cabs/cab1/usbwifi_ndis650.sys"
data = open(PATH, 'rb').read()
SECS = [('.text',0x1000,0xd11d1,0x400),('.rdata',0xd3000,0x10fec,0xd1600),('.data',0xe4000,0x129bb4,0xe2600),
        ('.pdata',0x20e000,0x6810,0xfc600),('PAGE',0x215000,0xec0,0x103000),('INIT',0x216000,0xd5a,0x104000),('.reloc',0x217000,0x1034,0x104e00)]
def o2r(off):
    for nm,va,vs,o in SECS:
        if o <= off < o+vs: return nm, va+(off-o)
    return '?', None

targets = {0x914a0:'OID_TASK_CONNECT_w?', 0x92150:'func_NotSupportOPEN', 0x921f0:'OID_TASK_SCAN_w',
           0x8eb30:'ADD_CIPHER_KEYS_w', 0x90040:'OID_SET_CONNECTION_QUALITY_w', 0x8df50:'OID_ABORT_TASK_w'}
for t, nm in targets.items():
    hits4 = []
    hits8 = []
    pat4 = struct.pack('<I', t)
    pat8 = struct.pack('<Q', 0x140000000 + t)
    for i in range(0, len(data)-4):
        if data[i:i+4] == pat4 and (i % 1 == 0):
            nmsec, rva = o2r(i)
            if nmsec in ('.rdata', '.data', 'PAGE', 'INIT'):
                hits4.append((nmsec, hex(rva), hex(i)))
        if data[i:i+8] == pat8:
            nmsec, rva = o2r(i)
            hits8.append((nmsec, hex(rva), hex(i)))
    print(hex(t), nm, "dword-like hits:", hits4[:12], "| qword VA hits:", hits8[:12])
