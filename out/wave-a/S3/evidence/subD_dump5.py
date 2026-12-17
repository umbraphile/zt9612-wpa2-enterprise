
import pefile,struct
SYS = r"C:/Users/osakadrift/wifi6-re/cabs/cab1/usbwifi_ndis650.sys"
pe = pefile.PE(SYS, fast_load=True); data=open(SYS,'rb').read()
secs=[(s.VirtualAddress,s.VirtualAddress+s.SizeOfRawData,s.PointerToRawData) for s in pe.sections]
def raw(rva):
    for a,b,r in secs:
        if a<=rva<b: return r+rva-a
o=raw(0xfc040); b=data[o:o+0x2f0]
for i in range(0,len(b),16):
    rva=0xfc040+i
    d=struct.unpack('<4I',b[i:i+16])
    print('0x%05x off 0x%05x: %s  | %s'%(rva, rva-0x1a00, b[i:i+16].hex(), ' '.join('%u'%x for x in d)))
