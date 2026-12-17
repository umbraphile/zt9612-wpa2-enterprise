
import pefile,struct
SYS = r"C:/Users/osakadrift/wifi6-re/cabs/cab1/usbwifi_ndis650.sys"
pe = pefile.PE(SYS, fast_load=True); data=open(SYS,'rb').read()
secs=[(s.VirtualAddress,s.VirtualAddress+s.SizeOfRawData,s.PointerToRawData) for s in pe.sections]
def raw(rva):
    for a,b,r in secs:
        if a<=rva<b: return r+rva-a
def dump(rva,n):
    o=raw(rva); b=data[o:o+n]
    for i in range(0,n,16):
        print('0x%06x'%(rva+i), b[i:i+16].hex(), ''.join(chr(c) if 32<=c<127 else '.' for c in b[i:i+16]))
dump(0xda600,0x90)
print('---')
dump(0xd9740,0x70)
print('--- dac40')
dump(0xdac30,0x70)
