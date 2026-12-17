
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
        print('0x%06x'%(rva+i), b[i:i+16].hex())
dump(0xdacb0,0x90)
print('=== parse entry at 0xdacb8 assuming 24-byte rec {u16 id,u16 off,u16 x,u16 y,u64 p,u64 q}')
for base in (0xdacb0,0xdacb8,0xdacc0):
    print('base 0x%x'%base)
    for i in range(4):
        o=raw(base+i*24); rec=data[o:o+24]
        tid,off,x,y=struct.unpack('<HHHH',rec[:8]); p,q=struct.unpack('<QQ',rec[8:24])
        print('   %d id=0x%x off=0x%x x=0x%x y=0x%x p=0x%x q=0x%x'%(i,tid,off,x,y,p,q))
