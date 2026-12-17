
import pefile,struct
SYS = r"C:/Users/osakadrift/wifi6-re/cabs/cab1/usbwifi_ndis650.sys"
pe = pefile.PE(SYS, fast_load=True); data=open(SYS,'rb').read()
secs=[(s.VirtualAddress,s.VirtualAddress+s.SizeOfRawData,s.PointerToRawData,s.Name.rstrip(b'\0').decode()) for s in pe.sections]
def raw(rva):
    for a,b,r,n in secs:
        if a<=rva<b: return r+rva-a,n
def rd(rva,n): o,_=raw(rva); return data[o:o+n]
print("=== group1 task records @0xfc4b0 stride 0xa8")
for i in range(16):
    b=0xfc4b0+i*0xa8
    rec=rd(b,0xa8)
    d0,d1=struct.unpack('<II',rec[:8])
    name=rec[8:0x78].split(b'\0')[0].decode('ascii','replace')
    tail=struct.unpack('<12Q', rec[0x78:0xa8]) if len(rec)>=0xa8 else None
    print('%2d 0x%05x d0=0x%x d1=0x%x name=%-45s +78=%s'%(i,b,d0,d1,name, ' '.join('0x%x'%x for x in struct.unpack('<6I', rec[0x78:0xa8])) if False else rec[0x78:0xa8].hex()))
print("=== group2 setget records @0xfcf30 stride 0x80")
for i in range(27):
    b=0xfcf30+i*0x80
    rec=rd(b,0x80)
    d0,d1=struct.unpack('<II',rec[:8])
    name=rec[8:0x78].split(b'\0')[0].decode('ascii','replace')
    h=struct.unpack('<Q', rec[0x78:0x80])[0]
    print('%2d 0x%05x d0=0x%x d1=0x%x name=%-45s h=0x%x'%(i,b,d0,d1,name,h))
