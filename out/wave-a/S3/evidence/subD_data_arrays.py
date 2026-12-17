
import pefile,struct
SYS = r"C:/Users/osakadrift/wifi6-re/cabs/cab1/usbwifi_ndis650.sys"
pe = pefile.PE(SYS, fast_load=True); data=open(SYS,'rb').read()
secs=[(s.VirtualAddress,s.VirtualAddress+s.SizeOfRawData,s.PointerToRawData,s.Name.rstrip(b'\0').decode()) for s in pe.sections]
def raw(rva):
    for a,b,r,n in secs:
        if a<=rva<b: return r+rva-a,n
for rva,n in ((0xfc090,12),(0xfc140,12),(0xfc1f0,6),(0xfc2a4,16),(0xfc090-0x20,0x40),(0xfc140-0x10,0x40),(0xfc1f0-0x10,0x30)):
    o,sec=raw(rva); b=data[o:o+n]
    print('rva 0x%x sec %s file_off 0x%x (rva-0x1a00=0x%x): %s'%(rva,sec,o,rva-0x1a00,b.hex()))
print('pairs L1:', [(b[0],b[1]) for b in [data[raw(0xfc090)[0]+2*i:raw(0xfc090)[0]+2*i+2] for i in range(6)]])
for rva,cnt in ((0xfc090,6),(0xfc140,6),(0xfc1f0,3),(0xfc2a4,8)):
    o,_=raw(rva); b=data[o:o+cnt*2]
    print('rva 0x%x cnt %d pairs %s'%(rva,cnt,[(b[2*i],b[2*i+1]) for i in range(cnt)]))
