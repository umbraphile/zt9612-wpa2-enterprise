
import struct, pefile, json
SYS = r"C:/Users/osakadrift/wifi6-re/cabs/cab1/usbwifi_ndis650.sys"
pe = pefile.PE(SYS, fast_load=True)
data = open(SYS,'rb').read()
secs=[(s.VirtualAddress,s.VirtualAddress+s.SizeOfRawData,s.PointerToRawData,s.Name.rstrip(b'\0').decode()) for s in pe.sections]
def rawof(rva):
    for a,b,r,n in secs:
        if a<=rva<b: return r+rva-a,n
def rd(rva,n): o,_=rawof(rva); return data[o:o+n]
for ent in (0xd9780, 0xda668, 0xdacb0):
    pat=struct.pack('<Q', 0x140000000+ent)
    idx=data.find(pat)
    while idx!=-1:
        rva=None
        for a,b,r,n in secs:
            if r<=idx<r+(b-a): rva=a+idx-r; sec=n
        print('ptr to 0x%x at file 0x%x rva 0x%x sec %s bytes %s'%(ent, idx, rva, sec, data[idx:idx+24].hex()))
        idx=data.find(pat, idx+1)
