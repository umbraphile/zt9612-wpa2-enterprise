
import struct, pefile
SYS = r"C:/Users/osakadrift/wifi6-re/cabs/cab1/usbwifi_ndis650.sys"
pe = pefile.PE(SYS, fast_load=True)
data = open(SYS,'rb').read()
secs=[(s.VirtualAddress,s.VirtualAddress+s.SizeOfRawData,s.PointerToRawData) for s in pe.sections]
def raw(rva):
    for a,b,r in secs:
        if a<=rva<b: return r+rva-a
rdata=[s for s in pe.sections if s.Name.rstrip(b'\0')==b'.rdata'][0]
s0=rdata.VirtualAddress; r0=rdata.PointerToRawData; sz=rdata.SizeOfRawData
# scan entries candidates for id 0x3c
cands=[]
for o in range(r0, r0+sz-24*4, 8):
    tid=struct.unpack('<H', data[o+16:o+18])[0]
    if tid==0x3c:
        tid2=struct.unpack('<H', data[o+24+16:o+24+18])[0]
        tid3=struct.unpack('<H', data[o+48+16:o+48+18])[0]
        q0,q1=struct.unpack('<QQ', data[o:o+16])
        off=struct.unpack('<H', data[o+18:o+20])[0]
        print('cand entry rva 0x%x tids 0x%x,0x%x,0x%x q0=0x%x q1=0x%x off=0x%x'%(s0+o-r0, tid,tid2,tid3,q0,q1,off))
