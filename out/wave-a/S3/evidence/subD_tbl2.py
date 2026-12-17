
import struct, pefile, json
SYS = r"C:/Users/osakadrift/wifi6-re/cabs/cab1/usbwifi_ndis650.sys"
pe = pefile.PE(SYS, fast_load=True)
data = open(SYS,'rb').read()
secs=[(s.VirtualAddress,s.VirtualAddress+s.SizeOfRawData,s.PointerToRawData) for s in pe.sections]
def raw(rva):
    for a,b,r in secs:
        if a<=rva<b: return r+rva-a
def rd(rva,n): o=raw(rva); return data[o:o+n]
names=json.load(open(r"C:/Users/osakadrift/wifi6-re/out/wave-a/S3/evidence/subD_tlv_names.json"))
rdata=[s for s in pe.sections if s.Name.rstrip(b'\0')==b'.rdata'][0]
s0=rdata.VirtualAddress; r0=rdata.PointerToRawData; sz=rdata.SizeOfRawData
blob=data[r0:r0+sz]
for ent in (0xd9780, 0xda668):
    pat=struct.pack('<Q', 0x140000000+ent)
    print('=== entries at 0x%x'%ent)
    # header search
    idx=blob.find(pat)
    while idx!=-1:
        hv=s0+idx
        cnt,ssz=struct.unpack('<HH', rd(hv+8,4))
        print('  header at rva 0x%x: count=%d size=0x%x'%(hv,cnt,ssz))
        idx=blob.find(pat, idx+1)
    i=0
    # walk entries from ent for 40 entries
    while i<40:
        e=rd(ent+i*24,24)
        q0,q1,tid,off,f14,f16=struct.unpack('<QQHHHH',e)
        if q0<0x140000000 or q0>0x140000000+0x200000: break
        print('   %2d tlv=0x%03x %-42s off=0x%03x f14=0x%x f16=0x%x q0=0x%x q1=0x%x'%(i,tid,str(names.get(str(tid))),off,f14,f16,q0-0x140000000,q1-0x140000000 if q1 else 0))
        i+=1
