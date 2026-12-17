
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
ptr,cnt,sz,_=struct.unpack('<QHHI',rd(0xdae18,16)); ptr-=0x140000000
print('count',cnt,'structsize',hex(sz))
for i in range(cnt):
    e=rd(ptr+i*24,24)
    q0,q1,tid,off,f14,f16=struct.unpack('<QQHHHH',e)
    t=q0-0x140000000
    td=rd(t,0x20)
    print(i,'tlv=0x%x %-40s off=0x%03x f14=0x%x f16=0x%x q0=0x%x q1=0x%x'%(tid,names.get(str(tid)),off,f14,f16,t,q1-0x140000000 if q1 else 0))
    print('     q0 bytes:',td.hex())
    if q1:
        print('     q1 bytes:',rd(q1-0x140000000,0x20).hex())
