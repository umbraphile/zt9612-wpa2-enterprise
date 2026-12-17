
import pefile,struct,json
SYS = r"C:/Users/osakadrift/wifi6-re/cabs/cab1/usbwifi_ndis650.sys"
pe = pefile.PE(SYS, fast_load=True); data=open(SYS,'rb').read()
secs=[(s.VirtualAddress,s.VirtualAddress+s.SizeOfRawData,s.PointerToRawData) for s in pe.sections]
def raw(rva):
    for a,b,r in secs:
        if a<=rva<b: return r+rva-a
def rd(rva,n): o=raw(rva); return data[o:o+n]
names=json.load(open(r"C:/Users/osakadrift/wifi6-re/out/wave-a/S3/evidence/subD_tlv_names.json"))
hdrs=[0xda7a8,0xda7d0,0xda550,0xda578,0xda750,0xda510,0xda6e0,0xdae18]
for h in hdrs:
    p,q,cnt,sz=struct.unpack('<QHHI',rd(h,16))
    p-=0x140000000
    print('hdr 0x%x -> entries 0x%x count %d size 0x%x  q=0x%x'%(h,p,cnt,sz,q))
    if 0<p<0x220000:
        for i in range(min(cnt,6)):
            rec=rd(p+i*24,24); t,s,idv,off,a,b=struct.unpack('<QQHHHH',rec)
            print('   %d id=0x%03x %-40s off=0x%x a=0x%x b=0x%x t=0x%x'%(i,idv,str(names.get(str(idv))),off,a,b,t-0x140000000))
