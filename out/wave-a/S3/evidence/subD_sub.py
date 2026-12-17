
import pefile,struct,json
SYS = r"C:/Users/osakadrift/wifi6-re/cabs/cab1/usbwifi_ndis650.sys"
pe = pefile.PE(SYS, fast_load=True); data=open(SYS,'rb').read()
secs=[(s.VirtualAddress,s.VirtualAddress+s.SizeOfRawData,s.PointerToRawData) for s in pe.sections]
def raw(rva):
    for a,b,r in secs:
        if a<=rva<b: return r+rva-a
def rd(rva,n): o=raw(rva); return data[o:o+n]
names=json.load(open(r"C:/Users/osakadrift/wifi6-re/out/wave-a/S3/evidence/subD_tlv_names.json"))
def desc_sub(sub_rva, label):
    hdr=rd(sub_rva,16)
    ep, cnt, x, total, extra = struct.unpack('<QHHIQ', hdr[:24]) if False else (None,)*5
    ep,cnt,x,total=struct.unpack('<QHHI',hdr)
    print('--- %s sub@0x%x: entries=0x%x count=%d x=0x%x total=0x%x'%(label, sub_rva, ep-0x140000000, cnt, x, total))
    er=ep-0x140000000
    for i in range(cnt):
        rec=rd(er+i*24,24)
        t,s,tid,off,a,b=struct.unpack('<QQHHHH',rec)
        print('   %d id=0x%03x %-44s off=0x%x a=0x%x b=0x%x t=0x%x sub=0x%x'%(i,tid,str(names.get(str(tid))),off,a,b,t-0x140000000,s-0x140000000 if s else 0))
desc_sub(0xd8c98,'INTERFACE_ATTRIBUTES')
desc_sub(0xd89d0,'STATION_ATTRIBUTES')
