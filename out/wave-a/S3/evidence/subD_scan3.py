
import pefile,struct
SYS = r"C:/Users/osakadrift/wifi6-re/cabs/cab1/usbwifi_ndis650.sys"
pe = pefile.PE(SYS, fast_load=True); data=open(SYS,'rb').read()
secs=[(s.VirtualAddress,s.VirtualAddress+s.SizeOfRawData,s.PointerToRawData,s.Name.rstrip(b'\0').decode()) for s in pe.sections]
def where(idx):
    for a,b,r,n in secs:
        if r<=idx<r+(b-a): return a+idx-r,n
for ent in (0xd9780,0xda668,0xda620,0xda6e0,0xdae18,0xd9e00,0xda000):
    pat=struct.pack('<Q',0x140000000+ent)
    i=data.find(pat); hits=[]
    while i!=-1:
        hits.append(where(i)); i=data.find(pat,i+1)
    print('0x%x'%ent, hits[:5])
