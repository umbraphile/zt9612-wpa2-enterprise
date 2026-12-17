
import struct, pefile
SYS = r"C:/Users/osakadrift/wifi6-re/cabs/cab1/usbwifi_ndis650.sys"
pe = pefile.PE(SYS, fast_load=True)
data = open(SYS,'rb').read()
secs=[(s.VirtualAddress,s.VirtualAddress+s.SizeOfRawData,s.PointerToRawData,s.Name.rstrip(b'\0').decode()) for s in pe.sections]
def where(idx):
    for a,b,r,n in secs:
        if r<=idx<r+(b-a): return a+idx-r,n
for val in (0xda668,0xd9780,0xdacb0,0xda670,0xda660,0xd9788):
    for fmt in ('<I','<Q'):
        pat=struct.pack(fmt,val)
        idx=data.find(pat)
        c=0
        while idx!=-1 and c<6:
            r,n=where(idx) if where(idx) else (None,None)
            print(fmt,hex(val),'at file',hex(idx),'rva',hex(r) if r else None,n)
            idx=data.find(pat,idx+1); c+=1
