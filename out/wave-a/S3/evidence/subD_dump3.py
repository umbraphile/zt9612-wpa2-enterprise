
import pefile,struct
SYS = r"C:/Users/osakadrift/wifi6-re/cabs/cab1/usbwifi_ndis650.sys"
pe = pefile.PE(SYS, fast_load=True); data=open(SYS,'rb').read()
secs=[(s.VirtualAddress,s.VirtualAddress+s.SizeOfRawData,s.PointerToRawData) for s in pe.sections]
def raw(rva):
    for a,b,r in secs:
        if a<=rva<b: return r+rva-a
def dump(rva,n):
    o=raw(rva); b=data[o:o+n]
    for i in range(0,n,16):
        print('0x%06x'%(rva+i), b[i:i+16].hex(), ' '.join('%d'%x for x in struct.unpack('<4I',b[i:i+16])))
print("=== type descr entry1 INTERFACE_ATTRIBUTES @0xd9390")
print(data[raw(0xd9390):raw(0xd9390)+48].hex())
print("=== sub 0xd8c98")
dump(0xd8c98, 0x80)
print("=== type descr STATION_ATTRIBUTES @0xd8fc0")
print(data[raw(0xd8fc0):raw(0xd8fc0)+48].hex())
print("=== sub 0xd89d0")
dump(0xd89d0, 0x80)
