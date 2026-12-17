import pefile, json, sys, struct
PE = r"C:/Users/osakadrift/wifi6-re/cabs/cab1/usbwifi_ndis650.sys"
pe = pefile.PE(PE, fast_load=True)
data = open(PE,'rb').read()
secs = [(s.VirtualAddress, s.Misc_VirtualSize, s.PointerToRawData, s.SizeOfRawData, s.Name.rstrip(b'\0').decode()) for s in pe.sections]
def off(rva):
    for va,vs,ptr,rs,nm in secs:
        if va <= rva < va+max(vs,rs):
            return ptr + (rva-va), nm
    return None, None
def rdstr(rva, maxn=300):
    o,nm = off(rva)
    if o is None: return None
    e=data.find(b'\0', o, o+maxn)
    raw=data[o:e]
    try:
        s=raw.decode('ascii')
        if all(31<ord(c)<127 or c in '\r\n\t' for c in s) and len(s)>0: return s
    except Exception: pass
    try: return raw.decode('utf-16-le')
    except Exception: return raw.hex()
if __name__=='__main__':
    for a in sys.argv[1:]:
        rva=int(a,16)
        print(hex(rva), rdstr(rva))
