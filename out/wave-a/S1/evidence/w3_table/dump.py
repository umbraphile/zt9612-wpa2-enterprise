import struct, subprocess
PATH = r"C:/Users/osakadrift/wifi6-re/cabs/cab1/usbwifi_ndis650.sys"
data = open(PATH, 'rb').read()
# rva->file: .rdata 0xd3000 -> 0xd1600 ; .data 0xe4000 -> 0xe2600
def r2o(rva):
    if 0xd3000 <= rva < 0xd3000+0x10fec: return 0xd1600 + (rva-0xd3000)
    if 0xe4000 <= rva < 0xe4000+0x1a000: return 0xe2600 + (rva-0xe4000)
    if 0x1000 <= rva < 0x1000+0xd11d1: return 0x400 + (rva-0x1000)
    return None
def dump(rva, n):
    o = r2o(rva); b = data[o:o+n]
    for i in range(0, len(b), 16):
        print(f"{rva+i:08x} {o+i:08x} " + ' '.join(f'{x:02x}' for x in b[i:i+16]))
def ptrs(rva, n):
    o = r2o(rva)
    for i in range(n):
        va, = struct.unpack_from('<Q', data, o+i*8)
        print(f"[{i:3d}] slot_rva={hex(rva+i*8)} va={hex(va)} rva={hex(va-0x140000000) if va>=0x140000000 else '-'}")
if __name__ == "__main__":
    import sys
    if sys.argv[1] == 'd':
        dump(int(sys.argv[2],16), int(sys.argv[3],16))
    else:
        ptrs(int(sys.argv[2],16), int(sys.argv[3]))
