import struct
PATH = r"C:/Users/osakadrift/wifi6-re/cabs/cab1/usbwifi_ndis650.sys"
data = open(PATH, "rb").read()
def dump(rva, n):
    off = rva - 0x1a00
    blob = data[off:off+n]
    print(f"== .data rva {rva:#x} file {off:#x} ==")
    for i in range(0, n, 16):
        ch = blob[i:i+16]
        print(f"{rva+i:08x}  " + " ".join(f"{b:02x}" for b in ch).ljust(47) + "  " + "".join(chr(b) if 32<=b<127 else "." for b in ch))
dump(0xfc1e0, 0x200)
print("\nu16 @0xfc208:", [struct.unpack_from("<H", data, 0xfc208-0x1a00+i)[0] for i in range(0,0x30,2)])
print("u16 @0xfc218:", [struct.unpack_from("<H", data, 0x2-0x1a00+0xfc218+i)[0] if False else struct.unpack_from("<H", data, 0xfc218-0x1a00+i)[0] for i in range(0,0x30,2)])
print("u32 @0xfc1f0:", [hex(x) for x in struct.unpack_from("<6I", data, 0xfc1f0-0x1a00)])
