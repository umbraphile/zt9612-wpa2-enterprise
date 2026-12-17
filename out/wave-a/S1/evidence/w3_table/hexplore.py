import struct, sys
PATH = r"C:/Users/osakadrift/wifi6-re/cabs/cab1/usbwifi_ndis650.sys"
data = open(PATH, 'rb').read()
SECS = [('.text',0x1000,0xd11d1,0x400),('.rdata',0xd3000,0x10fec,0xd1600),('.data',0xe4000,0x129bb4,0xe2600),
        ('.pdata',0x20e000,0x6810,0xfc600),('PAGE',0x215000,0xec0,0x103000),('INIT',0x216000,0xd5a,0x104000),('.reloc',0x217000,0x1034,0x104e00)]
def r2o(rva):
    for nm,va,vs,off in SECS:
        if va <= rva < va+vs: return off + (rva-va)
    return None
def hexdump(rva, n, label=''):
    o = r2o(rva)
    print(f"--- {label} RVA {hex(rva)} file_off {hex(o)} n={n}")
    b = data[o:o+n]
    for i in range(0, len(b), 16):
        chunk = b[i:i+16]
        hx = ' '.join(f'{x:02x}' for x in chunk)
        asc = ''.join(chr(x) if 32<=x<127 else '.' for x in chunk)
        print(f"{rva+i:08x}  {hx:<48}  {asc}")

hexdump(0xdf2e0, 0x60, 'df2e0')
hexdump(0xd3320, 0x60, 'd3320')
hexdump(0xd7300, 0x70, 'd7300')
hexdump(0xfc3b0, 0x70, 'fc3b0 (data)')
hexdump(0xda7e0, 0x60, 'da7e0')

# sorted check for 0xd3340 array
arr = []
r = 0xd3340
while True:
    o = r2o(r); v, = struct.unpack_from('<I', data, o)
    if not (0x1000 <= v < 0xd21d1): break
    arr.append(v); r += 4
print("0xd3340 array len:", len(arr), "monotonic:", all(arr[i]<arr[i+1] for i in range(len(arr)-1)))
print("end rva:", hex(r), "unique:", len(set(arr)))
