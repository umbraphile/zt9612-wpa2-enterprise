import struct, json, hashlib
PATH = r"C:/Users/osakadrift/wifi6-re/cabs/cab1/usbwifi_ndis650.sys"
data = open(PATH, 'rb').read()
def r2o(rva):
    if 0xd3000 <= rva < 0xd3000+0x10fec: return 0xd1600 + (rva-0xd3000)
    if 0xe4000 <= rva < 0xe4000+0x1a000: return 0xe2600 + (rva-0xe4000)
    return None

# Table A/B dumps
for nm, base, n, stride in (('cmd_table_task', 0xfc4b0, 16, 0xa8), ('cmd_table_oid', 0xfcf30, 27, 0x80)):
    size = n*stride
    o = r2o(base)
    blob = data[o:o+size]
    open(f"{nm}.bin","wb").write(blob)
    lines = [f"# {nm}: RVA 0x{base:x} file_off 0x{o:x} size 0x{size:x} ({size} bytes) sha256_slice={hashlib.sha256(blob).hexdigest()}"]
    for i in range(0, size, 16):
        lines.append(f"{base+i:08x} {o+i:08x}  " + ' '.join(f'{b:02x}' for b in blob[i:i+16]))
    open(f"{nm}.hex.txt","w").write('\n'.join(lines)+'\n')
    print(nm, "bytes", size, "file_off", hex(o), "sha256", hashlib.sha256(blob).hexdigest())

# GFIDS check
arr=[]; r=0xd3340
while True:
    v,=struct.unpack_from('<I', data, r2o(r))
    if not (0x1000 <= v < 0xd21d1): break
    arr.append(v); r+=4
t = json.load(open("tables_parsed.json"))
hs = sorted(int(x["handler_rva"],16) for x in t["A"]+t["B"])
print("GFIDS len", len(arr), "sorted", all(arr[i]<arr[i+1] for i in range(len(arr)-1)))
print("all 43 handlers in GFIDS:", all(h in arr for h in hs), "missing:", [hex(h) for h in hs if h not in arr])
# 0xdf2f8 jump table check
tgt=[]; r=0xdf2f8
while True:
    v,=struct.unpack_from('<I', data, r2o(r))
    if not (0x1000 <= v < 0xd21d1): break
    tgt.append(v); r+=4
print("df2f8 entries", len(tgt), "unique", len(set(tgt)), "min", hex(min(tgt)), "max", hex(max(tgt)))
