import struct, json, collections
PATH = r"C:/Users/osakadrift/wifi6-re/cabs/cab1/usbwifi_ndis650.sys"
data = open(PATH, 'rb').read()

def fe(rva, n):
    return data[rva-0xc00:rva-0xc00+n]  # .text only not used

# .reloc at rva 0x217000 file 0x104e00 size 0x1034
base = 0x104e00
size = 0x1034
blocks = []
off = 0
dircount = collections.Counter()
dirtargets = []
while off + 8 <= size:
    va, sz = struct.unpack_from('<II', data, base+off)
    if sz == 0 or off + sz > size: break
    n = (sz - 8) // 2
    for i in range(n):
        e, = struct.unpack_from('<H', data, base+off+8+i*2)
        typ = e >> 12
        ro = e & 0xfff
        if typ == 10:
            tgt = va + ro
            dirtargets.append(tgt)
    blocks.append((va, sz, n))
    off += sz
print("reloc blocks:", len(blocks), "blocks (va,size,n):", [(hex(a),hex(b),c) for a,b,c in blocks[:10]])
print("DIR64 count:", len(dirtargets))

# group targets by section
SECS = [('.text',0x1000,0xd11d1),('.rdata',0xd3000,0x10fec),('.data',0xe4000,0x129bb4),
        ('.pdata',0x20e000,0x6810),('PAGE',0x215000,0xec0),('INIT',0x216000,0xd5a),('.reloc',0x217000,0x1034)]
def which(r):
    for nm,va,vs in SECS:
        if va <= r < va+vs: return nm
    return '?'
c = collections.Counter(which(t) for t in dirtargets)
print("by section:", dict(c))

# runs of consecutive DIR64 targets at stride 8 (i.e. array of pointers)
tg = sorted(set(dirtargets))
runs=[]; cur=[]; st=None
for t in tg:
    if cur and t == cur[-1] + 8:
        cur.append(t)
    else:
        if len(cur) >= 4: runs.append((st, cur[-1]+8, len(cur)))
        cur=[t]; st=t
if len(cur)>=4: runs.append((st,cur[-1]+8,len(cur)))
print("consecutive DIR64 runs (>=4 ptrs):")
for s,e,n in runs: print("  ", hex(s), hex(e), "n=", n)

json.dump({"reloc_blocks":blocks, "dir64_targets":dirtargets}, open("reloc_out.json","w"), indent=1)
