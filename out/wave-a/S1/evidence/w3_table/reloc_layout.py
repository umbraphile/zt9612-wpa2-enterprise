import struct, pickle, collections
PATH = r"C:/Users/osakadrift/wifi6-re/cabs/cab1/usbwifi_ndis650.sys"
data = open(PATH, 'rb').read()
r = __import__("json").load(open("reloc_out.json"))
tg = sorted(set(r["dir64_targets"]))
# map slot: need reloc entries -> (slot rva); recompute from .reloc
base, size = 0x104e00, 0x1034
slots = []
off = 0
while off + 8 <= size:
    va, sz = struct.unpack_from('<II', data, base+off)
    if sz == 0: break
    n = (sz-8)//2
    for i in range(n):
        e, = struct.unpack_from('<H', data, base+off+8+i*2)
        if (e >> 12) == 10:
            slots.append((va + (e & 0xfff)))
    off += sz
slots = sorted(set(slots))
print("DIR64 slots:", len(slots))
d = collections.defaultdict(list)
for s in slots:
    d[s >> 12].append(s)
for pg in sorted(d):
    ss = d[pg]
    # summarize contiguous-ish clusters
    print(f"page {hex(pg<<12)}: {len(ss)} slots, first={hex(ss[0])} last={hex(ss[-1])}")

# dump slots in .data region 0xfc400-0xfc800 with target
def r2o(rva):
    if 0xe4000 <= rva < 0xe4000+0x1a000: return 0xe2600 + (rva-0xe4000)
    if 0xd3000 <= rva < 0xd3000+0x10fec: return 0xd1600 + (rva-0xd3000)
    return None
sset = set(slots)
print("\n=== .data slots 0xfc400..0xfc900 ===")
for s in slots:
    if 0xfc400 <= s <= 0xfc900:
        t, = struct.unpack_from('<Q', data, r2o(s))
        print(hex(s), '->', hex(t))
